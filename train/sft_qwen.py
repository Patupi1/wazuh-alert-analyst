"""Lakan v4 trainer: LoRA SFT of Qwen/Qwen3-8B on Wazuh-alert triage rows, plus GGUF export.

  python train/sft_qwen.py sft    --train-file T.jsonl --val-file V.jsonl --out runs/v4 [--epochs 1] [--max-steps 0]
  python train/sft_qwen.py export --adapter runs/v4/adapter --out runs/export --llama-cpp /opt/llama.cpp

Rows: {"messages": [system, user, assistant]}. The template is rendered with enable_thinking=False (empty
<think></think> block before the answer, as Ollama renders it with "think": false); loss is on the assistant
turn only. torch/transformers are imported inside the functions, so --help works anywhere.
"""
from __future__ import annotations

import argparse, json, subprocess, sys
from pathlib import Path

LORA_TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]


def _rows(p):
    return [json.loads(l) for l in Path(p).open() if l.strip()]


def _ids(tok, msgs, gen, tools=None, tmpl_kw=None):
    kw = {"tools": tools} if tools else {}
    kw.update(tmpl_kw or {})
    out = tok.apply_chat_template(msgs, tokenize=True, add_generation_prompt=gen, **kw)
    return list(out["input_ids"] if hasattr(out, "keys") else out)


def thinking_template(tok):
    """True if the chat template has a thinking switch (Qwen3-8B)."""
    t = getattr(tok, "chat_template", None)
    if isinstance(t, dict):
        t = "\n".join(v for v in t.values() if isinstance(v, str))
    return isinstance(t, str) and "enable_thinking" in t


def encode_per_turn(tok, messages, max_len=5120, tools=None, tmpl_kw=None):
    """One sample per assistant turn, loss on that turn only. Returns (samples, dropped over max_len)."""
    samples, dropped = [], 0
    for i, m in enumerate(messages):
        if m["role"] != "assistant":
            continue
        before = _ids(tok, messages[:i], True, tools, tmpl_kw)
        upto = _ids(tok, messages[: i + 1], False, tools, tmpl_kw)
        if upto[: len(before)] != before:
            raise ValueError(f"template is not prefix-stable at turn {i}")
        if len(upto) > max_len:
            dropped += 1
            continue
        samples.append({"input_ids": upto, "labels": [-100] * len(before) + upto[len(before):]})
    return samples, dropped


def encode_rows(tok, rows, max_len):
    tmpl_kw = {"enable_thinking": False} if thinking_template(tok) else {}
    out, dropped = [], 0
    for r in rows:
        s, d = encode_per_turn(tok, r["messages"], max_len, None, tmpl_kw)
        out.extend(s)
        dropped += d
    return out, dropped


def stage_sft(a):
    import inspect, time
    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import AutoModelForCausalLM, AutoTokenizer, Trainer, TrainingArguments

    tok = AutoTokenizer.from_pretrained(a.model)
    if tok.pad_token_id is None:
        tok.pad_token = tok.eos_token
    rows_tr, rows_va = _rows(a.train_file), _rows(a.val_file)
    train, d_tr = encode_rows(tok, rows_tr, a.max_len)
    val, d_va = encode_rows(tok, rows_va, a.max_len)
    print(f"sft: {len(train)} train ({d_tr} dropped > {a.max_len}), {len(val)} val ({d_va} dropped)")

    seen = {"tokens": 0}      # non-pad input tokens actually fed to the model in this process

    def collate(batch):
        if getattr(model, "training", True):
            seen["tokens"] += sum(len(b["input_ids"]) for b in batch)
        n = max(len(b["input_ids"]) for b in batch)
        pad = lambda x, v: x + [v] * (n - len(x))
        return {"input_ids": torch.tensor([pad(b["input_ids"], tok.pad_token_id) for b in batch]),
                "labels": torch.tensor([pad(b["labels"], -100) for b in batch]),
                "attention_mask": torch.tensor([pad([1] * len(b["input_ids"]), 0) for b in batch])}

    cuda = torch.cuda.is_available()
    model = AutoModelForCausalLM.from_pretrained(a.model, dtype=torch.bfloat16 if cuda else torch.float32)
    model.gradient_checkpointing_enable()
    model.enable_input_require_grads()
    if a.init_adapter:
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, a.init_adapter, is_trainable=True)
    else:
        model = get_peft_model(model, LoraConfig(r=a.lora_r, lora_alpha=2 * a.lora_r, lora_dropout=0.05,
                                                 target_modules=LORA_TARGETS, task_type="CAUSAL_LM"))
    model.print_trainable_parameters()
    out = Path(a.out)
    params = inspect.signature(TrainingArguments.__init__).parameters
    kw = dict(
        output_dir=str(out), num_train_epochs=a.epochs, per_device_train_batch_size=a.bs,
        gradient_accumulation_steps=a.ga, learning_rate=a.lr, lr_scheduler_type="cosine",
        logging_steps=10, eval_strategy="steps", eval_steps=50,
        save_strategy="steps" if a.save_steps else "no", save_steps=a.save_steps or 500, save_total_limit=2,
        bf16=cuda, report_to="none", remove_unused_columns=False, seed=a.seed,
        # eval batch 1 and loss only: full-vocab logits for long batches ran the A100 out of memory (lab-agent)
        per_device_eval_batch_size=1, prediction_loss_only=True,
        max_steps=a.max_steps if a.max_steps else -1, use_cpu=not cuda)
    # warmup 5 %: the newer transformers dropped warmup_ratio; a float < 1 in warmup_steps is a ratio there
    kw["warmup_ratio" if "warmup_ratio" in params else "warmup_steps"] = 0.05
    # group_by_length was replaced by train_sampling_strategy="group_by_length" in transformers 5.x
    if "group_by_length" in params:
        kw["group_by_length"] = True
    elif "train_sampling_strategy" in params:
        kw["train_sampling_strategy"] = "group_by_length"
    else:
        print("sft: WARNING: this transformers has no length grouping; training with random batches")
    args = TrainingArguments(**kw)
    tr = Trainer(model=model, args=args, train_dataset=train, eval_dataset=val, data_collator=collate,
                 processing_class=tok)
    ckpts = sorted(out.glob("checkpoint-*"), key=lambda p: int(p.name.split("-")[1])) if a.save_steps else []
    if ckpts:
        print(f"sft: resuming from {ckpts[-1].name}")
    if cuda:
        torch.cuda.reset_peak_memory_stats()
    t0 = time.time()
    tr.train(resume_from_checkpoint=str(ckpts[-1]) if ckpts else None)
    runtime = time.time() - t0
    model.save_pretrained(out / "adapter")
    tok.save_pretrained(out / "adapter")
    log = tr.state.log_history
    steps = tr.state.global_step
    tokens = seen["tokens"]
    train_losses = [h["loss"] for h in log if "loss" in h]
    summary = {
        "model": a.model, "rows_in": {"train": len(rows_tr), "val": len(rows_va)},
        "samples": {"train": len(train), "val": len(val)}, "dropped": {"train": d_tr, "val": d_va},
        "steps": steps, "epochs": a.epochs, "train_runtime_s": runtime,
        "seconds_per_step": runtime / steps if steps else None,
        "train_tokens": int(tokens), "tokens_per_s": tokens / runtime if runtime else None,
        "final_train_loss": train_losses[-1] if train_losses else None,
        "eval_losses": [{"step": h["step"], "eval_loss": h["eval_loss"]} for h in log if "eval_loss" in h],
        "peak_cuda_mem_gb": torch.cuda.max_memory_allocated() / 2**30 if cuda else None,
        "gpu": torch.cuda.get_device_name(0) if cuda else None,
        "args": vars(a),
    }
    (out / "sft_summary.json").write_text(json.dumps(summary, indent=1))
    print("saved", out / "adapter")


def stage_export(a):
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    merged = out / "merged"
    base = AutoModelForCausalLM.from_pretrained(a.model, dtype=torch.bfloat16)
    PeftModel.from_pretrained(base, a.adapter).merge_and_unload().save_pretrained(merged)
    AutoTokenizer.from_pretrained(a.model).save_pretrained(merged)
    f16 = out / "lakan-v4-qwen8b-f16.gguf"
    subprocess.run([sys.executable, f"{a.llama_cpp}/convert_hf_to_gguf.py", str(merged), "--outfile", str(f16),
                    "--outtype", "f16"], check=True)
    qs = [q.strip() for q in a.q.split(",") if q.strip()]
    files = []
    for q in qs:
        g = out / f"lakan-v4-qwen8b-{q}.gguf"
        subprocess.run([f"{a.llama_cpp}/build/bin/llama-quantize", str(f16), str(g), q], check=True)
        print("wrote", g)
        files.append(g)
    if files and all(g.exists() and g.stat().st_size > 0 for g in files):
        import shutil
        shutil.rmtree(merged, ignore_errors=True)
        f16.unlink(missing_ok=True)
        print("cleaned merged model and f16 GGUF")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="stage", required=True)
    s = sub.add_parser("sft", help="LoRA SFT")
    s.add_argument("--model", default="Qwen/Qwen3-8B")
    s.add_argument("--train-file", required=True)
    s.add_argument("--val-file", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--epochs", type=float, default=1)
    s.add_argument("--max-steps", type=int, default=0, help="0 = off (smoke tests)")
    s.add_argument("--lr", type=float, default=2e-4)
    s.add_argument("--bs", type=int, default=2)
    s.add_argument("--ga", type=int, default=8)
    s.add_argument("--lora-r", type=int, default=16)
    s.add_argument("--max-len", type=int, default=5120)
    s.add_argument("--save-steps", type=int, default=50, help="0 = no checkpoints")
    s.add_argument("--seed", type=int, default=42)
    s.add_argument("--init-adapter", help="continue training this adapter")
    e = sub.add_parser("export", help="merge adapter, build GGUFs with llama.cpp")
    e.add_argument("--model", default="Qwen/Qwen3-8B")
    e.add_argument("--adapter", required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--q", default="Q8_0,Q6_K", help="comma-separated quantizations")
    e.add_argument("--llama-cpp", default="/opt/llama.cpp")
    a = ap.parse_args()
    {"sft": stage_sft, "export": stage_export}[a.stage](a)


if __name__ == "__main__":
    main()
