#!/usr/bin/env python3
"""LoRA fine-tune of Cohere Tiny Aya on the curated Wazuh alert-analyst data with AlignTune.

Meant for a free Colab T4 or a Kaggle T4/P100. Needs: `pip install aligntune`, a Hugging Face
token with access to CohereLabs/tiny-aya-global (accept the licence on the model page first).

  python train/train_sft.py --dataset <hf-user>/wazuh-alert-analyst --out /content/out
  python train/train_sft.py --dataset data/curated/train/train/messages.jsonl --out out   (local file)

Afterwards (AlignTune CLI):
  aligntune export merge-adapter <out> --output <out>/merged
  (merged model lands in <out>/merged/merged; GGUF: llama.cpp convert_hf_to_gguf.py + llama-quantize Q4_K_M, see the notebook)
  aligntune export hf-hub <out> --repo <hf-user>/tiny-aya-wazuh-analyst-lora --adapter-only
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

# With the TRL backend, keep Unsloth out of the process entirely. When it is importable,
# AlignTune imports it and Unsloth monkey-patches TRL's SFTTrainer; older Unsloth builds
# then reject conversational `messages` datasets ("You must specify a formatting_func").
# PURE_TRL_MODE is AlignTune's own switch (aligntune/_imports.py). Must be set before import.
if "--backend" not in sys.argv or sys.argv[sys.argv.index("--backend") + 1] == "trl":
    os.environ["PURE_TRL_MODE"] = "1"
    # The env switch alone was not enough on Colab (some import path still loads Unsloth),
    # so make every `import unsloth` / `import unsloth_zoo` raise ImportError, which
    # AlignTune's optional-import guards treat as "Unsloth not installed".
    for _m in ("unsloth", "unsloth_zoo"):
        sys.modules[_m] = None

os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
# transformers 5.x loads the hub "kernels" package by default; it refuses Pascal GPUs (Lab-compute's GTX 1080 Ti,
# compute 6.1) and crashes model loading. Harmless to disable everywhere (vault note 26, smoke test 2026-12-04).
os.environ.setdefault("USE_HUB_KERNELS", "0")
import torch  # noqa: E402
from aligntune.core.backend_factory import create_sft_trainer  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--model", default="CohereLabs/tiny-aya-global")
ap.add_argument("--dataset", required=True, help="HF dataset repo (config train_messages) or a local messages.jsonl")
ap.add_argument("--subset", default="train_messages")
ap.add_argument("--out", default="./out")
ap.add_argument("--backend", default="trl", help="chat_completion is only supported by the TRL backend (Unsloth: sft/pretraining/instruction_following)")
ap.add_argument("--epochs", type=float, default=1)
ap.add_argument("--max-steps", type=int, default=-1)
ap.add_argument("--max-samples", type=int, default=None)
# Tiny Aya's ~262k vocabulary makes the logits the memory peak (batch 2 x ~1.2k tokens
# needed a 3.8 GB allocation and ran out on a 15 GB T4), so batch 1 x accum 16
# (same effective batch of 16).
ap.add_argument("--batch", type=int, default=1)
ap.add_argument("--grad-accum", type=int, default=16)
ap.add_argument("--lr", type=float, default=2e-4)
ap.add_argument("--seq", type=int, default=2048)
ap.add_argument("--lora-r", type=int, default=16)
ap.add_argument("--no-4bit", action="store_true")
ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--precision", choices=["bf16", "fp16", "fp32"], help="default: from the GPU (>=8 bf16, 7.x fp16, <7 fp32)")
a = ap.parse_args()

# Native bf16 needs compute capability >= 8 (Ampere+). torch.cuda.is_bf16_supported() also
# returns True on a T4 (sm_75) through emulation, which made training ~10x slower
# (261 s/step); so decide from the capability and pass the precision to AlignTune explicitly.
# Below compute capability 7 (Pascal, e.g. Lab-compute's GTX 1080 Ti) fp16 brings no speed gain (cuBLAS computes it in
# fp32) and has no tensor cores, so train in plain fp32: 4-bit NF4 weights with fp32 compute, no mixed precision
# (measured 2026-12-04: about 210 tokens/s for a 4B model, vault note 26). --precision overrides the choice.
cap = torch.cuda.get_device_capability(0)[0] if torch.cuda.is_available() else 0
prec = a.precision or ("bf16" if cap >= 8 else "fp16" if cap >= 7 else "fp32")
bf16 = prec == "bf16"
print(f"[train_sft] compute capability {cap}: precision {prec}", flush=True)
local = a.dataset.endswith(".jsonl")
kw = {}
if not local:
    kw["subset"] = a.subset
if not a.no_4bit:
    kw["quantization"] = {"load_in_4bit": True, "bnb_4bit_quant_type": "nf4", "bnb_4bit_compute_dtype": {"bf16": "bfloat16", "fp16": "float16", "fp32": "float32"}[prec]}

t0 = time.time()
trainer = create_sft_trainer(
    model_name=a.model,
    dataset_name=a.dataset,
    backend=a.backend,
    output_dir=a.out,
    # "sft" (not "chat_completion"): AlignTune only keeps the full system/user/assistant
    # `messages` list for SFT and instruction_following; other task types reduce
    # conversations to CuratorKIT's flattened prompt/completion form.
    # No format_type: "messages" is not a CuratorKIT format (every row is rejected);
    # CuratorKIT's auto-detection accepts the role/content list as is.
    task_type="sft",
    chat_template="auto",
    num_epochs=a.epochs,
    max_steps=a.max_steps,
    max_samples=a.max_samples,
    batch_size=a.batch,
    gradient_accumulation_steps=a.grad_accum,
    learning_rate=a.lr,
    lr_scheduler_type="cosine",
    warmup_ratio=0.05,
    max_seq_length=a.seq,
    use_peft=True,
    lora_r=a.lora_r,
    lora_alpha=2 * a.lora_r,
    lora_dropout=0.05,
    lora_target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    precision=prec,              # "fp32": accepted by AlignTune? unverified (only run on Colab so far)
    bf16=prec == "bf16",
    fp16=prec == "fp16",
    gradient_checkpointing=True,
    logging_steps=10,
    save_steps=100,
    save_total_limit=2,
    seed=a.seed,
    **kw,
)
# Load the model now (train() skips setup_model() when a model is already set) and keep the
# trainable LoRA weights in fp32, the usual QLoRA practice: the fp16 GradScaler cannot unscale
# bf16 gradients ("_amp_foreach_non_finite_check_and_unscale_cuda not implemented for BFloat16"),
# and Tiny Aya's checkpoint dtype is bf16. Frozen weights stay as loaded.
# The cast runs right after TRL's SFTTrainer is constructed (AlignTune builds it inside
# train()), so it also covers adapters that TRL/PEFT create or re-wrap there; the optimizer
# is only created later in Trainer.train(), so it sees the fp32 parameters.
from collections import Counter  # noqa: E402
import trl  # noqa: E402

def _upcast_trainable(model, where):
    casted = 0
    for p in model.parameters():
        if p.requires_grad and p.dtype != torch.float32:
            p.data = p.data.float()
            casted += 1
    print(f"[train_sft] {where}: upcast {casted} trainable tensors to fp32; trainable dtypes:",
          dict(Counter(str(p.dtype) for p in model.parameters() if p.requires_grad)),
          "| frozen dtypes:", dict(Counter(str(p.dtype) for p in model.parameters() if not p.requires_grad)), flush=True)

_orig_sft_init = trl.SFTTrainer.__init__

def _sft_init_fp32_lora(self, *args, **kwargs):
    _orig_sft_init(self, *args, **kwargs)
    _upcast_trainable(self.model, "after SFTTrainer init")

trl.SFTTrainer.__init__ = _sft_init_fp32_lora

result = trainer.train()
path = trainer.save_model()
Path(a.out).mkdir(parents=True, exist_ok=True)
json.dump({"args": vars(a), "train_result": result if isinstance(result, dict) else str(result),
           "model_path": str(path), "minutes": round((time.time() - t0) / 60, 1),
           "gpu": torch.cuda.get_device_name(0) if torch.cuda.is_available() else "cpu"},
          open(Path(a.out) / "train_summary.json", "w"), indent=1, default=str)
print("saved to", path, f"in {(time.time() - t0) / 60:.1f} min")
