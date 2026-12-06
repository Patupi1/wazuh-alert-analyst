#!/usr/bin/env python3
"""Turn generator output into trainer-ready datasets through CuratorKIT.

Step 1: raw.jsonl -> alpaca rows (instruction = fixed system prompt, input = alert
        batch JSON, output = target JSON). A sidecar keeps the ground-truth metadata.
Step 2: CuratorKIT cleans, schema-gates, scans for secrets, deduplicates near-identical
        batches (MinHash) and writes train/val/test with provenance files.

Usage: build_dataset.py data/synthetic/raw.jsonl data/curated [--attack data/synthetic/attack.jsonl]
"""
import argparse
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prompt import INSTRUCTION, batch_json  # noqa: E402


def to_alpaca(src: Path, dst: Path, meta_out: Path, with_group: bool = False):
    n = 0
    with open(src) as f, open(dst, "w") as g, open(meta_out, "w") as m:
        for line in f:
            r = json.loads(line)
            # The long system prompt is NOT stored per row (it would dominate MinHash dedup and
            # bloat the dataset); trainer and evaluator add prompt.SYSTEM as the system turn.
            row = {"id": r["id"], "instruction": INSTRUCTION, "input": batch_json(r["input"]),
                   "output": json.dumps(r["target"], ensure_ascii=False)}
            if with_group:   # CuratorKIT keeps this column in metadata (the alpaca export drops it)
                row["group"] = r["meta"].get("contrast_group") or r["id"]
            g.write(json.dumps(row, ensure_ascii=False) + "\n")
            m.write(json.dumps({"id": r["id"], **r["meta"], "target": r["target"]}, ensure_ascii=False) + "\n")
            n += 1
    return n


def curate(alpaca_path: Path, out_dir: Path, split: dict | None, name: str, max_tokens: int = 6000,
           dedup: str = "minhash", split_group: str | None = None):
    from curatorkit import Curator, CuratorConfig
    cfg = CuratorConfig(
        name=name,
        dataset=str(alpaca_path),
        format="alpaca",
        max_tokens=max_tokens,                 # v1-v3: 6000 (a batch plus its answer is ~1.5k tokens; default cap is 2048);
                                               # v4 batches are fitted to an 8,192-token context, so pass 8192
        schema_required_fields=["instruction", "input", "output"],
        dedup=dedup, minhash_threshold=0.9,
        clean=True,
        clean_transforms={"strip_html": False},  # keeps tag-shaped injection strings intact
        secrets_gate=True,
        output_split=split,
        output_split_group=split_group,
        output_split_near_dup_threshold=0.8,
        export_formats=["alpaca", "sharegpt"],
        output_dir=str(out_dir),
        write_hf_readme=True,
    )
    return Curator(cfg).run()


def curate_keep_contrast(out: Path, max_tokens: int, split: dict, dedup: str = "minhash"):
    """Two passes so near-duplicate removal cannot break up a contrast group. Pass A: rows outside any
    contrast group, dedup as given. Pass B: contrast rows, no dedup, split by group.
    CuratorKIT's exact and MinHash dedup compare instruction + output for SFT rows, i.e. only the ANSWER
    (the instruction is constant), so on contrast rows they drop variants whose answers read alike
    (checked 2026-12-06: v4 inputs have 0 near-duplicates at MinHash 0.9; every dedup drop was answer-based)."""
    rows = [json.loads(l) for l in open(out / "train_in.jsonl")]
    parts = {"other": [r for r in rows if r["group"] == r["id"]],
             "contrast": [r for r in rows if r["group"] != r["id"]]}
    passes = out / "passes"
    old = out / "train"
    if old.exists():   # stale single-pass output
        passes.mkdir(exist_ok=True)
        dest = passes / "old_single_pass"
        if dest.exists():
            raise SystemExit(f"{dest} already exists; move it away first")
        shutil.move(str(old), str(dest))
    counts = {}
    for name, rs in parts.items():
        src = passes / f"{name}_in.jsonl"
        passes.mkdir(exist_ok=True)
        with open(src, "w") as f:
            for r in rs:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        kw = {"dedup": dedup} if name == "other" else {"dedup": "none", "split_group": "group"}
        res = curate(src, passes / name, split, f"wazuh-alert-analyst-train-{name}", max_tokens=max_tokens, **kw)
        passed = len(getattr(res, "passed", []) or [])
        print(f"train/{name}: {len(rs)} rows in -> {passed} passed; see {passes / name / 'dataset_card.md'}")
        counts[name] = {"in": len(rs), "passed": passed}
    # Merge: pass A rows then pass B rows (no shuffle; the trainer shuffles).
    for sp in split:
        dst = out / "train" / sp
        dst.mkdir(parents=True, exist_ok=True)
        n = 0
        with open(dst / "sft_alpaca.jsonl", "w") as g:
            for name in parts:
                p = passes / name / sp / "sft_alpaca.jsonl"
                k = 0
                for line in open(p) if p.exists() else []:
                    g.write(line if line.endswith("\n") else line + "\n")
                    k += 1
                counts[name][sp] = k
                n += k
        counts.setdefault("merged", {})[sp] = n
    (out / "train" / "MERGE.json").write_text(json.dumps(
        {"order": "pass A (other) then pass B (contrast), unshuffled", "max_tokens": max_tokens, **counts}, indent=2) + "\n")
    print(f"train merged: {counts['merged']} (see {out / 'train' / 'MERGE.json'})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--train", required=True, help="generator output; CuratorKIT splits it into train/val")
    ap.add_argument("--test", help="held-out generator output (different seed), curated whole")
    ap.add_argument("--attack", help="injection-only generator output, curated whole")
    ap.add_argument("--max-tokens", type=int, default=6000, help="CuratorKIT row cap (v1-v3 6000; v4 8192)")
    ap.add_argument("--dedup", choices=["minhash", "exact", "none"], default="minhash",
                    help="CuratorKIT dedup (compares the ANSWER text only for SFT rows; v1-v3 minhash, v4 none)")
    ap.add_argument("--keep-contrast", action="store_true",
                    help="train only: two passes, contrast groups get no dedup and a grouped split (v4)")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    sets = [("train", a.train, {"train": 0.95, "val": 0.05}), ("test", a.test, None), ("attack", a.attack, None)]
    for name, src, split in sets:
        if not src:
            continue
        keep = a.keep_contrast and name == "train"
        n = to_alpaca(Path(src), out / f"{name}_in.jsonl", out / f"{name}_meta.jsonl", with_group=keep)
        if keep:
            curate_keep_contrast(out, a.max_tokens, split, dedup=a.dedup)
            continue
        res = curate(out / f"{name}_in.jsonl", out / name, split, f"wazuh-alert-analyst-{name}", max_tokens=a.max_tokens, dedup=a.dedup)
        passed = len(getattr(res, "passed", []) or [])
        print(f"{name}: {n} rows in -> {passed} passed; see {out / name / 'dataset_card.md'}")


if __name__ == "__main__":
    main()
