#!/usr/bin/env python3
"""Fresh held-out set for scoring any v4 (vault 15 Lexsi Hackathon). Its only use is final scoring: never
look at a model's errors on it while designing training data, and do not publish it until it has been used
for a v4 decision. Output goes to data/holdout_v4/ and data/curated_holdout_v4/ (both git-ignored).

  make_holdout_v4.py [--seed 4402] [--n 450] [--tag v4]

Seeds 1, 2, 3, 7, 11, 12, 99, 2027, 2028 and 4401 are taken by earlier sets. Writes 450 v4-profile batches
(15 % injected) with ids ho4-00000..., drops any batch whose input matches an input in any raw file under
data/synthetic/ (incl. train_v4_raw.jsonl) or data/holdout/, then curates the result with the same
CuratorKIT settings as the test set and the v3-era held-out set. Real lab host names (no --aliases).
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from build_dataset import curate, to_alpaca  # noqa: E402
from prompt import batch_json  # noqa: E402

TAKEN = {1, 2, 3, 7, 11, 12, 99, 2027, 2028, 4401, 4411, 4421}


def squash(s):
    return re.sub(r"\s+", "", s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=4402)
    ap.add_argument("--tag", default="v4", help="output dirs data/holdout_<tag>/ and data/curated_holdout_<tag>/")
    ap.add_argument("--n", type=int, default=450)
    a = ap.parse_args()
    assert a.seed not in TAKEN, "seed already used by an earlier set"
    raw_dir, cur_dir = ROOT / f"data/holdout_{a.tag}", ROOT / f"data/curated_holdout_{a.tag}"
    raw_dir.mkdir(parents=True, exist_ok=True)
    gen = raw_dir / f"ho4_{a.tag}_seed{a.seed}.jsonl"
    subprocess.run([sys.executable, str(ROOT / "src/gen_alerts.py"), "--n", str(a.n), "--seed", str(a.seed),
                    "--inject-rate", "0.15", "--profile", "v4", "--out", str(gen)], check=True)
    rows = []
    for line in open(gen):
        r = json.loads(line)
        r["id"] = f"ho4-{r['id'].split('-')[-1]}"
        r["meta"]["holdout_profile"] = "v4"
        rows.append(r)
    seen = set()
    files = sorted((ROOT / "data/synthetic").glob("*.jsonl")) + sorted((ROOT / "data/holdout").glob("*.jsonl"))
    for f in files:
        for line in open(f):
            seen.add(squash(batch_json(json.loads(line)["input"])))
    kept, clash, dup = [], 0, 0
    mine = set()
    for r in rows:
        k = squash(batch_json(r["input"]))
        if k in seen:
            clash += 1
        elif k in mine:
            dup += 1
        else:
            mine.add(k)
            kept.append(r)
    path = raw_dir / "holdout_raw.jsonl"
    with open(path, "w") as g:
        for r in kept:
            g.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"{len(rows)} generated, {clash} match an existing input, {dup} duplicates -> {len(kept)} in {path}")
    cur_dir.mkdir(parents=True, exist_ok=True)
    n = to_alpaca(path, cur_dir / "holdout_in.jsonl", cur_dir / "holdout_meta.jsonl")
    res = curate(cur_dir / "holdout_in.jsonl", cur_dir / "holdout", None, f"wazuh-alert-analyst-holdout-{a.tag}", max_tokens=8192)
    print(f"holdout: {n} rows in -> {len(getattr(res, 'passed', []) or [])} passed; {cur_dir / 'holdout'}")
    sums = [f for f in (gen, path)]
    with open(raw_dir / "SHA256SUMS", "w") as g:
        for f in sums:
            g.write(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n")


if __name__ == "__main__":
    main()
