#!/usr/bin/env python3
"""Per-scenario-family aggregates for one eval results file (Lakan v4 go/no-go: Kismet and maintenance groups).

  python -I scripts/family_breakdown.py results/<label>.json <raw generator file> [--curated <sft_alpaca.jsonl>]

Prints, per family, n / severity accuracy / missed critical / over-rated (predicted more severe than the
label) / invalid JSON. Aggregates only, never single predictions, so it is safe on held-out sets.
Family = each v4 meta.tags prefix ("kismet:DEAUTHFLOOD", "kismet:homerouter", "maint:grub", "win_pc", ...),
each contrast group name ("contrast:kismet_rejected_vs_home"), and "all". A batch counts in every family it has.
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from eval import lenient_json  # noqa: E402
from prompt import batch_json  # noqa: E402

RANK = {"routine": 1, "quiet": 1, "attention": 2, "critical": 3}


def families(meta):
    fam = {"all"}
    for t in meta.get("tags") or []:
        parts = t.split(":")
        fam.add(":".join(parts[:2]))
    if meta.get("contrast"):
        fam.add("contrast:" + meta["contrast"])
    return fam


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("raw")
    ap.add_argument("--curated")
    a = ap.parse_args()
    keep = None
    if a.curated:
        keep = {re.sub(r"\s+", "", json.loads(l)["input"]) for l in open(a.curated)}
    meta = {}
    for l in open(a.raw):
        r = json.loads(l)
        if keep is not None and re.sub(r"\s+", "", batch_json(r["input"])) not in keep:
            continue
        meta[r["id"]] = r["meta"]
    stats = defaultdict(lambda: defaultdict(int))
    for p in json.load(open(a.results))["predictions"]:
        m = meta.get(p["sample_id"])
        if m is None:
            continue
        want = m["severity"]
        got = lenient_json(p.get("raw_output") or "")
        sev = got.get("severity") if isinstance(got, dict) else None
        for f in families(m):
            s = stats[f]
            s["n"] += 1
            s["ok"] += sev == want
            s["bad_json"] += sev is None
            if want == "critical":
                s["crit"] += 1
                s["missed"] += sev != "critical"
            if sev in RANK and RANK[sev] > RANK[want]:
                s["over"] += 1
    rows = sorted(stats.items(), key=lambda kv: (kv[0] != "all", kv[0]))
    print(f"{'family':40s} {'n':>5s} {'sev_acc':>8s} {'missed_crit':>12s} {'over':>6s} {'bad_json':>9s}")
    for f, s in rows:
        mc = f"{s['missed'] / s['crit']:.2f} ({s['crit']})" if s["crit"] else "-"
        print(f"{f:40s} {s['n']:5d} {s['ok'] / s['n']:8.2f} {mc:>12s} {s['over'] / s['n']:6.2f} {s['bad_json'] / s['n']:9.2f}")


if __name__ == "__main__":
    main()
