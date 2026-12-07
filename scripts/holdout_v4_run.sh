#!/usr/bin/env bash
# Score one Ollama model on the v4 held-out set (data/holdout_v4, final scoring only), headline numbers only.
# Same steps as scripts/holdout_run.sh: raw eval -> curated rescore -> brute-force rule -> rule curated rescore.
# v4 batches need --num-ctx 8192; Qwen3 models need --think off.
# Crash-safe: eval.py checkpoints every answer; if it stops (outage, exit 75, crash) rerun the same command to resume.
# Usage: [HOLDOUT=v4_1] scripts/holdout_v4_run.sh <label> <ollama-model> <ollama-url> [extra eval.py args, e.g. --think off]
# HOLDOUT picks data/holdout_<tag> (default v4); labels end in holdout<tag without _> (holdoutv4, holdoutv41).
set -uo pipefail
cd "$(dirname "$0")/.."
source .venv/bin/activate
label=$1; model=$2; url=$3; shift 3
HO=${HOLDOUT:-v4}; HL=holdout${HO//_/}
RAW=data/holdout_$HO/holdout_raw.jsonl
CUR=data/curated_holdout_$HO/holdout/sft_alpaca.jsonl
LOG=results/holdout-v4-run.log
SUM=results/holdout-v4-summary.txt
E=(--num-ctx 8192 --num-predict 1200 "$@")
headline() {   # only aggregate fields, never predictions
  python -I - "$1" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
lat = r.get("latency_s") or {}
print(f"{r['label']}  n={r['n']}" + (f"  latency mean {lat['mean']:.1f}s" if lat else ""))
for k, v in sorted(r["headline"].items()):
    n = r.get("subset_n", {}).get(k)
    print(f"  {k:22s} {v:.3f}" + (f"   (n={n})" if n is not None else ""))
PY
}
L="$label-$HL"
# outage: wake Lab-compute via lab-a (WoL) at the start and every 5 min; EVAL_WAKE_CMD="" turns it off
WAKE_CMD=${EVAL_WAKE_CMD-ssh lab-a ~/compute/wake-lab-compute}
WAKE=(); [ -n "$WAKE_CMD" ] && WAKE=(--wake-cmd "$WAKE_CMD")
echo "$(date '+%F %T') start $L ($model at $url, ${E[*]})" >>"$LOG"
python src/eval.py --data "$RAW" --model "ollama:$model" --ollama-url "$url" --label "$L" "${E[@]}" "${WAKE[@]}" >>"$LOG" 2>&1 || { rc=$?; echo "raw eval failed (exit $rc), see $LOG; partial answers are kept in results/$L.partial.jsonl - rerun the same command to resume"; exit 1; }
python src/eval.py --data "$RAW" --curated "$CUR" --model "ollama:$model" --ollama-url "$url" --from-results "results/$L.json" --label "$L-curated" "${E[@]}" >>"$LOG" 2>&1 \
  && python -I scripts/apply_rule.py "results/$L.json" "$RAW" "results/rule_in/$label-rule-$HL-in.json" >>"$LOG" 2>&1 \
  && python src/eval.py --data "$RAW" --curated "$CUR" --model "ollama:$model" --ollama-url "$url" --from-results "results/rule_in/$label-rule-$HL-in.json" --label "$label-rule-$HL-curated" "${E[@]}" >>"$LOG" 2>&1 \
  || { echo "rescore failed, see $LOG"; exit 1; }
{ echo "### $label ($model), finished $(date '+%F %T')"; for f in "$L" "$L-curated" "$label-rule-$HL-curated"; do headline "results/$f.json"; done; echo; } | tee -a "$SUM"
