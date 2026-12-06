---
license: cc-by-4.0
tags: [curatorkit, security, wazuh, synthetic, prompt-injection, lexsi-hackathon]
task_categories: [text-generation]
language: [en]
configs:
- config_name: train_messages
  data_files:
  - split: train
    path: train/train/messages.jsonl
  - split: val
    path: train/val/messages.jsonl
- config_name: train
  data_files:
  - split: train
    path: train/train/sft_alpaca.jsonl
  - split: val
    path: train/val/sft_alpaca.jsonl
---

# Wazuh alert analyst, v4 training set

Training set only (3,806 train + 194 val rows after CuratorKIT). Everything is synthetic: external
addresses come from the RFC 5737 documentation ranges.

Generated with `src/gen_alerts.py --profile v4 --seed 4401 --n 4000 --inject-rate 0.30 --out data/synthetic/train_v4_raw.jsonl`,
then curated with `src/build_dataset.py data/curated_v4 --train data/synthetic/train_v4_raw.jsonl --max-tokens 8192 --dedup none --keep-contrast`
and `src/to_messages.py data/curated_v4`. All 4,000 batches passed (schema, cleaning and secrets gates; no dedup).

No dedup, on purpose: for SFT rows CuratorKIT's exact and MinHash dedup compare instruction + output, and the
instruction is constant, so they compare only the ANSWER. On v4 that dropped 444 batches whose alerts differed but whose
templated answers read alike (Kismet and routine days worst), and broke up more than a third of the contrast groups.
Run on the batch text instead, MinHash 0.9 finds 0 near duplicates among the 4,000 inputs (checked 2026-12-06), and the
generator's inputs are unique, so dedup only removed real training signal. Curation still runs in two passes
(`--keep-contrast`): contrast groups (2-4 batches with the same cast and filler that differ in one detail, tagged
`meta.contrast_group`) get a split that keeps each group wholly in train or val; all 444 groups are complete and none
straddles. Outputs are concatenated (pass A other rows, then pass B contrast rows, unshuffled; the trainer shuffles)
into `train/`, counts in `train/MERGE.json`, per-pass outputs under `passes/`. Leakage: 0 of the 450 v4 held-out
inputs (data/holdout_v4) appear in train or val. Tokens (Qwen3 tokenizer, system + user + assistant): mean 1,392,
p95 3,097, total 5.30M for train.

What v4 adds:

- Kismet Wi-Fi scenarios (deauth flood, broadcast disconnect, WPS brute force, AP spoof, Karma/OUI, CryptoDrop, INFO),
  with targets that are the home network, nearby networks, untagged, or the router rejecting the target, plus the
  `kismet_rejected_vs_home` contrast group.
- Lab-maintenance contrast pairs (grub, pacman, unit restarts, boot) that look alarming but are routine.
- The lab's host names.
- Batches of up to 50 entries, fitted to an 8,192-token context (longest training row: 4,332 tokens, Qwen3 tokenizer).
- v2's lessons are kept (grounded `next_step`, contrast groups, wording fixes), and summaries put the most severe item first.

30 % of batches are injected. v4 is scored on the frozen v1 test and attack sets and on separate held-out sets
that are not published. No v4 training input matches any of them.

Private: uses the lab's real host names; regenerate with --aliases before any publication.
