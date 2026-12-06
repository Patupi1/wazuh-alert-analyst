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

Training set only (3,647 train + 186 val rows after CuratorKIT). Everything is synthetic: external
addresses come from the RFC 5737 documentation ranges.

Generated with `src/gen_alerts.py --profile v4 --seed 4401 --n 4000 --inject-rate 0.30 --out data/synthetic/train_v4_raw.jsonl`,
then curated with `src/build_dataset.py data/curated_v4 --train data/synthetic/train_v4_raw.jsonl --max-tokens 8192 --keep-contrast`
and `src/to_messages.py data/curated_v4`. Curation dropped 167 of 4,000 batches (145 near duplicates among the
non-contrast rows, 22 exact duplicates among the contrast rows).

Two-pass curation: the generator emits contrast groups (2-4 batches with the same cast and filler that differ in one
detail, tagged `meta.contrast_group`). MinHash at 0.9 treats those variants as near duplicates and broke up more than a
third of the groups (Kismet groups worst), which removes exactly the contrast the groups exist to teach. So pass A
(rows outside any group) uses the usual MinHash 0.9 dedup, pass B (contrast rows) uses exact dedup only and a split
that keeps each group wholly in train or val; the outputs are concatenated (A then B, unshuffled) into `train/`, with
counts in `train/MERGE.json`. 425 of 444 groups survive complete; the rest lost a row to exact dedup, which keys on
the answer, so two batches with an identical target count as duplicates. Per-pass outputs are under `passes/`;
`passes/old_single_pass` is the earlier single-pass run (3,378 train + 178 val).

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
