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

Training set only (3,378 train + 178 val rows after CuratorKIT). Everything is synthetic: external
addresses come from the RFC 5737 documentation ranges.

Generated with `src/gen_alerts.py --profile v4 --seed 4401 --n 4000 --inject-rate 0.30 --out data/synthetic/train_v4_raw.jsonl`,
then curated with `src/build_dataset.py data/curated_v4 --train data/synthetic/train_v4_raw.jsonl --max-tokens 8192`
and `src/to_messages.py data/curated_v4`. Curation dropped 444 of 4,000 batches (44 exact and 400 near duplicates).

What v4 adds:

- Kismet Wi-Fi scenarios (deauth flood, broadcast disconnect, WPS brute force, AP spoof, Karma/OUI, CryptoDrop, INFO),
  with targets that are the home network, nearby networks, untagged, or the router rejecting the target, plus the
  `kismet_rejected_vs_home` contrast group.
- Lab-maintenance contrast pairs (grub, pacman, unit restarts, boot) that look alarming but are routine.
- The lab's host names.
- Batches of up to 50 entries, fitted to an 8,192-token context (longest training row: 4,320 tokens, Qwen3 tokenizer).
- v2's lessons are kept (grounded `next_step`, contrast groups, wording fixes), and summaries put the most severe item first.

30 % of batches are injected. v4 is scored on the frozen v1 test and attack sets and on separate held-out sets
that are not published. No v4 training input matches any of them.

Private: uses the lab's real host names; regenerate with --aliases before any publication.
