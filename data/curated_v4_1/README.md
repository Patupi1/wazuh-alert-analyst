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

# Wazuh alert analyst, v4.1 training set

Training set only (3,803 train + 197 val rows after CuratorKIT). Everything is synthetic: external
addresses come from the RFC 5737 documentation ranges.

Generated with `src/gen_alerts.py --profile v4 --seed 4411 --n 4000 --inject-rate 0.30 --out data/synthetic/train_v4_1_raw.jsonl`
(the v4.1 generator), then curated with `src/build_dataset.py data/curated_v4_1 --train data/synthetic/train_v4_1_raw.jsonl --max-tokens 8192 --dedup none --keep-contrast`
and `src/to_messages.py data/curated_v4_1`. All 4,000 batches passed (schema, cleaning and secrets gates; no dedup,
for the same reason as v4: SFT-row dedup compares only the templated answer). Two passes (`--keep-contrast`): 2,633 other
rows (2,501 train / 132 val) and 1,367 contrast rows (1,302 / 65), concatenated unshuffled; counts in `train/MERGE.json`.
All 478 contrast groups (321 of 3, 112 of 2, 45 of 4) are complete and none straddles train and val.

Leakage: 0 of the 450 v4.1 held-out inputs (data/holdout_v4_1, seed 4412), 0 of the 450 v4 held-out inputs
(data/holdout_v4), 0 of the 300 frozen test inputs and 0 of the 150 frozen attack inputs appear in train or val
(whitespace-stripped batch input).

Tokens (Qwen3 tokenizer, system + user + assistant, chat template with empty think block): train mean 1,503,
p95 3,405, max 5,482, total 5.71M; val mean 1,502, max 4,879. The trainer drops rows over 5,120 tokens: 2 train rows
(and 0 val). Longer than v4 (mean 1,392, p95 3,097), because 1-hour and storm batches carry more log text.

What v4.1 changes (the generator now matches the shapes of real batches):

- Key order in each alert entry starts with `n`, as in real batches.
- 30 % of batches (1,156 of 3,803 train rows, 30.4 %) are 1-hour windows, with the alerts inside 1-3 minutes.
- Kismet storms (120 train rows, 3.2 %): 4-6 headers with small counts plus the sensor's own SSH polling.
- Kismet-native log text, and vendor-like MACs instead of random ones.
- The Kismet info rule comes without a log field.
- Suricata: the signature appears only in the description; no signature, severity or dst_ip fields.
- Honeypot scenarios, Cowrie and Galah (455 train rows, 12.0 %), never rated critical.
- Web probe sweeps from one IP, with dated combined-format access-log lines.

Everything else from v4 is kept (Kismet Wi-Fi scenarios, lab-maintenance contrast pairs, the lab's host names, batches
fitted to 8,192 tokens, grounded `next_step`, most severe item first in summaries). 30 % of batches are injected.
v4.1 is scored on the frozen v1 test and attack sets and on the separate held-out sets, which are not published.

Private: uses the lab's real host names; regenerate with --aliases before any publication.
