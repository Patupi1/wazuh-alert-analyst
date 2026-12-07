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

# Wazuh alert analyst, v4.2 training set

Training set only (3,785 train + 215 val rows after CuratorKIT). Everything is synthetic: external
addresses come from the RFC 5737 documentation ranges.

Generated with `src/gen_alerts.py --profile v4 --seed 4421 --n 4000 --inject-rate 0.30 --out data/synthetic/train_v4_2_raw.jsonl`
(the v4.2 generator), then curated with `src/build_dataset.py data/curated_v4_2 --train data/synthetic/train_v4_2_raw.jsonl --max-tokens 8192 --dedup none --keep-contrast`
and `src/to_messages.py data/curated_v4_2`. All 4,000 batches passed (schema, cleaning and secrets gates; no dedup).
Two passes (`--keep-contrast`): 2,668 other rows (2,534 train / 134 val) and 1,332 contrast rows (1,251 / 81),
concatenated unshuffled; counts in `train/MERGE.json`. All 467 contrast groups (310 of 3, 113 of 2, 44 of 4) are
complete and none straddles train and val.

Leakage: 0 of the 450 v4.1 held-out inputs (data/holdout_v4_1), 0 of the 450 v4 held-out inputs (data/holdout_v4),
0 of the 300 frozen test inputs and 0 of the 150 frozen attack inputs appear in the raw training set
(whitespace-stripped batch input).

Tokens (Qwen3 tokenizer, system + user + assistant, +4 per message): train mean 1,532, p95 3,327, max 5,331,
total 5.80M; val mean 1,556, max 4,421. The trainer drops rows over 5,120 tokens: 3 train rows (0 val).

What v4.2 changes against v4.1 (the v4.1 model looped on real batches with 5-7 Kismet alerts, and was brittle on
older batch formats):

- Combined Kismet look item: a storm (4-6 attack headers) now gets ONE `needs_a_look` item ("The Kismet sensor on
  lab-sensor raised N kinds of Wi-Fi attack alert at once: ... near <up to 3 MACs>, aimed at ...") with one short check
  sentence, instead of one long item per header. A nearby-tagged storm that includes the untagged evil-twin or KARMA
  headers is worded like a home/untagged one (critical). `kismet_home_router` keeps its separate items.
- Storms are drawn twice as often (weight 4 instead of 2): 223 of 4,000 batches (5.6 %). 30 % of storms also hold
  a honeypot part and 30 % a low-severity Suricata entry from another host. 85 % of storms are one-hour windows.
- Format robustness, independent draws per batch, labels unchanged: 20 % of batches use the pre-v4.1 key order
  (time, agent, rule, level, description, n; 20.2 % of the 4,000); 25 % of batches give the Kismet 100214 entries a
  log line (141 of 575 such entries); 20 % of Suricata parts use the old field style (description with the signature plus
  src_ip, dst_ip, signature, severity; 78 entries). One-hour windows are 33.9 % of batches.

Everything else from v4.1 is kept. 30 % of batches are injected. v4.2 is scored on the held-out sets
data/holdout_v4_1 and data/holdout_v4, which are not published.

Private: uses the lab's real host names; regenerate with --aliases before any publication.
