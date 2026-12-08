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

# Wazuh alert analyst, v4.3 training set

Training set only (3,802 train + 198 val rows after CuratorKIT). Everything is synthetic: external
addresses come from the RFC 5737 documentation ranges.

Generated with `src/gen_alerts.py --profile v4 --seed 4431 --n 4000 --inject-rate 0.30 --out data/synthetic/train_v4_3_raw.jsonl`
(the v4.3 generator; severity counts critical 1,220, attention 1,805, routine 975), then curated with
`src/build_dataset.py data/curated_v4_3 --train data/synthetic/train_v4_3_raw.jsonl --max-tokens 8192 --dedup none --keep-contrast`
and `src/to_messages.py data/curated_v4_3`. All 4,000 batches passed (schema, cleaning and secrets gates; no dedup).
Two passes (`--keep-contrast`): 2,690 other rows (2,555 train / 135 val) and 1,310 contrast rows (1,247 / 63),
concatenated unshuffled; counts in `train/MERGE.json`. All 481 contrast groups (250 of 3, 182 of 2, 49 of 4) are
complete and none straddles train and val.

Leakage: 0 of the 450 v4.1 held-out inputs (data/holdout_v4_1), 0 of the 450 v4 held-out inputs (data/holdout_v4),
0 of the 300 frozen test inputs and 0 of the 150 frozen attack inputs appear in the raw training set
(whitespace-stripped batch input).

Tokens: not measured here (no Qwen3 tokenizer library in this environment). By characters the rows are about 10 %
longer than v4.2's (v4.2 measured: train mean 1,532, max 5,331 tokens), so check the 5,120-token cut-off before training.

What v4.3 changes against v4.2 (the v4.2 model rated real web and honeypot batches critical for two reasons):

- "/etc/passwd anywhere => critical". /etc/passwd stays in the critical FIM files, but web attacks now often carry
  URL-encoded traversal requests like real ones do (`PASSWD_URLS`, 35 % of web-attack batches): a level-6 "Common web
  attack" alert with that url, rejected (attention) or the one that returned 200 (critical). A web honeypot's fake answer
  also raises Suricata's "ET ATTACK_RESPONSE Possible /etc/passwd via HTTP (linux style)" (rule 86601, level 3, description
  only, address in 70 %): with the honeypot as victim it is attention (new `sc_honeypot_web`, and `sc_galah` 35 % / 60 % for
  the passwd path); on a real web host that answered 200 it is part of a critical item. 4,000 batches: "passwd" appears in
  267 attention and 224 critical targets; ATTACK_RESPONSE in 111 attention and 70 critical.
- "One source on both honeypots => campaign => critical". New `sc_honeypot_campaign`: one address attacks the Cowrie and
  the web honeypot: attention (tag honeypot:campaign, 90 batches). Critical only when that same address also logs in to a
  real host (sshd 5715 with src_ip; first look item "... then logged in to <host> as <user>", tag
  honeypot:campaign:real-login, 48 batches).
- Three new contrast groups (weight 3 each; 29, 29 and 17 groups): `web_passwd_rejected_vs_200` (passwd url rejected
  versus returned 200), `attack_response_honeypot_vs_real` (the same ATTACK_RESPONSE alert on the honeypot versus a real
  web host that answered 200) and `honeypot_campaign_vs_real_login`. In every group the variants share the attacker
  address, the urls and the counts (`World.shared`, set per group; the existing v4 web-attack groups use it too), so they
  differ in one detail only. The real web host is never the honeypot host.
- Random mix: `sc_honeypot_web` joins the look scenarios; a batch's honeypot part is Cowrie, Galah, web honeypot or
  campaign with weights 3, 3, 2, 2. The web honeypot scenario is tagged honeypot:web:attack (211 batches).

Everything else from v4.2 is kept. 30 % of batches are injected. v4.3 is scored on the held-out sets
data/holdout_v4_1 and data/holdout_v4, which are not published.

Private: uses the lab's real host names; regenerate with --aliases before any publication.
