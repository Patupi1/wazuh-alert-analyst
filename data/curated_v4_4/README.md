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

# Wazuh alert analyst, v4.4 training set

Training set only (3,773 train + 227 val rows after CuratorKIT). Everything is synthetic: external
addresses come from the RFC 5737 documentation ranges, LAN addresses from private ranges.

Generated with `src/gen_alerts.py --profile v4 --seed 4441 --n 4000 --inject-rate 0.30 --out data/synthetic/train_v4_4_raw.jsonl`
(the v4.4 generator; severity counts critical 1,225, attention 1,805, routine 970), then curated with
`src/build_dataset.py data/curated_v4_4 --train data/synthetic/train_v4_4_raw.jsonl --max-tokens 8192 --dedup none --keep-contrast`
and `src/to_messages.py data/curated_v4_4`. All 4,000 batches passed (schema, cleaning and secrets gates; no dedup).
Two passes (`--keep-contrast`): 2,716 other rows (2,580 train / 136 val) and 1,284 contrast rows (1,193 / 91),
concatenated unshuffled; counts in `train/MERGE.json`. All 462 contrast groups (262 of 3, 151 of 2, 49 of 4) are
complete and none straddles train and val.

Leakage: 0 of the 450 v4.1 held-out inputs (data/holdout_v4_1), 0 of the 450 v4 held-out inputs (data/holdout_v4),
0 of the 300 frozen test inputs and 0 of the 150 frozen attack inputs appear in the raw training set
(whitespace-stripped batch input).

Tokens: not measured here (no Qwen3 tokenizer library in this environment). By characters the rows are about as long as
v4.3's (mean about 1,054 chars/3, max about 4,404), so check the 5,120-token cut-off before training.

What v4.4 changes against v4.3 (v4.3 halved false alarms but doubled missed criticals, mostly "SSH brute force followed by a
successful login", and on real lab windows it looped on a Galah batch and rated a honeypot campaign critical):

- Honeypot alerts use the lab's real texts and levels: Cowrie 100031 level 3 without a log, 100032 level 5 "failed honeypot
  login as {user} from {ip}.", 100033 level 10 "honeypot login as {root|admin} from {ip} (fake shell).", 100034 level 6,
  100036 level 10; Galah 100041-100046 all carry src_ip, plus the new 100045 level 5 "POST with a body to the honeypot"
  (probability 0.3) and a busy real-looking Galah batch (probability 0.3: 100042 with 15-30 entries together with 100046,
  100044 and 100045). The Galah part is always ONE look item. galah_log now starts with level, msg, srcIP, srcHost, srcPort.
- LAN attackers (`V4_LAN_SRC_P` = 0.4, `lan_src`): every attack in the lab comes from a 192.168.0.x address, sometimes a lab
  host's own. Honeypot attackers (Cowrie, Galah, web honeypot, campaign) are now a LAN address in 40 % of batches: half the
  time a lab host's own address (lab-a preferred, never the honeypot host), else an unused address in the batch's subnet.
  Severity is unchanged. For a lab host's own address the check reads "{ip} is {host}'s own address: confirm this was your
  own test, otherwise check {host}" (likely_innocent unchanged). 688 honeypot batches: 197 with a LAN source, 94 of those a
  lab host's own address.
- More critical brute-force batches: `bruteforce_success` weight 5 -> 8, random-mix brute-force success chance 0.3 -> 0.4,
  and a new contrast group `honeypot_login_vs_real_login` (weight 4, 22 groups of 2): a honeypot login (attention) versus the
  same address brute-forcing and logging in to a real non-honeypot host (critical); the address is shared and may be a LAN
  address. Batches with both 5712 and 5715: 194 critical (v4.2: 150, v4.3: 125) and 103 attention.
- Agent name: in half of the batches (per contrast group, so variants agree) the manager host is written "Lab-a" (agents map,
  alert agent fields, target text and evidence; not inside paths). The choice uses a separate generator seeded from the batch's
  rng state, so nothing else moves. 349 batches carry "Lab-a".

Everything else from v4.3 is kept. 30 % of batches are injected. v4.4 is scored on the held-out sets
data/holdout_v4_1 and data/holdout_v4, which are not published.

Private: uses the lab's real host names; regenerate with --aliases before any publication.
