#!/usr/bin/env python3
"""patch-lab-a-lakan-v4.py - let the morning report run Lakan v4 (Qwen3-8B) on Lab-compute, v3 on lab-a
(2026-12-06, vault note 26; written before v4 was scored, apply only after it passes).

Adds optional settings to ~/.config/alert-report/env, used ONLY when the report runs on Lab-compute
(LAB_COMPUTE_UP=1, set by ~/compute/lab-compute-run). Without them nothing changes; on fallback to lab-a
(LAB_COMPUTE_UP=0) Lakan v3 (ANALYST_MODEL) runs with today's settings (4,096 context, 25 entries).
    ANALYST_LAB_COMPUTE_MODEL=lakan-v4-qwen8b        model name in Lab-compute's Ollama
    ANALYST_LAB_COMPUTE_NUM_CTX=8192
    ANALYST_LAB_COMPUTE_NUM_PREDICT=1200
    ANALYST_LAB_COMPUTE_MAX_ENTRIES=50
    ANALYST_LAB_COMPUTE_THINK=off                     Qwen3: Ollama must get "think": false (training prompt)

Files changed (backup *.bak-2026-12-06-lakanv4 beside each, made once):
  ~/wazuh-analyst/analyze_today.py   ask() takes num_ctx / num_predict / think; triage() picks the Lab-compute
                                     settings when LAB_COMPUTE_UP=1 and ANALYST_LAB_COMPUTE_MODEL is set
  ~/exhortation/score_real.py        the same choice, so a re-score under lab-compute-run scores v4
Checks every anchor before writing anything; refuses to run twice.

Run on lab-a as the lab-a user (no sudo):  python3 -I patch-lab-a-lakan-v4.py
Test on a copy first:  PATCH_HOME=/tmp/x python3 -I patch-lab-a-lakan-v4.py
Undo: cp -p each *.bak-2026-12-06-lakanv4 over its file (or just remove the ANALYST_LAB_COMPUTE_* lines).
"""
import os
import shutil
import sys

H = os.environ.get("PATCH_HOME", os.path.expanduser("~"))
A = f"{H}/wazuh-analyst/analyze_today.py"
S = f"{H}/exhortation/score_real.py"
MARK = "ANALYST_LAB_COMPUTE_MODEL"

HELPER = '''

def analyst_choice(c, max_entries=25):
    """(model or None, max_entries, ask() options). Lakan v4 settings apply only on Lab-compute (LAB_COMPUTE_UP=1, set by
    ~/compute/lab-compute-run) and only when ANALYST_LAB_COMPUTE_MODEL is set; otherwise today's v3 settings (2026-12-06)."""
    if os.environ.get("LAB_COMPUTE_UP") == "1" and c.get("ANALYST_LAB_COMPUTE_MODEL"):
        think = {"off": False, "on": True}.get(c.get("ANALYST_LAB_COMPUTE_THINK", ""))
        return (c["ANALYST_LAB_COMPUTE_MODEL"], int(c.get("ANALYST_LAB_COMPUTE_MAX_ENTRIES", max_entries)),
                {"num_ctx": int(c.get("ANALYST_LAB_COMPUTE_NUM_CTX", 4096)),
                 "num_predict": int(c.get("ANALYST_LAB_COMPUTE_NUM_PREDICT", 900)), "think": think})
    return None, max_entries, {}
'''

EDITS = {
    A: [
        ('def ask(model, batch, url="http://127.0.0.1:11434"):\n'
         '    body = {"model": model, "stream": False, "keep_alive": 0, "options": {"temperature": 0, "num_ctx": 4096, "num_predict": 900},\n'
         '            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user_message(batch)}]}\n',
         'def ask(model, batch, url="http://127.0.0.1:11434", num_ctx=4096, num_predict=900, think=None):\n'
         '    body = {"model": model, "stream": False, "keep_alive": 0, "options": {"temperature": 0, "num_ctx": num_ctx, "num_predict": num_predict},\n'
         '            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user_message(batch)}]}\n'
         '    if think is not None:\n'
         '        body["think"] = think      # Qwen3 (Lakan v4): false gives the training prompt\n'),
        ('        r["model"] = model or c.get("ANALYST_MODEL") or os.environ.get("ANALYST_MODEL") or DEFAULT_MODEL\n',
         '        v4_model, max_entries, opts = analyst_choice(c, max_entries)\n'
         '        r["model"] = model or v4_model or c.get("ANALYST_MODEL") or os.environ.get("ANALYST_MODEL") or DEFAULT_MODEL\n'
         '        if model:\n'
         '            opts = {}\n'),
        ('            r["raw"] = ask(r["model"], batch, url)\n',
         '            r["raw"] = ask(r["model"], batch, url, **opts)\n'),
        ('\ndef screen(batch):\n', HELPER + '\n\ndef screen(batch):\n'),
    ],
    S: [
        ('def run_model(batch, model, url):\n',
         'OPTS = {}   # ask() options, set in main() by analyst_choice() (Lakan v4 on Lab-compute, 2026-12-06)\n\n\n'
         'def run_model(batch, model, url):\n'),
        ('        raw = ask(model, batch, url)\n', '        raw = ask(model, batch, url, **OPTS)\n'),
        ('    model = c.get("ANALYST_MODEL") or sys.exit("no ANALYST_MODEL in env")\n',
         '    global OPTS\n'
         '    from analyze_today import analyst_choice\n'
         '    v4_model, _, OPTS = analyst_choice(c)\n'
         '    model = v4_model or c.get("ANALYST_MODEL") or sys.exit("no ANALYST_MODEL in env")\n'),
    ],
}

new = {}
for f, edits in EDITS.items():
    s = open(f).read()
    if MARK in s or "analyst_choice" in s:
        sys.exit(f"nothing changed: {f} already patched")
    for old, rep in edits:
        if s.count(old) != 1:
            sys.exit(f"ABORT, nothing written: anchor found {s.count(old)}x in {f}: {old.strip()[:70]!r}")
        s = s.replace(old, rep)
    new[f] = s
for f, s in new.items():
    compile(s, f, "exec")
for f, s in new.items():
    b = f + ".bak-2026-12-06-lakanv4"
    if not os.path.exists(b):
        shutil.copy2(f, b)
    with open(f, "w") as fh:
        fh.write(s)
    print(f"OK: patched {f} (backup {b})")
