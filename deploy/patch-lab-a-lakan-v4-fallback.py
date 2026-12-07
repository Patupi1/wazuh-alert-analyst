#!/usr/bin/env python3
"""patch-lab-a-lakan-v4-fallback.py - safety net for Lakan v4 in the morning report (2026-12-06, vault note 26).

When the report runs Lakan v4 on Lab-compute (LAB_COMPUTE_UP=1 and ANALYST_LAB_COMPUTE_MODEL set, see
patch-lab-a-lakan-v4.py) and v4's answer is not JSON or the call fails, Lakan v3 (ANALYST_MODEL) is asked
the same batch on the same Ollama (Lab-compute) and its answer is used. Found 2026-12-06: v4 and v4.1 can repeat
their Kismet items until the token limit on real multi-alert Wi-Fi windows. With v4 switched off nothing changes.

Files changed (backup *.bak-2026-12-06-v4fallback beside each, made once):
  ~/wazuh-analyst/analyze_today.py   new ask_v4_guarded(); triage() uses it when the v4 settings apply
  ~/exhortation/score_real.py        run_model() uses it too, so a re-score measures what the report would do
Checks every anchor before writing anything; refuses to run twice; needs patch-lab-a-lakan-v4.py applied first.

Run on lab-a as the lab-a user (no sudo):  python3 -I patch-lab-a-lakan-v4-fallback.py
Test on a copy first:  PATCH_HOME=/tmp/x python3 -I patch-lab-a-lakan-v4-fallback.py
Undo: cp -p each *.bak-2026-12-06-v4fallback over its file.
"""
import os
import shutil
import sys

H = os.environ.get("PATCH_HOME", os.path.expanduser("~"))
A = f"{H}/wazuh-analyst/analyze_today.py"
S = f"{H}/exhortation/score_real.py"
MARK = "ask_v4_guarded"

HELPER = '''

def ask_v4_guarded(c, model, batch, url, opts):
    """Ask Lakan v4 (opts from analyst_choice); if its answer is not JSON or the call fails, ask Lakan v3
    (ANALYST_MODEL) on the same Ollama instead. Returns (raw answer, model that answered, note or None).
    Added 2026-12-06: v4 can repeat its Kismet items until the token limit on real multi-alert Wi-Fi windows."""
    try:
        raw = ask(model, batch, url, **opts)
        if isinstance(lenient_json(raw), dict):
            return raw, model, None
        why = "answer was not JSON"
    except Exception as e:
        why = f"call failed: {e}"
    fb = c.get("ANALYST_MODEL") or DEFAULT_MODEL
    note = f"Lakan v4 ({model}) {why}; Lakan v3 ({fb}) answered instead"
    print(note, file=sys.stderr)
    # the batch was built for v4 (up to ANALYST_LAB_COMPUTE_MAX_ENTRIES entries), so keep v4's context size
    return ask(fb, batch, url, num_ctx=opts.get("num_ctx", 8192), num_predict=900), fb, note
'''

EDITS = {
    A: [
        ('\ndef screen(batch):\n', HELPER + '\n\ndef screen(batch):\n'),
        ('            r["raw"] = ask(r["model"], batch, url, **opts)\n',
         '            if opts:   # Lakan v4 on Lab-compute, with Lakan v3 as the safety net\n'
         '                r["raw"], r["model"], fb_note = ask_v4_guarded(c, r["model"], batch, url, opts)\n'
         '                if fb_note:\n'
         '                    r["v4_fallback"] = fb_note\n'
         '            else:\n'
         '                r["raw"] = ask(r["model"], batch, url, **opts)\n'),
    ],
    S: [
        ('        raw = ask(model, batch, url, **OPTS)\n',
         '        if OPTS:   # same path as the report: Lakan v3 answers when v4 is not JSON\n'
         '            from analyze_today import ask_v4_guarded\n'
         '            raw, r["model"], fb = ask_v4_guarded(CFG, model, batch, url, OPTS)\n'
         '            if fb:\n'
         '                r["fallback"] = fb\n'
         '                print(f"  (fallback) {fb}")\n'
         '        else:\n'
         '            raw = ask(model, batch, url, **OPTS)\n'),
        ('    global OPTS\n', '    global OPTS, CFG\n'),
        ('    v4_model, _, OPTS = analyst_choice(c)\n', '    v4_model, _, OPTS = analyst_choice(c)\n    CFG = c\n'),
        ('OPTS = {}   #', 'CFG = {}    # the env settings, set in main() (for the v3 fallback)\nOPTS = {}   #'),
    ],
}

new = {}
for f, edits in EDITS.items():
    s = open(f).read()
    if MARK in s:
        sys.exit(f"nothing changed: {f} already patched")
    if "analyst_choice" not in s:
        sys.exit(f"ABORT, nothing written: {f} lacks analyst_choice (apply patch-lab-a-lakan-v4.py first)")
    for old, rep in edits:
        if s.count(old) != 1:
            sys.exit(f"ABORT, nothing written: anchor found {s.count(old)}x in {f}: {old.strip()[:70]!r}")
        s = s.replace(old, rep)
    new[f] = s
for f, s in new.items():
    compile(s, f, "exec")
for f, s in new.items():
    b = f + ".bak-2026-12-06-v4fallback"
    if not os.path.exists(b):
        shutil.copy2(f, b)
    with open(f, "w") as fh:
        fh.write(s)
    print(f"OK: patched {f} (backup {b})")
