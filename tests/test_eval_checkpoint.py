"""Checkpoint/outage tests for src/eval.py against a fake Ollama server (no real model).
Run from the repo root:  .venv/bin/python -m unittest tests.test_eval_checkpoint -v   (or python tests/test_eval_checkpoint.py)
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = "data/synthetic/test_raw.jsonl"
MODEL = "fake-model"


class Fake:
    """Deterministic /api/chat. down_after=K: after K answered requests, drop connections until `back_after`
    seconds later (None = stay down until .up() is called)."""

    def __init__(self):
        self.count = 0          # answered requests
        self.dropped = 0
        self.down_after = None
        self.back_after = None
        self.down_since = None
        self.up_again = False
        self.bad_model = None
        self.lock = threading.Lock()
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                with fake.lock:
                    if body["model"] == fake.bad_model:
                        data = b'{"error":"model not found"}'
                        self.send_response(404)
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                        return
                    if fake.down_after is not None and fake.count >= fake.down_after and not fake.up_again:
                        fake.down_since = fake.down_since or time.time()
                        if fake.back_after is None or time.time() - fake.down_since < fake.back_after:
                            fake.dropped += 1
                            self.close_connection = True
                            self.connection.close()
                            return
                        fake.up_again = True
                    fake.count += 1
                user = body["messages"][-1]["content"]
                out = json.dumps({"severity": "quiet", "prompt_injection": False, "summary": "h" + hashlib.md5(user.encode()).hexdigest()[:8],
                                  "needs_a_look": [], "routine": [], "next_step": "none"})
                data = json.dumps({"message": {"content": out}, "eval_count": 7}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def up(self):
        with self.lock:
            self.up_again = True

    def close(self):
        self.srv.shutdown()


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.orig = cls.tmp / "eval_orig.py"
        # the original = the newest committed eval.py without checkpointing (walk back past the checkpoint commits)
        for n in range(50):
            src = subprocess.check_output(["git", "show", f"HEAD~{n}:src/eval.py"], cwd=ROOT).decode()
            if "open_checkpoint" not in src:
                break
        else:
            raise RuntimeError("no pre-checkpoint eval.py in the last 50 commits")
        # put it next to the real src so relative imports (prompt, gen_alerts) work
        cls.orig = ROOT / "src" / "_eval_orig_tmp.py"
        # the original has no EVAL_RESULTS_DIR: redirect its output dir (only change)
        old = 'out = ROOT / "results" / f"{a.label}.json"'
        assert old in src
        src = src.replace(old, 'out = Path(__import__("os").environ["EVAL_RESULTS_DIR"]) / f"{a.label}.json"')
        cls.orig.write_text(src)

    @classmethod
    def tearDownClass(cls):
        cls.orig.unlink(missing_ok=True)

    def setUp(self):
        self.fake = Fake()
        self.res = Path(tempfile.mkdtemp())

    def tearDown(self):
        self.fake.close()

    def run_eval(self, label, *extra, script="src/eval.py", model=MODEL, timeout=300):
        env = {**os.environ, "EVAL_RESULTS_DIR": str(self.res)}
        return subprocess.run([sys.executable, script, "--data", DATA, "--model", f"ollama:{model}", "--label", label,
                               "--limit", "10", "--ollama-url", self.fake.url, *extra],
                              cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout)

    def results(self, label):
        r = json.load(open(self.res / f"{label}.json"))
        return r["headline"], [(p["sample_id"], p["raw_output"]) for p in r["predictions"]]

    def baseline(self):
        r = self.run_eval("orig", script=str(self.orig.relative_to(ROOT)))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.fake.count = 0
        return self.results("orig")


class T(Base):
    def test_a_normal_matches_original(self):
        base = self.baseline()
        r = self.run_eval("new")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.results("new"), base)
        self.assertTrue((self.res / "new.partial.jsonl.done").exists())
        self.assertFalse((self.res / "new.partial.jsonl").exists())
        self.assertFalse((self.res / "new.json.tmp").exists())
        # finished label reruns fresh (10 more requests), unless --resume
        r = self.run_eval("new")
        self.assertEqual(self.fake.count, 20)
        r = self.run_eval("new", "--resume")
        self.assertEqual(self.fake.count, 20)
        self.assertIn("resuming: 10", r.stdout)

    def test_b_outage_recovers_and_wake_once(self):
        flag = self.res / "woke"
        wake = self.res / "wake.sh"
        wake.write_text(f"#!/bin/sh\necho x >> {flag}\n")
        wake.chmod(0o755)
        self.fake.down_after, self.fake.back_after = 4, 8
        r = self.run_eval("b", "--max-wait", "60", "--wake-cmd", str(wake), "--wake-every", "9999")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        _, preds = self.results("b")
        self.assertEqual(len(preds), 10)
        self.assertFalse(any(o.startswith("ERROR:") for _, o in preds))
        self.assertEqual(len(flag.read_text().split()), 1)
        self.assertGreaterEqual(self.fake.dropped, 1)

    def test_b2_wake_repeats_during_outage(self):
        flag = self.res / "woke"
        wake = self.res / "wake.sh"
        wake.write_text(f"#!/bin/sh\necho x >> {flag}\n")
        wake.chmod(0o755)
        self.fake.down_after, self.fake.back_after = 4, 10
        r = self.run_eval("b2", "--max-wait", "60", "--wake-cmd", str(wake), "--wake-every", "3")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        _, preds = self.results("b2")
        self.assertEqual(len(preds), 10)
        self.assertFalse(any(o.startswith("ERROR:") for _, o in preds))
        self.assertGreaterEqual(len(flag.read_text().split()), 2)

    def test_c_exit75_then_resume(self):
        base = self.baseline()
        self.fake.down_after, self.fake.back_after = 4, None
        r = self.run_eval("c", "--max-wait", "10")
        self.assertEqual(r.returncode, 75, r.stdout + r.stderr)
        self.assertIn("rerun the same command to resume", r.stderr)
        self.assertIn("4/10", r.stderr)
        self.assertFalse((self.res / "c.json").exists())
        lines = [json.loads(l) for l in open(self.res / "c.partial.jsonl")]
        self.assertEqual(len(lines), 5)  # header + 4
        self.fake.up()
        self.fake.count = 0
        r = self.run_eval("c", "--max-wait", "10")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("resuming: 4 cached answers", r.stdout)
        self.assertEqual(self.fake.count, 6)
        self.assertEqual(self.results("c"), base)

    def test_d_truncated_header_fresh_404(self):
        self.fake.down_after, self.fake.back_after = 4, None
        self.run_eval("d", "--max-wait", "1")
        self.fake.up()
        self.fake.count = 0
        p = self.res / "d.partial.jsonl"
        with open(p, "a") as f:
            f.write('{"key": "abc", "outp')       # truncated last line
        r = self.run_eval("d")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.fake.count, 6)
        # header mismatch
        self.fake.count = 0
        self.fake.down_after, self.fake.up_again = 2, False
        self.fake.down_since = None
        self.run_eval("e", "--max-wait", "1")
        r = self.run_eval("e", "--think", "off")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("--fresh", r.stderr)
        self.assertTrue((self.res / "e.partial.jsonl").exists())
        self.fake.up()
        self.fake.count = 0
        r = self.run_eval("e", "--think", "off", "--fresh")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.fake.count, 10)
        self.assertNotIn("resuming", r.stdout)
        # 404
        self.fake.bad_model = "nope"
        t = time.time()
        r = self.run_eval("f", model="nope")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertLess(time.time() - t, 20)
        self.assertFalse((self.res / "f.json").exists())
        if (self.res / "f.partial.jsonl").exists():
            self.assertEqual(len(open(self.res / "f.partial.jsonl").readlines()), 1)  # header only


if __name__ == "__main__":
    unittest.main(verbosity=2)
