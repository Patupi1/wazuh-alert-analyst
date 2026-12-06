"""Lakan v4 (Qwen3-8B + LoRA) on Modal: smoke test, training, GGUF export. Run one stage at a time.

    modal run train/modal_lakan.py --stage smoke --gpu A100-80GB --steps 20
    modal run --detach train/modal_lakan.py --stage train --gpu A100-80GB --epochs 1   # resumable: re-run to resume
    modal run --detach train/modal_lakan.py --stage export --epochs 1                  # Q8_0 + Q6_K GGUFs, CPU only
    modal volume get lakan-v4 gguf/ ./gguf/                                            # download the GGUFs

v4.1 (a separately named run; LAKAN_DATA picks the data dir at import, which decides what is uploaded;
--run names /vol/runs/<run>-e<epochs>, /vol/runs/export-<run>-e<epochs> and /vol/gguf/lakan-<run>-qwen8b-e<epochs>-<Q>.gguf):

    LAKAN_DATA=data/curated_v4_1 modal run train/modal_lakan.py --stage smoke --run v41 --steps 20
    LAKAN_DATA=data/curated_v4_1 setsid nohup modal run --detach train/modal_lakan.py --stage train --run v41 --gpu A100-80GB --epochs 1 > /tmp/lakan-v41-train.log 2>&1 &
    LAKAN_DATA=data/curated_v4_1 modal run --detach train/modal_lakan.py --stage export --run v41 --epochs 1

Only $LAKAN_DATA/train/{train,val}/messages.jsonl (default data/curated_v4) are uploaded (as data/train.jsonl, data/val.jsonl).
Logs are in the volume under logs/. Qwen3-8B comes from the existing "hf-cache" volume. No HF token is needed.
Check the cost in the Modal dashboard.
"""
import os
import subprocess
import sys
from pathlib import Path

import modal

MODEL = "Qwen/Qwen3-8B"
ROOT = Path(__file__).resolve().parents[1]   # repo root, so the command works from any cwd
REMOTE = "/root/lakan"
app = modal.App("lakan-v4-qwen8b")
vol = modal.Volume.from_name("lakan-v4", create_if_missing=True)
hf = modal.Volume.from_name("hf-cache")     # existing volume, already holds Qwen3-8B
VOLS = {"/vol": vol, "/root/.cache/huggingface": hf}

IGNORE = ["**/__pycache__", "**/.pytest_cache"]
DATA_DIR = os.environ.get("LAKAN_DATA", "data/curated_v4")
DATA = {  # the only data files that leave this machine
    ROOT / DATA_DIR / "train/train/messages.jsonl": f"{REMOTE}/data/train.jsonl",
    ROOT / DATA_DIR / "train/val/messages.jsonl": f"{REMOTE}/data/val.jsonl",
}

# same layers as lab-agent's modal_qwen8b.py (cached on Modal, known-good library versions)
image = (
    modal.Image.debian_slim(python_version="3.12")
    .apt_install("git", "build-essential", "cmake")
    .pip_install("torch==2.11.0")
    .run_commands(
        "git clone -q https://github.com/Lexsi-Labs/AgentTune.git /opt/AgentTune"
        " && cd /opt/AgentTune && git checkout -q 8918cc359d51aad35bb05f457d11cc4e5766d7eb",
        "pip install -e /opt/AgentTune pytest",
        # a preinstalled torchao makes the newer PEFT refuse to build LoRA layers; nothing here uses it
        "pip uninstall -y torchao || true",
        "git clone -q --depth 1 https://github.com/ggml-org/llama.cpp /opt/llama.cpp",
        "pip install /opt/llama.cpp/gguf-py",
        "cmake -S /opt/llama.cpp -B /opt/llama.cpp/build -DGGML_CUDA=OFF -DLLAMA_CURL=OFF > /dev/null"
        " && cmake --build /opt/llama.cpp/build --target llama-quantize -j 8 > /dev/null",
    )
    # convert_hf_to_gguf.py imports sentencepiece before falling back to Qwen's BPE vocab (export failed without it)
    .pip_install("sentencepiece")
    # code and data last, so editing them does not rebuild the layers above
    .add_local_dir(ROOT / "src", f"{REMOTE}/src", copy=True, ignore=IGNORE)
    .add_local_dir(ROOT / "train", f"{REMOTE}/train", copy=True, ignore=IGNORE)
)
for _src, _dst in DATA.items():
    assert not any(w in str(_src).lower() for w in ("holdout", "test", "attack")), f"refusing to upload {_src}"
    assert not any(w in _dst.lower() for w in ("holdout", "test", "attack")), f"refusing to upload to {_dst}"
    image = image.add_local_file(_src, _dst, copy=True)


def sh(cmd, log):
    """Run a bash command in the repo, stream output to stdout and /vol/logs/<log>.log; raise on failure."""
    logf = Path("/vol/logs") / f"{log}.log"
    logf.parent.mkdir(parents=True, exist_ok=True)
    with open(logf, "a") as f:
        f.write(f"\n$ {cmd}\n")
        p = subprocess.Popen(["bash", "-c", cmd], cwd=REMOTE, env={**os.environ, "PYTHONUNBUFFERED": "1"},
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in p.stdout:
            sys.stdout.write(line)
            f.write(line)
        f.flush()
        rc = p.wait()
    if rc:
        raise RuntimeError(f"command failed ({rc}): {cmd}")


def start(provenance):
    print("bundle:", provenance, flush=True)
    Path("/vol/logs").mkdir(parents=True, exist_ok=True)
    Path("/vol/logs/BUNDLE.txt").write_text(provenance + "\n")


SFT = (f"python train/sft_qwen.py sft --model {MODEL} --train-file data/train.jsonl --val-file data/val.jsonl"
       " --bs 2 --ga 8")


@app.function(image=image, volumes=VOLS, gpu="A100-80GB", timeout=3600)
def smoke(provenance: str, gpu: str, steps: int, run: str = "v4"):
    start(provenance)
    t = gpu.lower() if run == "v4" else f"{run}-{gpu.lower()}"
    out = f"/vol/runs/smoke-{t}"
    try:
        sh("nvidia-smi", f"smoke-{t}")
        sh(f"{SFT} --max-steps {steps} --save-steps 0 --out {out}", f"smoke-{t}")
        sh(f"cat {out}/sft_summary.json", f"smoke-{t}")
    finally:
        vol.commit()
        hf.commit()


@app.function(image=image, volumes=VOLS, gpu="A100-80GB", timeout=24 * 3600)
def train(provenance: str, gpu: str, epochs: float, run: str = "v4"):
    start(provenance)
    out = f"/vol/runs/{run}-e{epochs:g}"
    try:
        if Path(out, "adapter").exists():
            print(f"{out}/adapter already in the volume, skip")
            return
        sh(f"{SFT} --epochs {epochs:g} --save-steps 50 --out {out}", "train")   # resumes from the newest checkpoint
        sh(f"cat {out}/sft_summary.json", "train")
    finally:
        vol.commit()
        hf.commit()


@app.function(image=image, volumes=VOLS, cpu=8, memory=65536, timeout=4 * 3600)
def export(provenance: str, gpu: str, epochs: float, run: str = "v4"):
    start(provenance)
    e = f"{epochs:g}"
    ad = f"/vol/runs/{run}-e{e}/adapter"
    out = f"/vol/runs/export-e{e}" if run == "v4" else f"/vol/runs/export-{run}-e{e}"
    try:
        if not Path(ad).exists():
            raise RuntimeError(f"{ad} missing: run --stage train first")
        sh(f"python train/sft_qwen.py export --model {MODEL} --adapter {ad}"
           f" --out {out} --q Q8_0,Q6_K --llama-cpp /opt/llama.cpp", "export")
        sh(f"mkdir -p /vol/gguf && for q in Q8_0 Q6_K; do cp {out}/lakan-v4-qwen8b-$q.gguf"
           f" /vol/gguf/lakan-{run}-qwen8b-e{e}-$q.gguf; done", "export")
        # free volume space: the merged model and the f16 GGUF are not needed any more
        sh(f"rm -rf {out}/merged {out}/lakan-v4-qwen8b-f16.gguf; ls -la /vol/gguf", "export")
    finally:
        vol.commit()
        hf.commit()


@app.local_entrypoint()
def main(stage: str, gpu: str = "A100-80GB", steps: int = 20, epochs: float = 1.0, run: str = "v4"):
    if stage not in ("smoke", "train", "export"):
        raise SystemExit("--stage must be smoke, train or export")
    git = lambda *a: subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True).stdout.strip()
    prov = git("rev-parse", "--short", "HEAD")
    if git("status", "--porcelain", "--", "src", "train"):
        prov += " + uncommitted changes"
    if stage == "smoke":
        print(f"smoke on {gpu}, {steps} steps")
        smoke.with_options(gpu=gpu).remote(prov, gpu, steps, run)
    elif stage == "train":
        print(f"train on {gpu}, {epochs:g} epochs")
        train.with_options(gpu=gpu).remote(prov, gpu, epochs, run)
    else:
        export.remote(prov, gpu, epochs, run)
