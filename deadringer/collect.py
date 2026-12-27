"""Record paired episodes: the same seed on every I/O path."""

import gzip
import json
import os
import platform
import shutil
import subprocess
from pathlib import Path

PATHS = ["syscall", "uring", "uringq", "sqpoll"]
# What each directory of the workload's sandbox stands for on a real host.
SANDBOX_CLASSES = {"docs": "user", "bak": "user", "db": "user", "conf": "config", "tmp": "scratch", "log": "scratch"}


def dir_classes(root, classes=SANDBOX_CLASSES):
    """Inode number -> class of the directories under root (and root itself: "work")."""
    out = {}
    try:
        out[os.stat(root).st_ino] = "work"
        for name, c in classes.items():
            out[os.stat(Path(root) / name).st_ino] = c
    except OSError:
        pass
    return out


def classify(rec, classes):
    """Turn the parent-directory inode numbers of a recording into class names, in place."""
    par = rec.pop("parents", None)
    if par is not None:
        rec["dirs"] = [classes.get(i, "other") if i else "" for i in par]
    return rec
ATTACKS = ["rewrite", "exfil", "sweep", "wipe", "beacon"]


def episode(sensor, path, seed, label, binary="build/workload", behaviour=None, adapt=None):
    """Run and record one episode. Returns a JSON-ready dict.

    adapt: slow, mimic or both makes the attack segments adaptive (see src/workload.c)."""
    cmd = [str(Path(binary).resolve()), path, str(seed), label] + ([behaviour] if behaviour else [])
    env = {**os.environ, "DEADRINGER_ADAPT": adapt or "none"}
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
    meta = json.loads(p.stdout.readline())
    classes = dir_classes(meta["dir"])  # the sandbox exists now; the script waits at its barrier
    try:
        sensor.start(p.pid)
        p.stdin.write("x")  # release the barrier
        p.stdin.close()
        rc = p.wait(60)
        rec = classify(sensor.stop(), classes)
    finally:
        p.kill()
        p.wait()
        if Path(meta["dir"]).name.startswith("deadringer."):
            shutil.rmtree(meta["dir"], ignore_errors=True)
    if rc:
        raise RuntimeError(f"workload failed ({rc}): {' '.join(cmd)}")
    return {"pair": f"{label}-{seed}", "path": path, "label": int(label == "attack"),
            "segments": meta["segments"], "sensor": sensor.name, **({"adapt": adapt} if adapt else {}), **rec}


def collect(sensor, out, pairs, first_seed=1, binary="build/workload", progress=print):
    """Record `pairs` benign and `pairs` attack scripts on all four paths."""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with gzip.open(out, "wt") as f:
        head = {"kernel": platform.release(), "sensor": sensor.name, "pairs": pairs, "first_seed": first_seed,
                "mmap": getattr(sensor, "mmap", False), "truncate": getattr(sensor, "truncate", False)}
        f.write(json.dumps({"meta": head}) + "\n")
        for seed in range(first_seed, first_seed + pairs):
            for label in ("benign", "attack"):
                for path in PATHS:
                    f.write(json.dumps(episode(sensor, path, seed, label, binary)) + "\n")
                    n += 1
            if (seed - first_seed + 1) % 50 == 0:
                progress(f"{seed - first_seed + 1}/{pairs} pairs per class")
    return n


def load(path):
    """Read a dataset. Returns (meta, episodes)."""
    with gzip.open(path, "rt") as f:
        rows = [json.loads(x) for x in f]
    return rows[0]["meta"], rows[1:]


def need_root():
    if os.geteuid() != 0:
        raise SystemExit("Recording kernel events needs root: run this command with sudo.")
