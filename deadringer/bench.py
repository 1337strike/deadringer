"""What does the sensor cost? Time per cached 4 KiB read, with and without it.

    off      sensor not loaded
    idle     sensor loaded, but this process is not recorded
    record   this process is recorded
"""

import json
import shutil
import subprocess
from pathlib import Path

import numpy as np

from .sensors import EbpfSensor

CONDITIONS = ["off", "idle", "record"]


def _once(path, count, sensor, record, binary="build/workload"):
    p = subprocess.Popen([str(Path(binary).resolve()), path, str(count), "bench"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    meta = json.loads(p.stdout.readline())
    if record:
        sensor.start(p.pid)
    p.stdin.write("x")
    p.stdin.close()
    ns = float(p.stdout.readline())
    p.wait()
    if record:
        sensor.stop()
    if Path(meta["dir"]).name.startswith("deadringer."):
        shutil.rmtree(meta["dir"], ignore_errors=True)
    return ns


def bench(repeats=15, count=100_000, seed=42):
    """Rounds alternate the conditions, so slow drift hits all of them."""
    rng, rows = np.random.default_rng(seed), []
    _once("syscall", count, None, False)  # warm up
    ns = {(p, c): [] for p in ("syscall", "uring", "uringq") for c in CONDITIONS}
    for _ in range(repeats):
        for p in ("syscall", "uring", "uringq"):
            ns[p, "off"].append(_once(p, count, None, False))
        with EbpfSensor() as s:
            for c in ("idle", "record"):
                for p in ("syscall", "uring", "uringq"):
                    ns[p, c].append(_once(p, count, s, c == "record"))
    print(f"{'path':<9}{'condition':<11}{'ns per read':>12}{'added ns':>10}   95% interval")
    for (p, c), v in ns.items():
        d = np.array(v) - np.array(ns[p, "off"])
        ci = np.quantile([np.median(rng.choice(d, len(d))) for _ in range(2000)], [0.025, 0.975])
        rows.append({"path": p, "condition": c, "ns": float(np.median(v)), "added_ns": float(np.median(d)),
                     "lo": float(ci[0]), "hi": float(ci[1]), "raw": v})
        extra = "" if c == "off" else f"{np.median(d):>10.0f}   [{ci[0]:.0f}, {ci[1]:.0f}]"
        print(f"{p:<9}{c:<11}{np.median(v):>12.0f}{extra}")
    return rows
