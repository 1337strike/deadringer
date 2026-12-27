"""Throughput of fio with and without the sensor, repeated.

`deadringer bench` times one cached read. This runs a real program as fast as it can go:

    off      sensor not loaded
    idle     sensor loaded, but fio is not recorded
    record   fio and its children are recorded

on cached files and with O_DIRECT, through system calls (psync) and io_uring. Every round
runs all conditions in a random order, so slow drift (temperature, page cache) hits all of
them. The loss is the median over rounds of 1 - (IOPS with the sensor / IOPS without it in the
same round), with a bootstrap interval that resamples rounds.

    sudo python experiments/overhead.py -o results/overhead_fio.json                 (root)
    python experiments/overhead.py --conditions off --rounds 2 --seconds 1           (dry run, no root)

O_DIRECT needs a real disk: --dir must not be on tmpfs.
"""

import argparse
import json
import platform
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

CONDITIONS = ["off", "idle", "record"]
ENGINES = {"psync": ["--ioengine=psync"], "io_uring": ["--ioengine=io_uring", "--iodepth=8"]}
# fio drops the file from the page cache before each run unless told not to: without --invalidate=0
# the "cached" runs read from the disk and hide the cost of the sensor behind it.
CACHES = {"cached": ["--direct=0", "--invalidate=0"], "direct": ["--direct=1"]}


def command(d, engine, cache, seconds, size):
    if cache == "cached":  # millions of reads a second: one second is enough, and the recording fits in memory
        seconds = min(seconds, 1)
    return ["fio", "--name=bench", f"--directory={d}", "--filename=bench.dat", "--rw=randread", "--bs=4k",
            f"--size={size}", "--time_based", f"--runtime={round(seconds * 1000)}ms", "--output-format=json",
            *ENGINES[engine], *CACHES[cache]]


LOST = []  # recorded runs in which the ring buffer overflowed


def iops(text):
    """Read IOPS from fio's JSON output (fio may print notes before it)."""
    return float(json.loads(text[text.index("{"):])["jobs"][0]["read"]["iops"])


def run(argv, sensor, condition):
    if condition != "record":
        return iops(subprocess.run(argv, capture_output=True, text=True, check=True).stdout)
    # the shell waits until it is recorded, then becomes fio
    p = subprocess.Popen(["/bin/sh", "-c", 'read x; exec "$@"', "sh", *argv], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    sensor.start(p.pid)
    out, _ = p.communicate("\n")
    if p.returncode:
        raise RuntimeError(f"fio failed ({p.returncode})")
    from deadringer.sensors import LostEvents
    try:
        if not sensor.stop()["events"]:
            raise RuntimeError("the sensor recorded nothing")
    except LostEvents:  # cached reads can outrun the collector: the time was measured all the same
        LOST.append(argv)
    return iops(out)


def warm(file):
    """Read the whole file, so that it is in the page cache."""
    with open(file, "rb") as f:
        while f.read(1 << 20):
            pass


def loss(off, on, n=5000, seed=42):
    """Median relative loss over paired rounds, and its 95% bootstrap interval."""
    x = 1 - np.asarray(on, dtype=float) / np.asarray(off, dtype=float)
    rng = np.random.default_rng(seed)
    b = np.median(x[rng.integers(0, len(x), (n, len(x)))], axis=1)
    return float(np.median(x)), [float(v) for v in np.quantile(b, [0.025, 0.975])]


def measure(d, conditions, engines, caches, rounds, seconds, size, seed=0):
    from contextlib import nullcontext

    from deadringer.sensors import EbpfSensor
    LOST.clear()
    rng, raw = random.Random(seed), {}
    cells = [(e, c) for e in engines for c in caches]
    for e, c in cells:
        run(command(d, e, c, 0.5, size), None, "off")  # lay the file out
    for k in range(rounds):
        for cond in rng.sample(conditions, len(conditions)):
            with EbpfSensor() if cond != "off" else nullcontext() as s:
                for e, c in rng.sample(cells, len(cells)):
                    if c == "cached":  # an O_DIRECT run may have pushed the file out
                        warm(Path(d) / "bench.dat")
                    raw.setdefault((e, c, cond), []).append(run(command(d, e, c, seconds, size), s, cond))
        print(f"round {k + 1}/{rounds}", flush=True)
    rows = []
    for e, c in cells:
        for cond in conditions:
            r = {"engine": e, "cache": c, "condition": cond, "iops": float(np.median(raw[e, c, cond])),
                 "raw": raw[e, c, cond]}
            if cond != "off" and "off" in conditions:
                r["loss"], r["ci"] = loss(raw[e, c, "off"], raw[e, c, cond])
            rows.append(r)
    return rows, len(LOST)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rounds", type=int, default=15)
    p.add_argument("--seconds", type=float, default=3.0, help="length of one fio run (cached: at most 1)")
    p.add_argument("--size", default="64m")
    p.add_argument("--dir", default=".", help="where to put the test file (a real disk for O_DIRECT)")
    p.add_argument("--conditions", nargs="+", default=CONDITIONS, choices=CONDITIONS)
    p.add_argument("--engines", nargs="+", default=list(ENGINES), choices=list(ENGINES))
    p.add_argument("--caches", nargs="+", default=list(CACHES), choices=list(CACHES))
    p.add_argument("-o", "--out", default="results/overhead_fio.json")
    a = p.parse_args()
    if not shutil.which("fio"):
        raise SystemExit("fio not found")
    if set(a.conditions) != {"off"}:
        from deadringer.collect import need_root
        need_root()
    d = tempfile.mkdtemp(prefix="deadringer-overhead.", dir=a.dir)
    try:
        rows, lost = measure(d, a.conditions, a.engines, a.caches, a.rounds, a.seconds, a.size)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps({"kernel": platform.release(), "rounds": a.rounds, "seconds": a.seconds,
                                       "recorded_runs_that_lost_events": lost, "rows": rows}, indent=1))
    print(f"\n{'engine':<10}{'cache':<8}{'condition':<11}{'IOPS':>10}{'loss':>8}   95% interval")
    for r in rows:
        tail = f"{r['loss']:>8.1%}   [{r['ci'][0]:.1%}, {r['ci'][1]:.1%}]" if "loss" in r else ""
        print(f"{r['engine']:<10}{r['cache']:<8}{r['condition']:<11}{r['iops']:>10.0f}{tail}")
    cached = {r["engine"]: r["iops"] for r in rows if (r["cache"], r["condition"]) == ("cached", "off")}
    direct = {r["engine"]: r["iops"] for r in rows if (r["cache"], r["condition"]) == ("direct", "off")}
    for e in cached.keys() & direct.keys():
        if cached[e] < 1.5 * direct[e]:
            print(f"WARNING: {e}: cached reads are hardly faster than O_DIRECT, so they may not come from the cache")
    if lost:
        print(f"note: the sensor lost events in {lost} recorded runs; the loss there is a lower bound")
    print(f"\nwritten to {a.out}")


if __name__ == "__main__":
    main()
