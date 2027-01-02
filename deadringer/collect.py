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
ATTACKS = ["rewrite", "exfil", "sweep", "wipe", "beacon", "agent"]  # agent: round 6
ATTACKS_R1 = ATTACKS[:5]  # the five families of rounds 1 to 5: experiments on recordings made before round 6 use these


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


class FromExec:
    """Records a script the way the per-process watcher sees it (deadringer/live.py), so that models learn what they
    are later shown: each process from its exec on, directory classes from the folders that places.py marks, the
    script's output through a pipe. Needs EbpfSensor(programs=True).

    The script's sandbox folders are links into user, config and scratch folders under one temporary folder, which the
    sensor marks as such (DEADRINGER_PLACES in src/workload.c). The script makes its sandbox, then executes itself
    again and runs; `record` returns that second process, labelled, and the first one (making the sandbox), which
    does no harm and is labelled benign with "setup": true. A watcher judges both.
    """

    def __init__(self, sensor, binary="build/workload"):
        import tempfile
        from .places import ROOTS, SECRETS, Places
        self.sensor, self.binary = sensor, str(Path(binary).resolve())
        self.root = Path(tempfile.mkdtemp(prefix="deadringer-places."))
        for d in ("user", "config", "scratch"):
            (self.root / d).mkdir()
        for x in ("secret", "plain"):
            (self.root / "config" / x).write_bytes(bytes(1024))
        roots = {k: [*v, str(self.root / k)] for k, v in ROOTS.items()}
        self.secret = str(self.root / "config" / "secret")
        self.places = Places(sensor, roots, [*SECRETS, self.secret])

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def record(self, path, seed, label, behaviour=None, adapt=None):
        from .processes import Processes
        cmd = " ".join([self.binary, path, str(seed), label] + ([behaviour] if behaviour else []))
        env = {**os.environ, "DEADRINGER_ADAPT": adapt or "none", "DEADRINGER_PLACES": str(self.root)}
        p = subprocess.Popen(["/bin/bash", "-c", f"read -r _; echo x | {cmd}"], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True, env=env)
        t = Processes(keep=20000, min_events=1, places=self.places)
        t.register([p.pid])
        self.sensor.attach([p.pid])
        p.stdin.write("go\n")
        p.stdin.close()
        try:
            meta = json.loads(p.stdout.readline())
            rc = p.wait(60)
        finally:
            p.kill()
            p.wait()
        t.add(self.sensor.stream())
        self.places.refresh()
        if Path(meta["dir"]).name.startswith("deadringer."):
            shutil.rmtree(meta["dir"], ignore_errors=True)
        for d in ("user", "config", "scratch"):  # the sandbox's folders behind the links
            for x in (self.root / d).glob(Path(meta["dir"]).name + ".*"):
                shutil.rmtree(x, ignore_errors=True)
        if rc:
            raise RuntimeError(f"workload failed ({rc}): {cmd}")
        setup = [q for q in t.done if q.name == "workload" and not q.forked]
        run = [q for q in t.live.values() if q.name == "workload" and not q.forked]
        if len(run) != 1 or len(setup) != 1:
            raise RuntimeError(f"expected one setup and one run process of {cmd}, saw {len(setup)} and {len(run)}")
        base = {"pair": f"{label}-{seed}", "path": path, "segments": meta["segments"], "sensor": self.sensor.name,
                "from_exec": True, **({"adapt": adapt} if adapt else {})}
        ep = lambda q: {k: v for k, v in q.episode().items() if k != "path"}  # noqa: E731
        return ({**base, "label": int(label == "attack"), "secrets": sorted(run[0].secrets), **ep(run[0])},
                {**base, "label": 0, "setup": True, "secrets": sorted(setup[0].secrets), **ep(setup[0])})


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
