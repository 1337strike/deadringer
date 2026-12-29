"""E10: hours of normal work under `watch`. How often does it raise a false alarm, and does it still see attacks?

    sudo python experiments/soak.py -m models/soak/*.joblib -o results/soak [--hours 2]

soak_workload.sh loops over git, two C compilers, PostgreSQL, Python and tar as an ordinary user. Several models follow
that shell side by side, so all are judged on the same work:

1. calibrate each model on normal work,
2. watch for some hours of normal work: every alarm is a false alarm,
3. watch on while single scripts run beside the work: benign and attack scripts on all four paths, in random order.

`procs` in the logs is the number of processes seen in a window. If it falls while the work goes on, the sensor has
gone blind and the run is worthless, so the report compares the start with the rest and says so.
"""

import argparse
import glob
import json
import os
import pwd
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from deadringer.collect import ATTACKS, PATHS, need_root  # noqa: E402


def poisson_ci(k, hours):
    from scipy.stats import chi2
    lo = chi2.ppf(0.025, 2 * k) / 2 if k else 0.0
    return [float(lo / hours), float(chi2.ppf(0.975, 2 * k + 2) / 2 / hours)]


def blind(procs):
    """True if the later windows hold far fewer processes than the first ones."""
    k = max(3, min(20, len(procs) // 4))
    first, rest = sorted(procs[:k]), sorted(procs[-k:])
    return len(procs) < 6 or rest[len(rest) // 2] < 0.5 * first[len(first) // 2]


def report(out, hours):
    """What each model did, from the logs in out."""
    rows = lambda f: [json.loads(x) for x in open(f)]  # noqa: E731
    res = {}
    inj = rows(out / "injections.jsonl")
    for f in sorted(out.glob("normal_*.jsonl")):
        name = f.stem[len("normal_"):]
        w = rows(f)
        k = sum(r["alarm"] for r in w)
        pc = rows(out / f"inject_{name}.jsonl")
        hits = {}
        for i in inj:  # the script's own window(s): any that overlaps its run
            a = [r["alarm"] for r in pc if r["time"] >= i["start"] and r["time"] - i["interval"] - 0.5 <= i["end"]]
            key = f"{i['label']}/{i['path']}"
            hits.setdefault(key, [0, 0])
            hits[key][0] += int(any(a))
            hits[key][1] += 1
        p = [r["procs"] for r in w]
        res[name] = {"windows": len(w), "alarms": k, "alarms_per_hour": k / hours, "ci95": poisson_ci(k, hours),
                     "events_median": sorted(r["events"] for r in w)[len(w) // 2] if w else 0,
                     "procs_first": p[:5], "procs_last": p[-5:], "sensor_went_blind": blind(p),
                     "alarmed_with_script": {q: f"{a}/{n}" for q, (a, n) in sorted(hits.items())}}
        print(f"{name}: {k} false alarms in {hours:g} h = {k / hours:.1f}/h {[round(x, 1) for x in res[name]['ci95']]}, "
              f"{'SENSOR WENT BLIND, DISCARD' if res[name]['sensor_went_blind'] else 'sensor saw the work throughout'}")
        print("   scripts with an alarm:", res[name]["alarmed_with_script"])
    (out / "summary.json").write_text(json.dumps({"hours": hours, "models": res}, indent=1))
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-m", "--models", nargs="+", required=True)
    ap.add_argument("-o", "--out", type=Path, default=Path("results/soak"))
    ap.add_argument("--hours", type=float, default=2.0)
    ap.add_argument("--windows", type=int, default=240, help="calibration windows")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--scripts", type=int, default=10, help="benign and attack scripts on each path in step 3")
    ap.add_argument("--first-seed", type=int, default=1700001)
    ap.add_argument("--user", default=os.environ.get("SUDO_USER"), help="ordinary user who does the work")
    ap.add_argument("--work-python", default="/usr/bin/python3", help="Python with pytest, numpy and scipy")
    a = ap.parse_args()
    need_root()
    if not a.user or a.user == "root":
        raise SystemExit("PostgreSQL does not run as root: name an ordinary user with --user")
    pg = sorted(glob.glob("/usr/lib/postgresql/*/bin")) or [str(Path(shutil.which("initdb") or "/x").parent)]
    gone = [c for c in ("git", "gcc", "clang", "tar") if not shutil.which(c)] + \
           ([] if Path(pg[-1], "initdb").exists() else ["postgresql"])
    if gone:
        raise SystemExit("not found: " + ", ".join(gone))
    if a.out.exists() and any(a.out.iterdir()):
        raise SystemExit(f"{a.out} is not empty: a run is never overwritten")
    a.out.mkdir(parents=True, exist_ok=True)
    names = [Path(m).stem for m in a.models]
    if len(set(names)) < len(names):
        raise SystemExit("two models have the same file name")
    user = pwd.getpwnam(a.user)
    work = Path(tempfile.mkdtemp(prefix="deadringer-soak."))
    os.chown(work, user.pw_uid, user.pw_gid)
    cli, live = [sys.executable, "-u", "-m", "deadringer"], []

    def start(step, args_of):
        for n, m in zip(names, a.models):
            f = open(a.out / f"{step}_{n}.log", "w")
            live.append(subprocess.Popen(cli + args_of(n, m), cwd=ROOT, stdout=f, stderr=subprocess.STDOUT))
        while not all(any(w in (a.out / f"{step}_{n}.log").read_text() for w in ("calibrating on", "watching"))
                      for n in names):
            if any(p.poll() for p in live):
                raise SystemExit(f"{step} failed, see {a.out}")
            time.sleep(0.5)

    def finish(interrupt=True):
        for p in live:
            if interrupt:
                p.send_signal(signal.SIGINT)
        codes = [p.wait() for p in live]
        live.clear()
        if any(codes):
            raise SystemExit(f"a watcher failed ({codes}), see the logs in {a.out}")

    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(work), "LANG": "C.UTF-8", "DEADRINGER_ADAPT": "none"}
    shell = subprocess.Popen(["bash", str(ROOT / "experiments/soak_workload.sh"), str(work), pg[-1], a.work_python],
                             user=user.pw_uid, group=user.pw_gid, extra_groups=[], cwd=work, env=env)
    try:
        while not (work / "ready").exists():
            if shell.poll() is not None:
                raise SystemExit("the workload did not start")
            time.sleep(0.5)
        print(f"1/3 calibrating on {a.windows} windows", flush=True)
        start("calibrate", lambda n, m: ["calibrate", "-m", m, "--pid", str(shell.pid), "--windows", str(a.windows),
                                         "--interval", str(a.interval), "--fpr", str(a.fpr), "-o", str((a.out / f"{n}.joblib").resolve())])
        finish(False)
        watch = lambda step: lambda n, m: ["watch", "-m", str((a.out / f"{n}.joblib").resolve()), "--pid", str(shell.pid),  # noqa: E731
                                           "--interval", str(a.interval), "--log", str((a.out / f"{step}_{n}.jsonl").resolve())]
        print(f"2/3 {a.hours:g} hours of normal work", flush=True)
        start("normal", watch("normal"))
        t0 = time.time()
        while time.time() - t0 < a.hours * 3600:
            time.sleep(1)
            if shell.poll() is not None or any(p.poll() is not None for p in live):
                raise SystemExit(f"something stopped early, see {a.out}")
        hours = (time.time() - t0) / 3600
        finish()
        plan = [(p, lab, a.first_seed + i, ATTACKS[(i + PATHS.index(p)) % len(ATTACKS)] if lab == "attack" else "")
                for p in PATHS for lab in ("benign", "attack") for i in range(a.scripts)]
        random.Random(0).shuffle(plan)
        print(f"3/3 {len(plan)} scripts beside the work", flush=True)
        start("inject", watch("inject"))
        time.sleep(2 * a.interval)
        with open(a.out / "injections.jsonl", "w") as f:
            for k, (p, lab, seed, att) in enumerate(plan):
                meta, done = work / f"meta-{k}", work / f"done-{k}"
                tmp = work / "inject.tmp"
                tmp.write_text(f"date +%s.%N > {done}.t; echo x | {ROOT}/build/workload {p} {seed} {lab} {att} > {meta}; "
                               f"echo $? > {done}.rc; date +%s.%N >> {done}.t; mv {done}.t {done}\n")
                os.chown(tmp, user.pw_uid, user.pw_gid)
                tmp.rename(work / "inject")
                while not done.exists():
                    if shell.poll() is not None:
                        raise SystemExit("the workload stopped early")
                    time.sleep(0.1)
                if Path(f"{done}.rc").read_text().strip() != "0":
                    raise SystemExit(f"script failed: {p} {seed} {lab} {att}")
                s, e = map(float, done.read_text().split())
                f.write(json.dumps({"path": p, "label": lab, "seed": seed, "attack": att or None, "start": s, "end": e,
                                    "interval": a.interval}) + "\n")
                f.flush()
                d = Path(json.loads(meta.read_text().splitlines()[0])["dir"])
                if d.name.startswith("deadringer."):
                    shutil.rmtree(d, ignore_errors=True)
                time.sleep(2 * a.interval + 1)  # each script in windows of its own
        finish()
        report(a.out, hours)
    finally:
        for p in live:
            p.kill()
        (work / "stop").touch()
        try:
            shell.wait(60)
        except subprocess.TimeoutExpired:
            shell.kill()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
