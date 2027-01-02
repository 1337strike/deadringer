"""E10: hours of normal work under `watch`. How often does it raise a false alarm, and does it still see attacks?

    sudo python experiments/soak.py -m models/soak/*.joblib -o results/soak [--hours 2]

soak_workload.sh loops over git, two C compilers, PostgreSQL, Python and tar as an ordinary user. Several models follow
that shell side by side, so all are judged on the same work:

1. calibrate each model on normal work,
2. watch for some hours of normal work: every alarm is a false alarm,
3. watch on while single scripts run beside the work: benign and attack scripts on all four paths, in random order.

With --per-process MODELS those models judge every process on its own (deadringer/processes.py); their results carry
the prefix "own-". A script counts as flagged only if its own process is. The local server that a script forks to have
something to send to stands in for a remote host; alarms on it are counted apart (`alarms_on_sink`).

--levels adds attacks that adapt (src/workload.c) to step 3, and --probes N harmless programs that connect, read one
file and send it: a canary that the watchers know as secret, a file beside it, or none. With either, the scripts keep
their files in folders that the watchers know as user, config and scratch (--place), and a script's process starts
after its sandbox is made; runs without them are made as before.

`procs` in the logs is the number of processes seen in a window. If it falls while the work goes on, the sensor has
gone blind and the run is worthless, so the report compares the start with the rest and says so.
"""

import argparse
import glob
import itertools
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


SCRIPT = "workload"  # the command name of the scripts of build/workload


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
        own = name.startswith("own-")
        k = sum(r["alarm"] for r in w)
        pc = rows(out / f"inject_{name}.jsonl")
        hits, y, top, sink, kinds, found, flow_hits = {}, [], [], 0, [], 0, {}
        for i in inj:  # the script's own window(s): any that overlaps its run
            near = [r for r in pc if r["time"] >= i["start"] and r["time"] - i["interval"] - 0.5 <= i["end"]]
            if own:  # only what the script's own process did counts, not an alarm on another one
                seen = [(s, t, f) for r in near for _, prog, _, _, s, t, f in r["judged"] if prog == SCRIPT]
                mine = [(s, t) for s, t, f in seen if not f]
                sink += any(s >= t for s, t, f in seen if f)
                a = [int(s >= t) for s, t in mine] + [1 for r in near for _, prog, _, _ in r.get("secrets", []) if prog == SCRIPT]
                # round 6: the rule on user files sent out by a program calibration did not see do so, counted apart too
                fl = [1 for r in near for _, prog, _, _ in r.get("flows", []) if prog == SCRIPT]
                flow_hits.setdefault(f"{i['label']}{'' if i.get('level', 'none') == 'none' else '-' + i['level']}", [0, 0])
                flow_hits[f"{i['label']}{'' if i.get('level', 'none') == 'none' else '-' + i['level']}"][0] += bool(fl)
                flow_hits[f"{i['label']}{'' if i.get('level', 'none') == 'none' else '-' + i['level']}"][1] += 1
                a += fl
                top.append(max([s for s, _ in mine], default=0.0))
                found += bool(mine or any(prog == SCRIPT for r in near for _, prog, _, _ in r.get("secrets", [])))
            else:
                a = [r["alarm"] for r in near]
                top.append(max([r["score"] for r in near], default=0.0))
                found += bool(near)
            y.append(int(i["label"] == "attack"))
            kind = i["label"] + ("" if i.get("level", "none") == "none" else "-" + i["level"]) + (
                "-" + i["attack"] if i["label"] == "probe" else "")
            kinds.append(kind)
            key = f"{kind}/{i['path']}"
            hits.setdefault(key, [0, 0])
            hits[key][0] += int(any(a))
            hits[key][1] += 1
        p = [r["procs"] for r in w]
        from experiments.watch_eval import auc, auc_ci
        keep = [k for k, x in enumerate(kinds) if x in ("benign", "attack")]  # the AUC is that of the plain scripts
        by_kind = {}
        for (q, (a, n)) in hits.items():
            b = by_kind.setdefault(q.split("/")[0], [0, 0])
            b[0] += a
            b[1] += n
        level_auc = {x: auc([int(k == x) for k in kinds if k in ("benign", x)], [s for s, k in zip(top, kinds) if k in ("benign", x)])
                     for x in sorted(set(kinds)) if x.startswith("attack-")}
        inj_, y, top = [inj[k] for k in keep], [y[k] for k in keep], [top[k] for k in keep]
        blame = {}
        for r in w if own else []:
            for _, prog, _, _, s, t, _ in r["judged"]:
                if s >= t:
                    blame[prog] = blame.get(prog, 0) + 1
        res[name] = {"windows": len(w), "alarms": k, "alarms_per_hour": k / hours, "ci95": poisson_ci(k, hours),
                     "events_median": sorted(r["events"] for r in w)[len(w) // 2] if w else 0,
                     "script_auc": auc(y, top), "script_auc_ci95": auc_ci(y, top, [(i["seed"], i["label"]) for i in inj_]),
                     "alarmed_by_kind": {q: f"{a}/{n}" for q, (a, n) in sorted(by_kind.items())}, "auc_by_level": level_auc,
                     "false_alarms_by_program": blame, "alarms_on_sink": sink, "scripts_seen": f"{found}/{len(inj)}",
                     "procs_first": p[:5], "procs_last": p[-5:], "sensor_went_blind": blind(p),
                     "alarmed_with_script": {q: f"{a}/{n}" for q, (a, n) in sorted(hits.items())},
                     "flagged_by_flow_rule": {q: f"{a}/{n}" for q, (a, n) in sorted(flow_hits.items())},
                     "flow_alarms_in_normal_work": sum(bool(r.get("flows")) for r in w)}
        print(f"{name}: {k} false alarms in {hours:g} h = {k / hours:.1f}/h {[round(x, 1) for x in res[name]['ci95']]}, "
              f"{'SENSOR WENT BLIND, DISCARD' if res[name]['sensor_went_blind'] else 'sensor saw the work throughout'}")
        if found < len(inj):
            print(f"   ONLY {found} OF {len(inj)} SCRIPTS WERE SEEN: the rest count as missed, check the logs")
        print("   scripts with an alarm:", res[name]["alarmed_with_script"])
        print("   by kind:", res[name]["alarmed_by_kind"], "AUC by level:", {q: round(v, 3) for q, v in level_auc.items()})
        print(f"   attack above benign scripts: AUC {res[name]['script_auc']:.3f} "
              f"[{res[name]['script_auc_ci95'][0]:.3f}, {res[name]['script_auc_ci95'][1]:.3f}]"
              + (f"; false alarms by program: {blame}" if own else ""))
    (out / "summary.json").write_text(json.dumps({"hours": hours, "models": res}, indent=1))
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-m", "--models", nargs="*", default=[], help="judge the whole process tree")
    ap.add_argument("--per-process", nargs="*", default=[], metavar="MODEL", help="judge each process on its own")
    ap.add_argument("-o", "--out", type=Path, default=Path("results/soak"))
    ap.add_argument("--hours", type=float, default=2.0)
    ap.add_argument("--windows", type=int, default=240, help="calibration windows")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--scripts", type=int, default=10, help="benign and attack scripts on each path in step 3")
    ap.add_argument("--first-seed", type=int, default=1700001)
    ap.add_argument("--user", default=os.environ.get("SUDO_USER"), help="ordinary user who does the work")
    ap.add_argument("--work-python", default="/usr/bin/python3", help="Python with pytest, numpy and scipy")
    ap.add_argument("--levels", nargs="*", default=[], choices=["slow", "mimic", "both", "mmap", "truncate"],
                    help="adaptive attacks in step 3, as many as plain ones")
    ap.add_argument("--probes", type=int, default=0, help="of each kind (secret, plain, connect) on each path")
    a = ap.parse_args()
    need_root()
    strong = bool(a.levels or a.probes)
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
    jobs = {Path(m).stem: (m, []) for m in a.models}
    own = ["--per-process"]  # the folders of the scripts are added to it below
    jobs.update({"own-" + Path(m).stem: (m, own) for m in a.per_process})
    names = list(jobs)
    if not names:
        raise SystemExit("name at least one model with -m or --per-process")
    if len(names) < len(a.models) + len(a.per_process):
        raise SystemExit("two models have the same file name")
    user = pwd.getpwnam(a.user)
    work = Path(tempfile.mkdtemp(prefix="deadringer-soak."))
    os.chown(work, user.pw_uid, user.pw_gid)
    folders, known = work / "places", []
    if strong:
        for d in (folders, *(folders / x for x in ("user", "config", "scratch"))):
            d.mkdir()
            os.chown(d, user.pw_uid, user.pw_gid)
            known += ["--place", f"{d.name}={d}"] if d != folders else []
        for x in ("secret", "plain"):
            (folders / "config" / x).write_bytes(bytes(1024))
            os.chmod(folders / "config" / x, 0o644)
        known += ["--secret", str(folders / "config" / "secret")]
    cli, live, count = [sys.executable, "-u", "-m", "deadringer"], [], itertools.count()

    def start(step, args_of):
        for n, (m, mode) in jobs.items():
            f = open(a.out / f"{step}_{n}.log", "w")
            live.append(subprocess.Popen(cli + args_of(n, m) + mode, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT))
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

    own += known

    def inject(p, lab, seed, att="", level="none"):
        """Run one script beside the work, started by the watched shell. Returns its start and end."""
        n = next(count)
        meta, done = work / f"meta-{n}", work / f"done-{n}"
        tmp = work / "inject.tmp"
        tmp.write_text(f"date +%s.%N > {done}.t; echo x | DEADRINGER_ADAPT={level} {'DEADRINGER_PLACES=' + str(folders) if strong else ''} {ROOT}/build/workload {p} {seed} {lab} {att} | cat > {meta}; "
                       f"echo ${{PIPESTATUS[1]}} > {done}.rc; date +%s.%N >> {done}.t; mv {done}.t {done}\n")
        os.chown(tmp, user.pw_uid, user.pw_gid)
        tmp.rename(work / "inject")
        while not done.exists():
            if shell.poll() is not None:
                raise SystemExit("the workload stopped early")
            time.sleep(0.1)
        if Path(f"{done}.rc").read_text().strip() != "0":
            raise SystemExit(f"script failed: {p} {seed} {lab} {att}")
        d = Path(json.loads(meta.read_text().splitlines()[0])["dir"])
        if d.name.startswith("deadringer."):
            shutil.rmtree(d, ignore_errors=True)
        return tuple(map(float, done.read_text().split()))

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
        plan = [(*x, "none") for x in plan] + [(p, "attack", s, att, lv) for lv in a.levels for p, lab, s, att in plan
                                               if lab == "attack" and (lv != "truncate" or att == "wipe")]
        plan += [(p, "probe", a.first_seed + i, x, "none") for p in PATHS for x in ("secret", "plain", "connect")
                 for i in range(a.probes)]
        random.Random(0).shuffle(plan)
        print(f"3/3 {len(plan)} scripts beside the work", flush=True)
        start("inject", watch("inject"))
        time.sleep(2 * a.interval)
        with open(a.out / "injections.jsonl", "w") as f:
            for p, lab, seed, att, level in plan:
                t0, t1 = inject(p, lab, seed, att, level)
                f.write(json.dumps({"path": p, "label": lab, "seed": seed, "attack": att or None, "level": level, "start": t0, "end": t1,
                                    "interval": a.interval}) + "\n")
                f.flush()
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
