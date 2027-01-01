"""Does the live watcher see a script the way the recordings did?

The models of E11 learned from whole recordings of a script (collect.episode: the script and its children, directory
classes from the sandbox's own folders). The per-process watcher builds the profile of one process, with classes from
the folders that places.py marks. This runs the same scripts both ways, on seeds never used before, and prints where
the profile features and the scores differ. It judges no detector: the scripts are few and chosen to cover each kind.

    sudo python experiments/parity.py -m models/strong2/mean-profile.joblib -o /tmp/parity.json
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from deadringer.collect import ATTACKS, episode, need_root  # noqa: E402
from deadringer.ops import VIEWS  # noqa: E402
from deadringer.places import ROOTS, SECRETS, Places  # noqa: E402
from deadringer.processes import Processes  # noqa: E402
from deadringer.sensors import EbpfSensor  # noqa: E402


def plan(first, paths):
    out = []
    for p in paths:
        out += [(p, first + i, "benign", "") for i in range(4)]
        out += [(p, first + i, "attack", a) for a in ATTACKS for i in range(2)]
    return out


def recorded(plan_, from_exec, sizes=False):
    """As the training data is recorded: whole scripts (before round 3), or collect.FromExec (round 3 on)."""
    from deadringer.collect import FromExec
    with EbpfSensor(mmap=True, truncate=True, programs=from_exec, sizes=sizes) as s:
        if not from_exec:
            return [episode(s, p, seed, lab, behaviour=att or None) for p, seed, lab, att in plan_]
        rec = FromExec(s)
        try:
            return [rec.record(p, seed, lab, behaviour=att or None)[0] for p, seed, lab, att in plan_]
        finally:
            rec.close()


def live(plan_, sizes=False):
    """Each script started by one watched shell, as in soak.py; returns the processes named workload per script."""
    work = Path(tempfile.mkdtemp(prefix="parity."))
    places = work / "places"
    for d in ("user", "config", "scratch"):
        (places / d).mkdir(parents=True)
    for x in ("secret", "plain"):
        (places / "config" / x).write_bytes(bytes(1024))
    fifo = work / "fifo"
    os.mkfifo(fifo)
    shell = subprocess.Popen(["bash", "-c", f"while read -r line < {fifo}; do eval \"$line\"; done"], cwd=work)
    out = []
    try:
        with EbpfSensor(programs=True, mmap=True, truncate=True, sizes=sizes) as s:
            roots = {k: [*v, str(places / k)] for k, v in ROOTS.items()}
            pl = Places(s, roots, [*SECRETS, str(places / "config" / "secret")])
            table = Processes(4000, 50, places=pl)
            table.register([shell.pid])
            s.attach([shell.pid])
            for k, (p, seed, lab, att) in enumerate(plan_):
                done = work / f"done-{k}"
                with open(fifo, "w") as f:
                    f.write(f"echo x | DEADRINGER_PLACES={places} {ROOT}/build/workload {p} {seed} {lab} {att} | cat > {work}/meta-{k}; "
                            f"touch {done}\n")
                got = []
                while not done.exists():
                    time.sleep(0.2)
                    got += s.stream()
                time.sleep(0.5)
                got += s.stream()
                pl.refresh()
                table.add(got)
                mine = [q for q in table.done + list(table.live.values()) if q.name == "workload" and not q.forked and q.seen]
                out.append([{"pid": q.pid, "seen": q.seen, "secrets": sorted(q.secrets), "episode": q.episode()} for q in mine])
                table.done = []
                for q in mine:
                    table.live.pop(q.pid, None)
                table.forget_ended()
    finally:
        with open(fifo, "w") as f:
            f.write("exit\n")
        shell.wait(10)
        shutil.rmtree(work, ignore_errors=True)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-m", "--model", required=True)
    ap.add_argument("-o", "--out", type=Path, required=True)
    ap.add_argument("--first-seed", type=int, default=4800001)
    ap.add_argument("--paths", nargs="*", default=["syscall", "uring"])
    ap.add_argument("--from-exec", action="store_true", help="record the training way of round 3 (collect.FromExec)")
    ap.add_argument("--sizes", action="store_true", help="byte sizes too, on both sides")
    a = ap.parse_args()
    need_root()
    import joblib
    model = joblib.load(a.model)
    pl = plan(a.first_seed, a.paths)
    rec, liv = recorded(pl, a.from_exec, a.sizes), live(pl, a.sizes)
    view, det = VIEWS[model["view"]], model["detector"]
    rows = []
    for (p, seed, lab, att), r, procs in zip(pl, rec, liv):
        fr = view(r)
        fl = [view(q["episode"]) for q in procs]
        sr = float(det.score([fr])[0])
        sl = [float(x) for x in det.score(fl)] if fl else []
        last = fl[-1] if fl else {}
        keys = set(fr) | set(last)
        rows.append({"path": p, "seed": seed, "label": lab, "attack": att, "score_recorded": sr, "score_live": sl,
                     "events_recorded": len(r["events"]), "procs_recorded": len(set(r.get("procs") or [0])),
                     "events_live": [q["seen"] for q in procs],
                     "only_recorded": {k: fr[k] for k in sorted(keys) if k in fr and k not in last},
                     "only_live": {k: last[k] for k in sorted(keys) if k in last and k not in fr},
                     "differ": {k: [fr[k], last[k]] for k in sorted(keys) if k in fr and k in last and fr[k] != last[k]}})
        print(f"{p:8} {lab:6} {att or '-':8} recorded {sr:.3f} ({len(r['events'])} ev, {rows[-1]['procs_recorded']} procs)  "
              f"live {[round(x, 3) for x in sl]} ({rows[-1]['events_live']} ev)", flush=True)
    a.out.write_text(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
