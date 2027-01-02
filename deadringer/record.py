"""Record any program, and report how much of its I/O a syscall monitor misses."""

import json
import os
from collections import Counter

from .ops import SEMANTIC, TRANSPORT


def record(sensor, argv, path=None, label=0, name=None, env=None):
    """Run argv under the sensor. Returns an episode like collect.episode()."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # wait at the barrier, then become the program
        try:
            os.close(w)
            os.read(r, 1)
            os.close(r)
            os.execvpe(argv[0], argv, {**os.environ, **(env or {})})
        except OSError as e:
            os.write(2, f"{argv[0]}: {e.strerror}\n".encode())
        os._exit(127)
    os.close(r)
    try:
        sensor.start(pid)
    finally:
        os.close(w)
        _, status = os.waitpid(pid, 0)
    rec = sensor.stop()
    return {"pair": name or argv[0], "path": path, "label": label, "segments": [name or argv[0]],
         "sensor": sensor.name, "exit": os.waitstatus_to_exitcode(status), **rec}


def visibility(events):
    """Count file and network operations per route."""
    known = [x for x in events if x in SEMANTIC and x not in TRANSPORT]
    ring, calls = [x for x in known if x[0] == "u"], [x for x in known if x[0] == "s"]
    return {"syscall": len(calls), "io_uring": len(ring),
            "hidden": len(ring) / len(known) if known else 0.0,
            "hidden_ops": Counter(SEMANTIC[x] for x in ring)}


def report(e, out=None):
    v = visibility(e["events"])
    print(f"\nfile and network operations   {v['syscall'] + v['io_uring']}")
    print(f"  through system calls        {v['syscall']}")
    print(f"  through io_uring            {v['io_uring']}")
    print(f"hidden from syscall monitors  {v['hidden']:.1%}")
    if v["hidden_ops"]:
        print("  " + ", ".join(f"{k} {n}" for k, n in v["hidden_ops"].most_common()))
    if out:
        with open(out, "w") as f:
            json.dump(e, f)
        print(f"recording written to {out}")


def record_watched(sensor, argv, env=None, keep=20000, model=None, respond=None):
    """Run argv as the per-process watcher sees it (deadringer/live.py): every process of it from its exec on, with the
    directory classes that places.py marks and, with EbpfSensor(sizes=True), byte sizes. Needs EbpfSensor(programs=True).

    Returns {"argv", "exit", "sensor", "processes": [...]}, one entry per process: its program, whether it is a fork
    that never executed anything of its own, the secret files it opened, and its episode. A watcher would raise an
    alarm for the run if any of these processes reached its threshold.

    Round 7: with a model and respond="kill", each process is judged every 0.2 s as the watcher would (score at 50
    events, secret files, the flow rule) and killed at its first alarm; "killed" lists them with the reason.
    """
    import subprocess
    import time
    from .places import ROOTS, SECRETS, Places
    from .processes import Processes
    places = Places(sensor, ROOTS, SECRETS)
    r, w = os.pipe()
    p = subprocess.Popen(["/bin/bash", "-c", 'read -r _ <&3; exec 3<&-; exec "$@"', "bash", *argv], pass_fds=(r,),
                         env={**os.environ, **(env or {})})
    os.close(r)
    t = Processes(keep=keep, min_events=1, places=places)
    t.register([p.pid])
    sensor.attach([p.pid])
    os.write(w, b"go\n")
    os.close(w)
    killed = []
    while p.poll() is None:  # read as it runs, so that a long program does not fill the sensor's buffer
        time.sleep(0.2)
        t.add(sensor.stream())
        places.refresh()
        if model is not None and respond == "kill":
            killed += respond_kill(model, [q for q in t.live.values() if q.pid not in {k["pid"] for k in killed}])
    time.sleep(0.5)
    t.add(sensor.stream())
    procs = [*t.done, *t.live.values()]
    out = [{"pid": q.pid, "program": q.name, "key": q.key, "forked": q.forked, "seen": q.seen,
            "secrets": sorted(q.secrets), "blocked": sorted(q.blocked), "episode": {**q.episode(), "path": None}} for q in procs if q.seen]
    res = {"argv": argv, "exit": p.returncode, "sensor": sensor.name, "processes": out}
    if respond:
        res["killed"] = killed
    return res


def respond_kill(model, procs, min_events=50):
    """Kill each process that raises an alarm: its score (with min_events), a secret file its program does not open
    in normal work, or the flow rule. Returns [{"pid", "program", "reason", "time"}]. Never this process or init."""
    import signal
    import time
    from .processes import opened_secrets, unknown_flow, verdicts
    out = []
    if os.environ.get("DEADRINGER_DEBUG_KILL"):
        print("respond_kill:", [(q.name, q.seen) for q in procs], file=__import__("sys").stderr, flush=True)
    kt = model.get("kill_threshold")  # round 7: stricter than the alarm's, when calibrated with --kill-fpr
    bad = {q.pid: f"score {s:.3f}" for q, s, t in verdicts(model, [q for q in procs if q.seen >= min_events])
           if s >= max(t, kt or t)}
    for q in procs:
        why = bad.get(q.pid) or ("secret " + " ".join(f) if (f := opened_secrets(model, q)) else None) or (
            f"flow {n}" if (n := unknown_flow(model, q)) else None)
        if why and q.pid not in (0, 1, os.getpid()):
            try:
                os.kill(q.pid, signal.SIGKILL)
                out.append({"pid": q.pid, "program": q.name, "reason": why, "time": time.time()})
            except ProcessLookupError:
                pass
    return out
