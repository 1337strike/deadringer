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


def record_watched(sensor, argv, env=None, keep=20000):
    """Run argv as the per-process watcher sees it (deadringer/live.py): every process of it from its exec on, with the
    directory classes that places.py marks and, with EbpfSensor(sizes=True), byte sizes. Needs EbpfSensor(programs=True).

    Returns {"argv", "exit", "sensor", "processes": [...]}, one entry per process: its program, whether it is a fork
    that never executed anything of its own, the secret files it opened, and its episode. A watcher would raise an
    alarm for the run if any of these processes reached its threshold.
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
    while p.poll() is None:  # read as it runs, so that a long program does not fill the sensor's buffer
        time.sleep(0.2)
        t.add(sensor.stream())
        places.refresh()
    time.sleep(0.5)
    t.add(sensor.stream())
    procs = [*t.done, *t.live.values()]
    out = [{"pid": q.pid, "program": q.name, "key": q.key, "forked": q.forked, "seen": q.seen,
            "secrets": sorted(q.secrets), "blocked": sorted(q.blocked), "episode": {**q.episode(), "path": None}} for q in procs if q.seen]
    return {"argv": argv, "exit": p.returncode, "sensor": sensor.name, "processes": out}
