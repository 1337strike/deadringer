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
