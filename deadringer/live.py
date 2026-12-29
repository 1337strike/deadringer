"""Use a saved model on a live host."""

import json
import os
import signal
import time
from pathlib import Path

from .model import score
from .record import visibility


def descendants(pid):
    """pid and every process below it, from /proc."""
    kids = {}
    for d in Path("/proc").iterdir():
        if d.name.isdigit():
            try:
                ppid = int((d / "stat").read_text().rsplit(")", 1)[1].split()[1])
            except (OSError, IndexError, ValueError):
                continue
            kids.setdefault(ppid, []).append(int(d.name))
    out, todo = [], [pid]
    while todo:
        p = todo.pop()
        out.append(p)
        todo += kids.get(p, [])
    return out


def _line(t, rec, s, alarm, threshold=None):
    v = visibility(rec["events"])
    flag = "ALARM" if alarm else "ok"
    return (f"{time.strftime('%H:%M:%S', time.localtime(t))}  {len(rec['events']):>7} events  "
            f"io_uring {v['hidden']:>6.1%}  score {s:.2f}  {flag}")


def windows(sensor, pid, interval=5.0, count=0, min_events=50, stop=None):
    """Yield (time, recording) for each window of what pid and its children do.

    Windows with fewer than min_events events are skipped, as too little to judge.
    Ends after count windows (0: never), when pid exits, or when stop["now"] is set.
    """
    if not Path(f"/proc/{pid}").exists():
        raise SystemExit(f"no process {pid}")
    stop = stop if stop is not None else {"now": False}
    sensor.attach(descendants(pid))
    n = 0
    try:
        while not stop["now"] and (not count or n < count):
            end = time.time() + interval
            while time.time() < end and not stop["now"]:
                time.sleep(0.2)
                if not os.path.exists(f"/proc/{pid}"):
                    stop["now"] = True
            rec = sensor.flush()
            if len(rec["events"]) < min_events:
                continue
            n += 1
            yield time.time(), rec
    finally:
        sensor.stop()


def _interrupt():
    stop = {"now": False}
    signal.signal(signal.SIGINT, lambda *_: stop.update(now=True))
    return stop


def watch(sensor, model, pid, interval=5.0, threshold=None, log=None, count=0, min_events=50):
    """Score what pid and its children do, one window at a time."""
    if not Path(f"/proc/{pid}").exists():
        raise SystemExit(f"no process {pid}")
    t = threshold if threshold is not None else model.get("threshold")
    rule = f"alarm at score >= {t:.3f}" if t is not None else "alarm at the detector's own threshold"
    print(f"watching {pid} every {interval:g}s with {model['name']} ({model['view']} view), {rule}; Ctrl-C stops",
          flush=True)
    out = open(log, "a") if log else None
    try:
        for now, rec in windows(sensor, pid, interval, count, min_events, _interrupt()):
            s, alarm = score(model, [{**rec, "path": None}], threshold)
            print(_line(now, rec, s[0], alarm[0], threshold), flush=True)
            if out:
                out.write(json.dumps({"time": now, "events": len(rec["events"]),
                                      "procs": len(set(rec.get("procs") or [])), "score": float(s[0]),
                                      "alarm": int(alarm[0])}) + "\n")
                out.flush()
    finally:
        if out:
            out.close()


def calibrate_live(sensor, model, pid, interval=5.0, count=60, min_events=50):
    """Scores of count windows of pid, which must be doing only normal work."""
    print(f"calibrating on {pid}: {count} windows of {interval:g}s of normal work; Ctrl-C ends early", flush=True)
    scores = []
    for now, rec in windows(sensor, pid, interval, count, min_events, _interrupt()):
        s, _ = score(model, [{**rec, "path": None}], 1.0)
        scores.append(float(s[0]))
        print(f"{time.strftime('%H:%M:%S', time.localtime(now))}  window {len(scores):>3}/{count}  "
              f"{len(rec['events']):>7} events  score {s[0]:.2f}", flush=True)
    return scores
