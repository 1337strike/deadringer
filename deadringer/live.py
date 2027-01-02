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


def process_windows(sensor, pid, interval=5.0, count=0, min_events=50, keep=4000, stop=None, places=None):
    """Like windows(), but yields (time, events, processes to judge). Needs EbpfSensor(programs=True)."""
    from .processes import Processes
    if not Path(f"/proc/{pid}").exists():
        raise SystemExit(f"no process {pid}")
    stop = stop if stop is not None else {"now": False}
    table = Processes(keep, min_events, places=places)
    there = descendants(pid)
    table.register(there)
    sensor.attach(there)
    n = 0
    try:
        while not stop["now"] and (not count or n < count):
            end = time.time() + interval
            while time.time() < end and not stop["now"]:
                time.sleep(0.2)
                if not os.path.exists(f"/proc/{pid}"):
                    stop["now"] = True
            got = sensor.stream()
            now = time.time()
            if places:
                places.refresh()  # /etc/shadow is replaced when a password changes
            table.add(got)
            procs = table.judge()
            table.forget_ended()
            n += 1
            yield now, sum(isinstance(x[1], str) for x in got), procs
    finally:
        sensor.stop()


def _places(sensor, model, place=(), secret=()):
    """Directory classes and secret files, if the model uses either. place: more of them, as "class=dir"."""
    from .places import ROOTS, SECRETS, Places
    roots = {k: list(v) for k, v in ROOTS.items()}
    for x in place:
        k, _, d = x.partition("=")
        if k not in roots or not d:
            raise SystemExit(f"--place {x}: give user=DIR, config=DIR or scratch=DIR")
        roots[k].append(d)
    classes = model["view"] in ("objdir", "profile")
    secrets = model.get("secrets") or getattr(sensor, "enforce", None)  # the kernel refuses only what is marked
    if not classes and not secrets:
        return None
    return Places(sensor, roots if classes else {}, [*SECRETS, *secret] if secrets else ())


def watch_processes(sensor, model, pid, interval=5.0, threshold=None, log=None, count=0, min_events=50, place=(), secret=(),
                    respond="none"):
    """Judge each process under pid on its own. A window alarms if any process in it does."""
    from .processes import opened_secrets, unknown_flow, verdicts
    places = _places(sensor, model, place, secret)
    print(f"watching each process under {pid} every {interval:g}s with {model['name']} ({model['view']} view), "
          f"{len(model.get('programs', {}))} programs known from calibration; Ctrl-C stops", flush=True)
    out = open(log, "a") if log else None
    try:
        for now, events, procs in process_windows(sensor, pid, interval, count, min_events, stop=_interrupt(), places=places):
            v = verdicts(model, [p for p in procs if p.seen >= min_events], threshold)
            bad = [(p, s, t) for p, s, t in v if s >= t]
            opened = [(p, f) for p in procs if (f := opened_secrets(model, p))]
            flows = [(p, n) for p in procs if (n := unknown_flow(model, p))]
            killed = []
            if respond == "kill":  # round 7: halt what raised the alarm, not only report it
                kt = model.get("kill_threshold")  # round 7: a score kills only above the stricter threshold
                kill_bad = [(p, sc, t) for p, sc, t in bad if sc >= max(t, kt or t)]
                for q in {p.pid: p for p, *_ in [*kill_bad, *opened, *flows]}.values():
                    if q.pid not in (0, 1, os.getpid()):
                        try:
                            os.kill(q.pid, 9)
                            killed.append([q.pid, q.name])
                        except ProcessLookupError:
                            pass
            print(f"{time.strftime('%H:%M:%S', time.localtime(now))}  {events:>7} events  {len(v):>3} processes  "
                  + ("ALARM " + ", ".join([f"{p.name}[{p.pid}] {s:.2f}" for p, s, _ in bad]
                                          + [f"{p.name}[{p.pid}] {'was refused' if p.blocked else 'opened'} {' '.join(f)}"
                                             for p, f in opened]
                                          + [f"{p.name}[{p.pid}] sent {n} bytes of user files out" for p, n in flows])
                     if bad or opened or flows else "ok"), flush=True)
            if out:
                out.write(json.dumps({"time": now, "events": events, "procs": len(v), "alarm": int(bool(bad or opened or flows)), "flows": [[p.pid, p.name, p.key, n] for p, n in flows], "killed": killed, "secrets": [[p.pid, p.name, p.key, f] for p, f in opened], "blocked": [[p.pid, p.name, sorted(p.blocked)] for p in procs if p.blocked],
                                      "judged": [[p.pid, p.name, p.key, p.seen, round(s, 5), round(t, 5), int(p.forked)] for p, s, t in v]}) + "\n")
                out.flush()
    finally:
        if out:
            out.close()


def calibrate_processes(sensor, model, pid, interval=5.0, count=60, min_events=50, place=(), secret=()):
    """{program: (name, its highest score in each window)} and {program: listed files it opened} over count windows of normal work under pid."""
    from .processes import model_flow, verdicts
    places = _places(sensor, model, place, secret)
    print(f"calibrating on each process under {pid}: {count} windows of {interval:g}s of normal work; Ctrl-C ends early",
          flush=True)
    seen, opened, flows, n = {}, {}, set(), 0
    for now, events, procs in process_windows(sensor, pid, interval, count, min_events, stop=_interrupt(), places=places):
        top = {}
        for p in procs:
            if p.secrets:
                opened.setdefault(p.key, set()).update(p.secrets)
            if model_flow(model, p.episode()):
                flows.add(p.key)
        for p, s, _ in verdicts(model, [p for p in procs if p.seen >= min_events], 1.0):
            top[p.key] = (p.name, max(s, top.get(p.key, ("", 0.0))[1]))
        for k, (name, s) in top.items():
            seen.setdefault(k, (name, []))[1].append(s)
        n += 1
        print(f"{time.strftime('%H:%M:%S', time.localtime(now))}  window {n:>3}/{count}  {events:>7} events  "
              f"{len(procs):>3} processes  {len(seen)} programs", flush=True)
    return seen, opened, flows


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
