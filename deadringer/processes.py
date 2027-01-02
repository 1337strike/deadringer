"""Judge every process on its own instead of everything a shell started.

`watch` scores one window of a whole process tree. On a busy host an attack is then a few hundred events among a
hundred thousand. Here the unit is one process running one program: from its exec to its end, over as many windows as
it lives. That is also what the detectors learned from.

Each process is compared with a threshold of its own program:

* a program seen in calibration gets the highest score of its own normal work plus a margin, never less than the default,
* any other program gets the default: the model's calibrated threshold, else 0.5.

Besides the score there is one rule that learns nothing: a process that opens a file listed as secret (places.py)
raises an alarm, unless its program did so in calibration. The hook that reports the open sits behind both the system
call and io_uring.

The scores must be probabilities, as those of LR, RF and XGB are. The margin is in log-odds.

A program is known by the file it executes (inode and device) together with the name it was started under: a name alone
can be chosen freely, and one file can hold many programs (busybox, coreutils).
"""

import math
import os
import struct
from collections import deque
from pathlib import Path

from .ops import VIEWS
from .sensors import number_objects

FILE, NAME, FORK = 0, 1, 2  # enum program_event in src/event.h
MARGIN = 1.0


def comm(a, b):
    return struct.pack("<QQ", a, b).split(b"\0")[0].decode(errors="replace")


def program_of(pid):
    """(key, name) of a running process, from /proc. Children the sensor sees starting need no look-up."""
    try:
        s = os.stat(f"/proc/{pid}/exe")
        name = Path(f"/proc/{pid}/comm").read_text().strip()
        return f"{s.st_ino}:{os.major(s.st_dev) << 20 | os.minor(s.st_dev)}:{name}", name
    except OSError:
        return "?", "?"


class Process:
    __slots__ = ("pid", "key", "name", "events", "addr", "dirs", "sizes", "seen", "new", "forked", "secrets", "blocked", "family")

    def __init__(self, pid, key, name, keep, forked=False):
        self.pid, self.key, self.name = pid, key, name
        self.forked = forked  # a copy of its parent that has executed nothing yet
        self.events, self.addr, self.dirs = deque(maxlen=keep), deque(maxlen=keep), deque(maxlen=keep)
        self.sizes = deque(maxlen=keep)  # bytes of each event, with EbpfSensor(sizes=True)
        self.secrets = set()  # secret files it opened (places.py)
        self.blocked = set()  # secret files the kernel refused to open for it (EbpfSensor(enforce=...))
        self.family = {}  # socket address -> address family, from connects and sends (round 6 sensors)
        self.seen = self.new = 0  # events in all, and since the last verdict

    def episode(self):
        ev, addr = list(self.events), list(self.addr)
        ob = number_objects(ev, addr)
        # sockets that are not of the internet (AF_INET 2, AF_INET6 10): a rule on data sent out leaves them aside
        local = sorted({o for o, a in zip(ob, addr) if self.family.get(a, 2) not in (2, 10)})
        return {"events": ev, "objects": ob, "path": None, **({"local": local} if self.family else {}),
                **({"dirs": list(self.dirs)} if self.dirs else {}), **({"sizes": list(self.sizes)} if self.sizes else {})}


class Processes:
    """Keeps the events of each live process. keep: a long-lived one is judged on its last `keep` events."""

    def __init__(self, keep=4000, min_events=50, lookup=program_of, places=None):
        """places: a deadringer.places.Places, for models on the objdir or profile view and for secret files."""
        self.places = places
        self.keep, self.min_events, self.lookup = keep, min_events, lookup
        self.live, self.done, self.gone = {}, [], set()

    def register(self, pids):
        """Look up processes that ran before the sensor did, while they still exist."""
        for pid in pids:
            self._process(pid)

    def _process(self, pid):
        p = self.live.get(pid)
        if p is None:
            p = self.live[pid] = Process(pid, *self.lookup(pid), self.keep)
        return p

    def _replace(self, pid, key, name, forked=False):
        old = self.live.get(pid)
        if old is not None and old.new:
            self.done.append(old)  # what it did before the exec is judged too
        self.live[pid] = Process(pid, key, name, self.keep, forked)
        self.gone.discard(pid)

    def add(self, stream):
        """stream: what EbpfSensor.stream() returns."""
        for x in stream:
            if isinstance(x[1], str):
                p = self._process(x[0])
                p.new += 1
                if x[1] in ("secret", "blocked"):
                    f = self.places.path(x[3]) if self.places else str(x[2])
                    p.secrets.add(f)  # a refused open is an attempt, and the rule alarms on it all the same
                    if x[1] == "blocked":
                        p.blocked.add(f)
                    continue
                p.events.append(x[1])
                p.addr.append(x[2])
                if len(x) > 3 and x[3] & 0x40000000 and not x[3] & 0x80000000:
                    p.family[x[2]] = x[3] & 0xffff
                if self.places:
                    p.dirs.append(self.places(x[3]))
                if len(x) > 4:
                    p.sizes.append(x[4])
                p.seen += 1
                continue
            pid, kind, a, b = x
            if kind == FORK:  # runs its parent's program until it executes another
                parent = self._process(a)
                self._replace(pid, parent.key, parent.name, True)
            elif kind == FILE:
                self._replace(pid, f"{a}:{b}", "?")  # its name follows
            elif kind == NAME:
                p = self._process(pid)
                p.name = comm(a, b)
                p.key += ":" + p.name

    def judge(self):
        """Processes with something new and enough events, once per window. Forgets those that have ended."""
        out = [p for p in self.done + list(self.live.values()) if p.new and (p.seen >= self.min_events or p.secrets)]
        self.done = []
        for p in out:
            p.new = 0
        return out

    def forget_ended(self):
        """Drop processes that had already ended a window ago: the last events of others may still be on their way."""
        ended = {q for q in self.live if not os.path.exists(f"/proc/{q}")}
        for pid in ended & self.gone:
            del self.live[pid]
        self.gone = ended - self.gone


def verdicts(model, procs, default=None):
    """[(process, score, threshold)] of one window."""
    if not procs:
        return []
    s = model["detector"].score([VIEWS[model["view"]](p.episode()) for p in procs])
    known, t = model.get("programs", {}), default if default is not None else model.get("threshold")
    t = 0.5 if t is None else t
    return [(p, float(x), max(t, known.get(p.key, {}).get("threshold", t))) for p, x in zip(procs, s)]


def user_flow(ep, after_connect=False):
    """Bytes (or, without byte sizes, reads) of files of the user class that a process sent out over a socket of the
    internet after reading them: the round-6 rule on data leaving the host. A send carries at most what was read
    before it and not yet sent. after_connect (round 7): only reads after the process first connects or sends. Sockets that the sensor saw as local (AF_UNIX and the like) do not count; in
    recordings made before round 6 every socket counts."""
    ev, ob, dirs = ep["events"], ep["objects"], ep.get("dirs")
    if not dirs:
        return 0
    sizes, local = ep.get("sizes"), set(ep.get("local", ()))
    unsent = out = 0
    net = not after_connect  # round 7: reads before the first connect or send are a program's own start, not data
    for i, e in enumerate(ev):
        if e in ("l:socket_connect", "l:socket_sendmsg") and ob[i] not in local:
            net = True
        if not net:
            continue
        if e in ("l:file_read", "l:file_mmap") and dirs[i] == "user":
            unsent += (sizes[i] if sizes and e == "l:file_read" else 0) or 1
        elif e == "l:socket_sendmsg" and ob[i] not in local and unsent:
            n = min(unsent, (sizes[i] if sizes else 0) or unsent)
            out += n
            unsent -= n
    return out


def model_flow(model, ep):
    """user_flow as the model's rule counts it: 0 without the rule, after the first connect with "after-connect"."""
    return user_flow(ep, after_connect=model["flows"] == "after-connect") if model.get("flows") else 0


def unknown_flow(model, p):
    """What user_flow found for this process, if the model has the rule and calibration did not see its program send
    user files out in normal work; else 0."""
    if not model.get("flows") or model.get("programs", {}).get(p.key, {}).get("flows"):
        return 0
    return user_flow(p.episode(), after_connect=model["flows"] == "after-connect")


def opened_secrets(model, p):
    """Secret files that this process opened and its program never opened in calibration."""
    return sorted(p.secrets - set(model.get("programs", {}).get(p.key, {}).get("secrets", [])))


def raised(score, margin=MARGIN):
    """score moved up by margin in log-odds."""
    s = min(max(score, 1e-9), 1 - 1e-9)
    return 1 / (1 + math.exp(-(math.log(s / (1 - s)) + margin)))


def calibrate_programs(model, seen, margin=MARGIN, secrets=None, flows=None):
    """seen: {program key: (name, scores in normal work)}. Stores one threshold per program.
    secrets: {program key: listed files it opened in normal work}, which it may open later too."""
    if any(not 0 <= x <= 1 for _, s in seen.values() for x in s):
        raise SystemExit(f"--per-process needs a detector whose scores are probabilities, not {model['name']}")
    programs = {k: {"name": n, "windows": len(s), "highest": max(s), "threshold": raised(max(s), margin)}
                for k, (n, s) in seen.items() if s}
    for k, files in (secrets or {}).items():
        programs.setdefault(k, {"name": k.split(":", 2)[-1], "windows": 0, "highest": 0.0, "threshold": 0.0})["secrets"] = sorted(files)
    for k in flows or ():  # programs that sent user files out in normal work: the flow rule leaves them to the score
        programs.setdefault(k, {"name": k.split(":", 2)[-1], "windows": 0, "highest": 0.0, "threshold": 0.0})["flows"] = True
    return {**model, "programs": programs}
