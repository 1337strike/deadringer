"""Two sensors. Both need root and record one program at a time.

The eBPF sensor follows child processes; the tracefs sensor records one process.

stop() returns {"events": [...]}. The eBPF sensor adds "objects" (which kernel
object an event touched) and "procs" (which process caused it), as small ids.
"""

import re
import subprocess
from pathlib import Path

from .ops import token
from .tables import SYSCALLS


class LostEvents(RuntimeError):
    """The kernel dropped events, so the recording is incomplete."""


def number_objects(events, addresses):
    """Replace kernel addresses by small ids, so no address leaves this process.

    The kernel reuses the memory of a deleted inode or a closed socket, so an
    unlink ends an object and a connect starts one.
    """
    ids, out, n, prev = {}, [], 0, {}
    for e, a in zip(events, addresses):
        if a == "0":
            out.append(0)
            continue
        fresh = e == "l:socket_connect" and prev.get(a) != e
        if a not in ids or fresh:
            n += 1
            ids[a] = n
        out.append(ids[a])
        prev[a] = e
        if e == "l:inode_unlink":
            del ids[a]
    return out


class TracefsSensor:
    """Kernel tracepoints through a private tracefs instance. No compiler needed."""

    name = "tracefs"
    _line = re.compile(r"^\s*(?P<comm>.+)-(?P<pid>\d+)\s+\[\d+\].*?: (?P<ev>sys_enter|io_uring_submit_req): (?P<rest>.*)$")

    def __init__(self, root="/sys/kernel/tracing", buffer_kb=8192):
        self.dir = Path(root) / "instances" / "deadringer"
        self.buffer_kb = buffer_kb

    def _w(self, name, value):
        (self.dir / name).write_text(str(value))

    def __enter__(self):
        self.dir.mkdir(exist_ok=True)
        self._w("tracing_on", 0)
        self._w("buffer_size_kb", self.buffer_kb)
        self._w("events/io_uring/io_uring_submit_req/enable", 1)
        return self

    def __exit__(self, *exc):
        self._w("tracing_on", 0)
        self._w("events/enable", 0)
        self.dir.rmdir()

    def allow(self, path):
        """With enforce="all" or "audit": the program at path may open secret files."""
        if "\n" in path:
            return False
        self._send(f"a{path}")
        return self.p.stdout.readline().strip() == "ok"

    def start(self, pid):
        self.pid = pid
        self._w("events/raw_syscalls/sys_enter/filter", f"common_pid == {pid}")
        self._w("events/raw_syscalls/sys_enter/enable", 1)
        self._w("trace", "")
        self._w("tracing_on", 1)

    def stop(self):
        self._w("tracing_on", 0)
        for stats in self.dir.glob("per_cpu/cpu*/stats"):
            s = stats.read_text()
            if any(int(re.search(rf"^{k}: (\d+)", s, re.M)[1]) for k in ("overrun", "dropped events")):
                raise LostEvents(stats.parent.name)
        return {"events": self.parse((self.dir / "trace").read_text(), self.pid)}

    @classmethod
    def parse(cls, text, pid):
        out = []
        for line in text.splitlines():
            m = cls._line.match(line)
            # An SQPOLL kernel thread submits on behalf of its creator and is named iou-sqp-<pid>.
            if not m or not (int(m["pid"]) == pid or m["comm"].strip() == f"iou-sqp-{pid}"):
                continue
            if m["ev"] == "sys_enter":
                nr = int(re.match(r"NR (-?\d+)", m["rest"])[1])
                out.append("s:" + SYSCALLS.get(nr, f"sys_{nr}"))
            else:
                out.append("u:" + re.search(r"opcode (\w+)", m["rest"])[1])
        return out


class EbpfSensor:
    """build/sensor: the same two streams plus LSM hooks and object identity."""

    name = "ebpf"

    def __init__(self, binary="build/sensor", mmap=False, truncate=False, programs=False, sizes=False, enforce=None,
                 kill=False):
        """mmap: also record file mappings; truncate: also record truncation. Off by default,
        because recordings with and without these hooks have different tokens and must not be mixed.
        programs: also report which program each process runs; stream() then hands out both.
        sizes: also record how many bytes each file read or write asks for and each send gives.
        enforce: refuse opens of secret files in the kernel: "watched" (to recorded processes), "all" (to every
        program not allowed with allow()), or "audit" (as "all", but only report); stream() reports each refusal
        as "blocked", for any process. Recordings are the same with or without it, but for what it refuses.
        kill: with enforce "watched" or "all", also kill each process that it refuses a secret file (round 7)."""
        if enforce not in (None, "watched", "all", "audit"):
            raise ValueError(f"enforce: {enforce!r}")
        self.binary, self.mmap, self.truncate, self.programs, self.sizes = binary, mmap, truncate, programs, sizes
        self.enforce, self.kill = enforce, kill

    def __enter__(self):
        self.p = subprocess.Popen([self.binary] + (["mmap"] if self.mmap else []) + (["truncate"] if self.truncate else [])
                                  + (["programs"] if self.programs else []) + (["sizes"] if self.sizes else [])
                                  + ([{"watched": "enforce", "all": "enforce-all", "audit": "audit-all"}[self.enforce]]
                                     if self.enforce else []) + (["kill"] if self.kill else []), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        if self.p.stdout.readline().strip() != "ready":
            raise RuntimeError("eBPF sensor did not start (see the message above)")
        return self

    def __exit__(self, *exc):
        self.p.stdin.close()
        self.p.wait(10)

    def _send(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()

    def mark(self, number, path, secret=False):
        """Let everything below path carry this number (see places.py). secret: report opens of it apart."""
        if "\n" in path:
            return False
        self._send(f"m{number} {'!' if secret else ''}{path}")
        return self.p.stdout.readline().strip() == "ok"

    def allow(self, path):
        """With enforce="all" or "audit": the program at path may open secret files."""
        if "\n" in path:
            return False
        self._send(f"a{path}")
        return self.p.stdout.readline().strip() == "ok"

    def start(self, pid):
        self.pid = pid
        self._send(f"+{pid}")
        if self.p.stdout.readline().strip() != "ok":
            raise RuntimeError("eBPF sensor refused the process")

    def attach(self, pids):
        """Record these processes and the ones they start."""
        for pid in pids:
            self._send(f"+{pid}")
            if self.p.stdout.readline().strip() != "ok":
                raise RuntimeError(f"eBPF sensor refused process {pid}")
        self.pid = pids[0]

    def stop(self):
        return self._read("-")

    def flush(self):
        """What was recorded since start() or the last flush(); recording goes on."""
        return self._read(".")

    def stream(self):
        """Like flush(), for deadringer.processes, in time order: (pid, token, address, place) for an event,
        (pid, kind, a, b) with a number as kind for a program event, (pid, "secret", inode, place)."""
        self._send(".")
        out = []
        for line in self.p.stdout:
            f = line.split()
            if f[0] == "end":
                if int(f[1]):
                    raise LostEvents(f"{f[1]} events")
                return out
            pid, place = int(f[3]), int(f[6])
            if f[0] == "3":
                out.append((pid, int(f[1]), int(f[2], 16), int(f[5])))
            elif f[0] == "4":
                out.append((pid, "blocked" if f[1] == "1" else "secret", int(f[2], 16), place))
            elif self.sizes:
                out.append((pid, token(int(f[0]), int(f[1])), f[2], place, int(f[7])))
            else:
                out.append((pid, token(int(f[0]), int(f[1])), f[2], place))
        raise RuntimeError("eBPF sensor exited")

    def _read(self, cmd):
        self._send(cmd)
        out, addr, procs, ids, parents, sizes = [], [], [], {}, [], []
        for line in self.p.stdout:
            f = line.split()
            if f[0] == "end":
                if int(f[1]):
                    raise LostEvents(f"{f[1]} events")
                rec = {"events": out, "objects": number_objects(out, addr), "procs": procs}
                if len(parents) == len(out):  # a sensor built from this version
                    rec["parents"] = parents
                if self.sizes:
                    rec["sizes"] = sizes
                return rec
            if f[0] in "34":  # which program a process runs: not an event of its own
                continue
            out.append(token(int(f[0]), int(f[1])))
            addr.append(f[2])
            procs.append(ids.setdefault(f[3], len(ids)))
            if len(f) > 5:
                parents.append(int(f[5]))
            if self.sizes:
                sizes.append(int(f[7]))
        raise RuntimeError("eBPF sensor exited")


SENSORS = {"tracefs": TracefsSensor, "ebpf": EbpfSensor}
