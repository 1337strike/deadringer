"""Convert the 2026 Linux HIDS dataset (Sysdig JSON, 70 GB unpacked) into compact traces.

Source: https://github.com/TYLkhjy/A-Linux-HIDS-dataset (All_Samples_Data.7z.001-047),
released with arXiv:2610.01250. The archive is read as a stream, so it never has to
be unpacked to disk.

    git clone --depth 1 https://github.com/TYLkhjy/A-Linux-HIDS-dataset ~/deadringer-data/LINUXHIDS26
    python experiments/linuxhids26.py ~/deadringer-data/LINUXHIDS26 -o ~/deadringer-data/linuxhids26.jsonl.gz

Per capture it keeps the system call counts and the first --keep system call entries
with their thread ids. Events of Sysdig itself, kernel threads and scheduler switches
are dropped: they are part of every capture and say nothing about the scenario.
"""

import argparse
import gzip
import json
import re
import sys
import threading
import time
from collections import Counter
from pathlib import Path

LINE = re.compile(rb'"evt\.dir":"([<>])".*"evt\.type":"([^"]+)","proc\.name":(null|"(?:[^"\\]|\\.)*"),"thread\.tid":(\d+)')
NOT_CALLS = {b"switch", b"procexit", b"signaldeliver", b"drop", b"container", b"notification", b"infra", b"page_fault",
             b"cpu_hotplug", b"sysdigevent", b"meta", b"procinfo", b"tracer", b"k8s", b"mesos", b"useradded"}
ALIAS = {"pread": "pread64", "pwrite": "pwrite64", "fstatat": "newfstatat"}


def label(scenario):
    """Folders 01-13 and the look-alike folders are benign; the paper's attack folders are not."""
    attacks = ("Privilege_Escalation", "Poisoning_Brute-Force", "Data_Leakage", "Remote_Code_Execution",
               "Authentication_Bypass", "webshell", "SQL_inject", "DDos", "linux_malware")
    return int(any(a in scenario for a in attacks))


class Capture:
    def __init__(self, name, out, keep, lock):
        self.name, self.out, self.keep, self.lock = name, out, keep, lock
        self.rest, self.n, self.counts, self.tok, self.tid, self.size_ = b"", 0, Counter(), [], [], 0

    def write(self, data):
        self.size_ += len(data)
        lines = (self.rest + bytes(data)).split(b"\n")
        self.rest = lines.pop()
        if len(self.rest) > 1 << 22:  # no line breaks: split between events instead
            lines += self.rest.split(b"},")
            self.rest = lines.pop()
        for line in lines:
            self._line(line)
        return len(data)

    def _line(self, line):
        self.n += 1
        m = LINE.search(line)
        if not m or m[1] != b">" or m[2] in NOT_CALLS or m[3] in (b"null", b'"sysdig"'):
            return
        t = m[2].decode()
        t = ALIAS.get(t, t)
        self.counts[t] += 1
        if len(self.tok) < self.keep:
            self.tok.append(t)
            self.tid.append(int(m[4]))

    def close(self):
        if self.rest:
            self._line(self.rest)
        parts = self.name.split("/")
        scenario = next((p for p in parts if re.match(r"\d\d", p)), "")
        if self.name.endswith(".json") and scenario:
            row = {"file": self.name, "scenario": scenario, "label": label(scenario), "bytes": self.size_,
                   "events": self.n, "calls": sum(self.counts.values()), "counts": self.counts,
                   "tokens": self.tok, "tids": self.tid}
            with self.lock:
                self.out.write(json.dumps(row) + "\n")
                self.out.flush()
        # py7zr keeps every writer until the archive is done, so drop the data now
        self.rest, self.counts, self.tok, self.tid = b"", None, None, None

    def read(self, size=None):
        return b""

    def seek(self, offset, whence=0):
        return 0

    def flush(self):
        pass

    def size(self):
        return self.size_


def convert(src, dst, keep):
    import py7zr
    import multivolumefile
    from py7zr.io import WriterFactory

    lock, t0 = threading.Lock(), time.time()
    done, good = set(), []
    if dst.exists():  # continue after an interruption: keep the complete rows
        with gzip.open(dst, "rt") as f:
            try:
                for x in f:
                    good.append(x)
                    done.add(json.loads(x)["file"])
            except (EOFError, json.JSONDecodeError, gzip.BadGzipFile):
                good = good[:-1] if good and not good[-1].endswith("\n") else good
                done = {json.loads(x)["file"] for x in good}
    out = gzip.open(dst, "wt")
    out.writelines(good)
    del good

    class Factory(WriterFactory):
        def create(self, filename):
            if filename in done:
                from py7zr.io import NullIO
                return NullIO()
            print(f"{time.time() - t0:7.0f}s {filename}", flush=True)
            return Capture(filename, out, keep, lock)

    parts = sorted(Path(src).glob("All_Samples_Data.7z.0*"))
    with multivolumefile.open(str(parts[0])[:-4], mode="rb") as vol, py7zr.SevenZipFile(vol, "r") as z:
        names = [n for n in z.getnames() if n.endswith(".json") and n not in done]
        z.extract(targets=names, factory=Factory())
    out.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("src", type=Path)
    ap.add_argument("-o", "--out", type=Path, default=Path.home() / "deadringer-data" / "linuxhids26.jsonl.gz")
    ap.add_argument("--keep", type=int, default=50000, help="system call entries kept per capture")
    a = ap.parse_args()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    convert(a.src, a.out, a.keep)
    sys.exit(0)
