"""How much of what human attackers did, as auditd saw it, could move to io_uring?

CasinoLimit: 114 game instances of a pentest challenge (BreizhCTF 2024), with the auditd log of
each of four machines and MITRE ATT&CK labels that point at single audit events.

    S. Kilian, V. Viet Triem Tong, J.-F. Lalande, F. Majorczyk, A. Sanchez, et al.,
    "CasinoLimit: An offensive dataset labeled with MITRE ATT&CK techniques," in Proc. 28th Int.
    Symp. Research in Attacks, Intrusions and Defenses (RAID), 2025, doi: 10.1109/raid67961.2025.00039.
    Data: Zenodo 17256954 (v2), CC BY 4.0.

    python experiments/casinolimit.py fetch   --cache ~/deadringer-data      # 1.7 GB, a few minutes
    python experiments/casinolimit.py analyse --cache ~/deadringer-data

"fetch" checks both archives against the publisher's checksums and keeps, per labelled action, the
names of its audited system calls; the logs (34 GB unpacked) are never written to disk. An action is
one set of audit events, usually one command; labels that name exactly the same events are one action
with several techniques. Actions can still share events, so calls are counted once per event.

What the numbers are not:
- There is no benign activity, so this data must not be used to train or test a detector.
- auditd records only what its rules name. The shares are shares of *audited* calls.
- They are upper bounds: they count call types and do not show that a tool would still work.
  io_uring can create sockets only since Linux 5.19, so the shares are also given without "socket".
- "Nothing left" means no audited *system call*. Rules on execve for every program would still see
  the start of each tool, and auditd has rules for io_uring operations of its own (Linux 5.16).
"""

import argparse
import gzip
import hashlib
import json
import re
import sys
import urllib.request
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deadringer.tables import SYSCALLS  # noqa: E402
from experiments.public_data import MOVABLE  # noqa: E402

URL = "https://zenodo.org/api/records/17256954/files/{}/content"
FILES = {"syslogs.zip": "7ca30b4b5f231930426e4f206c3e6040", "syslogs_labels.zip": "c2c79781fc5162a2f163c43a326af694"}
EXEC = {"execve", "execveat"}

# type=SYSCALL msg=audit(1715874315.585:26418): arch=c000003e syscall=82 ... comm="dpkg" ... SYSCALL=rename ...
# The last part is there only when auditd enriches its log. All machines are x86-64.
LINE = re.compile(rb'^type=SYSCALL msg=audit\((\d+\.\d+):(\d+)\): arch=\w+ syscall=(\d+)([^\n]*)', re.M)
NAME = re.compile(rb'\x1d(?:.* )?SYSCALL=(\w+)')
COMM = re.compile(rb' comm=(?:"([^"]*)"|(\S+))')


def syscalls(chunks, wanted):
    """{serial: (call, program)} of the wanted events in an auditd log, read chunk by chunk, and the
    serials that stand for two events (the counter restarts when the machine does)."""
    got, when, twice, rest = {}, {}, set(), b""
    for chunk in chunks:
        chunk = rest + chunk
        cut = chunk.rfind(b"\n") + 1
        rest, chunk = chunk[cut:], chunk[:cut]
        scan(chunk, wanted, got, when, twice)
    scan(rest, wanted, got, when, twice)
    return {s: v for s, v in got.items() if s not in twice}, twice


def scan(text, wanted, got, when, twice):
    for m in LINE.finditer(text):
        s = int(m[2])
        if s not in wanted:
            continue
        if when.setdefault(s, m[1]) != m[1]:
            twice.add(s)
        name, comm = NAME.search(m[4]), COMM.search(m[4])
        call = name[1].decode() if name else SYSCALLS.get(int(m[3]), f"sys_{int(m[3])}")
        got[s] = call, (comm[1] or comm[2] or b"").decode(errors="replace") if comm else ""


def machine(folder):
    """start-94 -> start, bastion.casinolimit.bzh -> bastion, meetingcam-94 -> meet: the names in the labels."""
    m = re.split(r"[-.]", folder)[0]
    return "meet" if m == "meetingcam" else m


def one_instance(task):
    """The labelled actions of one game instance with their audited calls, and all its labelled events once."""
    cache, name = task
    with zipfile.ZipFile(cache / "syslogs_labels.zip") as z:
        steps = json.loads(z.read(f"system_labels/{name}.json"))
    wanted = defaultdict(set)
    for v in steps.values():
        for m, ev in v["auditd_events"].items():
            wanted[m] |= {int(s) for s in ev}
    found, stats = {}, Counter()
    with zipfile.ZipFile(cache / "syslogs.zip") as z:
        for i in z.infolist():
            p = i.filename.split("/")
            if len(p) == 4 and p[1] == name and p[3] == "audit.log" and wanted.get(machine(p[2])):
                m = machine(p[2])
                with z.open(i) as f:
                    found[m], twice = syscalls(iter(lambda: f.read(1 << 24), b""), wanted[m])
                stats["ambiguous"] += len(twice)
    actions = defaultdict(set)
    for v in steps.values():
        actions[tuple(sorted({(m, int(s)) for m, ev in v["auditd_events"].items() for s in ev}))].add(v["technique"])
    rows = []
    for events, techniques in actions.items():
        calls = [c for c in (found.get(m, {}).get(s) for m, s in events) if c]
        if calls:
            rows.append({"techniques": sorted(techniques), "calls": dict(Counter(c for c, _ in calls)),
                         "programs": sorted({p for _, p in calls})})
    stats["labels"] = len(steps)
    stats["events"] = sum(map(len, wanted.values()))
    stats["found"] = sum(map(len, found.values()))
    return {"instance": name, "calls": dict(Counter(c for f in found.values() for c, _ in f.values())), "actions": rows}, dict(stats)


def fetch(cache, workers):
    cache.mkdir(parents=True, exist_ok=True)
    for name, md5 in FILES.items():
        f = cache / name
        if not f.exists():
            print("download", name, flush=True)
            urllib.request.urlretrieve(URL.format(name), f.with_suffix(".part"))
            f.with_suffix(".part").rename(f)
        h = hashlib.md5()
        with open(f, "rb") as r:
            for b in iter(lambda: r.read(1 << 22), b""):
                h.update(b)
        if h.hexdigest() != md5:
            raise SystemExit(f"{f} does not match the publisher's checksum: delete it and run fetch again.")
    with zipfile.ZipFile(cache / "syslogs_labels.zip") as z:
        names = sorted(Path(i.filename).stem for i in z.infolist() if i.filename.endswith(".json") and json.loads(z.read(i)))
    stats, n = Counter(), 0
    with ProcessPoolExecutor(workers) as ex, gzip.open(cache / "casinolimit.jsonl.gz", "wt") as out:
        for k, (row, s) in enumerate(ex.map(one_instance, [(cache, x) for x in names]), 1):
            stats.update(s)
            n += len(row["actions"])
            out.write(json.dumps(row) + "\n")
            if k % 20 == 0 or k == len(names):
                print(f"{k}/{len(names)} instances, {n} actions", flush=True)
    print(f"{stats['labels']} labels; {stats['found']} of {stats['events']} distinct labelled audit events found in the logs, "
          f"{stats['ambiguous']} serials dropped as ambiguous")


def summary(values):
    return {"n": len(values), "median": float(np.median(values)), "q1": float(np.quantile(values, 0.25)),
            "q3": float(np.quantile(values, 0.75))}


def share(calls, movable):
    return sum(n for c, n in calls.items() if c in movable) / sum(calls.values())


def shares(rows, movable):
    """Over everything, and per instance so that one player's port scan does not decide the result.

    calls_movable   audited calls that have an io_uring operation, each event once
    actions_gone    actions whose every audited call has one: nothing would be left for a system call rule
    """
    total, every = Counter(), [a["calls"] for r in rows for a in r["actions"]]
    for r in rows:
        total.update(r["calls"])

    def gone(actions):
        return float(np.mean([share(c, movable) == 1 for c in actions]))
    return {"calls_movable": {"all": share(total, movable), **summary([share(r["calls"], movable) for r in rows])},
            "actions_gone": {"all": gone(every), **summary([gone([a["calls"] for a in r["actions"]]) for r in rows])}}


def measure(rows, movable=MOVABLE):
    rows = [r for r in rows if r["actions"]]
    calls, tech, seen_in = Counter(), defaultdict(list), defaultdict(set)
    for r in rows:
        calls.update(r["calls"])
        for a in r["actions"]:
            for t in a["techniques"]:
                tech[t].append(a["calls"])
                seen_in[t].add(r["instance"])
    actions = [[bool(EXEC & set(a["calls"])) for a in r["actions"]] for r in rows]
    return {"instances": len(rows), "actions": sum(map(len, actions)), "techniques": len(tech), "audited_calls": sum(calls.values()),
            **shares(rows, movable), "without_socket": shares(rows, movable - {"socket"}),
            "actions_exec": {"all": float(np.mean(sum(actions, []))), **summary([float(np.mean(a)) for a in actions])},
            "calls": [{"call": c, "n": n, "movable": c in movable} for c, n in calls.most_common()],
            "by_technique": sorted(({"technique": t, "actions": len(v), "instances": len(seen_in[t]),
                                     "gone": float(np.mean([share(c, movable) == 1 for c in v])),
                                     "exec": float(np.mean([bool(EXEC & set(c)) for c in v]))} for t, v in tech.items()),
                                   key=lambda r: (-r["instances"], -r["actions"]))}


def analyse(cache, out):
    with gzip.open(cache / "casinolimit.jsonl.gz", "rt") as f:
        res = measure([json.loads(line) for line in f])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=1))
    print(f"CasinoLimit: {res['instances']} instances, {res['actions']:,} labelled actions, {res['techniques']} techniques, "
          f"{res['audited_calls']:,} audited system calls\n")
    print(f"{'':<62}{'all':>6}{'per instance: median [quartiles]':>36}")
    for s, text in ((res["calls_movable"], "audited calls that have an io_uring operation"),
                    (res["without_socket"]["calls_movable"], "  the same, when sockets cannot be created through it"),
                    (res["actions_gone"], "actions with no audited system call left"),
                    (res["without_socket"]["actions_gone"], "  the same, when sockets cannot be created through it"),
                    (res["actions_exec"], "actions with an audited execve (stays visible)")):
        print(f"{text:<62}{s['all']:>6.0%}{s['median']:>17.0%}   [{s['q1']:.0%}, {s['q3']:.0%}]")
    print("\nmost frequent audited calls (* = has an io_uring operation)")
    print("  " + ", ".join(f"{c['call']}{'*' if c['movable'] else ''} {c['n'] / res['audited_calls']:.1%}" for c in res["calls"][:12]))
    print(f"\n{'technique':<58}{'instances':>10}{'actions':>9}{'gone':>7}{'execve':>8}")
    for t in res["by_technique"][:20]:
        print(f"{t['technique'][:57]:<58}{t['instances']:>10}{t['actions']:>9}{t['gone']:>7.0%}{t['exec']:>8.0%}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["fetch", "analyse"])
    ap.add_argument("--cache", type=Path, default=Path.home() / "deadringer-data")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--out", type=Path, default=Path("docs/results/casinolimit_exposure.json"))
    a = ap.parse_args()
    if a.cmd == "fetch":
        fetch(a.cache, a.workers)
    else:
        analyse(a.cache, a.out)
