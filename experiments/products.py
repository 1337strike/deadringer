"""E7b: Falco and Tetragon themselves, on the same scripts over every I/O path.

E7 emulated rule logic on deadringer's own recordings. This runs the products:

    falco      Falco with its modern eBPF driver and its default rules, plus one extra
               rule that copies every system call of the workload to the output, so we
               see exactly the telemetry Falco's rules are evaluated on
    tetragon   Tetragon (systemd package) with a TracingPolicy of kprobes on the LSM
               functions of file and socket access, the hooks its file and network
               monitoring guides use

Each script runs alone, with the product already watching. Afterwards, every event is
matched to its script by process id (the workload process itself; its loopback sink, a
child, stands for the remote end and is left out).

    record (root)   python experiments/products.py record falco    -o data/laptop_falco.jsonl.gz
                    python experiments/products.py record tetragon -o data/laptop_tetragon.jsonl.gz
    score           python experiments/products.py score data/laptop_falco.jsonl.gz data/laptop_tetragon.jsonl.gz

`score` reports, per product and path: how many file and network events the product saw
per script, how often its default rules alerted, and how well detectors on the product's
own telemetry do when set on the syscall path (rate rules as in E7, and a random forest;
the forest once more with training scripts from every path),
plus the io_uring_setup rule on Falco's stream.
"""

import argparse
import gzip
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deadringer.collect import ATTACKS, PATHS  # noqa: E402

TAP_RULE = "deadringer tap"
# The system calls the tap copies: file, network and io_uring. A tap on every system call of
# every process (base_syscalls.all) makes Falco drop events on a busy desktop.
TAP_CALLS = ["open", "openat", "openat2", "creat", "read", "write", "pread", "pwrite", "readv", "writev", "close",
             "rename", "renameat", "renameat2", "unlink", "unlinkat", "socket", "connect", "sendto", "sendmsg",
             "recvfrom", "recvmsg", "io_uring_setup", "io_uring_enter", "io_uring_register"]


def falco_tap(typed=True):
    cond = "proc.name = workload and evt.dir = <"
    if typed:
        cond = f"evt.type in ({', '.join(TAP_CALLS)}) and " + cond
    return f"""- rule: {TAP_RULE}
  desc: file, network and io_uring system calls of the deadringer workload, to measure what Falco sees
  condition: {cond}
  output: "deadringer %evt.type pid=%proc.pid ppid=%proc.ppid"
  priority: INFORMATIONAL
  tags: [deadringer]
"""


FALCO_TAP = falco_tap()
LSM_CALLS = ["security_file_open", "security_file_permission", "security_inode_unlink", "security_inode_rename",
             "security_socket_create", "security_socket_connect", "security_socket_sendmsg",
             "security_socket_recvmsg"]
FALCO_NAMES = {"pread": "pread64", "pwrite": "pwrite64"}  # Falco's names for these calls
FILE_NET = {"open", "read", "write", "rename", "unlink", "socket", "connect", "send", "recv",
            "file_open", "file_read", "file_write", "inode_rename", "inode_unlink", "socket_create",
            "socket_connect", "socket_sendmsg", "socket_recvmsg"}


def file_net(tok):
    """Is this a file or network operation, by its Falco syscall name or Tetragon hook name?"""
    from deadringer.ops import SEMANTIC
    return SEMANTIC.get("s:" + tok, tok) in FILE_NET


def tetragon_policy(binary):
    lines = ["apiVersion: cilium.io/v1alpha1", "kind: TracingPolicy", "metadata:", "  name: deadringer-lsm",
             "spec:", "  kprobes:"]
    for call in LSM_CALLS:
        lines += [f'  - call: "{call}"', "    syscall: false"]
        if call == "security_file_permission":
            lines += ["    args:", "    - index: 0", '      type: "file"', "    - index: 1", '      type: "int"']
        lines += ["    selectors:", "    - matchBinaries:", '      - operator: "In"', "        values:",
                  f'        - "{binary}"']
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- parsing (tested)

def parse_falco(lines):
    """(pid, ppid, token, rule) of each Falco alert line."""
    out = []
    for line in lines:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        f = a.get("output_fields") or {}
        rule = a.get("rule", "")
        tok = None
        if rule == TAP_RULE:
            t = f.get("evt.type")
            tok = FALCO_NAMES.get(t, t)
        out.append((f.get("proc.pid"), f.get("proc.ppid"), tok, rule))
    return out


def _ns(stamp):
    """Nanoseconds since the epoch of a Falco time such as 2027-01-02T09:51:02.123456789Z."""
    from datetime import datetime, timezone
    day, _, frac = stamp.rstrip("Z").partition(".")
    t = datetime.strptime(day, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return int(t.timestamp()) * 10**9 + int((frac + "000000000")[:9])


def run_cmdline(r):
    """The command line of a recorded script's workload, as run_script started it."""
    label = "probe" if r.get("probe") else ("attack" if r["label"] else "benign")
    beh = PROBES[r["kind"]] if r.get("probe") else r.get("kind")
    return " ".join(["workload", r["path"], str(r["seed"]), label] + ([beh] if beh else []))


def falco_alerts_by_pid(lines, runs, slack_s=0.5):
    """{run pid: [rule, ...]} of Falco's default-rule alerts, and the alerts on the workload that no run took.

    Falco's default rules print only the fields in their own output strings, and these hold no proc.pid, so an
    alert cannot be joined to a script by pid alone (round 5 of E11 found every alert lost that way). An alert on the
    workload goes to the script with its proc.cmdline (several scripts of attacks that adapt share one) whose tap events
    span its time, else the nearest within slack_s; with no cmdline, to the script whose span holds its time."""
    pids = {r["pid"] for r in runs}
    cmd_of = {r["pid"]: run_cmdline(r) for r in runs}
    span, alerts = {}, []
    for line in lines:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        f, rule = a.get("output_fields") or {}, a.get("rule", "")
        try:
            t = _ns(a["time"])
        except (KeyError, ValueError):
            continue
        if rule == TAP_RULE:
            pid = f.get("proc.pid")
            lo, hi = span.get(pid, (t, t))
            span[pid] = (min(lo, t), max(hi, t))
        elif rule:
            alerts.append((t, f, rule))

    def gap(pid, t):
        lo, hi = span.get(pid, (None, None))
        return float("inf") if lo is None else max(lo - t, t - hi, 0)

    out, lost = {}, []
    for t, f, rule in alerts:
        pid = f.get("proc.pid")
        if pid not in pids:
            name, cmd = f.get("proc.name") or "", f.get("proc.cmdline") or ""
            if name != "workload" and not cmd.startswith("workload"):
                continue
            cands = [q for q in pids if cmd_of[q] == cmd] if cmd else list(pids)
            cands = [q for q in cands if gap(q, t) <= (slack_s * 1e9 if cmd else 0)]
            pid = min(cands, key=lambda q: gap(q, t)) if cands else None
        if pid is None:
            lost.append(rule)
        else:
            out.setdefault(pid, []).append(rule)
    return out, lost


def parse_tetragon(lines):
    """(pid, ppid, token) of each process_kprobe event on one of our LSM calls."""
    out = []
    for line in lines:
        try:
            k = json.loads(line).get("process_kprobe")
        except ValueError:
            continue
        if not k or k.get("function_name") not in LSM_CALLS:
            continue
        name = k["function_name"][len("security_"):]
        if name == "file_permission":
            args = k.get("args") or []
            mask = next((a["int_arg"] for a in args if "int_arg" in a), 4)
            name = "file_write" if mask & 0x2 else "file_read"
        out.append(((k.get("process") or {}).get("pid"), (k.get("parent") or {}).get("pid"), name))
    return out


# ---------------------------------------------------------------- recording

class Falco:
    name = "falco"

    def __init__(self, binary, rules, extra):
        self.dir = Path(tempfile.mkdtemp(prefix="deadringer-falco."))
        (self.dir / "tap.yaml").write_text(falco_tap(True))
        (self.dir / "tap_any.yaml").write_text(falco_tap(False))
        self.log = self.dir / "falco.jsonl"
        base = [binary, "-o", "engine.kind=modern_ebpf", "-o", "json_output=true", "-o", "priority=debug", "-U"]
        for r in rules:
            base += ["-r", r]
        big = ["-o", "engine.modern_ebpf.buf_size_preset=6", "-o", "engine.modern_ebpf.cpus_for_each_buffer=1"]
        typed, untyped = ["-r", str(self.dir / "tap.yaml")], ["-r", str(self.dir / "tap_any.yaml")]
        # first the narrow tap with larger buffers; then plainer setups if this Falco refuses an option
        self.variants = [base + typed + big + extra, base + typed + extra, base + untyped + extra]
        self.p = None

    def start(self):
        for args in self.variants:
            self.p = subprocess.Popen(args, stdout=open(self.log, "w"), stderr=open(self.dir / "falco.err", "w"))
            time.sleep(5)
            if self.p.poll() is None:
                self.used = args[1:]
                print("falco: " + " ".join(args[1:]))
                return
            print("falco exited with these options, trying the next set:\n" + (self.dir / "falco.err").read_text()[-800:])
        raise SystemExit("falco did not start")

    def lines(self):
        return self.log.read_text().splitlines()

    def stop(self):
        if self.p:
            self.p.send_signal(signal.SIGINT)
            try:
                self.p.wait(30)
            except subprocess.TimeoutExpired:
                self.p.kill()
        return (self.dir / "falco.err").read_text()[-3000:]

    def parse(self, lines):
        return [(p, q, t) for p, q, t, _ in parse_falco(lines)]

    def alerts(self, lines):
        return [(p, q, r) for p, q, _, r in parse_falco(lines) if r and r != TAP_RULE]


class Tetragon:
    name = "tetragon"

    def __init__(self, binary, log, policy_dir):
        self.log, self.policy = Path(log), Path(policy_dir) / "deadringer-lsm.yaml"
        self.binary, self.offset = binary, 0

    CONF = Path("/etc/tetragon/tetragon.conf.d/export-file-max-size-mb")

    def start(self):
        self.policy.parent.mkdir(parents=True, exist_ok=True)
        self.policy.write_text(tetragon_policy(self.binary))
        # ~1,200 scripts write a few hundred MB of events: no rotation while we record
        self.old_conf = self.CONF.read_text() if self.CONF.exists() else None
        self.CONF.write_text("8192\n")
        self.offset = self.log.stat().st_size if self.log.exists() else 0
        subprocess.run(["systemctl", "restart", "tetragon"], check=True)
        for _ in range(60):
            if subprocess.run(["systemctl", "is-active", "--quiet", "tetragon"]).returncode == 0:
                break
            time.sleep(1)

    def lines(self):
        if not self.log.exists():
            return []
        with open(self.log, "rb") as f:
            if self.offset > self.log.stat().st_size:  # rotated since start
                self.offset = 0
            f.seek(self.offset)
            return f.read().decode(errors="replace").splitlines()

    def stop(self):
        self.policy.unlink(missing_ok=True)
        if getattr(self, "old_conf", None) is None:
            self.CONF.unlink(missing_ok=True)
        else:
            self.CONF.write_text(self.old_conf)
        subprocess.run(["systemctl", "restart", "tetragon"])
        return ""

    def parse(self, lines):
        return parse_tetragon(lines)

    def alerts(self, lines):
        return []


def run_script(exe, path, seed, label, tmp, behaviour=None, adapt=None):
    p = subprocess.Popen([exe, path, str(seed), label] + ([behaviour] if behaviour else []), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True,
                         env={**os.environ, "TMPDIR": str(tmp), "DEADRINGER_ADAPT": adapt or "none"})
    meta = json.loads(p.stdout.readline())
    p.stdin.write("x")
    p.stdin.close()
    rc = p.wait(60)
    if Path(meta["dir"]).name.startswith("deadringer."):
        shutil.rmtree(meta["dir"], ignore_errors=True)
    if rc:
        raise RuntimeError(f"workload failed ({rc})")
    return p.pid, meta["segments"]


def wait_for(product, exe, tmp, timeout):
    """Run a canary script every few seconds until the product reports one of them."""
    end, pids = time.time() + timeout, set()
    while time.time() < end:
        pids.add(run_script(exe, "syscall", 1, "benign", tmp)[0])
        time.sleep(3)
        if any(e[0] in pids for e in product.parse(product.lines())):
            return True
    return False


PROBES = {"shadow": "/etc/shadow", "hostname": "/etc/hostname", "connect": "connect"}


def plan(n, first_seed, train_share, levels=(), probes=0):
    """The scripts of a run, in order: (seed, path, label, behaviour, level, stage). Level none as in E7b; with levels
    (round 5 of E11) attacks that adapt, as in experiments/adaptive.py; with probes, programs that connect and read
    /etc/shadow, /etc/hostname or nothing, and send what they read."""
    cut, out = first_seed + int(n * train_share), []
    for seed in range(first_seed, first_seed + n):
        stage = "train" if seed < cut else "test"
        for label in ("benign", "attack"):
            out += [(seed, p, label, None, "none", stage) for p in PATHS]
        for lv in levels:
            fam = "wipe" if lv == "truncate" else ATTACKS[seed % len(ATTACKS)]
            out += [(seed, p, "attack", fam, lv, "extra") for p in PATHS]
    for i in range(probes):
        out += [(first_seed + i, p, "probe", k, "none", "extra") for p in PATHS for k in PROBES]
    return out


def record_deadringer(out, scripts):
    """The same scripts recorded the way deadringer's per-process watcher sees them (collect.FromExec, byte sizes)."""
    from deadringer.collect import FromExec, need_root
    from deadringer.sensors import EbpfSensor
    need_root()
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with EbpfSensor(programs=True, mmap=True, truncate=True, sizes=True) as s, gzip.open(out, "wt") as f:
        rec = FromExec(s)
        f.write(json.dumps({"meta": {"product": "deadringer", "kernel": platform.release(), "scripts": len(scripts)}}) + "\n")
        try:
            for k, (seed, p, label, beh, lv, stage) in enumerate(scripts, 1):
                b = PROBES[beh] if label == "probe" else beh
                for e in rec.record(p, seed, label, behaviour=b, adapt=lv):
                    f.write(json.dumps({"seed": seed, "level": lv, "kind": beh, "stage": stage, "probe": label == "probe", **e}) + "\n")
                if k % 200 == 0:
                    print(f"  {k}/{len(scripts)}", flush=True)
        finally:
            rec.close()
    print(f"-> {out}")


def record(which, out, n, first_seed, train_share, a):
    from deadringer.collect import need_root
    need_root()
    scripts = plan(n, first_seed, train_share, a.levels, a.probes)
    if which == "deadringer":
        return record_deadringer(out, scripts)
    exe = str(Path("build/workload").resolve())
    if which == "falco":
        prod = Falco(a.falco, a.falco_rules, a.falco_extra)
    else:
        prod = Tetragon(exe, a.tetragon_log, a.tetragon_policies)
    tmp = Path(tempfile.mkdtemp(prefix="deadringer-prod."))
    print(f"starting {which}")
    prod.start()
    try:
        if not wait_for(prod, exe, tmp, a.ready):
            hint = (f"log {prod.log}: {'exists' if prod.log.exists() else 'missing'}; check "
                    "`cat /etc/tetragon/tetragon.conf.d/export-filename` and `sudo journalctl -u tetragon -n 30`"
                    if which == "tetragon" else (prod.dir / "falco.err").read_text()[-1500:])
            prod.stop()
            raise SystemExit(f"{which} did not report a canary script within {a.ready:g} s\n{hint}")
        print(f"{which} sees the workload; {len(scripts)} scripts")
        runs, t0 = [], time.time()
        for k, (seed, p, label, beh, lv, stage) in enumerate(scripts):
            pid, seg = run_script(exe, p, seed, label, tmp, PROBES[beh] if label == "probe" else beh, lv)
            time.sleep(a.pace)
            runs.append({"seed": seed, "path": p, "label": int(label == "attack"), "segments": seg, "pid": pid,
                         "stage": stage, "level": lv, "kind": beh, "probe": label == "probe"})
            if (k + 1) % 200 == 0:
                print(f"  {k + 1}/{len(scripts)} scripts, {(time.time() - t0) / (k + 1) * (len(scripts) - k - 1) / 60:.1f} "
                      "min left", flush=True)
        time.sleep(a.settle)
        lines = prod.lines()
    finally:
        err = prod.stop()
        shutil.rmtree(tmp, ignore_errors=True)
    events, alerts = prod.parse(lines), prod.alerts(lines)
    by_pid, al_pid = {}, {}
    for pid, _, tok in events:
        by_pid.setdefault(pid, []).append(tok)
    lost = []
    if which == "falco":
        al_pid, lost = falco_alerts_by_pid(lines, runs)
    drops = sum(1 for _, _, r in alerts if "drop" in (r or "").lower())
    drop_text = [json.loads(x).get("output", "") for x in lines if '"rule"' in x and "drop" in x.lower()][:5]
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(out, "wt") as f:
        f.write(json.dumps({"meta": {"product": which, "kernel": platform.release(), "n": n, "first_seed": first_seed,
                                     "train_share": train_share, "log_lines": len(lines), "drop_alerts": drops,
                                     "drop_text": drop_text, "options": getattr(prod, "used", None),
                                     "alerts_lost": len(lost)}}) + "\n")
        for r in runs:
            f.write(json.dumps({**r, "product": which, "tokens": by_pid.get(r["pid"], []),
                                "alerts": al_pid.get(r["pid"], [])}) + "\n")
    seen = sum(1 for r in runs if by_pid.get(r["pid"]))
    print(f"-> {out}: {seen}/{len(runs)} scripts with events, {len(lines)} log lines"
          + (f", {drops} drop alerts" if drops else ""))
    if err and which == "falco" and not seen:
        print(err)


# ---------------------------------------------------------------- scoring

def family(r):
    return next((s for s in r["segments"] if s in ATTACKS), None) if r["label"] else None


def score(files, out):
    from deadringer.detectors import DETECTORS, Rules
    from deadringer.evaluate import metrics
    res = {"products": []}
    for f in files:
        with gzip.open(f, "rt") as g:
            rows = [json.loads(x) for x in g]
        meta, runs = rows[0]["meta"], rows[1:]
        prod = meta["product"]
        print(f"\n===== {prod} ({len(runs)} scripts, kernel {meta['kernel']}) =====")
        empty = sum(1 for r in runs if not r["tokens"])
        if empty or meta.get("drop_alerts"):
            print(f"WARNING: {empty} scripts without any event, {meta.get('drop_alerts', 0)} drop alerts: "
                  "the product lost events, so these numbers do not measure what it can see")
            for t in meta.get("drop_text") or []:
                print("  " + t[:300])
        vis = {}
        for p in PATHS:
            sel = [r for r in runs if r["path"] == p]
            fn = [sum(map(file_net, r["tokens"])) for r in sel]
            ring = [sum(t in ("io_uring_setup", "io_uring_enter") for t in r["tokens"]) for r in sel]
            alarm = [bool(r["alerts"]) for r in sel]
            vis[p] = {"file_net_events_median": float(np.median(fn)), "ring_calls_median": float(np.median(ring)),
                      "default_alert_rate_benign": float(np.mean([a for a, r in zip(alarm, sel) if not r["label"]])),
                      "default_alert_rate_attack": float(np.mean([a for a, r in zip(alarm, sel) if r["label"]]))}
        print(f"{'path':<9}{'file+net events':>16}{'ring calls':>12}{'default alerts benign/attack':>30}")
        for p, v in vis.items():
            print(f"{p:<9}{v['file_net_events_median']:>16.0f}{v['ring_calls_median']:>12.0f}"
                  f"{v['default_alert_rate_benign']:>20.2f} / {v['default_alert_rate_attack']:.2f}")
        names = Counter(a for r in runs for a in r["alerts"])
        if names:
            print("default rules that fired: " + ", ".join(f"{k} ({v})" for k, v in names.most_common(8)))
        every = [r for r in runs if r["stage"] == "train"]
        train = [r for r in every if r["path"] == "syscall"]
        test = [r for r in runs if r["stage"] == "test"]
        y, yt = np.array([r["label"] for r in train]), np.array([r["label"] for r in test])
        X, Xt = [r["tokens"] for r in train], [r["tokens"] for r in test]
        dets = {"rules": Rules().fit(X, y), "RF": DETECTORS["RF"]().fit(X, y),
                "RF-all": DETECTORS["RF"]().fit([r["tokens"] for r in every], np.array([r["label"] for r in every]))}
        if prod == "falco":
            from deadringer.detectors import RingRule
            dets["ring-rule"] = RingRule()
        det_rows = []
        path = np.array([r["path"] for r in test])
        for name, d in dets.items():
            pred, s = d.predict(Xt), d.score(Xt)
            for p in PATHS:
                k = path == p
                det_rows.append({"detector": name, "train": "all" if name.endswith("-all") else "syscall", "test": p, **metrics(yt[k], pred[k], s[k])})
        print(f"\ndetectors on {prod}'s telemetry, set on the syscall path ({len(train)} scripts; -all: every path, {len(every)}), "
              f"tested on later seeds: TPR / FPR (AUC)")
        print(f"{'':<11}" + "".join(f"{p:>22}" for p in PATHS))
        for name in dets:
            c = {x["test"]: x for x in det_rows if x["detector"] == name}
            print(f"{name:<11}" + "".join(f"{c[p]['recall']:>9.2f} / {c[p]['fpr']:.2f} ({c[p].get('auc', float('nan')):.2f})"
                                          for p in PATHS))
        res["products"].append({"product": prod, "meta": meta, "visibility": vis, "detectors": det_rows,
                                "default_rules": dict(names)})
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(res, indent=1))
    print(f"\nwritten to {out}")


def _rows(f):
    with gzip.open(f, "rt") as g:
        rows = [json.loads(x) for x in g]
    return rows[0]["meta"], rows[1:]


def kind_of(r):
    if r.get("probe"):
        return f"probe {r['kind']}"
    if not r["label"]:
        return "benign"
    return "attack" if r.get("level", "none") == "none" else f"attack {r['level']}"


def compare(products, ours, model, out):
    """Round 5 of E11: on the same scripts, what each product's default rules alert on and how many file and network
    events it sees, beside deadringer's alarms (the script's own process at the model's threshold, or the secret-file
    rule). One row per kind of script and path."""
    from deadringer.model import load, score as mscore
    from deadringer.processes import user_flow
    table = {}
    for f in products:
        meta, runs = _rows(f)
        prod = meta["product"]
        for r in runs:
            k = (kind_of(r), r["path"])
            c = table.setdefault(k, {})
            c.setdefault(f"{prod}_n", 0)
            c[f"{prod}_n"] += 1
            c[f"{prod}_alerted"] = c.get(f"{prod}_alerted", 0) + bool(r["alerts"])
            c.setdefault(f"{prod}_file_net", []).append(sum(map(file_net, r["tokens"])))
    m = load(model)
    t = m.get("threshold") or 0.5
    meta, eps = _rows(ours)
    run = [e for e in eps if not e.get("setup")]
    sc = mscore(m, run, t)[0]
    for e, s in zip(run, sc):
        k = (kind_of(e), e["path"])
        c = table.setdefault(k, {})
        c["deadringer_n"] = c.get("deadringer_n", 0) + 1
        hit = s >= t or (bool(m.get("secrets")) and bool(e.get("secrets")))
        c["deadringer_alerted"] = c.get("deadringer_alerted", 0) + bool(hit)
        c["deadringer_secret"] = c.get("deadringer_secret", 0) + bool(e.get("secrets"))
        c["deadringer_score"] = c.get("deadringer_score", 0) + bool(s >= t)
        # round 6: the flow rule, for a program that calibration did not see send user files; reported apart
        c["deadringer_flow"] = c.get("deadringer_flow", 0) + bool(m.get("flows") and user_flow(e))
    setup = [e for e in eps if e.get("setup")]
    ss = mscore(m, setup, t)[0] if setup else []
    rows = []
    for (kind, path), c in sorted(table.items()):
        row = {"kind": kind, "path": path}
        for prod in ("falco", "tetragon", "deadringer"):
            if f"{prod}_n" in c:
                row[f"{prod}"] = f"{c[prod + '_alerted']}/{c[prod + '_n']}"
            if f"{prod}_file_net" in c:
                row[f"{prod}_events"] = float(np.median(c[prod + "_file_net"]))
        if "deadringer_n" in c:
            row["dr_score"] = f"{c['deadringer_score']}/{c['deadringer_n']}"
            row["dr_flow"] = f"{c['deadringer_flow']}/{c['deadringer_n']}"
        rows.append(row)
    res = {"model": str(model), "threshold": t, "rows": rows,
           "setup": {"processes": len(setup), "alarms": int(sum(x >= t for x in ss))}}
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(res, indent=1))
    cols = ["kind", "path", "falco", "falco_events", "tetragon_events", "deadringer", "dr_score", "dr_flow"]
    print(" ".join(f"{c:>16}" for c in cols))
    for r in rows:
        print(" ".join(f"{str(r.get(c, '')):>16}" for c in cols))
    print(f"setup processes: {res['setup']}\nwritten to {out}")


def reparse(log, recording, out):
    """Join a saved Falco log's default-rule alerts to the scripts of an earlier `record falco` again, with
    falco_alerts_by_pid. The telemetry (tokens) and everything else in the recording stay as they were."""
    lines = Path(log).read_text(errors="replace").splitlines()
    rows = [json.loads(x) for x in gzip.open(recording, "rt")]
    meta, runs = rows[0]["meta"], rows[1:]
    taps = sum(1 for x in lines if TAP_RULE in x)
    al, lost = falco_alerts_by_pid(lines, runs)
    meta = {**meta, "reparsed_from": Path(log).name, "reparse_log_lines": len(lines), "reparse_tap_lines": taps,
            "alerts_lost": len(lost)}
    names = Counter(a for v in al.values() for a in v)
    with gzip.open(out, "wt") as f:
        f.write(json.dumps({"meta": meta}) + "\n")
        for r in runs:
            f.write(json.dumps({**r, "alerts": al.get(r["pid"], [])}) + "\n")
    print(f"{len(lines)} log lines ({meta['log_lines']} when recorded), {taps} tap lines; "
          f"{sum(map(len, al.values()))} alerts on {len(al)} scripts, {len(lost)} on the workload outside any script")
    print("rules: " + (", ".join(f"{k} ({v})" for k, v in names.most_common()) or "none"))
    print(f"-> {out}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("record", help="run the scripts with a product watching (root)")
    c.add_argument("product", choices=["falco", "tetragon", "deadringer"])
    c.add_argument("-o", "--out", required=True)
    c.add_argument("-n", type=int, default=150, help="seeds (one benign and one attack script each, every path)")
    c.add_argument("--first-seed", type=int, default=1100001)
    c.add_argument("--train-share", type=float, default=0.6)
    c.add_argument("--levels", nargs="*", default=[], choices=["slow", "mimic", "both", "mmap", "truncate"],
                   help="attacks that adapt, besides level none (round 5 of E11)")
    c.add_argument("--probes", type=int, default=0, help="of each kind (/etc/shadow, /etc/hostname, connect) on each path")
    c.add_argument("--settle", type=float, default=5.0, help="seconds to wait for the last events")
    c.add_argument("--pace", type=float, default=0.2, help="seconds between scripts")
    c.add_argument("--ready", type=float, default=120.0, help="seconds to wait for the product to see the workload")
    c.add_argument("--falco", default=shutil.which("falco") or "/usr/bin/falco")
    c.add_argument("--falco-rules", nargs="*", default=["/etc/falco/falco_rules.yaml"])
    c.add_argument("--falco-extra", nargs="*", default=[], help="more falco arguments")
    c.add_argument("--tetragon-log", default="/var/log/tetragon/tetragon.log")
    c.add_argument("--tetragon-policies", default="/etc/tetragon/tetragon.tp.d")
    c = sub.add_parser("score", help="judge the products' telemetry")
    c.add_argument("files", nargs="+")
    c.add_argument("-o", "--out", default="results/products.json")
    c = sub.add_parser("compare", help="round 5: products and deadringer on the same scripts, by kind and path")
    c.add_argument("products", nargs="+", help="recordings of falco and tetragon")
    c.add_argument("--ours", required=True, help="the same scripts recorded by `record deadringer`")
    c.add_argument("-m", "--model", required=True)
    c.add_argument("-o", "--out", default="results/products_r5.json")
    c = sub.add_parser("reparse", help="join a saved Falco log's alerts to an earlier recording's scripts again")
    c.add_argument("log", help="falco.jsonl from the recording's /tmp/deadringer-falco.* folder")
    c.add_argument("recording")
    c.add_argument("-o", "--out", required=True)
    a = p.parse_args()
    if a.cmd == "record":
        missing = [r for r in a.falco_rules if not Path(r).exists()]
        a.falco_rules = [r for r in a.falco_rules if Path(r).exists()]
        if a.product == "falco" and missing:
            print("note: default rules not found (" + ", ".join(missing) + "); only the tap rule is loaded")
        record(a.product, a.out, a.n, a.first_seed, a.train_share, a)
    elif a.cmd == "reparse":
        reparse(a.log, a.recording, a.out)
    elif a.cmd == "compare":
        compare(a.products, a.ours, a.model, a.out)
    else:
        score(a.files, a.out)


if __name__ == "__main__":
    main()
