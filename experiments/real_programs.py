"""Paired recordings of real programs whose I/O backend can be switched.

    fio          --ioengine=psync | io_uring
    qemu-img     bench -i threads | io_uring
    PostgreSQL   io_method=sync | io_uring   (version 18, built with liburing)

and two programs with one I/O backend each, recorded on that path only:

    TigerBeetle  a financial database built on io_uring for disk and network, with a
                 Node.js application using its official client                   (uringq)
    Node.js      a JavaScript runtime: files on its thread pool, sockets on epoll;
                 libuv still sets up io_uring rings at start                     (syscall)

    sudo python experiments/real_programs.py record --programs tigerbeetle node \
         --tigerbeetle ~/tools/tb/tigerbeetle -o data/laptop_real2.jsonl.gz
    sudo python experiments/real_programs.py probe --tigerbeetle ~/tools/tb/tigerbeetle

    sudo python experiments/real_programs.py record -o data/real.jsonl.gz [--pg PREFIX]
    sudo python experiments/real_programs.py record --with-workload -o data/real_mixed.jsonl.gz
    python experiments/real_programs.py analyse data/real.jsonl.gz

--with-workload runs every program run twice more, each time beside build/workload on the
same I/O path: once with a benign script, once with a simulated attack. The program is the
background noise, the script decides the label, and the eBPF sensor records both,
because it follows child processes.

Everything runs in a private temporary directory. The programs are benign, so
every alarm here is a false alarm. A missing program is skipped. Disk images and
database directories are made afresh before every run, so no run sees what an
earlier one left behind.
"""

import argparse
import gzip
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

NOBODY = [shutil.which("setpriv") or "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups"]


class Fresh:
    """A run that needs a clean state: prepare() is called just before it starts."""

    def __init__(self, argv, prepare):
        self.argv, self.prepare = argv, prepare


def fio(seed, d):
    r = random.Random(seed)
    jobs = {
        "read": "--rw=read", "randread": "--rw=randread", "write": "--rw=write", "randwrite": "--rw=randwrite",
        "mixed": f"--rw=randrw --rwmixread={r.choice([30, 50, 70])}",
        "fsync": f"--rw=write --fsync={r.choice([4, 8])}", "files": f"--rw=read --nrfiles={r.randint(8, 24)}",
    }
    for name, rw in jobs.items():
        base = ["fio", f"--name={name}", f"--directory={d}", f"--size={r.choice([1, 2])}m", "--bs=4k",
                f"--randseed={seed}", f"--output={os.devnull}", *rw.split()]
        subprocess.run(base + ["--ioengine=psync", "--create_only=1"], check=True)
        ring = base + ["--ioengine=io_uring"]
        yield f"fio-{name}", {"syscall": base + ["--ioengine=psync"], "uring": ring + ["--iodepth=1"],
                              "uringq": ring + ["--iodepth=8"], "sqpoll": ring + ["--iodepth=8", "--sqthread_poll=1"]}


def qemu(seed, d):
    r = random.Random(seed)
    for fmt in ("raw", "qcow2"):
        img = f"{d}/disk.{fmt}"

        def make(img=img, fmt=fmt):
            subprocess.run(["qemu-img", "create", "-q", "-f", fmt, img, "16M"], check=True)
        for op in ("read", "write"):
            base = ["qemu-img", "bench", "-q", "-f", fmt, "-c", str(r.randint(200, 500)), "-s", "4096"]
            base += ["-w"] if op == "write" else []
            yield f"qemu-{fmt}-{op}", {p: Fresh(base + ["-i", aio, "-d", depth, img], make)
                                       for p, aio, depth in (("syscall", "threads", "1"), ("uring", "io_uring", "1"),
                                                             ("uringq", "io_uring", "8"))}


LOAD = "create table t as select i, i % 997 as g, repeat('x', 200) as pad from generate_series(1, 60000) i;" \
       "create index on t(g); vacuum analyze t; checkpoint;"
SETTINGS = {"shared_buffers": "1MB", "max_connections": 8, "autovacuum": "off", "jit": "off", "listen_addresses": "''",
            "max_parallel_workers_per_gather": 0, "effective_io_concurrency": 16}


def postgres(seed, d, prefix):
    r = random.Random(seed)
    a, b = r.randint(1, 400), r.randint(500, 990)
    sql = {"scan": f"select count(*), sum(i) from t where i % {r.randint(3, 9)} = 0;",
           "bitmap": f"set enable_seqscan = off; select count(pad) from t where g between {a} and {a + 40};",
           "update": f"update t set pad = 'y' where g = {b}; checkpoint;",
           "vacuum": f"delete from t where g = {b}; vacuum t;"}
    env = f"PATH={prefix}/bin:$PATH"
    template = Path(d).parent / "pg-template"
    opts = " ".join(f"-c {k}={v}" for k, v in SETTINGS.items())

    def script(data, method, sql):
        q = " ".join(f"-c '{x.strip()}'" for x in sql.replace("'", "'\\''").split(";") if x.strip())
        return NOBODY + ["sh", "-c", f"{env}; cd {data}; pg_ctl -D {data} -w -l {data}/log -o \"-k {data} {opts} "
                         f"-c io_method={method}\" start >/dev/null && psql -X -q -h {data} -d postgres {q} "
                         f">/dev/null; rc=$?; pg_ctl -D {data} -w -m fast stop >/dev/null; exit $rc"]

    if not template.exists():
        template.mkdir()
        os.chown(template, 65534, 65534)
        subprocess.run(NOBODY + ["sh", "-c", f"{env}; initdb -N -A trust -U nobody --no-locale -D {template} >/dev/null"],
                       check=True)
        for q in LOAD.split(";")[:-1]:
            subprocess.run(script(template, "sync", q), check=True)
    for name, q in sql.items():
        runs = {}
        data = f"{d}/pg-data"

        def copy(data=data):
            shutil.rmtree(data, ignore_errors=True)
            subprocess.run(["cp", "-a", str(template), data], check=True)
        for path, method in (("syscall", "sync"), ("uringq", "io_uring")):
            runs[path] = Fresh(script(data, method, q), copy)
        yield f"postgres-{name}", runs
        shutil.rmtree(data, ignore_errors=True)


TB_CLIENT = r"""
const [mod, port, kind, n, seed] = process.argv.slice(2);
const { createClient } = require(mod);
let x = +seed; const rnd = k => (x = (x * 1103515245 + 12345) % 2147483648) % k;
const acc = i => ({ id: BigInt(i), debits_pending: 0n, debits_posted: 0n, credits_pending: 0n, credits_posted: 0n,
  user_data_128: 0n, user_data_64: 0n, user_data_32: 0, reserved: 0, ledger: 700, code: 10, flags: 0, timestamp: 0n });
const tr = (i, a, b) => ({ id: BigInt(i), debit_account_id: BigInt(a), credit_account_id: BigInt(b), amount: BigInt(1 + rnd(500)),
  pending_id: 0n, user_data_128: 0n, user_data_64: 0n, user_data_32: 0, timeout: 0, ledger: 700, code: 10, flags: 0, timestamp: 0n });
(async () => {
  const c = createClient({ cluster_id: 0n, replica_addresses: port });
  const N = +n;
  await c.createAccounts([...Array(N).keys()].map(i => acc(i + 1)));
  if (kind === "transfers" || kind === "mixed")
    for (let b = 0; b < 4 + rnd(8); b++)
      await c.createTransfers([...Array(5 + rnd(25)).keys()].map(k => tr(b * 100 + k + 1, 1 + rnd(N), 1 + rnd(N))));
  if (kind === "lookups" || kind === "mixed")
    for (let q = 0; q < 3 + rnd(6); q++) await c.lookupAccounts([...Array(5 + rnd(20)).keys()].map(() => BigInt(1 + rnd(N))));
  c.destroy();
})().catch(e => { console.error(e); process.exit(1); });
"""


def tigerbeetle(seed, d, binary, client):
    """A one-replica TigerBeetle cluster and a Node.js application using its official client:
    format the data file, start the replica, run a batch of accounts, transfers or lookups, stop."""
    r = random.Random(seed)
    port = 3100 + seed % 800
    job = Path(d) / "tb_client.js"
    job.write_text(TB_CLIENT)
    for kind in ("accounts", "transfers", "lookups", "mixed"):
        data = f"{d}/tb.{kind}"
        n = r.randint(20, 80)
        script = (f"rm -f {data}; {binary} format --cluster=0 --replica=0 --replica-count=1 --development {data} "
                  f">/dev/null 2>&1 || exit 3; {binary} start --addresses={port} --development --cache-grid=64MiB {data} "
                  f">/dev/null 2>&1 & s=$!; sleep 2; timeout 60 node {job} {client} {port} {kind} {n} {seed}; rc=$?; "
                  f"kill $s; wait $s 2>/dev/null; rm -f {data}; exit $rc")
        yield f"tigerbeetle-{kind}", {"uringq": ["sh", "-c", script]}


NODE_JOB = r"""
const fs = require("fs"), path = require("path"), http = require("http");
const [d, kind, n] = [process.argv[2], process.argv[3], +process.argv[4]];
const pad = Buffer.alloc(2048, 120);
async function files() {
  const p = fs.promises;
  await p.mkdir(path.join(d, "js"), {recursive: true});
  for (let i = 0; i < n; i++) await p.writeFile(path.join(d, "js", "f" + i), pad);
  await Promise.all([...Array(n).keys()].map(i => p.readFile(path.join(d, "js", "f" + i))));
  for (let i = 0; i < n; i += 2) await p.rename(path.join(d, "js", "f" + i), path.join(d, "js", "g" + i));
  for (const f of await p.readdir(path.join(d, "js"))) await p.unlink(path.join(d, "js", f));
}
function web() {
  return new Promise(done => {
    const s = http.createServer((q, r) => r.end(pad)).listen(0, "127.0.0.1", async () => {
      const port = s.address().port;
      for (let i = 0; i < n; i++) await (await fetch(`http://127.0.0.1:${port}/${i}`)).arrayBuffer();
      s.close(done);
    });
  });
}
(async () => { if (kind !== "web") await files(); if (kind !== "files") await web(); })();
"""


def node(seed, d):
    r = random.Random(seed)
    job = Path(d) / "job.js"
    job.write_text(NODE_JOB)
    job.chmod(0o644)
    for kind in ("files", "web", "mixed"):
        yield f"node-{kind}", {"syscall": NOBODY + ["node", str(job), d, kind, str(r.randint(20, 80))]}


def suites_for(programs, pg, tb, tb_client=None):
    out = []
    if "fio" in programs and shutil.which("fio"):
        out.append(fio)
    if "qemu" in programs and shutil.which("qemu-img"):
        out.append(qemu)
    if "postgres" in programs and pg:
        out.append(lambda seed, d: postgres(seed, d, pg))
    if "tigerbeetle" in programs and tb:
        client = str(Path(tb_client or Path(tb).parent / "node_modules" / "tigerbeetle-node").resolve())
        if not Path(client).exists():
            raise SystemExit(f"TigerBeetle client not found at {client}: npm install tigerbeetle-node@<same version> "
                             "next to the tigerbeetle binary, or pass --tb-client")
        out.append(lambda seed, d: tigerbeetle(seed, d, str(Path(tb).resolve()), client))
    if "node" in programs and shutil.which("node"):
        out.append(node)
    return out


def probe(pg, tb, programs, tb_client=None):
    """Run every program once, without a sensor, to check that it works here."""
    root = Path(tempfile.mkdtemp(prefix="deadringer-probe."))
    root.chmod(0o755)
    try:
        for suite in suites_for(programs, pg, tb, tb_client):
            d = root / "s1"
            d.mkdir(exist_ok=True)
            d.chmod(0o777)
            for name, runs in suite(1, str(d)):
                for path, run in runs.items():
                    argv = run
                    if isinstance(run, Fresh):
                        run.prepare()
                        argv = run.argv
                    rc = subprocess.run(argv, env={**os.environ, "TMPDIR": str(d)}, capture_output=True, timeout=120)
                    err = rc.stderr.decode(errors="replace").strip().splitlines()[-1:] or [""]
                    print(f"{name:<24}{path:<9}{'ok' if rc.returncode == 0 else 'FAILED ' + str(rc.returncode)}  "
                          f"{err[0][:120] if rc.returncode else ''}", flush=True)
            shutil.rmtree(d, ignore_errors=True)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def beside(argv, path, seed, label):
    """Run argv and a workload script at the same time, in one process tree."""
    w = str(Path("build/workload").resolve())
    return ["sh", "-c", f'"$@" & p=$!; echo x | {w} {path} {seed} {label} >/dev/null; s=$?; wait $p || s=$?; exit $s',
            "sh", *argv]


def record_all(out, seeds, pg, first_seed=1, with_workload=False, programs=None, tb=None, tb_client=None):
    from deadringer.collect import need_root
    from deadringer.record import record
    from deadringer.sensors import EbpfSensor
    need_root()
    root = Path(tempfile.mkdtemp(prefix="deadringer-real."))
    root.chmod(0o755)
    suites = suites_for(programs or ALL, pg, tb, tb_client)
    n = 0
    try:
        with EbpfSensor() as sensor, gzip.open(out, "wt") as f:
            f.write(json.dumps({"meta": {"kernel": platform.release(), "seeds": seeds, "first_seed": first_seed,
                                         "with_workload": with_workload}}) + "\n")
            for seed in range(first_seed, first_seed + seeds):
                for suite in suites:
                    d = root / f"s{seed}"
                    d.mkdir(exist_ok=True)
                    d.chmod(0o777)
                    for k, (name, runs) in enumerate(suite(seed, str(d))):
                        labels = ("benign", "attack") if with_workload else (None,)
                        for lab in labels:
                            for path, run in runs.items():
                                argv = run
                                if isinstance(run, Fresh):
                                    run.prepare()
                                    argv = run.argv
                                if lab:
                                    argv = beside(argv, path, 700000 + 100 * seed + k, lab)
                                tag = f"{lab}-{name}#{seed}" if lab else f"{name}#{seed}"
                                e = record(sensor, argv, path, label=int(lab == "attack"), name=tag,
                                           env={"TMPDIR": str(d)})
                                if e["exit"]:
                                    raise SystemExit(f"{tag} on {path} failed with status {e['exit']}")
                                e["program"], e["seed"] = name, seed
                                f.write(json.dumps(e) + "\n")
                                n += 1
                    shutil.rmtree(d)
                print(f"seed {seed - first_seed + 1}/{seeds}", flush=True)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"{n} recordings -> {out}")


def analyse(data, train, out):
    import numpy as np

    from deadringer.collect import load
    from deadringer.detectors import DETECTORS, Stide
    from deadringer.ops import MAIN_VIEWS, VIEWS
    from deadringer.record import visibility
    meta, eps = load(data)
    eps = [e for e in eps if e["label"] == 0]  # benign runs only: every alarm is false
    fam = lambda e: e["program"].split("-")[0]  # noqa: E731
    paths = ["syscall", "uring", "uringq", "sqpoll"]
    tok = {v: [VIEWS[v](e) for e in eps] for v in MAIN_VIEWS}
    res = {"meta": meta, "hidden": [], "novel": [], "alarms": []}

    cells = defaultdict(list)
    for e in eps:
        cells[fam(e), e["path"]].append(visibility(e["events"])["hidden"])
    res["hidden"] = [{"program": f, "path": p, "n": len(v), "median": float(np.median(v))} for (f, p), v in cells.items()]

    # A host monitor learns one program on the syscall path; then its I/O backend is switched.
    novel = defaultdict(list)
    for v in MAIN_VIEWS:
        for name in sorted({e["program"] for e in eps}):
            for seed in sorted({e["seed"] for e in eps}):
                tr = [tok[v][i] for i, e in enumerate(eps)
                      if e["program"] == name and e["seed"] != seed and e["path"] == "syscall"]
                if not tr:
                    continue
                d = Stide()
                d.fit_benign(tr)
                for i, e in enumerate(eps):
                    if e["program"] == name and e["seed"] == seed:
                        novel[v, fam(e), e["path"]].append(float(d.score([tok[v][i]])[0]))
    res["novel"] = [{"view": v, "program": f, "path": p, "n": len(x), "mean": float(np.mean(x))}
                    for (v, f, p), x in novel.items()]

    # Detectors trained on the synthetic pilot, syscall path.
    _, pilot = load(train)
    pilot = [e for e in pilot if e["path"] == "syscall"]
    y = np.array([e["label"] for e in pilot])
    for v in MAIN_VIEWS:
        X = [VIEWS[v](e) for e in pilot]
        for det in ("LR", "RF"):
            pred = DETECTORS[det]().fit(X, y).predict(tok[v])
            for f in sorted({fam(e) for e in eps}):
                for p in paths:
                    k = [i for i, e in enumerate(eps) if fam(e) == f and e["path"] == p]
                    if k:
                        res["alarms"].append({"view": v, "detector": det, "program": f, "path": p, "n": len(k),
                                              "false_alarm": float(pred[k].mean())})
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(res, indent=1))

    def table(title, rows, key, val, fmt):
        print(f"\n{title}\n{'':<26}" + "".join(f"{p:>10}" for p in paths))
        cells = defaultdict(dict)
        for r in rows:
            cells[" ".join(str(r[k]) for k in key)][r["path"]] = r[val]
        for k, c in cells.items():
            print(f"{k:<26}" + "".join(f"{fmt.format(c[p]) if p in c else '-':>10}" for p in paths))
    table("operations hidden from a syscall monitor (median)", res["hidden"], ["program"], "median", "{:.1%}")
    table("STIDE: windows never seen while learning the same program on system calls (mean)", res["novel"],
          ["program", "view"], "mean", "{:.1%}")
    table("false alarms of detectors trained on the synthetic pilot", res["alarms"],
          ["program", "detector", "view"], "false_alarm", "{:.0%}")


def evaluate_mixed(data, train, out, split=None):
    """Detectors trained on synthetic scripts plus real programs with scripts beside them (seeds
    up to split), tested on later seeds on every path. Trained twice: on recordings of the
    syscall path only, and on recordings of every path."""
    import numpy as np

    from deadringer.collect import load
    from deadringer.detectors import DETECTORS
    from deadringer.evaluate import metrics
    from deadringer.ops import MAIN_VIEWS, VIEWS, available_views
    _, mixed = load(data)
    seeds = sorted({e["seed"] for e in mixed})
    split = split or seeds[len(seeds) // 2 - 1]
    every = [e for f in train for e in load(f)[1]] + [e for e in mixed if e["seed"] <= split]
    tr = [e for e in every if e["path"] == "syscall"]
    te = [e for e in mixed if e["seed"] > split]
    fam = lambda e: e["program"].split("-")[0]  # noqa: E731
    paths = [p for p in ("syscall", "uring", "uringq", "sqpoll") if any(e["path"] == p for e in te)]
    yt = np.array([e["label"] for e in te])
    rows = []
    for regime, v in [(r, v) for r in ("syscall", "all") for v in [v for v in VIEWS if v in available_views(te[0]) and all(v in available_views(e) for e in tr[:1])]]:
        use = tr if regime == "syscall" else every
        y = np.array([e["label"] for e in use])
        X, Xt = [VIEWS[v](e) for e in use], [VIEWS[v](e) for e in te]
        for det in ("LR", "RF", "STIDE"):
            pred = DETECTORS[det]().fit(X, y).predict(Xt)
            for f in sorted({fam(e) for e in te}) + ["all"]:
                for p in paths:
                    k = np.array([e["path"] == p and f in ("all", fam(e)) for e in te])
                    if k.any():
                        rows.append({"view": v, "train": regime, "detector": det, "program": f, "path": p,
                                     **metrics(yt[k], pred[k])})
            print(f"train={regime} {v} {det} done", flush=True)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps({"split": split, "train": len(tr), "train_all": len(every), "test": len(te), "rows": rows}, indent=1))
    print(f"\ntrained on {len(tr)} syscall-path episodes (+all: {len(every)} on every path), tested on {len(te)} (seeds after {split})")
    print(f"accuracy / false-positive rate\n{'':<32}" + "".join(f"{p:>14}" for p in paths))
    cells = defaultdict(dict)
    for r in rows:
        cells[f"{r['program']} {r['detector']} {r['view']}" + (" +all" if r["train"] == "all" else "")][r["path"]] = f"{r['accuracy']:.2f} / {r['fpr']:.2f}"
    for k, c in cells.items():
        print(f"{k:<32}" + "".join(f"{c.get(p, '-'):>14}" for p in paths))


ALL = ["fio", "qemu", "postgres", "tigerbeetle", "node"]

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("record")
    c.add_argument("-o", "--out", default="data/real.jsonl.gz")
    c.add_argument("--seeds", type=int, default=6)
    c.add_argument("--pg", help="PostgreSQL 18 prefix, for example /usr")
    c.add_argument("--first-seed", type=int, default=1)
    c.add_argument("--with-workload", action="store_true", help="add benign and attack scripts beside each run")
    c.add_argument("--programs", nargs="+", default=ALL, choices=ALL)
    c.add_argument("--tigerbeetle", help="path of the tigerbeetle binary")
    c.add_argument("--tb-client", help="tigerbeetle-node package (default: node_modules beside the binary)")
    c = sub.add_parser("probe", help="run every program once without a sensor")
    c.add_argument("--pg")
    c.add_argument("--tigerbeetle")
    c.add_argument("--tb-client")
    c.add_argument("--programs", nargs="+", default=ALL, choices=ALL)
    c = sub.add_parser("analyse")
    c.add_argument("data")
    c.add_argument("--train", default="data/pilot.jsonl.gz")
    c.add_argument("-o", "--out", default="docs/results/real_programs.json")
    c = sub.add_parser("evaluate", help="detectors on real programs with scripts beside them")
    c.add_argument("data")
    c.add_argument("--train", nargs="+", default=["data/pilot.jsonl.gz"], help="synthetic recordings added to training")
    c.add_argument("--split", type=int, help="last seed used for training (default: half)")
    c.add_argument("-o", "--out", default="docs/results/real_mixed_eval.json")
    a = ap.parse_args()
    if a.cmd == "evaluate":
        evaluate_mixed(a.data, a.train, a.out, a.split)
        raise SystemExit
    if a.cmd == "probe":
        probe(a.pg, a.tigerbeetle, a.programs, a.tb_client)
        raise SystemExit
    if a.cmd == "record":
        record_all(a.out, a.seeds, a.pg, a.first_seed, a.with_workload, a.programs, a.tigerbeetle, a.tb_client)
    else:
        analyse(a.data, a.train, a.out)
