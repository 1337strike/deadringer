"""Everything that needs a GPU or a fast network, in one go: the Colab side of the paper.

    python experiments/run_all.py --data /content/data --store /content/drive/MyDrive/deadringer --hours 10

Work that waits for the network runs beside work that needs the GPU, so that a paid GPU does not idle:

    data      WordPress, DongTing, ADFA-LD, FHIDS, PLAID, Linux HIDS 2026; LID-DS 2021; CasinoLimit
    cpu       audit, classic detectors, alarm rates per scenario (once the data is there)
    gpu       sequence models, SVM and XGBoost: one seed of everything first, then three, then the live
              windows, then five. Stopping early costs seeds, never a whole experiment.

--store keeps what must survive the session (converted data, results). Run it again after a
disconnect: finished work is skipped. After --hours nothing new starts. A step that fails is reported at
the end with the tail of its log, and does not stop the others. Results: STORE/results, and
STORE/deadringer-results.zip.
"""

import argparse
import gzip
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ["WORDPRESS", "LINUXHIDS26", "DONGTING", "ADFA"]
LANES = [["CNN", "BERT"], ["Transformer", "DeepLog"], ["GRU", "SVM"], ["LSTM", "XGB"]]  # models that share a process slot
VIEWS = ["syscall", "unified", "object"]
KEPT = ["linuxhids26.jsonl.gz", "lidds2021.jsonl.gz", "casinolimit.jsonl.gz"]  # small enough for Drive, slow to make


def merge(files):
    res = {"paired": [], "public": []}
    for f in files:
        r = json.loads(f.read_text())
        res["paired"] += r["paired"]
        res["public"] += r["public"]
    return res


def trained(file, kind, model, seeds):
    """Does this result file hold everything of a "paired" or "public" step? Not asked of LID-DS, which can grow."""
    if kind == "lidds" or not file.exists():
        return False
    res, seeds = json.loads(file.read_text()), range(1 if model == "SVM" else seeds)  # the SVM has no random part
    if kind == "paired":
        want = {(v, r, s) for v in VIEWS for r in ("syscall", "all") for s in seeds}
        return want <= {(r["view"], r.get("train"), r["seed"]) for r in res["paired"] if r["model"] == model}
    return {(d, s) for d in PUBLIC for s in seeds} <= {(r["dataset"], r["seed"]) for r in res["public"] if r["model"] == model}


def readable(f):
    """Is this gzip file whole?"""
    try:
        with gzip.open(f) as h:
            while h.read(1 << 24):
                pass
        return True
    except (OSError, EOFError):
        return False


def complete(files):
    """Only models that exist for every view: a comparison of views needs all of them."""
    files = sorted(files)
    n = {}
    for f in files:
        n.setdefault(f.stem.split("-")[0], []).append(f)
    return [f for f in files if len(n[f.stem.split("-")[0]]) == len(VIEWS)]


class Run:
    def __init__(self, a):
        self.a, self.t0, self.until = a, time.time(), time.time() + 3600 * a.hours
        self.data, self.keep, self.out = a.data, a.store / "data", a.store / "results"
        self.logs, self.deep = self.out / "logs", self.out / "deep"
        for d in (self.data, self.keep, self.out, self.logs, self.deep):
            d.mkdir(parents=True, exist_ok=True)
        self.status_file = self.out / "status.json"
        self.status = json.loads(self.status_file.read_text()) if self.status_file.exists() else {}
        self.cap = ["--cap", 40] if a.small else []
        self.lock, self.running, self.failed = threading.Lock(), {}, {}
        self.ready = {k: threading.Event() for k in ("public", "lidds")}
        self.commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()

    def say(self, text):
        print(f"[{(time.time() - self.t0) / 60:6.1f} min] {text}", flush=True)

    def step(self, name, *args, key=None, env=None):
        """Run one command with its own log. With a key, skip it if it succeeded before with the same key."""
        if key is not None and self.status.get(name, {}).get("key") == key and self.status[name]["ok"]:
            self.say(f"{name}: done before")
            return True
        t, log = time.time(), self.logs / f"{name}.log"
        with self.lock:
            self.running[name] = t
        self.say(f"{name}: start")
        with open(log, "a") as f:
            f.write(f"\n=== {time.ctime()} commit {self.commit}: {' '.join(map(str, args))}\n")
            f.flush()
            code = subprocess.run([sys.executable, "-u", *map(str, args)], cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                                  env={**os.environ, **(env or {})}).returncode
            if code < 0:
                f.write(f"\nkilled by signal {-code}" + (": out of memory, most likely\n" if code == -9 else "\n"))
        minutes = (time.time() - t) / 60
        with self.lock:
            del self.running[name]
            self.status[name] = {"ok": code == 0, "key": key, "minutes": round(minutes, 1), "commit": self.commit, "ended": time.ctime()}
            self.failed.pop(name, None)
            if code:
                self.failed[name] = log
            self.status_file.write_text(json.dumps(self.status, indent=1))
        self.say(f"{name}: {'ok' if code == 0 else 'FAILED'} after {minutes:.1f} min" + (f"\n    {tail(log, 1)}" if code else ""))
        return code == 0

    def key(self):
        return " ".join(f"{f.name}:{f.stat().st_size}" for f in (self.data / n for n in KEPT[:2]) if f.exists())

    # ---------------------------------------------------------------- data
    def from_store(self, name):
        src, dst = self.keep / name, self.data / name
        if src.exists() and (not dst.exists() or dst.stat().st_size != src.stat().st_size):
            shutil.copyfile(src, dst)
        if dst.exists() and not readable(dst):
            self.say(f"{name} in {self.keep} is damaged: it is made again")
            dst.unlink()

    def to_store(self, name):
        src, dst = self.data / name, self.keep / name
        if src.exists() and (not dst.exists() or dst.stat().st_size != src.stat().st_size):
            shutil.copyfile(src, str(dst) + ".part")
            os.replace(str(dst) + ".part", dst)

    def public(self):
        try:
            self.from_store("linuxhids26.jsonl.gz")
            for _ in range(2):
                if self.step("fetch_public", "experiments/public_data.py", "fetch", "--cache", self.data, *([] if self.a.small else ["--big"])):
                    break
            self.to_store("linuxhids26.jsonl.gz")
        finally:
            self.ready["public"].set()

    def lidds(self):
        """Straight into the store: every finished scenario survives the session. Archives that were downloaded by
        hand into STORE/lidds_raw are used instead of the authors' page."""
        raw = self.a.store / "lidds_raw"
        by_hand, dst = ["--from", raw] if raw.is_dir() and any(raw.glob("*.zip")) else [], self.keep / "lidds2021.jsonl.gz"
        try:
            for _ in range(2):
                size = dst.stat().st_size if dst.exists() else 0
                if self.step("fetch_lidds", "experiments/lidds.py", "convert", *by_hand, "-o", dst,
                             "--until", self.t0 + 0.6 * 3600 * self.a.hours):
                    break
                if not dst.exists() or dst.stat().st_size == size:  # nothing came: a second try would not help
                    break
            self.from_store("lidds2021.jsonl.gz")
            if (self.keep / "lidds2021_report.json").exists():  # what was read, kept and unreadable per scenario
                shutil.copyfile(self.keep / "lidds2021_report.json", self.out / "lidds2021_report.json")
        finally:
            self.ready["lidds"].set()

    def casino(self):
        self.from_store("casinolimit.jsonl.gz")
        if not (self.data / "casinolimit.jsonl.gz").exists():
            tmp = self.data / "casinolimit"
            if not self.step("fetch_casinolimit", "experiments/casinolimit.py", "fetch", "--cache", tmp):
                return
            shutil.move(tmp / "casinolimit.jsonl.gz", self.data / "casinolimit.jsonl.gz")
            shutil.rmtree(tmp)
            self.to_store("casinolimit.jsonl.gz")
        self.step("casinolimit", "experiments/casinolimit.py", "analyse", "--cache", self.data, "--out", self.out / "casinolimit_exposure.json")

    # ---------------------------------------------------------------- classic detectors
    def classic(self, cmd):
        for e in self.ready.values():
            e.wait()
        self.step(cmd, "experiments/public_data.py", cmd, "--cache", self.data, "--out", self.out, *self.cap, key=self.key())

    # ---------------------------------------------------------------- sequence models
    def lane(self, models):
        todo = []
        for seeds in (1, 3, 5):
            if seeds <= self.a.seeds or seeds == 1:
                todo += [(kind, m, seeds) for kind in ("paired", "public", "lidds") for m in models]
            if seeds == 3 or self.a.seeds < 3:
                todo += [("windows", m, 0) for m in models if m not in ("SVM", "XGB") and ("windows", m, 0) not in todo]
        todo += [("fold", m, 0) for m in models if m not in ("SVM", "XGB")]
        again = set()
        while todo and time.time() < self.until:
            job = next((j for j in todo if self.ready.get(j[0]) is None or self.ready[j[0]].is_set()), None)
            if job is None:
                time.sleep(5)
                continue
            todo.remove(job)
            kind, m, seeds = job
            if kind in ("windows", "fold"):
                self.models(m, fold=kind == "fold")
                continue
            if trained(self.deep / f"{m}.json", kind, m, seeds):
                self.say(f"{m}_{kind}_{seeds}seeds: done before")
                continue
            what = {"paired": ["--skip-public"], "public": ["--skip-paired", "--datasets", *PUBLIC],
                    "lidds": ["--skip-paired", "--datasets", "LIDDS21"]}[kind]
            ok = self.step(f"{m}_{kind}_{seeds}seeds", "experiments/deep_models.py", "--cache", self.data, "--models", m, "--seeds", seeds,
                      "--epochs", self.a.epochs, "--views", *VIEWS, "--regimes", "syscall", "all", "--until", self.until,
                      "--out", self.deep / f"{m}.json", *self.cap, *what, *(["--train", *self.a.train] if self.a.train else []),
                      *(["--test", *self.a.test] if self.a.test else []), env={"OMP_NUM_THREADS": "2"})
            if not ok and job not in again:  # out of memory, most likely: once more, after the others
                again.add(job)
                todo.append(job)

    def models(self, m, fold=False):
        """Models for the live windows: every view learns from the same recordings, as laptop.sh does for LR, RF, XGB.
        With fold, repetitions are folded before a long input is cut (deadringer/deep.py); kept apart from the others."""
        x = "_fold" if fold else ""
        recs = self.a.train or [f"data/{f}.jsonl.gz" for f in ("laptop_train", "laptop_real", "laptop_real_mixed")]
        for regime in ("syscall", "all"):
            for view in VIEWS:
                out = self.a.store / f"models{x}" / regime / f"{m.lower()}-{view}.joblib"
                if not out.exists() and time.time() < self.until:
                    out.parent.mkdir(parents=True, exist_ok=True)
                    self.step(f"train{x}_{regime}_{m}_{view}", "-m", "deadringer", "train", *recs, "--detector", m, "--view", view,
                              "--paths", regime, "--epochs", self.a.epochs, "-o", out, *(["--fold"] if fold else []), env={"OMP_NUM_THREADS": "2"})

    def windows(self):
        for x in ("", "_fold"):
            for regime in ("syscall", "all"):
                ms = complete((self.a.store / f"models{x}" / regime).glob("*.joblib"))
                if ms:
                    self.step(f"windows{x}_{regime}", "experiments/watch_eval.py", "score", self.a.windows, "-m", *ms, "--fpr", "0.05",
                              "-o", self.out / f"watch_eval_deep{x}_{regime}", key=" ".join(f.name for f in ms))

    # ---------------------------------------------------------------- all of it
    def beat(self, stop):
        while not stop.wait(300):
            with self.lock:
                now = dict(self.running)
            left = max(0, (self.until - time.time()) / 3600)
            self.say(f"running, {left:.1f} h left: " + "; ".join(f"{n} ({(time.time() - t) / 60:.0f} min)" for n, t in now.items()))
            for n in now:
                if n.startswith("fetch"):
                    self.say("    " + tail(self.logs / (n + ".log"), 4 if "lidds" in n else 1).replace("\n", "\n    "))

    def pack(self):
        files = sorted(self.deep.glob("*.json"))
        if files:
            (self.out / "deep_models.json").write_text(json.dumps(merge(files)))
        zip_ = shutil.make_archive(str(self.data / "deadringer-results"), "zip", self.a.store, "results")
        shutil.copyfile(zip_, self.a.store / "deadringer-results.zip")
        return self.a.store / "deadringer-results.zip"

    def go(self):
        self.say(f"commit {self.commit}; results in {self.out}; nothing new starts after {self.a.hours} h")
        jobs = [self.public, self.casino, self.lidds, lambda: [self.classic("audit"), self.classic("evaluate")],
                lambda: self.classic("scenarios"), *[lambda x=x: self.lane(x) for x in LANES]]
        if self.a.data_only:
            jobs = jobs[:3]
        stop = threading.Event()
        threading.Thread(target=self.beat, args=(stop,), daemon=True).start()
        threads = [threading.Thread(target=self.guard, args=(j,)) for j in jobs]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if not self.a.data_only:
            self.windows()
        stop.set()
        f = self.pack()
        self.say(f"finished. {f} ({f.stat().st_size / 1e6:.1f} MB)")
        self.report()
        for n, log in self.failed.items():
            print(f"\n--- FAILED {n}: the end of its log\n{tail(log, 12)}")
        return not self.failed

    def guard(self, job):
        try:
            job()
        except Exception as e:  # one broken part must not take the others with it
            log = self.logs / "run_all.log"
            with open(log, "a") as f:
                f.write(f"{type(e).__name__}: {e}\n")
            self.failed[f"run_all ({type(e).__name__})"] = log
            self.say(f"internal error: {type(e).__name__}: {e}")

    def report(self):
        audit = self.out / "public_audit.json"
        if audit.exists():
            print("\npublic datasets:", ", ".join(f"{d['dataset']} {d['benign']}+{d['attack']}" for d in json.loads(audit.read_text())["datasets"]))
        f = self.out / "deep_models.json"
        if f.exists():
            r = json.loads(f.read_text())
            for part, col in (("paired", "view"), ("public", "dataset")):
                n = {}
                for x in r[part]:
                    n.setdefault((x["model"], x[col]), set()).add(x["seed"])
                print(f"seeds done, {part}: " + ", ".join(f"{m}/{c} {len(s)}" for (m, c), s in sorted(n.items())))


def tail(f, n):
    return "\n".join(f.read_text(errors="replace").rstrip().splitlines()[-n:]) if f.exists() else ""


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--data", type=Path, default=Path.home() / "deadringer-data", help="fast local disk")
    p.add_argument("--store", type=Path, required=True, help="what survives the session, for example Google Drive")
    p.add_argument("--hours", type=float, default=10)
    p.add_argument("--seeds", type=int, default=5, choices=[1, 3, 5])
    p.add_argument("--epochs", type=int, default=12)
    p.add_argument("--data-only", action="store_true", help="only download and convert; needs no GPU")
    p.add_argument("--small", action="store_true", help="a test of the pipeline: without the 2026 dataset, 40 traces per class")
    p.add_argument("--train", nargs="+", help="paired recordings to train on (default: the laptop's)")
    p.add_argument("--test", nargs="+")
    p.add_argument("--windows", default="data/laptop_watch_main.jsonl.gz")
    a = p.parse_args()
    a.data, a.store = a.data.resolve(), a.store.resolve()
    sys.exit(0 if Run(a).go() else 1)


if __name__ == "__main__":
    main()
