"""Public system call datasets: fetch, audit, and move their I/O to io_uring.

    python experiments/public_data.py fetch    --cache ~/deadringer-data [--big] [--lidds]
    python experiments/public_data.py audit    --cache ~/deadringer-data
    python experiments/public_data.py validate                 # is the rewrite faithful?
    python experiments/public_data.py evaluate --cache ~/deadringer-data
    python experiments/public_data.py scenarios --cache ~/deadringer-data   # LID-DS 2021 and the 2026 dataset
    python experiments/public_data.py retrain   --cache ~/deadringer-data   # LID-DS 2021: train on moved traces, too

Every dataset has a role (ROLE): LID-DS 2021 carries the argument, WordPress and the 2026
dataset support it, ADFA-LD and DongTing allow comparison with earlier work. FHIDS and
PLAID are audited, because what the audit finds in them is a result, but no detector is
judged on them unless --audit-only-too is given.

No dataset is redistributed here. Each one is downloaded from its publisher at a
pinned version. Every trace becomes (tokens, label, group); a group never sits on
both sides of a split.
"""

import argparse
import gzip
import json
import re
import subprocess
import sys
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).parent.parent))
from deadringer.ops import SEMANTIC  # noqa: E402
from deadringer.tables import SYSCALLS  # noqa: E402

GIT = {"FHIDS": ("https://github.com/yaozhiweics/syscall-dataset-1", "3b80fba5123f6efdbb2c8077879db2cba8637ecd"),
       "WORDPRESS": ("https://github.com/Carmofrasao/hids-docker", "f0a90465c39991bd94ba782f8ccb7b03c41791ae")}
ZENODO = {"npz.zip": "https://zenodo.org/api/records/6627050/files/npz.zip/content"}
LINUXHIDS26 = ("https://github.com/TYLkhjy/A-Linux-HIDS-dataset", "d08272ec06cf8c23826d08154f047172884084ad")
INFO = {"FHIDS": "2023, eBPF, six services", "WORDPRESS": "2024, sysdig, ten vulnerable plugins",
        "LINUXHIDS26": "2026, sysdig, 15 desktop scenarios, CVE and malware attacks",
        "ADFA": "2013, auditd, the classic benchmark (via DongTing)",
        "DONGTING": "2022, strace, kernel bug triggers", "PLAID": "2021, strace, distributed in DongTing",
        "LIDDS21": "2021 (report 2023), sysdig, 15 container scenarios with real exploits, Leipzig University"}


def fetch(cache, big=False, lidds=False):
    """big: also the 2026 dataset (4.4 GB download, about 10 minutes to convert).
    lidds: also LID-DS 2021, from its authors' share, one scenario at a time (lidds.py)."""
    cache.mkdir(parents=True, exist_ok=True)
    for name, (url, commit) in GIT.items():
        d = cache / name
        if not d.exists():
            subprocess.run(["git", "clone", "-q", "--filter=blob:none", url, str(d)], check=True)
        subprocess.run(["git", "-C", str(d), "checkout", "-q", commit], check=True)
    for name, url in ZENODO.items():
        if not (cache / name).exists():
            urllib.request.urlretrieve(url, cache / (name + ".part"))
            (cache / (name + ".part")).rename(cache / name)  # a half download never looks like a whole one
    if not (cache / "npz" / "npz" / "Adfa.npz").exists():  # unpacking to Drive again is slow
        with zipfile.ZipFile(cache / "npz.zip") as z:
            z.extractall(cache / "npz")
    if big and not (cache / "linuxhids26.jsonl.gz").exists():
        d = cache / "LINUXHIDS26"
        if not d.exists():
            subprocess.run(["git", "clone", "-q", "--depth", "1", LINUXHIDS26[0], str(d)], check=True)
        here = Path(__file__).parent
        subprocess.run([sys.executable, str(here / "linuxhids26.py"), str(d), "-o", str(cache / "part.linuxhids26.jsonl.gz")],
                       check=True)
        (cache / "part.linuxhids26.jsonl.gz").rename(cache / "linuxhids26.jsonl.gz")
    if lidds:  # resumes by scenario, so a run that stopped carries on
        here = Path(__file__).parent
        r = subprocess.run([sys.executable, str(here / "lidds.py"), "convert", "-o", str(cache / "lidds2021.jsonl.gz")])
        if r.returncode:  # the other datasets are still usable
            print("LID-DS 2021 was not fetched completely; what was converted is kept. Run the cell again to continue.")


# ------------------------------------------------------------------ loaders
def load_fhids(cache):
    for f in sorted((cache / "FHIDS" / "FHIDS").glob("*/*/*.txt")):
        yield f.read_text(errors="replace").split(), int(f.parts[-3] == "attack"), f.parts[-2]


def load_wordpress(cache):
    name = re.compile(r"^([a-z_][a-z0-9_]*)(?: |$)")
    for f in sorted((cache / "WORDPRESS" / "wordpress").glob("*/*.log")):
        with open(f, errors="replace") as h:
            t = [m[1] for m in map(name.match, h) if m]
        yield t, int(f.parts[-2] == "exec"), f.stem.rsplit("-", 1)[0]


def _npz(path):
    # Sequences are stored as number + 1. Order: train, validation, normal test, abnormal test.
    parts = np.load(path, allow_pickle=True)["arr_0"]
    return [[[SYSCALLS.get(int(x) - 1, f"sys_{int(x) - 1}") for x in s] for s in p] for p in parts]


def load_dongting(cache):
    d = cache / "npz" / "npz"
    normal, bad = _npz(d / "DT-Normal.npz"), _npz(d / "DT-Abnormal.npz")
    for t in normal[0] + normal[1] + normal[2]:
        yield t, 0, ""
    for t in bad[0] + bad[1] + bad[3]:
        yield t, 1, ""


def load_plaid(cache):
    p = _npz(cache / "npz" / "npz" / "Plaid.npz")
    for t in p[0] + p[1] + p[2]:
        yield t, 0, ""
    for t in p[3]:
        yield t, 1, ""


def load_adfa(cache):
    p = _npz(cache / "npz" / "npz" / "Adfa.npz")
    for t in p[0] + p[1] + p[2]:
        yield t, 0, ""
    for t in p[3]:
        yield t, 1, ""


def program(stem):
    """emacs_20251205_110256 -> emacs, CVE-2025-32433-07 -> CVE-2025-32433, CVE-2023-2640_004_1113 -> CVE-2023-2640."""
    while not re.search(r"CVE-\d{4}-\d{4,7}$", stem):
        new = re.sub(r"[-_.]\d+$", "", stem)
        if new == stem:
            break
        stem = new
    return stem


def load_linuxhids26(cache, per_thread=500, keep=20000):
    """A Sysdig capture covers the whole host. Threads follow each other in the order they
    first appear, each with its first per_thread calls in time order. Group: the program
    or exploit, so all captures of one program fall on one side of a split."""
    f = cache / "linuxhids26.jsonl.gz"
    if not f.exists():
        return
    with gzip.open(f, "rt") as h:
        for line in h:
            r = json.loads(line)
            threads = {}
            for tid, x in zip(r["tids"], r["tokens"]):
                c = threads.setdefault(tid, [])
                if len(c) < per_thread:
                    c.append(sys.intern(x))  # one copy of each name: these are 100 M calls
            t = [x for c in threads.values() for x in c][:keep]
            stem = program(Path(r["file"]).stem)
            yield t, r["label"], f"{r['scenario']}/{stem}"


def load_lidds21(cache, per_thread=500, keep=20000):
    """LID-DS 2021, converted by lidds.py: threads one after another, each with its first
    per_thread calls, as for the 2026 dataset. Group: the scenario. Every scenario has normal and
    attack recordings, so the main evaluation splits by recording and "scenarios" also holds out
    whole scenarios."""
    f = cache / "lidds2021.jsonl.gz"
    if not f.exists():
        return
    with gzip.open(f, "rt") as h:
        for line in h:
            r = json.loads(line)
            threads = {}
            for tid, x in zip(r["tids"], r["tokens"]):
                c = threads.setdefault(tid, [])
                if len(c) < per_thread:
                    c.append(sys.intern(x))
            yield [x for c in threads.values() for x in c][:keep], r["label"], r["scenario"]


LOADERS = {"FHIDS": load_fhids, "WORDPRESS": load_wordpress, "DONGTING": load_dongting, "PLAID": load_plaid,
           "ADFA": load_adfa, "LINUXHIDS26": load_linuxhids26, "LIDDS21": load_lidds21}
# main: carries the argument. support: recent, with caveats (small; a preprint). classic: old, for comparison
# with earlier work. audit: audited only. FHIDS has no paper that we could find, and every kept PLAID attack
# also occurs in FHIDS; both are mostly duplicates.
ROLE = {"LIDDS21": "main", "WORDPRESS": "support", "LINUXHIDS26": "support", "DONGTING": "classic", "ADFA": "classic",
        "FHIDS": "audit", "PLAID": "audit"}
ROLES = ["main", "support", "classic", "audit"]
BY_GROUP = {"LINUXHIDS26"}  # many captures of one program: keep each program on one side of a split
LIMIT = {"LINUXHIDS26": 20000, "LIDDS21": 20000}  # calls per trace given to the detectors; 4000 elsewhere


def by_role(names):
    """Main dataset first, audited-only ones last; otherwise in the given order."""
    return sorted(names, key=lambda n: ROLES.index(ROLE.get(n, "support")))


def judged(name, audit_only_too=False):
    """Are detectors judged on this dataset?"""
    return audit_only_too or ROLE.get(name) != "audit"


def load(name, cache):
    return list(LOADERS[name](cache))


def family(tokens):
    """Traces equal after collapsing repeats are one family."""
    return " ".join(x for i, x in enumerate(tokens) if i == 0 or tokens[i - 1] != x)


def clean(rows):
    """Drop short traces, exact duplicates, and traces that carry both labels."""
    rows = [(t, y, g) for t, y, g in rows if len(t) >= 8]
    labels = defaultdict(set)
    for t, y, _ in rows:
        labels[family(t)].add(y)
    seen, out = set(), []
    for t, y, g in rows:
        k = " ".join(t)
        if len(labels[family(t)]) == 1 and k not in seen:
            seen.add(k)
            out.append((t, y, g))
    return out


# ------------------------------------------------------------------ the rewrite
MOVABLE = {k[2:] for k in SEMANTIC if k[0] == "s" and any(u[0] == "u" and SEMANTIC[u] == SEMANTIC[k] for u in SEMANTIC)}
MOVABLE -= {x for x in MOVABLE if SEMANTIC["s:" + x] in ("poll", "sleep")}
DATA = {x for x in MOVABLE if SEMANTIC["s:" + x] in ("read", "write", "sync", "send", "recv")}


def listing_calls(tokens):
    """Opens, stats and closes that serve a directory listing. io_uring cannot list directories."""
    keep = set()
    for i, t in enumerate(tokens):
        if t not in ("getdents", "getdents64"):
            continue
        k = i - 1
        while k >= 0 and i - k <= 4 and SEMANTIC.get("s:" + tokens[k]) != "open":
            if SEMANTIC.get("s:" + tokens[k]) == "stat":
                keep.add(k)
            k -= 1
        if k >= 0 and SEMANTIC.get("s:" + tokens[k]) == "open":
            keep.add(k)
        for k in range(i + 1, min(i + 4, len(tokens))):
            if tokens[k] == "close":
                keep.add(k)
                break
    return keep


def rewrite(tokens, how):
    """What a syscall monitor would record if the program did its I/O through io_uring.

    data          reads, writes, syncs, sends and receives move; one io_uring_enter each
    all           every file and network call that has an io_uring operation moves
    ...-sqpoll    a kernel thread submits, so no io_uring_enter remains
    """
    move, polled = (DATA if how.startswith("data") else MOVABLE), how.endswith("-sqpoll")
    if not any(t in move for t in tokens):
        return list(tokens)
    keep = listing_calls(tokens)
    out, started = [], False
    for i, t in enumerate(tokens):
        if t not in move or i in keep:
            out.append(t)
            continue
        if not started:
            out += ["io_uring_setup", "mmap", "mmap"]
            started = True
        if not polled:
            out.append("io_uring_enter")
    return out


REWRITES = ["data", "data-sqpoll", "all", "all-sqpoll"]


# ------------------------------------------------------------------ audit
def shortcut_features(t):
    return [np.log1p(len(t)), len(set(t))]


def grouped_folds(rows, k=5, by_group=False):
    from sklearn.model_selection import StratifiedGroupKFold
    y = np.array([r[1] for r in rows])
    fam = {}
    g = [fam.setdefault(r[2] if by_group else family(r[0]), len(fam)) for r in rows]
    return y, list(StratifiedGroupKFold(k, shuffle=True, random_state=42).split(y, y, g))


def balanced(y, p):
    if len(set(y)) < 2:
        return None
    return float(np.mean([(p[y == c] == c).mean() for c in (0, 1)]))


def audit(cache, out):
    from sklearn.ensemble import RandomForestClassifier
    res, fams = [], {}
    print(f"{'dataset':<11}{'benign':>8}{'attack':>8}{'dup. benign':>13}{'dup. attack':>13}{'also benign':>13}{'(exact)':>9}"
          f"{'kept':>14}{'movable':>9}{'length only':>13}")
    for name, loader in LOADERS.items():
        raw = list(loader(cache))
        if not raw:
            print(f"{name:<11}not found in {cache}: skipped")
            continue
        r = {"dataset": name, "role": ROLE[name], "info": INFO[name]}
        for c, lab in ((0, "benign"), (1, "attack")):
            s = [" ".join(t) for t, y, _ in raw if y == c]
            r[lab], r["dup_" + lab] = len(s), 1 - len(set(s)) / len(s)
        a, b = ({family(t) for t, y, _ in raw if y == c} for c in (0, 1))
        exact = {" ".join(t) for t, y, _ in raw if y == 0}
        r["conflict_exact"] = sum(y == 1 and " ".join(t) in exact for t, y, _ in raw) / r["attack"]
        r["conflict"] = sum(y == 1 and family(t) in a & b for t, y, _ in raw) / r["attack"]
        rows = clean(raw)
        fams[name] = {c: {family(t) for t, y, _ in rows if y == c} for c in (0, 1)}
        r["kept_benign"], r["kept_attack"] = (sum(x[1] == c for x in rows) for c in (0, 1))
        r["movable"] = float(np.mean([np.mean([x in MOVABLE for x in t]) for t, _, _ in rows]))
        y, folds = grouped_folds(rows, by_group=name in BY_GROUP)
        X, p = np.array([shortcut_features(t) for t, _, _ in rows]), np.zeros(len(y), int)
        for tr, te in folds:
            p[te] = RandomForestClassifier(200, class_weight="balanced", min_samples_leaf=3,
                                           random_state=0).fit(X[tr], y[tr]).predict(X[te])
        r["length_only"] = balanced(y, p)
        res.append(r)
        kept = f"{r['kept_benign']}/{r['kept_attack']}"
        print(f"{name:<11}{r['benign']:>8}{r['attack']:>8}{r['dup_benign']:>13.1%}{r['dup_attack']:>13.1%}"
              f"{r['conflict']:>13.1%}{r['conflict_exact']:>9.1%}{kept:>14}{r['movable']:>9.1%}{r['length_only']:>13.3f}")
    shared = {f"{a} in {b}": {lab: len(fams[a][c] & fams[b][c]) / len(fams[a][c]) for c, lab in ((0, "benign"), (1, "attack"))}
              for a in fams for b in fams if a != b}
    Path(out).write_text(json.dumps({"datasets": res, "shared": shared}, indent=1))
    print("\nshared between datasets (share of the first one's kept traces, benign / attack)")
    for k, v in shared.items():
        if max(v.values()) > 0.01:
            print(f"  {k:<24}{v['benign']:>7.1%} / {v['attack']:.1%}")
    print("\nalso benign: attack traces that equal a benign one after collapsing repeats, or exactly; movable: calls with an io_uring operation;"
          "\nlength only: balanced accuracy from trace length and vocabulary size alone (0.5 = no shortcut)")


# ------------------------------------------------------------------ validation against real recordings
def validate(pilot, real, out):
    from deadringer.collect import load
    from deadringer.ops import view_syscall

    def grams(t):
        return Counter(tuple(t[i:i + n]) for n in (1, 2, 3) for i in range(len(t) - n + 1))

    def sim(a, b):
        a, b = grams(a), grams(b)
        return sum((a & b).values()) / max(1, sum((a | b).values()))
    res = []
    print(f"{'recordings':<22}{'rewrite':<13}{'recorded path':<15}{'unchanged trace':>16}{'rewritten trace':>16}")
    for label, file, key, pairs in (("synthetic programs", pilot, "pair", (("all", "uring"), ("all-sqpoll", "sqpoll"))),
                                    ("fio", real, "pair", (("data", "uring"), ("data-sqpoll", "sqpoll")))):
        eps = {(e[key], e["path"]): e for e in load(file)[1] if label != "fio" or e[key].startswith("fio")}
        for how, path in pairs:
            ids = [k for k, p in eps if p == path]
            a = [view_syscall(eps[k, "syscall"]) for k in ids]
            b = [view_syscall(eps[k, path]) for k in ids]
            r = {"recordings": label, "rewrite": how, "path": path, "n": len(ids),
                 "before": float(np.mean([sim(x, z) for x, z in zip(a, b)])),
                 "after": float(np.mean([sim(rewrite(x, how), z) for x, z in zip(a, b)]))}
            res.append(r)
            print(f"{label:<22}{how:<13}{path:<15}{r['before']:>16.3f}{r['after']:>16.3f}")
    Path(out).write_text(json.dumps(res, indent=1))


# ------------------------------------------------------------------ evaluation
def sample(cache, cap):
    """The cleaned datasets, at most cap traces per class. All present datasets are drawn from one generator, so the
    sample of one is the same in evaluate and retrain only if the same datasets are in the cache."""
    data = {n: clean(list(f(cache))) for n, f in LOADERS.items()}
    data = {n: rows for n, rows in data.items() if rows}
    rng = np.random.default_rng(42)
    for n, rows in data.items():
        keep = []
        for c in (0, 1):
            i = [k for k, r in enumerate(rows) if r[1] == c]
            keep += sorted(rng.permutation(i)[:cap])
        data[n] = [(r[0][:LIMIT.get(n, 4000)], r[1], r[2]) for r in (rows[k] for k in keep)]
    return data


def evaluate(cache, out, cap, audit_only_too=False):
    from deadringer.detectors import DETECTORS
    from deadringer.evaluate import metrics
    data = sample(cache, cap)
    # Only now: the samples are drawn from one generator, so leaving a dataset out must not change the others'.
    data = {n: data[n] for n in by_role(data) if judged(n, audit_only_too)}
    own, cross, no_io = [], [], []
    for n, rows in data.items():
        y, folds = grouped_folds(rows, by_group=n in BY_GROUP)
        X = [r[0] for r in rows]
        variants = {"original": X, **{h: [rewrite(t, h) for t in X] for h in REWRITES}}
        for det, make in DETECTORS.items():
            pred = {v: np.zeros(len(y), int) for v in variants}
            for tr, te in folds:
                d = make()
                if hasattr(d, "clf") and "class_weight" in d.clf.get_params():
                    d.clf.set_params(class_weight="balanced")
                d.fit([X[i] for i in tr], y[tr])
                for v, Z in variants.items():
                    pred[v][te] = d.predict([Z[i] for i in te])
            hit = (y == 1) & (pred["original"] == 1)
            if hasattr(d, "clf") and det in ("LR", "RF"):  # is the label visible without any I/O call?
                Z, p = [[c for c in t if c not in MOVABLE] or ["none"] for t in X], np.zeros(len(y), int)
                for tr, te in folds:
                    d = make()
                    d.clf.set_params(class_weight="balanced")
                    p[te] = d.fit([Z[i] for i in tr], y[tr]).predict([Z[i] for i in te])
                no_io.append({"dataset": n, "detector": det, "ba": balanced(y, p),
                              "ba_all_calls": balanced(y, pred["original"])})
            for v, p in pred.items():
                own.append({"dataset": n, "detector": det, "variant": v, **metrics(y, p), "ba": balanced(y, p),
                            "evaded": float((p[hit] == 0).mean()) if hit.any() else None})
        print(f"{n} done", flush=True)
    for det in ("LR", "RF"):
        for a in data:
            d = DETECTORS[det]()
            d.clf.set_params(class_weight="balanced")
            d.fit([r[0] for r in data[a]], np.array([r[1] for r in data[a]]))
            seen = {family(r[0]) for r in data[a]}
            for b in data:
                if a != b:
                    test = [r for r in data[b] if family(r[0]) not in seen]
                    y = np.array([r[1] for r in test])
                    p = d.predict([r[0] for r in test])
                    cross.append({"detector": det, "train": a, "test": b, **metrics(y, p), "ba": balanced(y, p)})
    res = {"cap": cap, "own": own, "cross": cross, "without_io_calls": no_io}
    Path(out).write_text(json.dumps(res, indent=1))
    report(res, audit_only_too)


def retrain(cache, out, cap, names=("LIDDS21",), detectors=("LR", "RF")):
    """Does training on moved traces bring the detection back? Same sample, folds and detectors as evaluate.

    trained on   original (as in evaluate) | moved: the same training traces after the rewrite | both: the two together
    tested on    original | moved

    Two different traces can become equal by the move. "twin" is the share of moved test traces with an equal one (after
    collapsing repeats) in the training folds, and the "no_twin" numbers leave those out, so that recognising a trace
    is not taken for detecting an attack."""
    from deadringer.detectors import DETECTORS
    from deadringer.evaluate import metrics
    data, res = sample(cache, cap), []
    for n in names:
        if n not in data:
            sys.exit(f"{n} is not in {cache}")
        y, folds = grouped_folds(data[n], by_group=n in BY_GROUP)
        X = [r[0] for r in data[n]]
        for how in ("all", "all-sqpoll"):
            M = [rewrite(t, how) for t in X]
            fam, twin = [family(t) for t in M], np.zeros(len(y), bool)
            for tr, te in folds:
                known = {fam[i] for i in tr}
                twin[te] = [fam[i] in known for i in te]
            for det in detectors:
                pred = {(a, b): np.zeros(len(y), int) for a in ("original", "moved", "both") for b in ("original", "moved")}
                for tr, te in folds:
                    for a, sets in (("original", [X]), ("moved", [M]), ("both", [X, M])):
                        d = DETECTORS[det]()
                        d.clf.set_params(class_weight="balanced")
                        d.fit([Z[i] for Z in sets for i in tr], np.concatenate([y[tr]] * len(sets)))
                        for b, Z in (("original", X), ("moved", M)):
                            pred[a, b][te] = d.predict([Z[i] for i in te])
                hit = (y == 1) & (pred["original", "original"] == 1)
                for (a, b), p in pred.items():
                    res.append({"dataset": n, "detector": det, "rewrite": how, "trained_on": a, "tested_on": b,
                                **metrics(y, p), "ba": balanced(y, p), "lost": float((p[hit] == 0).mean()),
                                "twin": float(twin.mean()), "ba_no_twin": balanced(y[~twin], p[~twin]),
                                "recall_no_twin": float(p[~twin & (y == 1)].mean()) if (~twin & (y == 1)).any() else None,
                                "fpr_no_twin": float(p[~twin & (y == 0)].mean()) if (~twin & (y == 0)).any() else None})
                Path(out).write_text(json.dumps(res, indent=1))  # after every detector: a broken session keeps the rest
                print(f"\n{n}, {det}, {how}: {twin.mean():.1%} of the moved traces have a twin in training\n"
                      f"{'trained on':<11}{'tested on':<11}{'recall':>8}{'FPR':>8}{'bal.acc':>9}{'lost':>8}{'bal.acc without twins':>23}")
                for x in res[-6:]:
                    print(f"{x['trained_on']:<11}{x['tested_on']:<11}{x['recall']:>8.3f}{x['fpr']:>8.3f}{x['ba']:>9.3f}"
                          f"{x['lost']:>8.1%}{x['ba_no_twin'] or float('nan'):>23.3f}", flush=True)


def scenarios(cache, out, name="LINUXHIDS26"):
    """Alarm rate per scenario and label, before and after the move, from grouped cross-validation. Where every
    scenario has both labels (LID-DS 2021), also with that scenario left out of training ("unseen")."""
    from deadringer.detectors import DETECTORS
    rows = [(r[0][:LIMIT.get(name, 4000)], r[1], r[2]) for r in clean(load(name, cache))]
    if not rows:
        print(f"{name} not found in {cache}: skipped")
        return
    y, folds = grouped_folds(rows, by_group=name in BY_GROUP)
    X = [r[0] for r in rows]
    scen = np.array([r[2].split("/")[0] for r in rows])
    both = {s for s in set(scen) if len(set(y[scen == s])) == 2}
    splits = {"seen": folds}
    if len(both) > 1:
        splits["unseen"] = [(np.flatnonzero(scen != s), np.flatnonzero(scen == s)) for s in sorted(set(scen))]
    moved, res = [rewrite(t, "all") for t in X], []
    for det in ("LR", "RF"):
        for split, parts in splits.items():
            pred = {v: np.zeros(len(y), int) for v in ("original", "all")}
            for tr, te in parts:
                d = DETECTORS[det]()
                d.clf.set_params(class_weight="balanced")
                d.fit([X[i] for i in tr], y[tr])
                pred["original"][te] = d.predict([X[i] for i in te])
                pred["all"][te] = d.predict([moved[i] for i in te])
            for sc in sorted(set(scen)):
                for c in sorted(set(y[scen == sc])):
                    k = (scen == sc) & (y == c)
                    res.append({"detector": det, "split": split, "scenario": sc, "label": int(c), "n": int(k.sum()),
                                **{v: float(p[k].mean()) for v, p in pred.items()}})
    Path(out).write_text(json.dumps(res, indent=1))
    for split in splits:
        print(f"\n{name}: share of recordings flagged, before and after moving their I/O to io_uring"
              + (" (scenario left out of training)" if split == "unseen" else ""))
        print(f"{'scenario':<28}{'label':>7}{'n':>6}" + "".join(f"{d + ' before':>12}{d + ' after':>11}" for d in ("LR", "RF")))
        for a in (r for r in res if r["split"] == split and r["detector"] == "LR"):
            b = next(r for r in res if r["detector"] == "RF" and all(r[k] == a[k] for k in ("split", "scenario", "label")))
            print(f"{a['scenario']:<28}{['benign', 'attack'][a['label']]:>7}{a['n']:>6}"
                  + "".join(f"{r['original']:>12.2f}{r['all']:>11.2f}" for r in (a, b)))


def report(res, audit_only_too=False):
    own, cross, no_io = res["own"], res["cross"], res["without_io_calls"]
    names = [n for n in by_role(dict.fromkeys(r["dataset"] for r in own)) if judged(n, audit_only_too)]
    own = [r for n in names for r in own if r["dataset"] == n]
    no_io = [r for n in names for r in no_io if r["dataset"] == n]
    print("\nwithin one dataset: detection rate / false-positive rate; evaded = detected attacks missed after the move")
    n = len(REWRITES) + 1
    print(f"{'':<22}" + "".join(f"{v:>14}" for v in ("original", *REWRITES)) + "   evaded per rewrite")
    for i in range(0, len(own), n):
        r = own[i:i + n]
        ev = "  ".join("-" if x["evaded"] is None else f"{x['evaded']:.0%}" for x in r[1:])
        print(f"{r[0]['dataset']:<13}{r[0]['detector']:<9}"
              + "".join(f"{x['recall']:>7.2f} / {x['fpr']:.2f}" for x in r) + "   " + ev)
    print("\nbalanced accuracy with all calls, and after deleting every movable I/O call from training and test")
    for r in no_io:
        print(f"{r['dataset']:<13}{r['detector']:<5}{r['ba_all_calls']:.3f}  {r['ba']:.3f}")
    print("\ntrain on one dataset, test on another: balanced accuracy")
    for det in ("LR", "RF"):
        print(f"{det:<13}" + "".join(f"{b:>13}" for b in names))
        for a in names:
            c = {x["test"]: x["ba"] for x in cross if x["detector"] == det and x["train"] == a}
            print(f"{a:<13}" + "".join(f"{c[b]:>13.3f}" if c.get(b) is not None else f"{'-':>13}" for b in names))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["fetch", "audit", "validate", "evaluate", "report", "scenarios", "retrain"])
    ap.add_argument("--cache", type=Path, default=Path.home() / "deadringer-data")
    ap.add_argument("--out", type=Path, default=Path("docs/results"))
    ap.add_argument("--cap", type=int, default=2000, help="traces per class and dataset")
    ap.add_argument("--pairs", default="data/pilot.jsonl.gz", help="validate: paired recordings (default: the VM's)")
    ap.add_argument("--real", default="data/real.jsonl.gz", help="validate: recordings of real programs (default: the VM's)")
    ap.add_argument("--big", action="store_true", help="fetch: also the 2026 dataset (4.4 GB)")
    ap.add_argument("--lidds", action="store_true", help="fetch: also LID-DS 2021 (large; converted scenario by scenario)")
    ap.add_argument("--datasets", nargs="+", default=["LIDDS21"], help="retrain: which datasets")
    ap.add_argument("--audit-only-too", action="store_true",
                    help="evaluate, report: also judge detectors on FHIDS and PLAID, which are otherwise only audited")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    if a.cmd == "fetch":
        fetch(a.cache, a.big, a.lidds)
    elif a.cmd == "audit":
        audit(a.cache, a.out / "public_audit.json")
    elif a.cmd == "validate":
        validate(a.pairs, a.real, a.out / "rewrite_validation.json")
    elif a.cmd == "scenarios":
        for name, file in (("LIDDS21", "lidds21_scenarios.json"), ("LINUXHIDS26", "linuxhids26_scenarios.json")):
            scenarios(a.cache, a.out / file, name)
    elif a.cmd == "retrain":
        retrain(a.cache, a.out / "public_retrain.json", a.cap, a.datasets)
    elif a.cmd == "report":
        report(json.loads((a.out / "public_evaluation.json").read_text()), a.audit_only_too)
    else:
        evaluate(a.cache, a.out / "public_evaluation.json", a.cap, a.audit_only_too)
