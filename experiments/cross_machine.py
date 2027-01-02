"""Does the result hold on another machine, and for an attack that the detector has never seen?

    python experiments/cross_machine.py            # ~6 minutes on two cores

Two machines recorded the same kind of scripts with different seeds: the laptop (bare metal, Arch
Linux, kernel 7.3) and an emulated VM (Ubuntu, kernel 7.0). Detectors learn on one and are judged on
the other, and on their own machine for reference.

    rows      every view, detector and training regime
    unseen    the harder question: one attack family is taken out of training altogether, and the
              detector is judged on that family's scripts and the benign ones of the test machine

Both machines run the same script generator, so this shows that the result does not depend on the
machine. It does not show how detectors do on attacks of another kind of software.
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deadringer.collect import ATTACKS_R1 as ATTACKS, PATHS, load  # noqa: E402
from deadringer.detectors import DETECTORS  # noqa: E402
from deadringer.evaluate import bootstrap_ci, metrics  # noqa: E402
from deadringer.ops import VIEWS  # noqa: E402

VIEW = ["syscall", "unified", "object"]
MODELS = ["LR", "RF"]


class Recordings:
    """Labels, paths and tokens of one file; the raw events are dropped."""

    def __init__(self, file):
        self.meta, eps = load(file)
        self.y = np.array([e["label"] for e in eps])
        self.path = np.array([e["path"] for e in eps])
        self.pair = np.array([e["pair"] for e in eps])
        self.has = {a: np.array([a in e["segments"] for e in eps]) for a in ATTACKS}
        self.only = {a: self.has[a] & ~np.any([self.has[b] for b in ATTACKS if b != a], axis=0) for a in ATTACKS}
        self.tokens = {v: [VIEWS[v](e) for e in eps] for v in VIEW}


def fit(det, data, view, rows):
    return DETECTORS[det]().fit([data.tokens[view][i] for i in rows], data.y[rows])


def cross(train, test):
    """{machine: Recordings} twice -> one row per training machine, test machine, regime, view, detector and path."""
    out = []
    for a, tr in train.items():
        for regime in ("syscall", "all"):
            idx = np.flatnonzero((tr.path == "syscall") | (regime == "all"))
            for view in VIEW:
                for det in MODELS:
                    d = fit(det, tr, view, idx)
                    for b, te in test.items():
                        assert not set(tr.pair) & set(te.pair), f"{a} and {b} share scripts"
                        pred = np.asarray(d.predict(te.tokens[view]))
                        for p in PATHS:
                            k = te.path == p
                            lo, hi = bootstrap_ci(te.y[k], pred[k], te.pair[k], "accuracy")
                            out.append({"trained_on": a, "tested_on": b, "train": regime, "view": view, "detector": det, "test": p,
                                        **metrics(te.y[k], pred[k]), "accuracy_lo": lo, "accuracy_hi": hi})
            print(f"trained on {a}, {regime}: done", flush=True)
    return out


def unseen(train, test):
    """The same across machines only, with one family of attacks missing from training (syscall path)."""
    out = []
    for a, tr in train.items():
        for fam in ATTACKS:
            idx = np.flatnonzero((tr.path == "syscall") & ~tr.has[fam])
            for view in VIEW:
                for det in MODELS:
                    d = fit(det, tr, view, idx)
                    for b, te in test.items():
                        if a == b:
                            continue
                        for p in PATHS:
                            k = np.flatnonzero((te.path == p) & (te.only[fam] | (te.y == 0)))
                            pred = np.asarray(d.predict([te.tokens[view][i] for i in k]))
                            out.append({"trained_on": a, "tested_on": b, "family": fam, "view": view, "detector": det, "test": p,
                                        **metrics(te.y[k], pred)})
        print(f"trained on {a}, unseen families: done", flush=True)
    return out


def balanced(r):
    return (r["recall"] + 1 - r["fpr"]) / 2


def report(res):
    print(f"\naccuracy on every path; chance is 0.5\n{'':<48}" + "".join(f"{p:>10}" for p in PATHS))
    seen = dict.fromkeys((r["train"], r["detector"], r["view"], r["trained_on"], r["tested_on"]) for r in res["rows"])
    for t, d, v, a, b in seen:
        c = {r["test"]: r["accuracy"] for r in res["rows"]
             if (r["train"], r["detector"], r["view"], r["trained_on"], r["tested_on"]) == (t, d, v, a, b)}
        print(f"{t:<9}{d:<4}{v:<9}{a + ' -> ' + b:<26}" + "".join(f"{c[p]:>10.3f}" for p in PATHS))
    print("\nattack family never seen, other machine: share of its scripts caught / benign ones flagged (syscall-trained)")
    print(f"{'':<34}" + "".join(f"{p:>16}" for p in PATHS))
    for d in MODELS:
        for v in VIEW:
            for f in ATTACKS:
                c = {p: [r for r in res["unseen"] if (r["detector"], r["view"], r["family"], r["test"]) == (d, v, f, p)] for p in PATHS}
                print(f"{d:<4}{v:<10}{f:<20}" + "".join(
                    f"{np.mean([r['recall'] for r in c[p]]):>9.2f} / {np.mean([r['fpr'] for r in c[p]]):.2f}" for p in PATHS))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--laptop", nargs=2, default=["data/laptop_train.jsonl.gz", "data/laptop_test.jsonl.gz"], metavar=("TRAIN", "TEST"))
    p.add_argument("--vm", nargs=2, default=["data/train_big.jsonl.gz", "data/test_big.jsonl.gz"], metavar=("TRAIN", "TEST"))
    p.add_argument("-o", "--out", type=Path, default=Path("docs/results/cross_machine.json"))
    a = p.parse_args()
    files = {"laptop": a.laptop, "vm": a.vm}
    train, test = ({m: Recordings(f[k]) for m, f in files.items()} for k in (0, 1))
    res = {"machines": {m: {"kernel": train[m].meta["kernel"], "train": files[m][0], "test": files[m][1],
                            "scripts_train": len(set(train[m].pair)), "scripts_test": len(set(test[m].pair))} for m in files},
           "rows": cross(train, test), "unseen": unseen(train, test)}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(res, indent=1))
    report(res)


if __name__ == "__main__":
    main()
