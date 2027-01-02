"""Rule baselines: what a rule engine catches when the same attack moves to io_uring.

Four baselines, all trained (where they learn anything) on the syscall path only, like
the learned detectors in `deadringer evaluate`:

    rules-syscall   rate rules on system calls only: what Falco and other syscall-based
                    monitors see (deadringer.detectors.Rules, syscall view)
    rules-lsm       the same rules on LSM hooks, which fire for io_uring requests too:
                    what Tetragon sees with LSM or security_* hooks (lsm view)
    rules-lsm-once  the same, with a hook that io_uring repeats on one socket counted once: a
                    connect through io_uring calls socket_connect twice, so the plain counts
                    rise on io_uring paths for benign and attack scripts alike (lsm_once view)
    ring-rule       alarm on every io_uring_setup, the rule published against io_uring
                    evasion (deadringer.detectors.RingRule)

These are emulations of the rule logic on the recordings, not runs of the products: the
recordings hold exactly the events each engine would receive.

    python experiments/rules.py --train data/laptop_train.jsonl.gz --test data/laptop_test.jsonl.gz \\
        --programs data/laptop_real.jsonl.gz data/laptop_real_mixed.jsonl.gz -o results/rules.json
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deadringer.collect import ATTACKS_R1 as ATTACKS, PATHS, load  # noqa: E402
from deadringer.detectors import RingRule, Rules  # noqa: E402
from deadringer.evaluate import metrics  # noqa: E402
from deadringer.ops import VIEWS  # noqa: E402

BASELINES = {"rules-syscall": (Rules, "syscall"), "rules-lsm": (Rules, "lsm"), "rules-lsm-once": (Rules, "lsm_once"),
             "ring-rule": (RingRule, "syscall")}


def family(e):
    return next((s for s in e.get("segments", []) if s in ATTACKS), None) if e["label"] else None


def run(train_files, test_files, program_files=(), quantile=0.99):
    train = [e for f in train_files for e in load(f)[1] if e["path"] == "syscall"]
    test = [e for f in test_files for e in load(f)[1]]
    progs = [e for f in program_files for e in load(f)[1]]
    y = np.array([e["label"] for e in train])
    out = {"train": list(map(str, train_files)), "test": list(map(str, test_files)), "quantile": quantile,
           "paths": [], "families": [], "programs": [], "limits": {}}
    for name, (cls, view) in BASELINES.items():
        det = (cls(quantile) if cls is Rules else cls()).fit([VIEWS[view](e) for e in train], y)
        if hasattr(det, "limits"):
            out["limits"][name] = det.limits
        Xt = [VIEWS[view](e) for e in test]
        pred, score = det.predict(Xt), det.score(Xt)
        yt, path = np.array([e["label"] for e in test]), np.array([e["path"] for e in test])
        for p in PATHS:
            k = path == p
            if k.any():
                out["paths"].append({"baseline": name, "test": p, **metrics(yt[k], pred[k], score[k])})
        fam = np.array([family(e) or "" for e in test])
        for p in PATHS:
            for a in ATTACKS:
                k = (path == p) & (fam == a)
                if k.any():
                    out["families"].append({"baseline": name, "test": p, "family": a, "n": int(k.sum()),
                                            "recall": float(pred[k].mean())})
        if progs:
            pp = det.predict([VIEWS[view](e) for e in progs])
            cells = defaultdict(list)
            for e, a in zip(progs, pp):
                prog = e.get("program", "?").split("-")[0]
                cells[prog, e["path"], e["label"]].append(int(a))
            for (prog, p, lab), v in sorted(cells.items()):
                out["programs"].append({"baseline": name, "program": prog, "test": p, "label": lab, "n": len(v),
                                        "alarm_rate": float(np.mean(v))})
    return out


def report(r):
    print(f"\nrule baselines, trained on the syscall path ({', '.join(r['train'])}); "
          f"thresholds: {r['quantile']:.0%} of benign training episodes")
    for name, lim in r["limits"].items():
        print(f"  {name:<16}" + ", ".join(f"{k} > {v:g}" for k, v in sorted(lim.items())))
    print(f"\n{'baseline':<15}" + "".join(f"{p + ' TPR/FPR':>18}" for p in PATHS))
    for name in BASELINES:
        rows = {x["test"]: x for x in r["paths"] if x["baseline"] == name}
        print(f"{name:<15}" + "".join(f"{rows[p]['recall']:>12.2f}/{rows[p]['fpr']:.2f}" if p in rows else f"{'-':>18}"
                                      for p in PATHS))
    print("\nrecall by attack family")
    for name in BASELINES:
        for a in ATTACKS:
            rows = {x["test"]: x for x in r["families"] if x["baseline"] == name and x["family"] == a}
            if rows:
                print(f"  {name:<15}{a:<9}" + "".join(f"{rows[p]['recall']:>8.2f}" if p in rows else f"{'-':>8}"
                                                     for p in PATHS))
    if r["programs"]:
        print("\nalarm rate on real programs (label 0: benign program alone or with a benign script)")
        for name in BASELINES:
            for prog in sorted({x["program"] for x in r["programs"]}):
                for lab in (0, 1):
                    rows = {x["test"]: x for x in r["programs"]
                            if x["baseline"] == name and x["program"] == prog and x["label"] == lab}
                    if rows:
                        print(f"  {name:<15}{prog:<10}label {lab}" + "".join(
                            f"{rows[p]['alarm_rate']:>8.2f}" if p in rows else f"{'-':>8}" for p in PATHS))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--train", nargs="+", default=["data/laptop_train.jsonl.gz"])
    p.add_argument("--test", nargs="+", default=["data/laptop_test.jsonl.gz"])
    p.add_argument("--programs", nargs="*", default=[], help="real-program recordings (fio, qemu-img, PostgreSQL)")
    p.add_argument("--quantile", type=float, default=0.99)
    p.add_argument("-o", "--out", default="results/rules.json")
    a = p.parse_args()
    r = run(a.train, a.test, a.programs, a.quantile)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(r, indent=1))
    report(r)
    print(f"\nwritten to {a.out}")


if __name__ == "__main__":
    main()
