"""What makes the object view work: the LSM hooks, the grouping by object, or simply losing the order?

    python experiments/ablation.py                 # ~15 minutes on two cores, no root

The object view differs from the unified view in two ways at once: its events come from LSM hooks, and they
are grouped by kernel object. This takes the two apart on the recordings of the paper. Every variant is a
bag of n-grams for the same detectors (LR and RF):

    unified, 1-3-grams         both call streams under shared names, in time order (the paper's unified view)
    unified, 1-grams           the same without any order: counts of operations
    LSM flat, 1-3-grams        the hooks in time order, not grouped: what a policy engine on LSM hooks sees
    LSM flat, 1-grams          counts of hooks
    LSM per object             the hooks grouped by object, nothing else
    object                     the paper's object view: LSM per object, plus failed opens and operation counts
    object, 1-grams            the same without n-grams; the life-cycle word still describes each object

In the flat LSM variants a hook that io_uring repeats on the same socket counts once, as in the object view,
so that they are not penalised for an artefact.

    whole     accuracy per path on whole scripts, both training regimes, on the laptop and on the VM
    windows   AUC in the live windows of E6b, same training data and frozen before the windows
    tests     exact McNemar, object view against each variant, Holm-adjusted over all of them; in the windows the
              difference in AUC, object view against each variant and the plain hooks against the unified view
"""

import argparse
import csv
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deadringer.collect import PATHS, load  # noqa: E402
from deadringer.detectors import SEED, Supervised, logistic  # noqa: E402
from deadringer.evaluate import holm, mcnemar, metrics  # noqa: E402
from deadringer.ops import VIEWS, view_object  # noqa: E402
from experiments.watch_eval import auc, auc_ci, delta_auc  # noqa: E402


def per_object(ep):
    """The first part of the object view alone: no failed opens, no operation counts."""
    ops = VIEWS["unified"](ep)
    failed = max(0, ops.count("open") - ep["events"].count("l:file_open"))
    return view_object(ep)[:-(failed + 2 + len(ops))]  # 2: the separator


VARIANTS = {  # name -> (tokens, n-grams)
    "unified": (VIEWS["unified"], (1, 3)),
    "unified-1gram": (VIEWS["unified"], (1, 1)),
    "lsm-flat": (VIEWS["lsm_once"], (1, 3)),
    "lsm-flat-1gram": (VIEWS["lsm_once"], (1, 1)),
    "lsm-object": (per_object, (1, 3)),
    "object": (VIEWS["object"], (1, 3)),
    "object-1gram": (VIEWS["object"], (1, 1)),
}


def build(det, ngrams):
    from sklearn.ensemble import RandomForestClassifier
    clf = logistic(10) if det == "LR" else RandomForestClassifier(n_estimators=200, random_state=SEED, n_jobs=-1)
    return Supervised(clf, ngrams)


def whole(train, tests):
    rows, right = [], {}
    y, path = np.array([e["label"] for e in train]), np.array([e["path"] for e in train])
    for name, (view, ngrams) in VARIANTS.items():
        X = [view(e) for e in train]
        T = {m: [view(e) for e in eps] for m, eps in tests.items()}
        for regime in ("syscall", "all"):
            idx = np.flatnonzero((path == "syscall") | (regime == "all"))
            for det in ("LR", "RF"):
                d = build(det, ngrams).fit([X[i] for i in idx], y[idx])
                for m, eps in tests.items():
                    yt, pt = np.array([e["label"] for e in eps]), np.array([e["path"] for e in eps])
                    pred = np.asarray(d.predict(T[m]))
                    for p in PATHS:
                        k = pt == p
                        rows.append({"variant": name, "train": regime, "detector": det, "tested_on": m, "test": p,
                                     **metrics(yt[k], pred[k])})
                        right[name, regime, det, m, p] = pred[k] == yt[k]
        print(name, "whole scripts: done", flush=True)
    tests_ = []
    for (name, regime, det, m, p), r in right.items():
        if name != "object" and m == "laptop":
            a, b, pv = mcnemar(right["object", regime, det, m, p], r)
            tests_.append({"variant": name, "train": regime, "detector": det, "test": p, "only_object_correct": a,
                           "only_variant_correct": b, "p": pv})
    for t, q in zip(tests_, holm([t["p"] for t in tests_])):
        t["p_holm"] = q
    return rows, tests_


def windows(train, wins, min_events=50):
    """The windows of E6b that hold a script; models never see a window in training."""
    judged = [w for w in wins if w["stage"] == "test" and w["kind"] == "script" and len(w["events"]) >= min_events]
    y, path = np.array([e["label"] for e in train]), np.array([e["path"] for e in train])
    yw, wp = np.array([w["label"] for w in judged]), np.array([w["script_path"] for w in judged])
    groups = [(w["seed"], w["script"]) for w in judged]
    out, scored = [], []
    for name, (view, ngrams) in VARIANTS.items():
        X, W = [view(e) for e in train], [view(w) for w in judged]
        for regime in ("syscall", "all"):
            idx = np.flatnonzero((path == "syscall") | (regime == "all"))
            for det in ("LR", "RF"):
                s = build(det, ngrams).fit([X[i] for i in idx], y[idx]).score(W)
                for p in ("all", *PATHS):
                    k = (wp == p) | (p == "all")
                    out.append({"variant": name, "train": regime, "detector": det, "path": p, "windows": int(k.sum()),
                                "auc": auc(yw[k], s[k]), "auc_ci": auc_ci(yw[k], s[k], [g for g, j in zip(groups, k) if j])})
                scored += [{"model": f"{det}/{regime}/{name}", "score": float(v), "judged": 1,
                            **{f: w[f] for f in ("kind", "background", "script_path", "seed", "script", "label")}}
                           for v, w in zip(s, judged)]
        print(name, "windows: done", flush=True)
    deltas = [delta_auc(scored, f"{d}/{r}/object", f"{d}/{r}/{v}")[0]
              for d in ("LR", "RF") for r in ("syscall", "all") for v in VARIANTS if v != "object"]
    hooks = [delta_auc(scored, f"{d}/{r}/{v}", f"{d}/{r}/unified")[0]
             for d in ("LR", "RF") for r in ("syscall", "all") for v in ("lsm-flat", "lsm-object")]
    for family in (deltas, hooks):
        for x, q in zip(family, holm([x["p"] for x in family])):
            x["p_holm"] = q
    return out, deltas, hooks, [r for r in scored if r["model"].split("/")[2] in ("unified", "lsm-flat", "lsm-object", "object")]


def report(res):
    for m in dict.fromkeys(r["tested_on"] for r in res["whole"]):
        print(f"\naccuracy on whole scripts, tested on the {m}\n{'trained on':<11}{'':<4}{'variant':<16}" + "".join(f"{p:>9}" for p in PATHS))
        for t in ("syscall", "all"):
            for d in ("LR", "RF"):
                for v in VARIANTS:
                    c = {r["test"]: r["accuracy"] for r in res["whole"]
                         if (r["train"], r["detector"], r["variant"], r["tested_on"]) == (t, d, v, m)}
                    print(f"{t:<11}{d:<4}{v:<16}" + "".join(f"{c[p]:>9.3f}" for p in PATHS))
    print("\nAUC in live windows, all paths pooled [95% interval]")
    for r in res["windows"]:
        if r["path"] == "all":
            print(f"{r['train']:<9}{r['detector']:<4}{r['variant']:<16}{r['auc']:.3f} [{r['auc_ci'][0]:.2f}, {r['auc_ci'][1]:.2f}]")


    print("\nhooks against the unified view in live windows, difference in AUC")
    for r in res["delta_auc_hooks_unified"]:
        print(f"{r['a']:<24}{r['delta_auc']:+.3f} [{r['ci'][0]:+.2f}, {r['ci'][1]:+.2f}]  Holm p {r['p_holm']:.3g}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--train", default="data/laptop_train.jsonl.gz")
    p.add_argument("--test", nargs="+", default=["laptop=data/laptop_test.jsonl.gz", "vm=data/test_big.jsonl.gz"])
    p.add_argument("--more-train", nargs="*", default=["data/laptop_real.jsonl.gz", "data/laptop_real_mixed.jsonl.gz"],
                   help="added to --train for the windows, as in E6b")
    p.add_argument("--windows", default="data/laptop_watch_big.jsonl.gz")
    p.add_argument("-o", "--out", type=Path, default=Path("docs/results/laptop/ablation.json"))
    a = p.parse_args()
    train = load(a.train)[1]
    rows, tests = whole(train, {t.split("=")[0]: load(t.split("=")[1])[1] for t in a.test})
    win, deltas, hooks, scored = windows(train + [e for f in a.more_train for e in load(f)[1]], load(a.windows)[1])
    res = {"variants": {k: {"ngrams": v[1]} for k, v in VARIANTS.items()}, "whole": rows, "tests": tests, "windows": win,
           "delta_auc": deltas, "delta_auc_hooks_unified": hooks}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(res, indent=1))
    keep = ("model", "background", "script_path", "seed", "script", "label", "score")
    with open(a.out.with_name("ablation_window_scores.csv"), "w", newline="") as f:  # for live_tests.py
        w = csv.DictWriter(f, keep, extrasaction="ignore")
        w.writeheader()
        w.writerows(scored)
    report(res)


if __name__ == "__main__":
    main()
