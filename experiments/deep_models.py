"""More models on the paired recordings and on the cleaned public datasets.

    python experiments/deep_models.py --cache ~/deadringer-data --seeds 5

Sequence models (GRU, LSTM, CNN, Transformer, BERT, DeepLog; deadringer/deep.py) and two
more classic ones (linear SVM, XGBoost), tested on every path, as in `deadringer evaluate`.
They learn from the syscall path (--regimes syscall, the default), from recordings of every
path (all), or both in turn. Each result row has accuracy, F1, FPR, AUC and the
training time. Deterministic models (SVM) run once, the others once per seed.

Results are written after every model, and a second run continues where the first
one stopped, so an interrupted Colab session loses at most one model.
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).parent.parent))
from deadringer.collect import PATHS, load  # noqa: E402
import time  # noqa: E402

from deadringer.deep import DEEP, DEVICE  # noqa: E402
from deadringer.detectors import LinearSVM, xgboost  # noqa: E402
from deadringer.evaluate import metrics  # noqa: E402
from deadringer.ops import MAIN_VIEWS, VIEWS  # noqa: E402
from experiments.public_data import (BY_GROUP, LOADERS, REWRITES, balanced, by_role, clean, grouped_folds,  # noqa: E402
                                     judged, rewrite)


MODELS = {**DEEP, "SVM": lambda seed=0, **kw: LinearSVM(), "XGB": lambda seed=0, **kw: xgboost(seed)}
ONCE = {"SVM"}  # the same model whatever the seed


def available(names):
    out = []
    for m in names:
        if m == "XGB":
            try:
                import xgboost  # noqa: F401
            except ImportError:
                print("xgboost not installed: XGB skipped (pip install xgboost)")
                continue
        out.append(m)
    return out


def first(*names):
    return next(([n] for n in names if Path(n).exists()), None)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cache", type=Path, default=Path.home() / "deadringer-data")
    ap.add_argument("--out", type=Path, default=Path("docs/results/deep_models.json"))
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--epochs", type=int, default=12)
    ap.add_argument("--cap", type=int, default=2000)
    ap.add_argument("--models", nargs="+", default=list(MODELS), choices=list(MODELS))
    ap.add_argument("--views", nargs="+", default=MAIN_VIEWS, choices=MAIN_VIEWS)
    ap.add_argument("--train", nargs="+", default=None, help="paired recordings to train on")
    ap.add_argument("--regimes", nargs="+", default=["syscall"], choices=["syscall", "all"],
                    help="paths of the paired recordings to train on")
    ap.add_argument("--test", nargs="+", default=None, help="paired recordings to test on")
    ap.add_argument("--skip-paired", action="store_true")
    ap.add_argument("--skip-public", action="store_true")
    ap.add_argument("--datasets", nargs="+", choices=list(LOADERS), help="only these public datasets")
    ap.add_argument("--until", type=float, default=float("inf"), help="start no new model after this time (seconds since 1970)")
    ap.add_argument("--audit-only-too", action="store_true", help="also FHIDS and PLAID, which are otherwise only audited")
    a = ap.parse_args()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    res = json.loads(a.out.read_text()) if a.out.exists() else {"paired": [], "public": []}
    done = {(r["model"], r["view"], r["seed"], r.get("train", "syscall")) for r in res["paired"]}
    # "traces": a dataset that has grown since (LID-DS arrives scenario by scenario) is judged again
    done |= {(r["model"], r["dataset"], r["seed"], r.get("traces")) for r in res["public"]}
    print(f"device: {DEVICE}")

    a.models = available(a.models)
    a.train = a.train or first("data/laptop_train.jsonl.gz", "data/train_big.jsonl.gz", "data/pilot.jsonl.gz")
    a.test = a.test or first("data/laptop_test.jsonl.gz", "data/test_big.jsonl.gz", "data/test.jsonl.gz")
    recorded = [e for f in a.train for e in load(f)[1]]
    test = [e for f in a.test for e in load(f)[1]]
    print(f"paired: {len(recorded)} training episodes from {a.train}, {len(test)} test episodes from {a.test}")
    yt = np.array([e["label"] for e in test])
    path = np.array([e["path"] for e in test])
    print(f"\npaired recordings: accuracy\n{'':<44}" + "".join(f"{p:>9}" for p in PATHS))
    for regime, view in ([] if a.skip_paired else [(r, v) for r in a.regimes for v in a.views]):
        f = VIEWS[view]
        train = [e for e in recorded if regime == "all" or e["path"] == "syscall"]
        y = np.array([e["label"] for e in train])
        X, Xt = [f(e) for e in train], [f(e) for e in test]
        for m in a.models:
            for seed in range(1 if m in ONCE else a.seeds):
                if (m, view, seed, regime) in done:
                    continue
                if time.time() > a.until:
                    return print("time is up; run again to continue")
                t0 = time.time()
                d = MODELS[m](seed, epochs=a.epochs).fit(X, y)
                fit_s = time.time() - t0
                p, sc = d.predict(Xt), d.score(Xt)
                rows = [{"model": m, "view": view, "train": regime, "seed": seed, "test": q, "fit_seconds": fit_s,
                         **metrics(yt[path == q], p[path == q], sc[path == q])} for q in PATHS]
                res["paired"] += rows
                a.out.write_text(json.dumps(res))
                print(f"{m:<13}{view:<9}train {regime:<8}seed {seed:<3}" + "".join(f"{r['accuracy']:>9.3f}" for r in rows), flush=True)
    if a.skip_public:
        return
    print(f"\npublic datasets: balanced accuracy\n{'':<32}" + "".join(f"{v:>13}" for v in ("original", *REWRITES)))
    for name in by_role(a.datasets or [n for n in LOADERS if judged(n, a.audit_only_too)]):
        rows, rng, keep = clean(list(LOADERS[name](a.cache))), np.random.default_rng(42), []
        for c in (0, 1):
            keep += sorted(rng.permutation([k for k, r in enumerate(rows) if r[1] == c])[:a.cap])
        traces, rows = len(rows), [rows[k] for k in keep]
        if not rows:
            continue
        y, folds = grouped_folds(rows, by_group=name in BY_GROUP)
        V = {"original": [r[0] for r in rows], **{h: [rewrite(r[0], h) for r in rows] for h in REWRITES}}
        for m in a.models:
            for seed in range(1 if m in ONCE else a.seeds):
                if (m, name, seed, traces) in done or (m, name, seed, None) in done:
                    continue
                if time.time() > a.until:
                    return print("time is up; run again to continue")
                pred = {v: np.zeros(len(y), int) for v in V}
                score = {v: np.zeros(len(y)) for v in V}
                for tr, te in folds:
                    d = MODELS[m](seed, epochs=a.epochs).fit([V["original"][i] for i in tr], y[tr])
                    for v, Z in V.items():
                        pred[v][te] = d.predict([Z[i] for i in te])
                        score[v][te] = d.score([Z[i] for i in te])
                # scores of different folds are not on one scale for novelty detectors: AUC per fold, averaged
                out = [{"model": m, "dataset": name, "traces": traces, "seed": seed, "variant": v, **metrics(y, p),
                        "auc": float(np.mean([metrics(y[te], p[te], score[v][te]).get("auc", np.nan)
                                              for _, te in folds])), "ba": balanced(y, p)}
                       for v, p in pred.items()]
                res["public"] = [r for r in res["public"] if (r["model"], r["dataset"], r["seed"]) != (m, name, seed)] + out
                a.out.write_text(json.dumps(res))
                print(f"{m:<13}{name:<11}seed {seed:<3}" + "".join(f"{r['ba']:>13.3f}" for r in out), flush=True)


if __name__ == "__main__":
    main()
