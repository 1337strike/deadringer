"""Cross-path evaluation.

With one dataset: 5-fold cross-validation, grouped by script, so the four
recordings of one script never sit on both sides of a split. With a second
dataset: train on the first, test on the second. Two training regimes:

    syscall   train only on episodes recorded on the syscall path
    all       train on episodes from every path
"""

import csv
from pathlib import Path
import json

import numpy as np
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold

from .collect import ATTACKS, PATHS, load
from .detectors import DETECTORS
from .ops import VIEWS, available_views


def metrics(y, pred, score=None):
    y, pred = np.asarray(y), np.asarray(pred)
    tp, fp = int(((pred == 1) & (y == 1)).sum()), int(((pred == 1) & (y == 0)).sum())
    fn, tn = int(((pred == 0) & (y == 1)).sum()), int(((pred == 0) & (y == 0)).sum())
    prec, rec = tp / (tp + fp) if tp + fp else 0.0, tp / (tp + fn) if tp + fn else 0.0
    m = {"n": len(y), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "accuracy": (tp + tn) / len(y),
         "precision": prec, "recall": rec, "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
         "fpr": fp / (fp + tn) if fp + tn else 0.0}
    if score is not None and len(set(y)) == 2:
        m["auc"] = float(roc_auc_score(y, score))
    return m


def bootstrap_ci(y, pred, groups, key="f1", n=1000, seed=42):
    """95% percentile interval, resampling scripts."""
    y, pred, rng = np.asarray(y), np.asarray(pred), np.random.default_rng(seed)
    # one row per script within a path, so resampling rows is resampling scripts
    assert len(set(groups)) == len(groups)
    v = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        v.append(metrics(y[i], pred[i])[key])
    return [float(x) for x in np.quantile(v, [0.025, 0.975])]


def mcnemar(a, b):
    """Exact two-sided McNemar test on two boolean vectors of correct decisions."""
    from scipy.stats import binomtest
    only_a, only_b = int((a & ~b).sum()), int((~a & b).sum())
    p = binomtest(only_a, only_a + only_b).pvalue if only_a + only_b else 1.0
    return only_a, only_b, float(p)


def holm(p):
    """Holm-adjusted p-values."""
    order, out, top = np.argsort(p), np.empty(len(p)), 0.0
    for rank, i in enumerate(order):
        top = max(top, min(1.0, (len(p) - rank) * p[i]))
        out[i] = top
    return out.tolist()


def compare(preds, y, path, scored, best, present=PATHS):
    """Paired tests: the best view against every other view, per detector and path."""
    rows = []
    for (det, view, train), pred in preds.items():
        if view != best:
            for p in present:
                k = scored & (path == p)
                a, b, pv = mcnemar(preds[det, best, train][k] == y[k], pred[k] == y[k])
                rows.append({"detector": det, "train": train, "test": p, "a": best, "b": view, "only_a_correct": a,
                             "only_b_correct": b, "p": pv})
    for regime in ("syscall", "all"):  # one family of tests per training regime
        mine = [r for r in rows if r["train"] == regime]
        for r, p in zip(mine, holm([r["p"] for r in mine])):
            r["p_holm"] = p
    return rows


def repeat(tokens, y, path, pair, n_train, n, progress=print, present=PATHS):
    """Refit on resampled training scripts (syscall path) and score the test set."""
    tr = np.flatnonzero((np.arange(len(y)) < n_train) & (path == "syscall"))
    te = np.arange(n_train, len(y))
    rows, rng = [], np.random.default_rng(7)
    draws = [rng.choice(tr, len(tr)) for _ in range(n)]
    for view, X in tokens.items():
        for name, make in DETECTORS.items():
            acc = {p: [] for p in present}
            for i, d in enumerate(draws):
                det = make()
                if name == "RF":
                    det.clf.random_state = i
                pred = det.fit([X[j] for j in d], y[d]).predict([X[j] for j in te])
                for p in present:
                    k = path[te] == p
                    acc[p].append(float((pred[k] == y[te][k]).mean()))
            rows += [{"detector": name, "view": view, "test": p, "mean": float(np.mean(v)),
                      "sd": float(np.std(v, ddof=1)), "min": min(v), "max": max(v)} for p, v in acc.items()]
    progress(f"{n} refits done")
    return rows


def run(episodes, test=None, folds=5, repeats=0, progress=print):
    n_train = len(episodes)
    episodes = episodes + (test or [])
    y = np.array([e["label"] for e in episodes])
    path = np.array([e["path"] for e in episodes])
    pair = np.array([e["pair"] for e in episodes])
    views = available_views(episodes[0])
    tokens = {v: [VIEWS[v](e) for e in episodes] for v in views}
    if test:
        assert not set(pair[:n_train]) & set(pair[n_train:]), "train and test share scripts: use other seeds"
        splits = [(np.arange(n_train), np.arange(n_train, len(y)))]
    else:
        splits = list(GroupKFold(folds, shuffle=True, random_state=42).split(y, y, pair))
    scored = np.zeros(len(y), bool)
    for _, te in splits:
        scored[te] = True
    present = [p for p in PATHS if (scored & (path == p)).any()]
    rows, preds = [], {}

    def add(detector, view, train, pred, score):
        for p in present:
            k = scored & (path == p)
            r = {"detector": detector, "view": view, "train": train, "test": p, **metrics(y[k], pred[k], score[k])}
            for key in ("f1", "accuracy"):
                r[key + "_lo"], r[key + "_hi"] = bootstrap_ci(y[k], pred[k], pair[k], key)
            rows.append(r)

    rule = np.array([int("s:io_uring_setup" in e["events"]) for e in episodes])
    add("rule: any io_uring", "-", "-", rule, rule)
    for view in views:
        X = tokens[view]
        for train in ("syscall", "all"):
            for name, make in DETECTORS.items():
                pred, score = np.zeros(len(y), int), np.zeros(len(y))
                for tr, te in splits:
                    if train == "syscall":
                        tr = tr[path[tr] == "syscall"]
                    d = make().fit([X[i] for i in tr], y[tr])
                    Xt = [X[i] for i in te]
                    pred[te], score[te] = d.predict(Xt), d.score(Xt)
                add(name, view, train, pred, score)
                preds[name, view, train] = pred
            progress(f"view={view} train={train} done")

    # Unseen attack family: its episodes are removed from training.
    family = []
    best = views[-1]
    X = tokens[best]
    has = {a: np.array([a in e["segments"] for e in episodes]) for a in ATTACKS}
    only = {a: has[a] & ~np.any([has[b] for b in ATTACKS if b != a], axis=0) for a in ATTACKS}
    for a in [a for a in ATTACKS if only[a].any()]:
        for train in ("syscall", "all"):
            for name in ("LR", "RF"):
                pred = np.zeros(len(y), int)
                for tr, te in splits:
                    tr = tr[~has[a][tr] & ((train == "all") | (path[tr] == "syscall"))]
                    pred[te] = DETECTORS[name]().fit([X[i] for i in tr], y[tr]).predict([X[i] for i in te])
                k = scored & (only[a] | (y == 0))
                family.append({"family": a, "view": best, "train": train, "detector": name, **metrics(y[k], pred[k])})
    progress("held-out families done")
    tests = compare(preds, y, path, scored, best, present)
    refits = repeat(tokens, y, path, pair, n_train, repeats, progress, present) if test and repeats else []
    return {"paths": present, "rows": rows, "held_out_family": family, "tests": tests, "refits": refits}


STYLE = [("syscall", "#b5452c", "o"), ("concat", "#8a8a8a", "^"), ("unified", "#d19a2a", "D"), ("object", "#1f6f8b", "s")]


def plot(rows, out, present=PATHS):
    """One accuracy figure per training regime: a view that needs io_uring recordings in
    training only holds in the second one."""
    plot_paths(rows, out / "accuracy_by_path.png", "syscall", present)
    plot_paths(rows, out / "accuracy_by_path_all.png", "all", present)
    plot_confusion(rows, out, present)


def plot_paths(rows, file, train, present=PATHS):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    names = {"syscall": "syscalls", "uring": "io_uring\n(1 in flight)", "uringq": "io_uring\n(8 in flight)",
             "sqpoll": "io_uring\n(SQPOLL)"}
    fig, axes = plt.subplots(1, 4, figsize=(12, 3.4), sharey=True, layout="constrained")
    for ax, det in zip(axes, DETECTORS):
        for k, (view, color, marker) in enumerate(STYLE):
            if not any(x["view"] == view for x in rows):
                continue
            r = {x["test"]: x for x in rows if (x["detector"], x["view"], x["train"]) == (det, view, train)}
            v = np.array([r[p]["accuracy"] for p in present])
            err = np.abs(np.array([[r[p]["accuracy_lo"], r[p]["accuracy_hi"]] for p in present]).T - v)
            ax.errorbar(np.arange(len(present)) + (k - 1.5) * 0.09, v, err, color=color, marker=marker, lw=1.6, ms=5, capsize=2, label=f"{view} view")
        ax.set_title(det, fontsize=11)
        ax.set_xticks(range(len(present)), [names[p] for p in present], fontsize=7)
        ax.axhline(0.5, color="#666666", lw=0.9, ls=":")
        ax.set_ylim(0.3, 1.02)
        ax.grid(axis="y", color="#dddddd", lw=0.6)
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].set_ylabel("Accuracy (dotted line: chance)")
    what = "syscall path only" if train == "syscall" else "every path"
    fig.supxlabel(f"I/O path of the test episodes (training: {what})", fontsize=9)
    h, lab = axes[0].get_legend_handles_labels()
    fig.legend(h, lab, loc="outside upper center", ncols=4, frameon=False, fontsize=9)
    fig.savefig(file, dpi=180)
    plt.close(fig)


def plot_confusion(rows, out, present=PATHS):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    best = [v for v, *_ in STYLE if any(x["view"] == v for x in rows)][-1]
    last = present[-1]
    pick = [("syscall", "syscall"), ("syscall", last), (best, "syscall"), (best, last)]
    fig, axes = plt.subplots(1, 4, figsize=(11, 3), layout="constrained")
    for ax, (view, test) in zip(axes, pick):
        r = next(x for x in rows if (x["detector"], x["view"], x["train"], x["test"]) == ("RF", view, "syscall", test))
        m = np.array([[r["tn"], r["fp"]], [r["fn"], r["tp"]]])
        ax.imshow(m, cmap="Blues", vmin=0, vmax=m.sum() / 2)
        for i in range(2):
            for j in range(2):
                ax.text(j, i, m[i, j], ha="center", va="center", fontsize=13,
                        color="white" if m[i, j] > m.sum() / 4 else "#222222")
        ax.set_xticks([0, 1], ["benign", "attack"])
        ax.set_yticks([0, 1], ["benign", "attack"])
        ax.set_xlabel("predicted")
        ax.set_title(f"{view} view, {test} test", fontsize=10)
    axes[0].set_ylabel("actual")
    fig.suptitle("Random Forest trained on the syscall path", fontsize=10)
    fig.savefig(out / "confusion_rf.png", dpi=180)


def _load_all(files):
    files = [files] if isinstance(files, (str, Path)) else list(files)
    metas, eps = [], []
    for f in files:
        m, e = load(f)
        metas.append(m)
        eps += e
    return metas, eps


def evaluate(data, out, test=None, repeats=10):
    meta, episodes = _load_all(data)
    test_meta, held = _load_all(test) if test else (None, None)
    res = run(episodes, held, repeats=repeats)
    rows, family = res["rows"], res["held_out_family"]
    out.mkdir(parents=True, exist_ok=True)
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with open(out / "metrics.csv", "w", newline="") as f:
        w = csv.DictWriter(f, keys)
        w.writeheader()
        w.writerows({k: round(v, 4) if isinstance(v, float) else v for k, v in r.items()} for r in rows)
    (out / "summary.json").write_text(json.dumps({"train": meta, "test": test_meta, **res}, indent=1))
    present = res["paths"]
    plot(rows, out, present)
    n = len(present)
    print(f"\n{'detector':<20}{'view':<9}{'train':<9}" + "".join(f"{p + ' F1/FPR':>17}" for p in present))
    for i in range(0, len(rows), n):
        r = rows[i]
        print(f"{r['detector']:<20}{r['view']:<9}{r['train']:<9}"
              + "".join(f"{x['f1']:>11.3f}/{x['fpr']:.3f}" for x in rows[i:i + n]))
    if family:
        print(f"\nattack family never seen in training ({family[0]['view']} view)")
    for r in family:
        print(f"  {r['family']:<9}{r['detector']:<4}train {r['train']:<9}recall {r['recall']:.3f}  FPR {r['fpr']:.3f}")
    print("\naccuracy over refits on resampled training scripts, mean (sd)")
    for i in range(0, len(res["refits"]), n):
        r = res["refits"][i]
        print(f"  {r['detector']:<9}{r['view']:<9}"
              + "".join(f"{x['mean']:>10.3f} ({x['sd']:.3f})" for x in res["refits"][i:i + n]))
    print("\nexact McNemar, Holm-adjusted (scripts only one side gets right)")
    for t in res["tests"]:
        print(f"  {t['detector']:<9}train {t['train']:<9}{t['test']:<9}{t['a']} {t['only_a_correct']:>4} : {t['only_b_correct']:<4}"
              f"{t['b']:<9}p = {t['p_holm']:.2g}")
    print(f"\nwritten to {out}/")
