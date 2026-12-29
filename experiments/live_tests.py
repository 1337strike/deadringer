"""E6c: do two views differ in live windows? A bootstrap over whole scripts, Holm-adjusted over the detectors.

    python experiments/live_tests.py            # reads docs/results/laptop, writes live_tests.json there

Reads the window scores of `watch_eval.py score` (LR, RF, XGBoost) and of the sequence models with folded
repetitions, for both training regimes, and compares the object view with the syscall and the unified view. With
the scores that `ablation.py` saves, it also compares hooks grouped by object with the same hooks in time order,
with the unified view and with the full object view.

An attacker picks the path, so the object and the unified view are also compared on the queued paths alone
(`uringq` and `sqpoll`).

With the scores that `no_counts.py` saves, LR and RF are compared with and without the operation counts, four tests in one
Holm family.

One script runs on all four paths, so its windows are resampled together. A p-value is twice the share of
resamples on the other side of zero, and at least one over their number.
"""

import argparse
import csv
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deadringer.evaluate import holm  # noqa: E402

DETECTORS = ["lr", "rf", "xgb", "cnn", "gru", "lstm", "transformer", "bert", "deeplog"]
SOURCES = {r: [f"watch_eval_{r}", f"watch_eval_deep_fold_{r}"] for r in ("syscall", "all")}


def weighted_auc(y, s, w):
    """AUC (ties count one half) under each row of weights w, one weight per window."""
    o = np.argsort(s, kind="stable")
    s, y, w = s[o], y[o], w[:, o]
    start = np.r_[0, np.flatnonzero(np.diff(s) > 0) + 1]
    pos, neg = np.add.reduceat(w * y, start, axis=1), np.add.reduceat(w * (1 - y), start, axis=1)
    below = np.cumsum(neg, axis=1) - neg
    return (pos * (below + 0.5 * neg)).sum(1) / (pos.sum(1) * neg.sum(1))


def resampled(y, scores, script, rng, n):
    """The AUC of every model on the windows, and on n resamples of whole scripts, the same ones for all models."""
    _, cl = np.unique(script, return_inverse=True)
    k = cl.max() + 1
    out = {m: [] for m in scores}
    for _ in range(0, n, 1000):
        w = np.stack([np.bincount(rng.integers(0, k, k), minlength=k) for _ in range(1000)])[:, cl].astype(float)
        for m, s in scores.items():
            out[m].append(weighted_auc(y, s, w))
    return ({m: float(weighted_auc(y, s, np.ones((1, len(y))))[0]) for m, s in scores.items()},
            {m: np.concatenate(v) for m, v in out.items()})


def difference(a, b, point, boot):
    d = boot[a] - boot[b]
    return {"a": a, "b": b, "auc_a": point[a], "auc_b": point[b], "delta_auc": point[a] - point[b],
            "ci": [float(x) for x in np.quantile(d, [0.025, 0.975])],
            "p": max(1 / len(d), min(1.0, 2 * float(min((d <= 0).mean(), (d >= 0).mean()))))}


def adjust(rows):
    for r, q in zip(rows, holm([r["p"] for r in rows])):
        r["p_holm"] = q
    return rows


def read(files, name, keep):
    """Scores by model, aligned on (script, path, background); and the labels and scripts of these windows."""
    scores, label = {}, {}
    for f in files:
        with open(f, newline="") as h:
            for r in csv.DictReader(h):
                if keep(r):
                    k = (r["seed"] + r["script"], r["script_path"], r["background"])
                    scores.setdefault(name(r), {})[k] = float(r["score"])
                    label[k] = int(r["label"])
    keys = sorted(label)
    assert all(len(s) == len(keys) for s in scores.values()), "the models did not judge the same windows"
    return np.array([label[k] for k in keys]), {m: np.array([s[k] for k in keys]) for m, s in sorted(scores.items())}, \
        [k[0] for k in keys]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--results", type=Path, default=Path("docs/results/laptop"))
    p.add_argument("-n", type=int, default=20000, help="resamples")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("-o", "--out", type=Path)
    a = p.parse_args()
    res, rng = {"resamples": a.n, "views": [], "queued": [], "counts": [], "ablation": []}, np.random.default_rng(a.seed)
    for regime, dirs in SOURCES.items():
        y, s, script = read([a.results / d / "window_scores.csv" for d in dirs], lambda r: r["model"],
                            lambda r: r["kind"] == "script")
        point, boot = resampled(y, s, script, rng, a.n)
        for other in ("unified", "syscall"):
            res["views"] += [{"train": regime, "scripts": len(set(script)), "windows": len(y), **r} for r in adjust(
                [difference(f"{d}-object", f"{d}-{other}", point, boot) for d in DETECTORS if f"{d}-object" in s])]
    rng = np.random.default_rng(a.seed)
    for regime, dirs in SOURCES.items():
        y, s, script = read([a.results / d / "window_scores.csv" for d in dirs], lambda r: r["model"],
                            lambda r: r["kind"] == "script" and r["script_path"] in ("uringq", "sqpoll"))
        point, boot = resampled(y, s, script, rng, a.n)
        res["queued"] += [{"train": regime, "scripts": len(set(script)), "windows": len(y), **r} for r in adjust(
            [difference(f"{d}-object", f"{d}-unified", point, boot) for d in DETECTORS if f"{d}-object" in s])]
    f = a.results / "no_counts_scores.csv"
    if f.exists():
        for regime, dirs in SOURCES.items():
            y, s, script = read([a.results / dirs[0] / "window_scores.csv"], lambda r: r["model"], lambda r: r["kind"] == "script")
            y2, s2, script2 = read([f], lambda r: r["detector"].lower() + "-nocount",
                                   lambda r: r["train"] == regime and r["stage"] == "test" and r["kind"] == "script")
            assert (y == y2).all() and script == script2
            s = {**{m: v for m, v in s.items() if m in ("lr-object", "rf-object")}, **s2}
            point, boot = resampled(y, s, script, np.random.default_rng(a.seed), a.n)
            res["counts"] += [{"train": regime, **difference(f"{d}-nocount", f"{d}-object", point, boot)} for d in ("lr", "rf")]
        adjust(res["counts"])
    f = a.results / "ablation_window_scores.csv"
    if f.exists():
        rng, rows = np.random.default_rng(a.seed), []
        for regime in ("all", "syscall"):
            for det in ("LR", "RF"):
                y, s, script = read([f], lambda r: r["model"].rsplit("/", 1)[1],
                                    lambda r: r["model"].startswith(f"{det}/{regime}/"))
                point, boot = resampled(y, s, script, rng, a.n)
                rows += [{"train": regime, "detector": det, **difference("lsm-object", b, point, boot)}
                         for b in ("lsm-flat", "unified", "object")]
        for b in ("lsm-flat", "unified", "object"):
            res["ablation"] += adjust([r for r in rows if r["b"] == b])
    out = a.out or a.results / "live_tests.json"
    out.write_text(json.dumps(res, indent=1))
    for part, r in [(k, r) for k in ("views", "queued", "counts", "ablation") for r in res[k]]:
        print(f"{part:<9}{r['train']:<8}{r.get('detector', ''):<3}{r['a']:<19}- {r['b']:<20}{r['delta_auc']:+.3f} "
              f"[{r['ci'][0]:+.3f}, {r['ci'][1]:+.3f}]  Holm p {r['p_holm']:.2g}")
    print(f"-> {out}")


if __name__ == "__main__":
    main()
