"""E6d: hooks grouped by object without the operation counts, as a live detector.

    python experiments/no_counts.py             # a few minutes, about 8 GB of memory

The full object view ends with counts of operations. In a live window they include the background program. This trains
LR and RF without them, on the same recordings as the other live models, and judges the windows of E6b as
`watch_eval.py score` does: threshold for 5% false alarms on the calibration windows, AUC over all paths and per path.
"""

import argparse
import csv
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deadringer.collect import PATHS, load  # noqa: E402
from deadringer.model import threshold_for  # noqa: E402
from experiments.ablation import build, per_object  # noqa: E402
from experiments.watch_eval import auc  # noqa: E402

KEEP = ("stage", "kind", "background", "script_path", "seed", "script", "label")


def judge(rows, fpr=0.05):
    """AUC (all paths, each path) and detection and false alarms on script windows, from rows with a score."""
    t = threshold_for([r["score"] for r in rows if r["stage"] == "cal"], fpr)
    test = [r for r in rows if r["stage"] == "test" and r["kind"] == "script"]
    y, s, p = (np.array([r[k] for r in test]) for k in ("label", "score", "script_path"))
    by_path = {q: auc(y[p == q], s[p == q]) for q in PATHS if (p == q).any()}
    return {"threshold": float(t), "auc": auc(y, s), "auc_by_path": by_path, "auc_worst": min(by_path.values()),
            "tpr": float((s[y == 1] >= t).mean()), "fpr_benign_script": float((s[y == 0] >= t).mean())}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--train", nargs="+", default=[f"data/{f}.jsonl.gz" for f in ("laptop_train", "laptop_real", "laptop_real_mixed")])
    p.add_argument("--windows", default="data/laptop_watch_big.jsonl.gz")
    p.add_argument("--min-events", type=int, default=50)
    p.add_argument("-o", "--out", type=Path, default=Path("docs/results/laptop/no_counts.json"))
    a = p.parse_args()
    X, y, path = [], [], []
    for f in a.train:
        for e in load(f)[1]:
            X.append(per_object(e))
            y.append(e["label"])
            path.append(e["path"])
    y, path, T, meta = np.array(y), np.array(path), [], []
    for w in load(a.windows)[1]:
        if len(w["events"]) >= a.min_events:
            T.append(per_object(w))
            meta.append({k: w[k] for k in KEEP})
    res, rows = [], []
    for regime in ("syscall", "all"):
        idx = np.flatnonzero((path == "syscall") | (regime == "all"))
        for det in ("LR", "RF"):
            s = build(det, (1, 3)).fit([X[i] for i in idx], y[idx]).score(T)
            mine = [{"train": regime, "detector": det, **m, "score": float(v)} for m, v in zip(meta, s)]
            res.append({"train": regime, "detector": det, **judge(mine)})
            rows += mine
            r = res[-1]
            print(f"{regime:<8}{det}  AUC {r['auc']:.3f}, worst path {r['auc_worst']:.3f}, "
                  f"detected {r['tpr']:.1%} at {r['fpr_benign_script']:.1%} false alarms", flush=True)
    a.out.write_text(json.dumps(res, indent=1))
    with open(a.out.with_name("no_counts_scores.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
