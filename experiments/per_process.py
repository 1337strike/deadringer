"""E11: live windows judged process by process instead of whole.

    python experiments/per_process.py data/laptop_watch_big.jsonl.gz -m MODELS -o docs/results/per_process/laptop

Every window of experiments/watch_eval.py is scored twice with the same frozen model: once whole, as `watch` does, and
once on the events of the script's own process alone. A script's process is the one that makes a directory (its
sandbox); no background program does. This says how much of what is lost in a busy window comes back when processes
are told apart. It does not say how often the other processes would alarm: experiments/soak.py --per-process does.

Windows are read one at a time, so a recording need not fit in memory.
"""

import argparse
import csv
import gzip
import hashlib
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from deadringer.collect import PATHS  # noqa: E402
from deadringer.model import load, threshold_for  # noqa: E402
from deadringer.ops import VIEWS  # noqa: E402
from experiments.watch_eval import _clusters, auc  # noqa: E402


def windows(path):
    with gzip.open(path, "rt") as f:
        next(f)
        for line in f:
            w = json.loads(line)
            w["events"] = [sys.intern(e) for e in w["events"]]
            yield w


def own_process(w):
    """The events of the process that made the script's sandbox, or None in a window without a script."""
    mine = {p for e, p in zip(w["events"], w["procs"]) if e in ("s:mkdir", "s:mkdirat")}
    if (len(mine) == 1) != (w["kind"] == "script"):
        raise SystemExit(f"{len(mine)} processes make a directory in a {w['kind']} window of seed {w['seed']}")
    if not mine:
        return None
    ix = [i for i, p in enumerate(w["procs"]) if p in mine]
    return {"events": [w["events"][i] for i in ix], "objects": [w["objects"][i] for i in ix], "path": None}


def gain(y, a, b, groups, n=2000, seed=42):
    """AUC of a minus AUC of b on the same windows, with a bootstrap over whole scripts."""
    y, a, b, rng, v = np.asarray(y), np.asarray(a), np.asarray(b), np.random.default_rng(seed), []
    cl = _clusters(groups)
    for _ in range(n):
        i = np.concatenate([cl[k] for k in rng.integers(0, len(cl), len(cl))])
        v.append(auc(y[i], a[i]) - auc(y[i], b[i]))
    v = np.array(v)
    return {"delta_auc": auc(y, a) - auc(y, b), "ci95": [float(x) for x in np.quantile(v, [0.025, 0.975])],
            "p": float(min(1.0, 2 * min((v <= 0).mean(), (v >= 0).mean())))}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("data")
    ap.add_argument("-m", "--models", nargs="+", required=True)
    ap.add_argument("-o", "--out", type=Path, required=True)
    ap.add_argument("--fpr", type=float, default=0.05)
    ap.add_argument("--baseline", default="lr-nocount", help="also compare each model's own-process score with this one, whole")
    a = ap.parse_args()
    models = {Path(m).stem: load(m) for m in a.models}
    memo, rows = {}, []

    def score(ep):
        out, tok = {}, {}
        for n, m in models.items():
            if m["view"] not in tok:
                x = VIEWS[m["view"]](ep)
                tok[m["view"]] = x, hashlib.md5("\n".join(x).encode()).digest()
            x, h = tok[m["view"]]
            if (n, h) not in memo:
                memo[n, h] = float(m["detector"].score([x])[0])
            out[n] = memo[n, h]
        return out

    for w in windows(a.data):
        own = own_process(w)
        if own is None:
            continue
        whole, mine = score({**w, "path": None}), score(own)
        for n in models:
            rows.append({"stage": w["stage"], "background": w["background"], "path": w["script_path"], "seed": w["seed"],
                         "script": w["script"], "label": w["label"], "model": n, "whole": whole[n], "own": mine[n]})
    a.out.mkdir(parents=True, exist_ok=True)
    with open(a.out / "scores.csv", "w", newline="") as f:
        c = csv.DictWriter(f, list(rows[0]))
        c.writeheader()
        c.writerows(rows)

    res = {"data": Path(a.data).name, "models": {n: {k: m.get(k) for k in ("view", "paths", "episodes")} for n, m in models.items()},
           "results": []}
    fio = {"fio-psync", "fio-uring"}
    groups = {"all": lambda b: True, "none": lambda b: b == "none", "fio": lambda b: b in fio, "build": lambda b: b == "build"}
    for g, inside in groups.items():
        sel = [r for r in rows if inside(r["background"])]
        if not sel or (g != "all" and len(sel) == len(rows)):
            continue
        for n in models:
            te = [r for r in sel if r["model"] == n and r["stage"] == "test"]
            y, k = np.array([r["label"] for r in te]), [(r["seed"], r["script"]) for r in te]
            row = {"background": g, "model": n, "windows": len(te), "scripts": len(set(k))}
            for how in ("whole", "own"):
                s = np.array([r[how] for r in te])
                t = threshold_for([r[how] for r in sel if r["model"] == n and r["stage"] == "cal"], a.fpr)
                per = {p: auc([r["label"] for r in te if r["path"] == p], [r[how] for r in te if r["path"] == p]) for p in PATHS}
                row[how] = {"auc": auc(y, s), "worst_path_auc": min(per.values()), "auc_by_path": per, "threshold": t,
                            "detected": float((s[y == 1] >= t).mean()), "false_alarms": float((s[y == 0] >= t).mean())}
            row["own_minus_whole"] = gain(y, [r["own"] for r in te], [r["whole"] for r in te], k)
            base = [r["whole"] for r in sel if r["model"] == a.baseline and r["stage"] == "test"]
            if base:
                row[f"own_minus_whole_{a.baseline}"] = gain(y, [r["own"] for r in te], base, k)
            res["results"].append(row)
            d = row["own_minus_whole"]
            print(f"{g:6}{n:12}" + "".join(f" {h} AUC {row[h]['auc']:.3f} worst {row[h]['worst_path_auc']:.3f} "
                                          f"D/F {row[h]['detected']:.0%}/{row[h]['false_alarms']:.0%} |" for h in ("whole", "own"))
                  + f" gain {d['delta_auc']:+.3f} [{d['ci95'][0]:+.3f}, {d['ci95'][1]:+.3f}]", flush=True)
    (a.out / "summary.json").write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
