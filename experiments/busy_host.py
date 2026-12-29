"""The busy-host numbers of the paper, from the logs of both two-hour runs, and the rootkit judged by its own process.

    python experiments/busy_host.py [--model models/soak3/lr-object.joblib]

The same ten benign and ten attack scripts run on each of the four paths, so the bootstrap resamples scripts, not runs.
The summary.json of the two runs treated the 80 runs as independent; its intervals are a little off for that reason.
With --model (LR on the object view, `syscall` path, as in docs/results/kvm/soak3/PROTOCOL.md) the 60 recordings of
docs/results/kvm_curing are also scored on the events of the rootkit's own process, the one with the most events.
"""

import argparse
import gzip
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from experiments.watch_eval import auc  # noqa: E402

RUNS = ROOT / "docs/results/kvm"


def rows(path):
    f = gzip.open(f"{path}.gz", "rt") if Path(f"{path}.gz").exists() else open(path)
    with f:
        return [json.loads(x) for x in f]


def run(folder, models, n=10000):
    inj = rows(folder / "injections.jsonl")
    y = np.array([int(i["label"] == "attack") for i in inj])
    scripts = {c: [[k for k, i in enumerate(inj) if i["seed"] == s and y[k] == c] for s in sorted({i["seed"] for i in inj})]
               for c in (0, 1)}
    top, flagged = {}, {}
    for m in models:
        log, t, a = rows(folder / f"inject_{m}.jsonl"), [], []
        for i in inj:
            near = [r for r in log if r["time"] >= i["start"] and r["time"] - i["interval"] - 0.5 <= i["end"]]
            if m.startswith("own-"):
                v = [(j[4], j[5]) for r in near for j in r["judged"] if j[1] == "workload" and not j[6]]
                t.append(max(s for s, _ in v))
                a.append(any(s >= lim for s, lim in v))
            else:
                t.append(max(r["score"] for r in near))
                a.append(any(r["alarm"] for r in near))
        top[m], flagged[m] = np.array(t), np.array(a)

    def boot(f):
        rng = np.random.default_rng(42)
        v = [f(np.concatenate([scripts[c][k] for c in (0, 1) for k in rng.integers(0, len(scripts[c]), len(scripts[c]))]))
             for _ in range(n)]
        return [round(float(x), 3) for x in np.quantile(v, [0.025, 0.975])]
    out = {}
    for m in models:
        out[m] = {"auc": round(auc(y, top[m]), 3), "ci95": boot(lambda i: auc(y[i], top[m][i])),
                  "attack_runs_flagged": int(flagged[m][y == 1].sum()), "benign_runs_flagged": int(flagged[m][y == 0].sum())}
        if m != "lr-nocount":
            out[m]["minus_lr-nocount"] = round(auc(y, top[m]) - auc(y, top["lr-nocount"]), 3)
            out[m]["minus_ci95"] = boot(lambda i: auc(y[i], top[m][i]) - auc(y[i], top["lr-nocount"][i]))
        known = {j[2] for r in rows(folder / f"normal_{m}.jsonl") for j in r["judged"]} if m.startswith("own-") else set()
        new = Counter((j[1], j[4] >= j[5]) for r in rows(folder / f"inject_{m}.jsonl") for j in r.get("judged", [])
                      if j[2] not in known and j[1] != "workload") if known else {}
        if new:
            out[m]["harness_programs_new_to_calibration"] = {
                p: f"{new[p, True]} of {new[p, True] + new[p, False]} alarmed" for p in sorted({p for p, _ in new})}
    return out


def rootkit(path):
    from deadringer.model import load
    from deadringer.ops import VIEWS
    m, out = load(path), {}
    for f in sorted((ROOT / "docs/results/kvm_curing").rglob("*-*.json*")):
        r = json.loads(gzip.open(f, "rt").read() if f.suffix == ".gz" else f.read_text())
        if "procs" not in r:
            continue
        big = Counter(r["procs"]).most_common(1)[0][0]
        ix = [i for i, p in enumerate(r["procs"]) if p == big]
        s = m["detector"].score([VIEWS[m["view"]]({"events": [r["events"][i] for i in ix],
                                                   "objects": [r["objects"][i] for i in ix], "path": None})])[0]
        out.setdefault(f.name.split("-")[0], []).append(float(s))
    return {k: {"runs": len(v), "alarms_at_0.5": sum(x >= 0.5 for x in v), "lowest": round(min(v), 3), "highest": round(max(v), 3)}
            for k, v in out.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model")
    a = ap.parse_args()
    res = {"soak2": run(RUNS / "soak2", ["lr-nocount", "lr-object", "rf-object"]),
           "soak3": run(RUNS / "soak3", ["lr-nocount", "own-lr-object", "own-rf-object"])}
    if a.model:
        res["rootkit_own_process"] = rootkit(a.model)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
