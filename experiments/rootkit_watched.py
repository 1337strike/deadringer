"""Score rootkit runs recorded with `deadringer run --as-watched` (experiments/rootkit_watched.sh), as the per-process
watcher would: every process with at least 50 events is scored by each model, and a run raises an alarm when any of
them reaches the model's threshold (its calibrated one, else 0.5). Models trained with the secret-file rule also alarm
when a process of the run opens a secret file (places.py); that is reported apart from the score.

    python experiments/rootkit_watched.py RESULTS_DIR MODEL.joblib [MODEL.joblib ...] -o OUT_DIR

Writes scores.csv (one row per run and model) and summary.csv (per condition and model), and prints them. The runs
of one condition may be identical copies (docs/results/kvm_ringreaper/README.md): the number of distinct inputs is
printed, and the tests of rootkit_score.py are not repeated here.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deadringer.model import load, score  # noqa: E402
from deadringer.processes import model_flow  # noqa: E402

MIN_EVENTS = 50


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results")
    ap.add_argument("models", nargs="+")
    ap.add_argument("-o", "--out", required=True)
    a = ap.parse_args()
    models = {Path(p).stem: load(p) for p in a.models}
    rows, distinct = [], {}
    for f in sorted(Path(a.results, "recordings").glob("*.json")):
        rec = json.loads(f.read_text())
        cond, run = f.stem.rsplit("-", 1)
        procs = [p for p in rec["processes"] if p["seen"] >= MIN_EVENTS]
        key = hashlib.sha256(json.dumps([(p["program"], p["episode"]["events"]) for p in procs]).encode()).hexdigest()
        distinct.setdefault(cond, set()).add(key)
        secret = sorted({s for p in rec["processes"] for s in p["secrets"]})
        blocked = sorted({s for p in rec["processes"] for s in p.get("blocked", [])})
        r = {"cond": cond, "run": int(run), "exit": rec["exit"], "processes": len(rec["processes"]), "judged": len(procs),
             "uring": sum(x.startswith("u:") for p in procs for x in p["episode"]["events"]), "secret_opened": bool(secret),
             "secret_refused": bool(blocked), "killed": len(rec.get("killed", [])), "programs": " ".join(sorted({p["program"] for p in procs}))}
        for n, m in models.items():
            t = m.get("threshold") or 0.5
            s = [float(x) for x in score(m, [p["episode"] for p in procs], t)[0]] if procs else []
            top = max(s, default=0.0)
            r[n] = top
            r[n + "_top_program"] = procs[s.index(top)]["program"] if s else ""
            r[n + "_alarm_score"] = int(top >= t)
            r[n + "_alarm_flow"] = int(max((model_flow(m, p["episode"]) for p in rec["processes"]), default=0) > 0)
            r[n + "_alarm"] = int(top >= t or (bool(m.get("secrets")) and bool(secret)) or r[n + "_alarm_flow"])
        rows.append(r)
    df = pd.DataFrame(rows).sort_values("run")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    df.to_csv(out / "scores.csv", index=False)
    summ = []
    for n in models:
        for c, g in df.groupby("cond"):
            summ.append({"model": n, "cond": c, "runs": len(g), "distinct_inputs": len(distinct[c]),
                         "median_score": round(float(g[n].median()), 3), "alarms_by_score": int(g[n + "_alarm_score"].sum()),
                         "alarms": int(g[n + "_alarm"].sum()), "secret_opened": int(g.secret_opened.sum()),
                         "secret_refused": int(g.secret_refused.sum()), "alarms_by_flow": int(g[n + "_alarm_flow"].sum()),
                         "killed_runs": int((g.killed > 0).sum()),
                         "top_program": g[n + "_top_program"].mode().iat[0] if len(g) else ""})
    s = pd.DataFrame(summ)
    s.to_csv(out / "summary.csv", index=False)
    print(s.to_string(index=False))


if __name__ == "__main__":
    main()
