"""Score the Curing recordings (docs/results/kvm_curing) with saved models and test the conditions.

    python experiments/curing_score.py RESULTS_DIR rf-syscall.joblib rf-object.joblib lr-nocount.joblib

Each recording is scored once by every model. Mann-Whitney U tests compare the score distributions of
two conditions (the AUC is U / (20 * 20)), Fisher's exact tests the alarm counts at each model's own
threshold, both Holm-adjusted over the nine comparisons. The models are not in the repository: train
them as in the README (laptop data, --paths syscall) with the same scikit-learn version.
"""
import collections
import json
import sys
from pathlib import Path

import pandas as pd
from scipy.stats import fisher_exact, mannwhitneyu

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deadringer.evaluate import holm
from deadringer.model import load, score


def main(res, models):
    m = {Path(p).stem: load(p) for p in models}
    rows = []
    for f in sorted(Path(res, "recordings").glob("*.json")):
        e = json.loads(f.read_text())
        cond, run = f.stem.split("-")
        u = collections.Counter(x for x in e["events"] if x.startswith("u:"))
        r = {"cond": cond, "run": int(run), "events": len(e["events"]), "uring": sum(u.values())}
        for n, mod in m.items():
            s, a = score(mod, [{**e, "path": None}])
            r[n], r[n + "_alarm"] = float(s[0]), int(a[0])
        rows.append(r)
    df = pd.DataFrame(rows).sort_values("run")
    tests = []
    for n in m:
        for a, b in (("shadow", "hostname"), ("shadow", "empty"), ("hostname", "empty")):
            x, y = df[df.cond == a], df[df.cond == b]
            u_, p = mannwhitneyu(x[n], y[n], alternative="two-sided")
            ka, kb = int(x[n + "_alarm"].sum()), int(y[n + "_alarm"].sum())
            _, pf = fisher_exact([[ka, len(x) - ka], [kb, len(y) - kb]])
            tests.append({"model": n, "a": a, "b": b, "auc_a_over_b": u_ / len(x) / len(y), "p_mw": p,
                          "alarms_a": ka, "alarms_b": kb, "p_fisher": pf})
    t = pd.DataFrame(tests)
    t["p_mw_holm"], t["p_fisher_holm"] = holm(list(t.p_mw)), holm(list(t.p_fisher))
    df.to_csv(Path(res, "curing_scores.csv"), index=False)
    t.to_csv(Path(res, "curing_tests.csv"), index=False)
    print(df.groupby("cond")[[*m]].median().round(3), t.round(4).to_string(index=False), sep="\n\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
