"""E11: a detector that is harder to get past. Trains it, checks it on training data, and judges it once on new recordings.

    python experiments/strong.py check  TRAIN... -o results/strong/check.json     cross-validation, training data only
    python experiments/strong.py train  TRAIN... -o models/rf-profile.joblib
    python experiments/strong.py judge  -m models/rf-profile.joblib models/old/*.joblib --scripts S --ordinary O -o DIR

What changed against the models of the paper's other experiments:

* view "profile" (deadringer/ops.py): counts of object life cycles by directory class, instead of their text,
* the hooks on mappings and truncation are always on,
* training also holds attacks that adapt (slow, mimic, both, mmap, truncate) and ordinary programs, process by process,
* opens of secret files are reported apart (deadringer/places.py): a rule, tested with `soak.py --probes`.

At the level `mimic` the exfiltration and the beacon run the code of the benign sync and fetch. No detector of behaviour
can tell them apart, so every table also gives the families one by one.
"""

import argparse
import json
import sys
import zlib
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deadringer.collect import load  # noqa: E402
from deadringer.detectors import EXTRA, Counts, Mean, logistic  # noqa: E402
from deadringer.ops import view_profile  # noqa: E402

TWINS = ("exfil", "beacon")
LEVELS = ["none", "slow", "mimic", "both", "mmap", "truncate"]


def episodes(files, stage=None):
    """Recordings that can be judged: a process of an ordinary program needs 50 events, as in `watch`."""
    out = []
    for f in files:
        for e in load(f)[1]:
            if stage and e.get("stage", stage) != stage or "program" in e and len(e["events"]) < 50:
                continue
            out.append({**e, "source": Path(f).name, "level": e.get("level", "none")})
    return out


def auc(y, s):
    from sklearn.metrics import roc_auc_score
    return float(roc_auc_score(y, s))


def classifiers():
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import MaxAbsScaler
    return {"LR": lambda: make_pipeline(MaxAbsScaler(), logistic(10)),
            "RF": lambda: RandomForestClassifier(200, random_state=42, n_jobs=-1),
            "XGB": lambda: EXTRA["XGB"]().clf}


def detector(name):
    """LR, RF, XGB, or several joined by + (the mean of their scores)."""
    c = classifiers()
    return Mean(*(Counts(c[n]()) for n in name.split("+"))) if "+" in name else Counts(c[name]())


def check(files, out, names=("LR", "RF", "XGB")):
    """Five folds. Scripts are split by seed, ordinary programs by activity, so each is judged by a model without it."""
    eps = episodes(files, "train")
    X, y = [view_profile(e) for e in eps], np.array([e["label"] for e in eps])
    lv, prog = np.array([e["level"] for e in eps]), np.array(["program" in e for e in eps])
    setup = np.array([bool(e.get("setup")) for e in eps])  # a script making its sandbox (collect.FromExec): trained on, not scored as a script
    fam = np.array([e.get("family") or "" for e in eps])
    key = [e["segments"][0] if "program" in e else f"{e['source']}:{e['pair'].split('-')[1]}" for e in eps]
    fold = np.array([zlib.crc32(k.encode()) % 5 for k in key])
    res = {}
    oof = {}
    for name in names:
        s = np.zeros(len(y))
        for k in range(5):
            tr, te = np.flatnonzero(fold != k), np.flatnonzero(fold == k)
            s[te] = detector(name).fit([X[i] for i in tr], y[tr]).score([X[i] for i in te])
        oof[name] = s
        ben = (y == 0) & ~prog & ~setup
        t = np.quantile(s[ben], 0.95)
        r = {"threshold_5pct": float(t), "ordinary_processes": int(prog.sum()), "ordinary_alarms_0.5": float((s[prog] >= 0.5).mean()),
             "ordinary_alarms_5pct": float((s[prog] > t).mean()), "benign_alarms_0.5": float((s[ben] >= 0.5).mean()), "levels": {},
             **({"setup_processes": int(setup.sum()), "setup_alarms_0.5": float((s[setup] >= 0.5).mean())} if setup.any() else {})}
        for x in LEVELS:
            a = (y == 1) & (lv == x)
            if a.any():
                r["levels"][x] = {"n": int(a.sum()), "auc": auc(np.r_[y[ben], y[a]], np.r_[s[ben], s[a]]),
                                  "caught_5pct": float((s[a] > t).mean()), "caught_0.5": float((s[a] >= 0.5).mean()),
                                  "by_family": {f: float((s[a & (fam == f)] > t).mean()) for f in sorted(set(fam[a]) - {""})}}
        r["mean_caught_5pct"] = float(np.mean([v["caught_5pct"] for v in r["levels"].values()]))
        loud = {}
        for i in np.flatnonzero(prog & (s >= 0.5)):
            k = f"{eps[i]['segments'][0]}/{eps[i]['program']}"
            loud[k] = loud.get(k, 0) + 1
        r["ordinary_loudest"] = dict(sorted(loud.items(), key=lambda kv: -kv[1])[:12])
        res[name] = r
        print(name, json.dumps(r, indent=None)[:1500], flush=True)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(res, indent=1))
    return oof, y, prog


def train(files, out, name):
    import datetime
    import platform
    from deadringer import __version__
    from deadringer.model import describe, save
    eps = episodes(files, "train")
    y = np.array([e["label"] for e in eps])
    det = detector(name).fit([view_profile(e) for e in eps], y)
    m = {"detector": det, "name": name, "view": "profile", "paths": ["all"], "episodes": len(eps), "attacks": int(y.sum()),
         "created": datetime.datetime.now().isoformat(timespec="seconds"), "version": __version__,
         "python": platform.python_version(), "secrets": True, "sizes": all("sizes" in e for e in eps)}
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    save(m, out)
    print(describe(m))


def boot(groups, f, n=2000, seed=42):
    """95% interval of f(rows), resampling groups of rows that belong together."""
    groups = np.asarray(groups)
    uniq = np.unique(groups)
    rows, rng = {u: np.flatnonzero(groups == u) for u in uniq}, np.random.default_rng(seed)
    v = [f(np.concatenate([rows[u] for u in rng.choice(uniq, len(uniq))])) for _ in range(n)]
    return [float(x) for x in np.nanquantile(v, [0.025, 0.975])]


def judge(models, scripts, ordinary, out):
    from deadringer.model import load as load_model
    from deadringer.model import score
    eps, prog = episodes(scripts, "test"), episodes(ordinary)
    setups = [e for e in eps if e.get("setup")]  # a script making its sandbox: judged apart, as a process of its own
    eps = [e for e in eps if not e.get("setup")]
    y, lv = np.array([e["label"] for e in eps]), np.array([e["level"] for e in eps])
    fam, seeds = np.array([e.get("family") or "" for e in eps]), np.array([e["seed"] for e in eps])
    path = np.array([e["path"] for e in eps])
    act = np.array([e["segments"][0] for e in prog])
    res, S = {}, {}
    for f in models:
        m = load_model(f)
        name = Path(f).stem
        s, so = (np.asarray(score(m, x, 0.5)[0]) for x in (eps, prog))
        ss = np.asarray(score(m, setups, 0.5)[0]) if setups else np.array([])
        S[name] = s
        ben = np.flatnonzero(y == 0)
        t = float(np.quantile(s[ben], 0.95))
        tm = m.get("threshold")  # set by `deadringer calibrate` on this host, from other recordings
        r = {"view": m["view"], "threshold_5pct": t, "benign_alarms_0.5": float((s[ben] >= 0.5).mean()), "levels": {},
             "calibrated": None if tm is None else {"threshold": tm, "source": m["calibration"]["source"],
                                                    "benign_flagged": float((s[ben] >= tm).mean()),
                                                    "benign_flagged_ci": boot(seeds[ben], lambda i: (s[ben][i] >= tm).mean()),
                                                    "ordinary_flagged": float((so >= tm).mean())},
             "setup": {"processes": len(ss), "alarms_0.5": float((ss >= 0.5).mean()) if len(ss) else None,
                       "alarms_calibrated": float((ss >= tm).mean()) if len(ss) and tm is not None else None},
             "ordinary": {"processes": len(so), "alarms_0.5": float((so >= 0.5).mean()),
                          "alarms_0.5_ci": boot(act, lambda i: (so[i] >= 0.5).mean()), "alarms_5pct": float((so > t).mean()),
                          "by_activity_0.5": {a: f"{int((so[act == a] >= 0.5).sum())}/{int((act == a).sum())}" for a in sorted(set(act))}}}
        for x in LEVELS:
            a = np.flatnonzero((y == 1) & (lv == x))
            if not len(a):
                continue
            both = np.r_[ben, a]
            q = {"n": len(a), "auc": auc(y[both], s[both]),
                 "auc_ci": boot(seeds[both], lambda i: auc(y[both][i], s[both][i])),
                 "caught_5pct": float((s[a] > t).mean()), "caught_5pct_ci": boot(seeds[a], lambda i: (s[a][i] > t).mean()),
                 "caught_0.5": float((s[a] >= 0.5).mean()),
                 **({} if tm is None else {"caught_calibrated": float((s[a] >= tm).mean()),
                                           "by_family_calibrated": {g: float((s[a][fam[a] == g] >= tm).mean()) for g in sorted(set(fam[a]))}}),
                 "by_family_5pct": {g: float((s[a][fam[a] == g] > t).mean()) for g in sorted(set(fam[a]))},
                 "by_path_auc": {p: auc(y[both][path[both] == p], s[both][path[both] == p]) for p in sorted(set(path))}}
            r["levels"][x] = q
        res[name] = r
    base = list(S)[0]
    diff = {}
    for name in list(S)[1:]:
        for x in LEVELS:
            k = np.flatnonzero((y == 0) | (lv == x) & (y == 1))
            if (y[k] == 1).any():
                d = lambda i: auc(y[k][i], S[base][k][i]) - auc(y[k][i], S[name][k][i])  # noqa: E731
                diff[f"{base} - {name}, {x}"] = {"auc": d(np.arange(len(k))), "ci": boot(seeds[k], d)}
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "strong.json").write_text(json.dumps({"models": res, "auc_difference": diff}, indent=1))
    for n, r in res.items():
        print(f"\n{n} ({r['view']}): benign scripts at 0.5 {r['benign_alarms_0.5']:.1%}, ordinary programs at 0.5 "
              f"{r['ordinary']['alarms_0.5']:.1%} {[round(v, 3) for v in r['ordinary']['alarms_0.5_ci']]} of {r['ordinary']['processes']}")
        if r["calibrated"]:
            c = r["calibrated"]
            print(f"  calibrated threshold {c['threshold']:.3f}: benign test scripts {c['benign_flagged']:.1%} "
                  f"{[round(v, 3) for v in c['benign_flagged_ci']]}, ordinary processes {c['ordinary_flagged']:.2%}")
        for x, q in r["levels"].items():
            print(f"  {x:<9} AUC {q['auc']:.3f} [{q['auc_ci'][0]:.3f}, {q['auc_ci'][1]:.3f}]  caught at 5% {q['caught_5pct']:.2f}"
                  f"  at 0.5 {q['caught_0.5']:.2f}" + (f"  calibrated {q['caught_calibrated']:.2f}" if "caught_calibrated" in q else "")
                  + "  " + " ".join(f"{g} {v:.2f}" for g, v in q["by_family_5pct"].items()))
    for k, v in diff.items():
        print(f"  {k}: {v['auc']:+.3f} [{v['ci'][0]:+.3f}, {v['ci'][1]:+.3f}]")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("train", nargs="+")
    c.add_argument("-o", "--out", default="results/strong/check.json")
    c = sub.add_parser("train")
    c.add_argument("train", nargs="+")
    c.add_argument("--detector", default="LR+RF+XGB", help="LR, RF, XGB, or a mean such as LR+RF+XGB")
    c.add_argument("-o", "--out", default="models/rf-profile.joblib")
    c = sub.add_parser("judge")
    c.add_argument("-m", "--models", nargs="+", required=True, help="the first is compared with each other one")
    c.add_argument("--scripts", nargs="+", required=True)
    c.add_argument("--ordinary", nargs="+", required=True)
    c.add_argument("-o", "--out", default="results/strong")
    a = p.parse_args()
    if a.cmd == "check":
        check(a.train, a.out)
    elif a.cmd == "train":
        train(a.train, a.out, a.detector)
    else:
        judge(a.models, a.scripts, a.ordinary, a.out)


if __name__ == "__main__":
    main()
