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


RAW = ("events", "objects", "dirs", "sizes", "procs", "parents", "addr", "local")


def prefix(e, f):
    """The first share f of a recording's events, with what goes with each event: a process as a watcher sees it while
    it still runs (round 7)."""
    n = len(e["events"])
    k = max(1, int(n * f))
    return {x: (v[:k] if isinstance(v, list) and len(v) == n else v) for x, v in e.items()}


def episodes(files, stage=None, views=(), prefixes=()):
    """Recordings that can be judged: a process of an ordinary program needs 50 events, as in `watch`.
    views: compute these views file by file and drop the raw recording (round 6: all of it no longer fits in memory);
    they are in e["_views"]."""
    from deadringer.ops import VIEWS
    out = []
    for f in files:
        for e in load(f)[1]:
            if stage and e.get("stage", stage) != stage or "program" in e and len(e["events"]) < 50:
                continue
            e = {**e, "source": Path(f).name, "level": e.get("level", "none")}
            if views:
                e["_views"] = {v: VIEWS[v](e) for v in views}
                if prefixes:  # round 7: the same process seen earlier, while it runs
                    e["_prefix_views"] = {f: {v: VIEWS[v](prefix(e, f)) for v in views} for f in prefixes}
                for k in RAW:
                    e.pop(k, None)
            out.append(e)
    return out


def auc(y, s):
    from sklearn.metrics import roc_auc_score
    return float(roc_auc_score(y, s))


from deadringer.combined import Spec, classifiers, profile_detector  # noqa: E402,F401

detector = profile_detector


def folds(eps):
    """Scripts are split by seed, ordinary programs by activity, so each is judged by a model without it."""
    key = [e["segments"][0] if "program" in e else f"{e['source']}:{e['pair'].split('-')[1]}" for e in eps]
    return np.array([zlib.crc32(k.encode()) % 5 for k in key])


def check(files, out, names=("LR", "RF", "XGB"), oof_out=None, scores=(), combine=(), prefixes=()):
    """Five folds (see folds()). names: specs of deadringer/combined.py. scores: NAME=FILE of out-of-fold scores made
    elsewhere (a GPU) by `check --oof` on the same files, judged the same way. combine: NAME=A|B|..., the higher of
    those out-of-fold scores, as a max() model would give. prefixes (round 7): also train on the first shares f of each
    training recording, with its label, and report how much is caught when only those shares are seen."""
    want = {(x.strip().partition("@")[2] or "profile") for n in names for x in (n[4:-1] if n.startswith("max(") else n).split(",")}
    eps = episodes(files, "train", views=tuple(sorted(want)), prefixes=tuple(prefixes))
    y = np.array([e["label"] for e in eps])
    lv, prog = np.array([e["level"] for e in eps]), np.array(["program" in e for e in eps])
    setup = np.array([bool(e.get("setup")) for e in eps])  # a script making its sandbox (collect.FromExec): trained on, not scored as a script
    fam = np.array([e.get("family") or "" for e in eps])
    fold = folds(eps)
    res = {}
    oof = {}
    ids = np.array([f"{e['source']}:{e['pair']}:{e.get('level')}:{e.get('path')}:{int(bool(e.get('setup')))}:{e.get('program', '')}:{i}"
                    for i, e in enumerate(eps)])
    for spec in scores:
        name, _, f = spec.partition("=")
        z = np.load(f, allow_pickle=False)
        if list(z["ids"]) != list(ids):
            raise SystemExit(f"{f} was scored on other episodes")
        oof[name] = z[f"s_{name}"] if f"s_{name}" in z else z["scores"]
    from deadringer.ops import VIEWS
    views, parts, early = {}, {}, {}  # each view and each part once: a max() spec is the max of its parts, each fitted alone
    needed = {(x.strip().partition("@")[2] or "profile") for n in names for x in (n[4:-1] if n.startswith("max(") else n).split(",")}
    for v in sorted(needed):
        views[v] = [e["_views"][v] if "_views" in e else VIEWS[v](e) for e in eps]
    for e in eps:  # only the views are needed from here on; the raw recordings take most of the memory
        for k in ("events", "objects", "dirs", "sizes", "procs", "parents", "addr"):
            e.pop(k, None)
    for name in names:
        inner = name[4:-1] if name.startswith("max(") else name
        for part in (x.strip() for x in inner.split(",")):
            if part in parts:
                continue
            v = part.partition("@")[2] or "profile"
            if v not in views:
                views[v] = [VIEWS[v](e) for e in eps]
            s = np.zeros(len(y))
            sp = {f: np.zeros(len(y)) for f in prefixes}
            for k in range(5):
                tr, te = np.flatnonzero(fold != k), np.flatnonzero(fold == k)
                X, Y = [views[v][i] for i in tr], list(y[tr])
                for f in prefixes:  # the same training recordings, seen early; never those of the fold judged
                    X += [eps[i]["_prefix_views"][f][v] for i in tr]
                    Y += list(y[tr])
                d = Spec(part).parts[0][1].fit(X, np.array(Y))
                s[te] = d.score([views[v][i] for i in te])
                for f in prefixes:
                    sp[f][te] = d.score([eps[i]["_prefix_views"][f][v] for i in te])
            parts[part] = s
            early[part] = sp
            print("part done:", part, flush=True)
        oof[name] = np.max([parts[x.strip()] for x in inner.split(",")], axis=0)
    for spec in combine:
        name, _, parts = spec.partition("=")
        oof[name] = np.max([oof[x] for x in parts.split("|")], axis=0)
    if oof_out:
        Path(oof_out).parent.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(oof_out, ids=ids, **{f"s_{n}": v for n, v in oof.items()})
    for name, s in oof.items():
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
        if name in early and prefixes:  # caught at the full recordings' threshold when only a share has been seen
            r["early"] = {str(f): {x: float((early[name][f][(y == 1) & (lv == x)] > t).mean()) for x in r["levels"]}
                          | {"benign_flagged": float((early[name][f][ben] > t).mean()),
                             "ordinary_flagged": float((early[name][f][prog] > t).mean())} for f in prefixes}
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


def train(files, out, name, flows=False, prefixes=()):
    import datetime
    import platform
    from deadringer import __version__
    from deadringer.model import describe, save
    plain = name in ("LR", "RF", "XGB") or ("@" not in name and not name.startswith("max("))  # as in rounds 1 to 3
    eps = episodes(files, "train", views=("profile",) if plain else (), prefixes=tuple(prefixes) if plain else ())
    y = np.array([e["label"] for e in eps])
    sizes = all(e.get("_views", {}).get("profile", {}).get("sentbytes") is not None or "sizes" in e for e in eps)
    if plain:
        X = [e["_views"]["profile"] for e in eps] + [e["_prefix_views"][f]["profile"] for f in prefixes for e in eps]
        det, view = detector(name).fit(X, np.r_[y, np.tile(y, len(prefixes))]), "profile"
    else:
        det, view = Spec(name).fit(eps, y), "episode"
    m = {"detector": det, "name": name, "view": view, "paths": ["all"], "episodes": len(eps), "attacks": int(y.sum()),
         "created": datetime.datetime.now().isoformat(timespec="seconds"), "version": __version__,
         "python": platform.python_version(), "secrets": True, "flows": flows, "sizes": sizes, "prefixes": list(prefixes),
         "hooks": {"mmap": True, "truncate": True, "sizes": sizes}}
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
    from deadringer.processes import model_flow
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
             # round 6: the flow rule, with no program calibrated (the strictest case); on scripts it is reported apart
             "flow_rule": None if not m.get("flows") else {
                 "ordinary_flagged": float(np.mean([model_flow(m, e) > 0 for e in prog])),
                 "ordinary_flagged_by_activity": {a: f"{sum(model_flow(m, e) > 0 for e, b in zip(prog, act) if b == a)}/{int((act == a).sum())}"
                                                  for a in sorted(set(act))},
                 "scripts_flagged": {f"{'attack' if yy else 'benign'}:{x}:{g}": f"{sum(model_flow(m, e) > 0 for e, a, b, c in zip(eps, y, lv, fam) if a == yy and b == x and c == g)}/"
                                                                               f"{int(((y == yy) & (lv == x) & (fam == g)).sum())}"
                                     for yy in (0, 1) for x in sorted(set(lv)) for g in sorted(set(fam)) if ((y == yy) & (lv == x) & (fam == g)).any()}},
             "ordinary": {"processes": len(so), "alarms_0.5": float((so >= 0.5).mean()),
                          "alarms_0.5_ci": boot(act, lambda i: (so[i] >= 0.5).mean()), "alarms_5pct": float((so > t).mean()),
                          "by_activity_0.5": {a: f"{int((so[act == a] >= 0.5).sum())}/{int((act == a).sum())}" for a in sorted(set(act))}}}
        if tm is not None:  # round 7: what the calibrated threshold catches when only the first share of a process is seen
            r["early"] = {}
            for fr in (0.33, 0.66):
                se = np.asarray(score(m, [prefix(e, fr) for e in eps], 0.5)[0])
                r["early"][str(fr)] = {x: float((se[(y == 1) & (lv == x)] >= tm).mean()) for x in sorted(set(lv[y == 1]))}
                r["early"][str(fr)]["benign_flagged"] = float((se[y == 0] >= tm).mean())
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
    c.add_argument("--names", nargs="+", default=["LR", "RF", "XGB"], help="detector specs (deadringer/combined.py)")
    c.add_argument("--prefixes", nargs="*", type=float, default=[], help="round 7: also train on these shares of each recording")
    c.add_argument("--oof", help="save the out-of-fold scores here (.npz)")
    c.add_argument("--scores", nargs="*", default=[], help="NAME=FILE: out-of-fold scores from elsewhere")
    c.add_argument("--combine", nargs="*", default=[], help="NAME=A|B: the higher of two or more of the above")
    c = sub.add_parser("train")
    c.add_argument("--prefixes", nargs="*", type=float, default=[], help="round 7: also train on these shares of each recording")
    c.add_argument("train", nargs="+")
    c.add_argument("--detector", default="LR+RF+XGB", help="a spec of deadringer/combined.py, such as RF or max(RF,RF@object)")
    c.add_argument("-o", "--out", default="models/rf-profile.joblib")
    c.add_argument("--flows", nargs="?", const=True, default=False, choices=[True, "after-connect"],
                   help="round 6: also alarm on user files sent out (processes.user_flow); after-connect: round 7's form")
    c = sub.add_parser("judge")
    c.add_argument("-m", "--models", nargs="+", required=True, help="the first is compared with each other one")
    c.add_argument("--scripts", nargs="+", required=True)
    c.add_argument("--ordinary", nargs="+", required=True)
    c.add_argument("-o", "--out", default="results/strong")
    a = p.parse_args()
    if a.cmd == "check":
        check(a.train, a.out, a.names, a.oof, a.scores, a.combine, a.prefixes)
    elif a.cmd == "train":
        train(a.train, a.out, a.detector, a.flows, a.prefixes)
    else:
        judge(a.models, a.scripts, a.ordinary, a.out)


if __name__ == "__main__":
    main()
