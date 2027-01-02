"""E8: an adaptive attacker who knows how the object view works.

The attacker keeps each goal (rewrite, exfiltrate, sweep, wipe, beacon) but changes its
shape, in levels set through DEADRINGER_ADAPT (src/workload.c):

    slow    a third as many files per attack segment: a lower dose
    mimic   each object gets the life cycle of a benign behaviour: the rewrite becomes an
            atomic save, the exfiltration a sync, the sweep an index of existing files,
            the wipe a clean-up of the user's files, the beacon a fetch
    both    slow and mimic
    mmap    reads and overwrites go through file mappings, which file_permission never sees
            (not in the default run: --levels none mmap --mmap)
    truncate  the wipe empties files instead of overwriting them; only wipes are recorded
            (not in the default run: --levels none truncate --truncate; Linux 6.9 or later)

The mimicking exfiltration and beacon run the same code as the benign sync and fetch: same
operations, same targets, same counts. No behavioural detector can tell those segments apart, so
the pooled AUC mixes attacks that are detectable with attacks that are not. `score` therefore
also reports the AUC of every family.

    record (root)   benign scripts once, and the attack scripts of the same seeds at every
                    level, on every path, with the eBPF sensor
    score           saved models on those recordings: AUC against the benign scripts and
                    detection at a fixed false-alarm rate, by level, path and family;
                    --retrain also fits the detector again with adaptive attacks of other
                    seeds added to its training data

The models are the ones already trained (for example models/rf-object.joblib); they have
never seen an adaptive attack. Everything stays in the workload's own temporary directory
and on 127.0.0.1, as in every other recording.
"""

import argparse
import gzip
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deadringer.collect import ATTACKS, PATHS  # noqa: E402

LEVELS = ["none", "slow", "mimic", "both"]  # the default run
ALL_LEVELS = LEVELS + ["mmap", "truncate"]
TWINS = {"exfil": "sync", "beacon": "fetch"}  # at mimic: the benign behaviour with the same code


def record(out, n, n_train, first_seed, train_seed, paths, levels=LEVELS, mmap=False, truncate=False, from_exec=False,
           stage_name="test", sizes=False, family=None, benign=None, benign_only=False):
    from deadringer.collect import FromExec, episode, need_root
    from deadringer.sensors import EbpfSensor, LostEvents
    need_root()
    plan = []
    for stage, s0, k in ((stage_name, first_seed, n), ("train", train_seed, n_train)):
        for seed in range(s0, s0 + k):
            fam = family or ATTACKS[seed % len(ATTACKS)]
            if benign_only:  # round 7: calibration on a host needs its benign scripts alone
                plan += [(stage, seed, p, "benign", benign, "none") for p in paths]
                continue
            for p in paths:
                if s0 == first_seed:
                    plan.append((stage, seed, p, "benign", benign, "none"))
                for lv in levels if s0 == first_seed else [x for x in levels if x != "none"]:
                    plan.append((stage, seed, p, "attack", "wipe" if "truncate" in levels else fam, lv))
    print(f"{len(plan)} recordings")
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    lost, t0 = 0, time.time()
    with EbpfSensor(mmap=mmap, truncate=truncate, programs=from_exec, sizes=sizes) as s, gzip.open(out, "wt") as f:
        rec = FromExec(s) if from_exec else None
        f.write(json.dumps({"meta": {"kernel": platform.release(), "n": n, "n_train": n_train, "first_seed": first_seed,
                                     "train_seed": train_seed, "paths": paths, "levels": levels, "mmap": mmap,
                                     "truncate": truncate, "from_exec": from_exec, "sizes": sizes}}) + "\n")
        for k, (stage, seed, p, label, fam, lv) in enumerate(plan, 1):
            try:
                es = rec.record(p, seed, label, behaviour=fam, adapt=lv) if rec else [episode(s, p, seed, label, behaviour=fam, adapt=lv)]
            except LostEvents:
                lost += 1
                continue
            for e in es:
                f.write(json.dumps({"stage": stage, "level": lv, "family": fam, "seed": seed, **e}) + "\n")
            if k % 200 == 0 or k == len(plan):
                print(f"  {k}/{len(plan)}, {(time.time() - t0) / k * (len(plan) - k) / 60:.1f} min left", flush=True)
    print(f"-> {out}" + (f" ({lost} dropped: the kernel lost events)" if lost else ""))


def auc(y, s):
    from scipy.stats import rankdata
    y, s = np.asarray(y), np.asarray(s, dtype=float)
    n1 = int(y.sum())
    n0 = len(y) - n1
    return float((rankdata(s)[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)) if n1 and n0 else float("nan")


def ci(y, s, seeds, n=1000, rng_seed=42):
    """AUC interval resampling seeds (a seed's benign and attack script go together)."""
    y, s, seeds = np.asarray(y), np.asarray(s), np.asarray(seeds)
    uniq, rng, v = np.unique(seeds), np.random.default_rng(rng_seed), []
    idx = {u: np.flatnonzero(seeds == u) for u in uniq}
    for _ in range(n):
        i = np.concatenate([idx[u] for u in rng.choice(uniq, len(uniq))])
        v.append(auc(y[i], s[i]))
    return [float(x) for x in np.nanquantile(v, [0.025, 0.975])]


def judge(name, scores, eps, fpr):
    """Per level and path: AUC against the benign scripts of the same seeds, and the share of
    attacks caught at the threshold that lets fpr of those benign scripts alarm."""
    out = []
    for p in ["all"] + PATHS:
        sel = [i for i, e in enumerate(eps) if p == "all" or e["path"] == p]
        ben = [i for i in sel if e_label(eps[i]) == 0]
        if not ben:
            continue
        t = float(np.quantile([scores[i] for i in ben], 1 - fpr))
        for lv in ALL_LEVELS:
            att = [i for i in sel if e_label(eps[i]) == 1 and eps[i]["level"] == lv]
            if not att:
                continue
            idx = ben + att
            y = [e_label(eps[i]) for i in idx]
            s = [scores[i] for i in idx]
            row = {"model": name, "path": p, "level": lv, "attacks": len(att), "benign": len(ben),
                   "auc": auc(y, s), "auc_ci": ci(y, s, [eps[i]["seed"] for i in idx]),
                   "tpr_at_fpr": float(np.mean([scores[i] > t for i in att])), "threshold": t}
            row["families"] = {a: float(np.mean([scores[i] > t for i in att if eps[i]["family"] == a]))
                               for a in ATTACKS if any(eps[i]["family"] == a for i in att)}
            row["family_auc"] = {}
            for a in row["families"]:
                k = ben + [i for i in att if eps[i]["family"] == a]
                yk, sk = [e_label(eps[i]) for i in k], [scores[i] for i in k]
                row["family_auc"][a] = {"n": len(k) - len(ben), "auc": auc(yk, sk),
                                        "ci": ci(yk, sk, [eps[i]["seed"] for i in k])}
            out.append(row)
    return out


def compare(scores, base, eps, n=2000, rng_seed=42):
    """AUC of each model minus that of the model named base, on the same recordings, per level, all paths together.
    A refitted model ("+adaptive") is compared with the refitted base. The bootstrap resamples seeds, so the scripts of
    one seed stay together on every path; two-sided p, Holm-adjusted over all comparisons."""
    from deadringer.evaluate import holm
    out = []
    for name, s in scores.items():
        refit = name.endswith("+adaptive")
        b = base + "+adaptive" * refit
        if name == b:
            continue
        for lv in ALL_LEVELS:
            ix = [i for i, e in enumerate(eps) if e_label(e) == 0 or e["level"] == lv]
            y = np.array([e_label(eps[i]) for i in ix])
            if not y.any():
                continue
            sa, sb, seeds = np.asarray(s)[ix], np.asarray(scores[b])[ix], np.array([eps[i]["seed"] for i in ix])
            uniq, rng, v = np.unique(seeds), np.random.default_rng(rng_seed), []
            rows = {u: np.flatnonzero(seeds == u) for u in uniq}
            for _ in range(n):
                k = np.concatenate([rows[u] for u in rng.choice(uniq, len(uniq))])
                v.append(auc(y[k], sa[k]) - auc(y[k], sb[k]))
            v = np.array(v)
            out.append({"a": name, "b": b, "level": lv, "delta_auc": auc(y, sa) - auc(y, sb),
                        "ci": [float(x) for x in np.quantile(v, [0.025, 0.975])],
                        "p": float(min(1.0, 2 * max(1 / n, min((v <= 0).mean(), (v >= 0).mean()))))})
    for r, q in zip(out, holm([r["p"] for r in out])):
        r["p_holm"] = q
    return out


def e_label(e):
    return e["label"]


def score(data, models, out, fpr, retrain, train_files, against=None):
    from deadringer.collect import load
    from deadringer.model import load as load_model
    from deadringer.model import score as score_model
    from deadringer.model import train as train_model
    meta, eps = load(data)
    test = [e for e in eps if e["stage"] == "test"]
    rows, scores = [], {}
    if against and against not in [Path(f).stem for f in models]:
        raise SystemExit(f"--against {against}: name one of the models, without .joblib")
    for f in models:
        m = load_model(f)
        s = scores[Path(f).stem] = list(score_model(m, test, 1.0)[0])
        rows += judge(Path(f).stem, list(s), test, fpr)
        if retrain:
            if not train_files:
                raise SystemExit("--retrain needs --train-data (the files the model was trained on)")
            extra = [e for e in eps if e["stage"] == "train"]
            from deadringer.collect import load as load_data
            base = [e for t in train_files for e in load_data(t)[1]]
            m2 = train_model(base + extra, m["view"], m["name"], m["paths"])
            s2 = scores[Path(f).stem + "+adaptive"] = list(score_model(m2, test, 1.0)[0])
            rows += judge(Path(f).stem + "+adaptive", list(s2), test, fpr)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    deltas = compare(scores, against, test) if against else []
    res = {"recording": meta, "fpr": fpr, "rows": rows, **({"against": against, "delta_auc": deltas} if against else {})}
    (out / "adaptive.json").write_text(json.dumps(res, indent=1))
    plot(rows, out)
    print(f"\nAUC against benign scripts of the same seeds [95% CI], and detection at {fpr:.0%} false alarms")
    levels = [lv for lv in ALL_LEVELS if any(r["level"] == lv for r in rows)]
    print(f"{'model':<26}{'path':<9}" + "".join(f"{lv:>22}" for lv in levels))
    for name in dict.fromkeys(r["model"] for r in rows):
        for p in ["all"] + PATHS:
            cells = {r["level"]: r for r in rows if r["model"] == name and r["path"] == p}
            if cells:
                print(f"{name:<26}{p:<9}" + "".join(
                    f"{cells[lv]['auc']:>8.3f} ({cells[lv]['tpr_at_fpr']:.2f}) {'':>5}" if lv in cells else f"{'-':>22}"
                    for lv in levels))
    print("\ndetection at the fixed false-alarm rate by family, all paths")
    for name in dict.fromkeys(r["model"] for r in rows):
        for lv in levels:
            r = next((r for r in rows if r["model"] == name and r["path"] == "all" and r["level"] == lv), None)
            if r:
                print(f"  {name:<26}{lv:<9}" + "  ".join(f"{a} {v:.2f}" for a, v in r["families"].items()))
    print("\nAUC by family, all paths (* same code as a benign behaviour: only the rest of the script can differ)")
    for r in rows:
        if r["path"] == "all":
            print(f"  {r['model']:<26}{r['level']:<9}" + "  ".join(
                f"{a}{'*' if a in TWINS and r['level'] in ('mimic', 'both') else ''} {v['auc']:.2f}"
                f" [{v['ci'][0]:.2f}, {v['ci'][1]:.2f}]" for a, v in r["family_auc"].items()))
    for r in deltas:
        print(f"  {r['a']:<26}{r['level']:<9}AUC {r['delta_auc']:+.3f} [{r['ci'][0]:+.3f}, {r['ci'][1]:+.3f}] against {r['b']},"
              f" Holm p {r['p_holm']:.3g}")
    print(f"\nwritten to {out}/")


def plot(rows, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    models = list(dict.fromkeys(r["model"] for r in rows))
    names = {"none": "as before", "slow": "slow", "mimic": "mimic", "both": "slow + mimic", "mmap": "mmap", "truncate": "truncate"}
    shown = [x for x in ALL_LEVELS if any(r["level"] == x for r in rows)]
    fig, ax = plt.subplots(figsize=(6.4, 3.6), layout="constrained")
    for k, name in enumerate(models):
        r = {x["level"]: x for x in rows if x["model"] == name and x["path"] == "all"}
        lv = [x for x in shown if x in r]
        y = [r[x]["auc"] for x in lv]
        lo = [r[x]["auc"] - r[x]["auc_ci"][0] for x in lv]
        hi = [r[x]["auc_ci"][1] - r[x]["auc"] for x in lv]
        ax.errorbar(np.array([shown.index(x) for x in lv]) + (k - len(models) / 2) * 0.06, y, yerr=[lo, hi], marker="o", ms=4,
                    capsize=2, lw=1.2, label=name)
    ax.axhline(0.5, color="#888888", lw=0.8, ls=":")
    ax.set_xticks(range(len(shown)), [names[x] for x in shown])
    ax.set_ylabel("AUC, attack vs benign scripts")
    ax.set_xlabel("attacker adaptation")
    ax.set_ylim(0.4, 1.02)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, fontsize=7, ncols=2)
    fig.savefig(out / "adaptive_auc.png", dpi=180)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("record", help="record benign and adaptive attack scripts (root)")
    c.add_argument("-o", "--out", default="data/laptop_adaptive.jsonl.gz")
    c.add_argument("-n", type=int, default=100, help="test seeds")
    c.add_argument("--n-train", type=int, default=100, help="seeds of adaptive attacks for --retrain")
    c.add_argument("--first-seed", type=int, default=900001)
    c.add_argument("--train-seed", type=int, default=950001)
    c.add_argument("--paths", nargs="+", default=PATHS, choices=PATHS)
    c.add_argument("--levels", nargs="+", default=LEVELS, choices=ALL_LEVELS)
    c.add_argument("--mmap", action="store_true", help="record file mappings too (needs models trained on such recordings)")
    c.add_argument("--truncate", action="store_true", help="record truncation too (likewise)")
    c.add_argument("--from-exec", action="store_true", help="record as the per-process watcher sees (collect.FromExec)")
    c.add_argument("--stage", default="test", help="stage name of the -n seeds, such as train")
    c.add_argument("--sizes", action="store_true", help="record byte sizes too (EbpfSensor(sizes=True))")
    c.add_argument("--family", choices=ATTACKS + [x + "-only" for x in ATTACKS],
                   help="every attack of this family (default: by seed); FAMILY-only: the process does nothing else")
    c.add_argument("--benign", help="every benign script has one segment of this behaviour, such as report")
    c.add_argument("--benign-only", action="store_true", help="record the benign scripts only (calibration on a host)")
    c = sub.add_parser("score", help="judge saved models on the recordings")
    c.add_argument("data")
    c.add_argument("-m", "--models", nargs="+", required=True)
    c.add_argument("--fpr", type=float, default=0.05)
    c.add_argument("--retrain", action="store_true", help="also refit each model with adaptive training attacks")
    c.add_argument("--train-data", nargs="*", default=[], help="the recordings the models were trained on")
    c.add_argument("--against", help="also test the AUC of every other model against this one (its file name without .joblib)")
    c.add_argument("-o", "--out", default="results/adaptive")
    a = p.parse_args()
    if a.cmd == "record":
        record(a.out, a.n, a.n_train, a.first_seed, a.train_seed, a.paths, a.levels, a.mmap, a.truncate, a.from_exec,
               a.stage, a.sizes, a.family, a.benign, a.benign_only)
    else:
        score(a.data, a.models, a.out, a.fpr, a.retrain, a.train_data, a.against)


if __name__ == "__main__":
    main()
