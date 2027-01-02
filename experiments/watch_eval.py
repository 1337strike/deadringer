"""E6b: the live detector, judged window by window.

`watch` cuts what a process tree does into fixed windows and scores each one alone.
This experiment does the same thing many times, with a known answer for every window.

One trial is a fresh shell that the sensor follows from its start, as `watch` follows the
shell it is given. The shell runs a background program (nothing, fio with system calls,
or fio with io_uring) for two windows of equal length. In one of them, at a random moment,
it also runs one benign or one attack script on one I/O path; the other window holds only
the background. A window is labelled attack only if an attack script ran in it.

    record (root)   run the trials and save every window, unscored
    merge           put recordings with the same settings into one file
    score           score the windows with any saved models, calibrate, report

Recording once and scoring later keeps the comparison paired: every model sees the same
windows. Calibration windows (benign scripts, their own seeds) set each model's threshold
for a target false-alarm rate; test windows are scored at that threshold and at 0.5.
"""

import argparse
import csv
import gzip
import json
import os
import platform
import random
import select
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deadringer.collect import ATTACKS_R1 as ATTACKS, PATHS  # noqa: E402

BACKGROUNDS = ["none", "fio-psync", "fio-uring"]
DEBUG = bool(os.environ.get("WATCH_DEBUG"))


def say(*a):
    if DEBUG:
        print(f"[{time.time():.2f}]", *a, file=sys.stderr, flush=True)
FIO = ("fio --name=bg --directory={d} --rw=randrw --size=4m --bs=4k --rate_iops={iops} "
       "--time_based --runtime=600 --output=/dev/null {engine} >/dev/null 2>&1 &")
ENGINES = {"fio-psync": "--ioengine=psync", "fio-uring": "--ioengine=io_uring --iodepth=8"}
# A software build: read many headers, write an object file, repeat. Plain system calls, never io_uring,
# and unlike fio it is not a benchmark and not in the training recordings.
BUILD = ("mkdir -p {d}; "
         "{ for h in stdio stdlib string math time unistd fcntl errno ctype; do echo \"#include <$h.h>\"; done; "
         "echo 'int main(void){return 0;}'; } > {d}/b.c; "
         "while :; do cc -O2 -c {d}/b.c -o {d}/b.o 2>/dev/null; sleep 0.05; done &")


def background_cmd(name, d, iops):
    """Shell to start the background workload in directory d, ending in '&', or '' for 'none'."""
    if name == "none":
        return ""
    if name in ENGINES:
        return FIO.format(d=d, iops=iops, engine=ENGINES[name])
    if name == "build":
        return BUILD.replace("{d}", str(d))
    raise ValueError(f"unknown background: {name}")


BG_CHOICES = BACKGROUNDS + ["build"]


class Shell:
    """A shell that the sensor follows from its first instruction."""

    def __init__(self, sensor):
        self.p = subprocess.Popen(["/bin/sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                  bufsize=1)
        sensor.attach([self.p.pid])  # attach before the shell does anything; children follow
        self.run("true")

    def send(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()

    def run(self, cmd, timeout=60):
        """Run cmd in the shell and wait for it; returns its exit status."""
        self.send(f"{cmd}; echo rc $?")
        ready, _, _ = select.select([self.p.stdout], [], [], timeout)
        line = self.p.stdout.readline() if ready else ""
        if not line.startswith("rc "):
            raise RuntimeError(f"shell did not answer: {cmd}")
        return int(line.split()[1])

    def close(self):
        try:
            self.send("kill $b 2>/dev/null; wait; exit 0")
            self.p.stdin.close()
            self.p.wait(10)
        except (OSError, subprocess.TimeoutExpired):
            self.p.kill()
            self.p.wait()


def trial(sensor, workload, tmp, background, path, seed, label, attack, interval, rng, iops):
    """Two windows of one trial, as dicts ready to save."""
    say("trial", background, path, seed, label)
    sh = Shell(sensor)
    say("shell up")
    meta = tmp / f"meta-{seed}-{label}.json"
    try:
        cmd = background_cmd(background, tmp / "bg", iops)
        if cmd:
            (tmp / "bg").mkdir(exist_ok=True)
            sh.send(cmd + " b=$!")
        time.sleep(0.6)  # start-up of the shell and the background program is not part of either window
        say("warm-up flush")
        sensor.flush()
        script_first = rng.random() < 0.5
        out = []
        for kind in (["script", "noise"] if script_first else ["noise", "script"]):
            start = time.time()
            if kind == "script":
                time.sleep(rng.uniform(0.1, max(0.1, interval - 0.5)))
                args = f"{workload} {path} {seed} {label}" + (f" {attack}" if attack else "")
                rc = sh.run(f"echo x | {args} > {meta}")
                if rc:
                    raise RuntimeError(f"workload failed ({rc}): {args}")
            time.sleep(max(0.0, start + interval - time.time()))
            say("flush", kind)
            rec = sensor.flush()
            say("flushed", len(rec["events"]))
            row = {"kind": kind, "background": background, "path": path if kind == "script" else None,
                   "script_path": path, "seed": seed, "label": int(kind == "script" and label == "attack"),
                   "script": label, "attack": attack, "interval": interval, **rec}
            if kind == "script":
                m = json.loads(meta.read_text())
                row["segments"] = m["segments"]
                if Path(m["dir"]).name.startswith("deadringer."):
                    shutil.rmtree(m["dir"], ignore_errors=True)
            out.append(row)
        return out
    finally:
        say("closing")
        sh.close()
        say("closed")
        sensor.stop()
        say("stopped")


def record(out, n, n_cal, interval, first_seed, cal_seed, iops, paths, backgrounds):
    from deadringer.collect import need_root
    from deadringer.sensors import EbpfSensor, LostEvents
    need_root()
    need = {b: ("fio" if b in ENGINES else "cc") for b in backgrounds if b != "none"}
    gone = sorted({b for b, prog in need.items() if not shutil.which(prog)})
    if gone:
        print(f"not found, dropping these backgrounds: {', '.join(gone)}")
        backgrounds = [b for b in backgrounds if b not in gone] or ["none"]
    workload = str(Path("build/workload").resolve())
    tmp = Path(tempfile.mkdtemp(prefix="deadringer-watch."))
    rng = random.Random(0)
    plan = [("cal", b, p, cal_seed + i, "benign", None) for b in backgrounds for p in paths for i in range(n_cal)]
    for b in backgrounds:
        for p in paths:
            for i in range(n):
                seed = first_seed + i
                plan.append(("test", b, p, seed, "benign", None))
                plan.append(("test", b, p, seed, "attack", ATTACKS[(seed + PATHS.index(p)) % len(ATTACKS)]))
    rng.shuffle(plan)  # no drift in time lines up with a condition
    print(f"{len(plan)} trials of 2 x {interval:g}s, about {len(plan) * (2 * interval + 1) / 60:.0f} minutes")
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    lost = 0
    t0 = time.time()
    try:
        with EbpfSensor() as s, gzip.open(out, "wt") as f:
            f.write(json.dumps({"meta": {"kernel": platform.release(), "interval": interval, "iops": iops,
                                         "n": n, "n_cal": n_cal, "first_seed": first_seed, "cal_seed": cal_seed,
                                         "paths": paths, "backgrounds": backgrounds}}) + "\n")
            for k, (stage, b, p, seed, label, attack) in enumerate(plan, 1):
                try:
                    for row in trial(s, workload, tmp, b, p, seed, label, attack, interval, rng, iops):
                        f.write(json.dumps({"stage": stage, **row}) + "\n")
                except LostEvents:
                    lost += 1
                if k % 20 == 0 or k == len(plan):
                    left = (time.time() - t0) / k * (len(plan) - k)
                    print(f"  {k}/{len(plan)} trials, {left / 60:.1f} min left", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"-> {out}" + (f" ({lost} trials dropped: the kernel lost events)" if lost else ""))


def merge(files, out):
    """One recording from several, e.g. one per background program: more scripts in the same time."""
    from deadringer.collect import load
    metas, seen = [], set()
    with gzip.open(out, "wt") as f:
        for k, name in enumerate(files):
            meta, windows = load(name)
            metas.append(meta)
            if any(meta[x] != metas[0][x] for x in ("interval", "iops", "paths")):
                raise SystemExit(f"{name}: other settings than {files[0]}")
            mine = {(w["stage"], w["background"], w["script_path"], w["seed"], w["script"]) for w in windows}
            if mine & seen:
                raise SystemExit(f"{name}: some trials are already in another file")
            seen |= mine
            if not k:
                parts = [{x: m[x] for x in ("backgrounds", "n", "n_cal", "first_seed", "cal_seed")}
                         for m in (load(n)[0] for n in files)]
                f.write(json.dumps({"meta": {**meta, "backgrounds": [b for p in parts for b in p["backgrounds"]],
                                             "parts": parts}}) + "\n")
            for w in windows:
                f.write(json.dumps(w) + "\n")
    print(f"{len(seen)} trials -> {out}")


# ---------------------------------------------------------------- scoring

def auc(y, s):
    """ROC AUC as the Mann-Whitney statistic (ties count one half), as roc_auc_score, but fast."""
    from scipy.stats import rankdata
    y, s = np.asarray(y), np.asarray(s, dtype=float)
    pos, n1 = y == 1, int((y == 1).sum())
    n0 = len(y) - n1
    if not n1 or not n0:
        return float("nan")
    return float((rankdata(s)[pos].sum() - n1 * (n1 + 1) / 2) / (n1 * n0))


def script_of(r):
    """One script runs on several paths and backgrounds: windows of one script are not independent."""
    return (r.get("seed"), r.get("script"))


def _clusters(groups):
    idx = {}
    for i, g in enumerate(groups):
        idx.setdefault(g, []).append(i)
    return list(idx.values())


def auc_ci(y, s, groups=None, n=1000, seed=42):
    """95% interval of the AUC, resampling whole scripts (all their windows together)."""
    y, s, rng, v = np.asarray(y), np.asarray(s), np.random.default_rng(seed), []
    cl = _clusters(groups if groups is not None else range(len(y)))
    for _ in range(n):
        i = np.concatenate([cl[k] for k in rng.integers(0, len(cl), len(cl))])
        if len(set(y[i])) == 2:
            v.append(auc(y[i], s[i]))
    return [float(x) for x in np.quantile(v, [0.025, 0.975])] if v else [float("nan")] * 2


def delta_auc(rows, a, b, n=2000, seed=42):
    """AUC of model a minus model b on the same script windows, per path, with a script-level
    bootstrap: interval and two-sided p-value (share of resamples on the other side of 0),
    Holm-adjusted over paths."""
    from deadringer.evaluate import holm
    key = lambda r: (r["seed"], r["script"], r["script_path"], r["background"])  # noqa: E731
    pa = {key(r): r for r in rows if r["model"] == a and r["kind"] == "script" and r.get("judged", 1)}
    pb = {key(r): r for r in rows if r["model"] == b and r["kind"] == "script" and r.get("judged", 1)}
    out, rng = [], np.random.default_rng(seed)
    for path in ["all"] + [p for p in PATHS if any(k[2] == p for k in pa)]:
        ks = [k for k in pa if (path == "all" or k[2] == path) and k in pb]
        y = np.array([pa[k]["label"] for k in ks])
        sa, sb = np.array([pa[k]["score"] for k in ks]), np.array([pb[k]["score"] for k in ks])
        cl, v = _clusters([k[:2] for k in ks]), []
        for _ in range(n):
            i = np.concatenate([cl[j] for j in rng.integers(0, len(cl), len(cl))])
            if len(set(y[i])) == 2:
                v.append(auc(y[i], sa[i]) - auc(y[i], sb[i]))
        v = np.array(v)
        out.append({"a": a, "b": b, "path": path, "scripts": len(cl), "windows": len(ks),
                    "delta_auc": auc(y, sa) - auc(y, sb), "ci": [float(x) for x in np.quantile(v, [0.025, 0.975])],
                    "p": float(min(1.0, 2 * min((v <= 0).mean(), (v >= 0).mean())))})
    per_path = [r for r in out if r["path"] != "all"]
    for r, q in zip(per_path, holm([r["p"] for r in per_path])):
        r["p_holm"] = q
    out[0]["p_holm"] = out[0]["p"]
    return out


def poisson_ci(k, exposure):
    """95% interval of a rate from k events over exposure (exact, Garwood)."""
    from scipy.stats import chi2
    lo = chi2.ppf(0.025, 2 * k) / 2 if k else 0.0
    return [lo / exposure, chi2.ppf(0.975, 2 * k + 2) / 2 / exposure]


def summarise(rows, thresholds):
    """Metrics per model and test path (and pooled), from scored test windows.

    rows: dicts with model, kind, script_path, background, label, score.
    thresholds: {model: calibrated threshold}.
    """
    out = []
    for model in dict.fromkeys(r["model"] for r in rows):
        mine = [r for r in rows if r["model"] == model]
        for path in ["all"] + [p for p in PATHS if any(r["script_path"] == p for r in mine)]:
            sel = [r for r in mine if path == "all" or r["script_path"] == path]
            every = [r for r in sel if r["kind"] == "script"]
            script = [r for r in every if r.get("judged", 1)]  # too few events: `watch` gives no verdict
            noise = [r for r in sel if r["kind"] == "noise" and r.get("judged", 1)]  # idle windows measure nothing
            y, s = np.array([r["label"] for r in script]), np.array([r["score"] for r in script])
            row = {"model": model, "path": path, "attack_windows": int(y.sum()), "benign_windows": int((y == 0).sum()),
                   "script_windows_skipped": len(every) - len(script), "noise_windows": len(noise), "scripts": len({script_of(r) for r in script}),
                   "auc": auc(y, s), "auc_ci": auc_ci(y, s, [script_of(r) for r in script])}
            for name, t in (("default", 0.5), ("calibrated", thresholds[model])):
                tpr = float((s[y == 1] >= t).mean()) if (y == 1).any() else float("nan")
                fpr = float((s[y == 0] >= t).mean()) if (y == 0).any() else float("nan")
                k = int(sum(r["score"] >= t for r in noise))
                hours = sum(r["interval"] for r in noise) / 3600
                row[name] = {"threshold": t, "tpr": tpr, "fpr_benign_script": fpr, "noise_alarms": k,
                             "noise_alarms_per_hour": k / hours if hours else float("nan"),
                             "noise_alarms_per_hour_ci": poisson_ci(k, hours) if hours else [float("nan")] * 2}
            out.append(row)
    return out


def paired_tests(rows, thresholds, a, b):
    """Exact McNemar on script windows, model a against model b, per path, Holm-adjusted."""
    from deadringer.evaluate import holm, mcnemar
    key = lambda r: (r["seed"], r["script"], r["script_path"], r["background"])  # noqa: E731
    pa = {key(r): r for r in rows if r["model"] == a and r["kind"] == "script" and r.get("judged", 1)}
    pb = {key(r): r for r in rows if r["model"] == b and r["kind"] == "script" and r.get("judged", 1)}
    out = []
    for path in [p for p in PATHS if any(k[2] == p for k in pa)]:
        ks = [k for k in pa if k[2] == path and k in pb]
        ra = np.array([(pa[k]["score"] >= thresholds[a]) == pa[k]["label"] for k in ks])
        rb = np.array([(pb[k]["score"] >= thresholds[b]) == pb[k]["label"] for k in ks])
        only_a, only_b, p = mcnemar(ra, rb)
        out.append({"a": a, "b": b, "path": path, "n": len(ks), "only_a_correct": only_a, "only_b_correct": only_b,
                    "p": p})
    for r, p in zip(out, holm([r["p"] for r in out])):
        r["p_holm"] = p
    return out


def plot(rows, thresholds, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    models = list(dict.fromkeys(r["model"] for r in rows))
    paths = [p for p in PATHS if any(r["script_path"] == p for r in rows)]
    groups = [("benign script", "#4477aa"), ("attack script", "#cc3311"), ("background only", "#999999")]
    fig, axes = plt.subplots(len(models), len(paths), figsize=(2.6 * len(paths), 2.3 * len(models)),
                             sharey="row", squeeze=False, layout="constrained")
    rng = np.random.default_rng(0)
    for i, m in enumerate(models):
        for j, p in enumerate(paths):
            ax = axes[i][j]
            sel = [r for r in rows if r["model"] == m and r["script_path"] == p]
            for k, (name, color) in enumerate(groups):
                v = [r["score"] for r in sel if
                     (name == "background only" and r["kind"] == "noise" and r["judged"]) or
                     (r["kind"] == "script" and r["script"] == name.split()[0])]
                ax.scatter(k + rng.uniform(-0.25, 0.25, len(v)), v, s=7, color=color, alpha=0.6, lw=0)
            mine = [r["score"] for r in rows if r["model"] == m]
            probability = min(mine) >= 0 and max(mine) <= 1  # SVM margins and DeepLog surprise are not
            ax.axhline(thresholds[m], color="#222222", lw=1.0, label="calibrated threshold")
            if probability:
                ax.axhline(0.5, color="#222222", lw=0.8, ls=":", label="0.5")
                ax.set_ylim(-0.03, 1.03)
            ax.set_xticks(range(3), ["benign", "attack", "background"], fontsize=7)
            ax.spines[["top", "right"]].set_visible(False)
            if i == 0:
                ax.set_title(f"{p} path", fontsize=9)
            if j == 0:
                ax.set_ylabel(f"{m}\nwindow score", fontsize=8)
    h, lab = max((a.get_legend_handles_labels() for a in axes[:, 0]), key=lambda x: len(x[0]))
    fig.legend(h, lab, loc="outside upper center", ncols=2, frameon=False, fontsize=8)
    fig.savefig(out / "window_scores.png", dpi=180)


def model_pairs(names):
    """The hypotheses: the same detector in the object view against the syscall and the unified view."""
    return [(a, a[:-len("object")] + v) for a in names if a.endswith("object") for v in ("syscall", "unified")
            if a[:-len("object")] + v in names]


def unmatched(pairs, trained):
    """Pairs whose models did not learn from the same recordings: a difference between them is
    not a difference between views."""
    return [(a, b) for a, b in pairs if trained[a] != trained[b]]


def score_windows(data, models, out, fpr, min_events=50, calibrate_on="all"):
    from deadringer.collect import load
    from deadringer.model import load as load_model, score, threshold_for
    meta, windows = load(data)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    rows, thresholds, cost, scores, trained = [], {}, {}, {}, {}
    judged = [len(w["events"]) >= min_events for w in windows]  # watch skips the others: no alarm
    for f in models:
        name = Path(f).stem
        m = load_model(f)
        trained[name] = {"paths": sorted(m.get("paths", [])), "episodes": m.get("episodes")}
        t0 = time.perf_counter()
        got = iter(score(m, [{**w, "path": None} for w, j in zip(windows, judged) if j], 1.0)[0])
        cost[name] = (time.perf_counter() - t0) / max(1, sum(judged)) * 1000
        s = scores[name] = [float(next(got)) if j else 0.0 for j in judged]
        cal = [x for x, w, j in zip(s, windows, judged) if w["stage"] == "cal" and j
               and (calibrate_on == "all" or w["kind"] == "script")]
        thresholds[name] = threshold_for(cal, fpr)
        for x, w, j in zip(s, windows, judged):
            if w["stage"] == "test":
                rows.append({"model": name, "view": m["view"], "score": x, "judged": int(j), "events": len(w["events"]),
                             **{k: w[k] for k in ("kind", "background", "script_path", "seed", "script", "attack",
                                                  "label", "interval")}})
    summary = summarise(rows, thresholds)
    names = list(thresholds)
    pairs = model_pairs(names)
    if not pairs and len(names) <= 4:
        pairs = [(a, b) for i, a in enumerate(names) for b in names[i + 1:]]
    uneven = unmatched(pairs, trained)
    for a, b in uneven:
        print(f"WARNING: {a} learned from {trained[a]['episodes']} episodes on {'+'.join(trained[a]['paths'])}, {b} from "
              f"{trained[b]['episodes']} on {'+'.join(trained[b]['paths'])}: their difference mixes view and training data")
    tests = [t for a, b in pairs for t in paired_tests(rows, thresholds, a, b)]
    deltas = [d for a, b in pairs for d in delta_auc(rows, a, b)]
    by_bg = {b: summarise([r for r in rows if r["background"] == b], thresholds)
             for b in dict.fromkeys(r["background"] for r in rows)}
    with open(out / "window_scores.csv", "w", newline="") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    (out / "summary.json").write_text(json.dumps({
        "recording": meta, "target_fpr": fpr, "thresholds": thresholds, "calibrated_on": calibrate_on,
        "trained": trained, "unmatched_pairs": uneven,
        "calibration_windows": sum(w["stage"] == "cal" and j and (calibrate_on == "all" or w["kind"] == "script")
                                   for w, j in zip(windows, judged)),
        "min_events": min_events, "windows_skipped": {k: sum(1 for w, j in zip(windows, judged) if not j and w["kind"] == k)
                                                      for k in ("script", "noise")},
        "ms_per_window": cost, "by_path": summary, "by_background": by_bg, "tests": tests, "delta_auc": deltas,
        "note": "AUC intervals and delta_auc resample whole scripts; McNemar treats windows as independent"}, indent=1))
    plot(rows, thresholds, out)

    print(f"\nthresholds for at most {fpr:.0%} alarms on "
          f"{sum(w['stage'] == 'cal' and j and (calibrate_on == 'all' or w['kind'] == 'script') for w, j in zip(windows, judged))} "
          f"calibration windows ({'benign scripts and background' if calibrate_on == 'all' else 'benign scripts'}, own seeds)")
    for n in names:
        print(f"  {n:<20}{thresholds[n]:.3f}   scoring {cost[n]:.1f} ms per window")
    print("\nAUC intervals resample whole scripts: each script runs in several windows")
    print(f"\n{'model':<20}{'path':<9}{'AUC [95% CI]':<22}{'TPR':>6}{'FPR':>6}{'bg alarms/h':>13}"
          f"   (TPR, FPR at calibrated threshold; FPR on benign scripts)")
    for r in summary:
        c = r["calibrated"]
        print(f"{r['model']:<20}{r['path']:<9}{r['auc']:.3f} [{r['auc_ci'][0]:.3f}, {r['auc_ci'][1]:.3f}]"
              f"{'':<3}{c['tpr']:>6.2f}{c['fpr_benign_script']:>6.2f}"
              + (f"{c['noise_alarms_per_hour']:>13.0f}" if r["noise_windows"] else f"{'-':>13}"))
    print("\nby background program, all paths together (calibrated threshold)")
    print(f"  {'model':<20}{'background':<12}{'AUC':>6}{'TPR':>6}{'FPR':>6}{'bg alarms/h':>13}{'benign p95':>12}")
    for b, rs in by_bg.items():
        for r in rs:
            if r["path"] != "all":
                continue
            c = r["calibrated"]
            cal = [x for x, w, j in zip(scores[r["model"]], windows, judged) if w["stage"] == "cal" and j
                   and w["background"] == b]
            p95 = f"{np.quantile(cal, 0.95):.3f}" if cal else "-"
            bg = f"{c['noise_alarms_per_hour']:.0f}" if r["noise_windows"] else "-"
            print(f"  {r['model']:<20}{b:<12}{r['auc']:>6.3f}{c['tpr']:>6.2f}{c['fpr_benign_script']:>6.2f}{bg:>13}{p95:>12}")
    if deltas:
        print("\nAUC difference on the same windows, script-level bootstrap (primary test), Holm over paths")
        for d in deltas:
            floor = 2 / 2000  # resolution of the bootstrap p-value
            p = f"p < {floor:.3f}" if d["p_holm"] < floor else f"p = {d['p_holm']:.2g}"
            print(f"  {d['path']:<9}{d['a']} - {d['b']:<20}{d['delta_auc']:>+7.3f} [{d['ci'][0]:+.3f}, {d['ci'][1]:+.3f}]"
                  f"   {p}   ({d['scripts']} scripts, {d['windows']} windows)")
    if tests:
        print("\nexact McNemar on script windows at calibrated thresholds, Holm-adjusted"
              " (treats the windows of one script as independent: secondary)")
        for t in tests:
            print(f"  {t['path']:<9}{t['a']:<20}{t['only_a_correct']:>3} : {t['only_b_correct']:<3} {t['b']:<20}"
                  f"p = {t['p_holm']:.2g}")
    print(f"\nwritten to {out}/")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("record", help="run the trials and save the windows (root)")
    c.add_argument("-o", "--out", default="data/laptop_watch.jsonl.gz")
    c.add_argument("-n", type=int, default=6, help="test scripts per class, path and background")
    c.add_argument("--n-cal", type=int, default=4, help="benign calibration scripts per path and background")
    c.add_argument("--interval", type=float, default=2.0, help="seconds per window")
    c.add_argument("--first-seed", type=int, default=800001)
    c.add_argument("--cal-seed", type=int, default=700001)
    c.add_argument("--iops", type=int, default=2000, help="rate of the fio background")
    c.add_argument("--paths", nargs="+", default=PATHS, choices=PATHS)
    c.add_argument("--backgrounds", nargs="+", default=BACKGROUNDS, choices=BG_CHOICES)
    c = sub.add_parser("merge", help="put recordings with the same settings into one file")
    c.add_argument("files", nargs="+")
    c.add_argument("-o", "--out", required=True)
    c = sub.add_parser("score", help="score saved windows with saved models")
    c.add_argument("data")
    c.add_argument("-m", "--models", nargs="+", required=True)
    c.add_argument("--fpr", type=float, default=0.05, help="target false-alarm rate for calibration")
    c.add_argument("--min-events", type=int, default=50, help="as watch: smaller windows are skipped (no alarm)")
    c.add_argument("--calibrate-on", choices=["all", "script"], default="all",
                   help="all: benign scripts and background; script: benign scripts only, the windows whose false "
                        "alarms are reported")
    c.add_argument("-o", "--out", default="results/watch_eval")
    a = p.parse_args()
    if a.cmd == "record":
        record(a.out, a.n, a.n_cal, a.interval, a.first_seed, a.cal_seed, a.iops, a.paths, a.backgrounds)
    elif a.cmd == "merge":
        merge(a.files, a.out)
    else:
        score_windows(a.data, a.models, a.out, a.fpr, a.min_events, a.calibrate_on)


if __name__ == "__main__":
    os.umask(0o022)
    main()
