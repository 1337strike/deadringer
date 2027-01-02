"""Tables and figures of the paper, straight from result files, so that no number is copied by hand.

    python experiments/paper.py --results docs/results/laptop --public docs/results -o results/paper

Reads what the experiments wrote (EXPERIMENTS.md lists the commands) and writes, for each file that
exists:

    accuracy.tex, accuracy.pdf    detectors x views x paths, trained on the syscall path and on every path
    families.tex                  recall on attack families left out of training
    windows_*.tex, windows_*.pdf  AUC in live windows, one file per training regime
    windows_deep*.tex             the same for the sequence models, with the plain cut and with folded repetitions
    programs.tex, programs2.tex   real programs: the same detector in every view, so that views are compared
                                  and not detectors
    public.tex                    the public datasets: duplicates, attacks that escape after the move, false positives after it
    public_change.tex             the same, as recall and false-positive rate before and after the move
    public_retrain.tex            recall and false-positive rate before the move / after it / after it, trained on moved traces
    ablation.tex                  LSM hooks against grouping by object: accuracy on whole scripts, AUC in live windows
    exposure.tex                  share of calls with an io_uring operation: malware traces, and pentesters' audited actions
    machines.tex, unseen.tex      trained on one machine, tested on the other; and with an unseen attack family
    rules.tex                     rules and products
    adaptive.tex                  the adaptive attacker, pooled and per family
    overhead.tex                  loss of fio throughput with the sensor idle and recording

A missing file is named and skipped; nothing is filled in from elsewhere. The .tex files hold table rows only.
"""

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from deadringer.collect import ATTACKS_R1 as ATTACKS, PATHS  # noqa: E402
from experiments.public_data import by_role, judged  # noqa: E402

DETECTORS = ["LR", "RF", "SVM", "XGB", "CNN", "GRU", "LSTM", "Transformer", "BERT", "DeepLog", "STIDE", "IForest"]
VIEWS = ["syscall", "unified", "object"]
NAMES = {"FHIDS": "FHIDS", "WORDPRESS": "WordPress", "DONGTING": "DongTing", "PLAID": "PLAID", "ADFA": "ADFA-LD",
         "LINUXHIDS26": "Linux HIDS", "LIDDS21": "LID-DS 2021"}


def rows(cells):
    return "".join(" & ".join(str(c) for c in r) + r" \\" + "\n" for r in cells)


def pct(x):
    return "--" if x is None else f"{100 * x:.0f}\\%"


def accuracy_cells(metrics, deep):
    """{(detector, view, train, path): mean accuracy} from metrics.csv and deep_models.json."""
    got = defaultdict(list)
    for r in metrics:
        got[r["detector"], r["view"], r["train"], r["test"]].append(float(r["accuracy"]))
    for r in (deep or {}).get("paired", []):
        got[r["model"], r["view"], r.get("train", "syscall"), r["test"]].append(r["accuracy"])
    return {k: float(np.mean(v)) for k, v in got.items()}


def accuracy_table(c):
    out = []
    for d in DETECTORS:
        for v in VIEWS:
            if (d, v, "syscall", "syscall") in c:
                out.append([d, v] + [f"{c[d, v, t, p]:.3f}" if (d, v, t, p) in c else "--"
                                     for t in ("syscall", "all") for p in PATHS])
    return rows(out)


def accuracy_figure(c, file):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 8, "pdf.fonttype": 42})
    dets = [d for d in DETECTORS if (d, "object", "syscall", "syscall") in c]
    regimes = [t for t in ("syscall", "all") if any(k[2] == t for k in c)]
    fig, axes = plt.subplots(len(regimes), len(VIEWS), figsize=(7.2, 0.6 + (0.45 + 0.17 * len(dets)) * len(regimes)),
                             sharex=True, sharey=True, squeeze=False, layout="constrained")
    for i, t in enumerate(regimes):
        for ax, v in zip(axes[i], VIEWS):
            m = np.array([[c.get((d, v, t, p), np.nan) for p in PATHS] for d in dets])
            im = ax.imshow(m, cmap="Blues", vmin=0.5, vmax=1, aspect="auto")
            for (y, x), a in np.ndenumerate(m):
                if a == a:
                    ax.text(x, y, f"{a:.2f}", ha="center", va="center", fontsize=7, color="white" if a > 0.78 else "black")
            ax.set_xticks(range(len(PATHS)), PATHS)
            ax.set_yticks(range(len(dets)), dets)
            if i == 0:
                ax.set_title(f"{v} view", fontsize=8)
        axes[i][0].set_ylabel("trained on\n" + ("the syscall path" if t == "syscall" else "every path"), fontsize=8)
    fig.supxlabel("I/O path of the test episodes", fontsize=8)
    fig.colorbar(im, ax=axes, label="Accuracy", shrink=0.8)
    fig.savefig(file)
    plt.close(fig)


def family_table(summary):
    r = {(x["family"], x.get("train", "all"), x["detector"]): x["recall"] for x in summary["held_out_family"]}
    regimes = [t for t in ("syscall", "all") if any(k[1] == t for k in r)]
    return rows([[a] + [pct(r.get((a, t, d))) for t in regimes for d in ("LR", "RF")] for a in ATTACKS])


def program_table(res):
    """Accuracy / false-positive rate; one row per program, detector, view and training regime."""
    r = {(x["program"], x["detector"], x["view"], x.get("train", "syscall"), x["path"]): x for x in res["rows"]}
    keys = [k for k in dict.fromkeys(k[:4] for k in r) if k[1] in ("LR", "RF") and k[2] in VIEWS]
    return rows([[*k] + [f"{r[(*k, p)]['accuracy']:.2f} / {r[(*k, p)]['fpr']:.2f}" if (*k, p) in r else "--" for p in PATHS]
                 for k in sorted(keys, key=lambda k: (k[0], k[1], k[3] != "syscall", VIEWS.index(k[2])))])


def window_table(s):
    r = {(x["model"], x["path"]): x for x in s["by_path"]}
    return rows([[m] + [f"{r[m, p]['auc']:.2f} [{r[m, p]['auc_ci'][0]:.2f}, {r[m, p]['auc_ci'][1]:.2f}]" if (m, p) in r else "--"
                        for p in PATHS] for m in dict.fromkeys(x["model"] for x in s["by_path"])])


def window_figure(s, file):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 8, "pdf.fonttype": 42})
    color = {"syscall": "#7a7a7a", "unified": "#a8730c", "object": "#1f5f9e"}
    shape, full = {"syscall": "o", "unified": "D", "object": "s"}, {"rf": True, "xgb": False}  # readable without colour
    ms = [m for m in dict.fromkeys(x["model"] for x in s["by_path"]) if m.split("-")[0] in full and m.split("-")[-1] in color]
    if not ms:
        return
    fig, ax = plt.subplots(figsize=(3.5, 2.8), layout="constrained")
    for k, m in enumerate(ms):
        d, v = m.split("-")[0], m.split("-")[-1]
        r = {x["path"]: x for x in s["by_path"] if x["model"] == m}
        ps = [p for p in PATHS if p in r]
        a = np.array([r[p]["auc"] for p in ps])
        ci = np.array([r[p]["auc_ci"] for p in ps]).T
        ax.errorbar([PATHS.index(p) + (k - (len(ms) - 1) / 2) * 0.12 for p in ps], a, yerr=np.abs(ci - a), fmt=shape[v],
                    color=color[v], mfc=color[v] if full[d] else "white", ms=4, lw=1, capsize=2, label=f"{d.upper()}, {v} view")
    ax.axhline(0.5, color="#666666", lw=0.8, ls=":")
    ax.set_xticks(range(len(PATHS)), PATHS)
    ax.set_xlabel("I/O path of the script (dotted line: chance)")
    ax.set_ylabel("Window AUC, 95% interval")
    ax.spines[["top", "right"]].set_visible(False)
    fig.legend(loc="outside lower center", ncols=2, frameon=False, fontsize=7)
    fig.savefig(file)
    plt.close(fig)


def public_table(audit, ev):
    """Main dataset first; those that are only audited (FHIDS, PLAID) last, without detector columns. Last two columns: benign traces flagged after the move to io_uring (LR, RF). Where they are near
    100%, nothing "escapes" only because the detector flags everything."""
    e = {(r["dataset"], r["detector"], r["variant"]): r["evaded"] for r in ev["own"] if judged(r["dataset"])}
    fpr = {(r["dataset"], r["detector"]): r["fpr"] for r in ev["own"] if r["variant"] == "all" and judged(r["dataset"])}
    data = {d["dataset"]: d for d in audit["datasets"]}
    return rows([[NAMES.get(d["dataset"], d["dataset"]), f"{d['benign']:,}", f"{d['attack']:,}", pct(d["dup_benign"]), pct(d["dup_attack"]),
                  pct(d["conflict"])] + [pct(e.get((d["dataset"], det, v))) for det in ("LR", "RF") for v in ("all", "all-sqpoll")]
                 + [pct(fpr.get((d["dataset"], det))) for det in ("LR", "RF")]
                 for d in (data[n] for n in by_role(data))])


def public_change_table(audit, ev):
    """Recall and false-positive rate of LR and RF, before > after the move. "Escaped" attacks (public.tex) are those
    detected before and missed after; recall also counts the few that are detected only after."""
    e = {(r["dataset"], r["detector"], r["variant"]): r for r in ev["own"]}
    data = {d["dataset"]: d for d in audit["datasets"]}
    out = []
    for d in (data[n] for n in by_role(data)):
        cells = [f"{100 * e[k, det, 'original'][x]:.0f}$\\to${100 * e[k, det, 'all'][x]:.0f}" if judged(k) else "--"
                 for k in (d["dataset"],) for det in ("LR", "RF") for x in ("recall", "fpr")]
        out.append([NAMES.get(d["dataset"], d["dataset"]), f"{d['benign']:,}", f"{d['attack']:,}", pct(d["dup_benign"]), *cells])
    return rows(out)


def public_retrain_table(res):
    """Trained and tested on original traces / trained on original, tested on moved / trained and tested on moved."""
    e = {(r["dataset"], r["detector"], r["trained_on"], r["tested_on"]): r for r in res if r["rewrite"] == "all"}
    steps = (("original", "original"), ("original", "moved"), ("moved", "moved"))
    return rows([[NAMES.get(n, n)] + ["/".join(f"{100 * e[n, det, a, b][x]:.0f}" for a, b in steps)
                                      for det in ("LR", "RF") for x in ("recall", "fpr")]
                 for n in dict.fromkeys(r["dataset"] for r in res)])


def ablation_table(res):
    """Trained on the syscall path only; per detector: accuracy on syscall and uringq, AUC of the windows of all paths."""
    acc = {(r["variant"], r["detector"], r["test"]): r["accuracy"] for r in res["whole"]
           if r["tested_on"] == "laptop" and r["train"] == "syscall"}
    win = {(r["variant"], r["detector"]): r["auc"] for r in res["windows"] if r["train"] == "syscall" and r["path"] == "all"}
    return rows([[v] + [x for d in ("RF", "LR") for x in (pct(acc[v, d, "syscall"]), pct(acc[v, d, "uringq"]), f"{win[v, d]:.2f}")]
                 for v in res["variants"]])


def exposure_table(malware, casino):
    """Two different units on purpose: every system call of a malware sample, and the audited calls (then the
    actions that would leave no audited call) of one CasinoLimit instance. Median [quartiles]."""
    def cells(s):
        return [f"{s['n']:,}", pct(s["median"]), f"[{pct(s['q1'])}, {pct(s['q3'])}]"]
    out = []
    if malware:
        out.append(["Linux IoT malware, all calls", "sample", *cells(next(f for f in malware["families"] if f["family"] == "all"))])
    if casino:
        out += [["CasinoLimit, audited calls", "instance", *cells(casino["calls_movable"])],
                ["CasinoLimit, the same without socket()", "instance", *cells(casino["without_socket"]["calls_movable"])],
                ["CasinoLimit, actions with no audited call left", "instance", *cells(casino["actions_gone"])]]
    return rows(out)


def machine_table(res):
    """Trained on the syscall path of one machine, tested on every path of the other. Accuracy."""
    names, out = {"laptop": "laptop", "vm": "VM"}, []
    for det in ("LR", "RF"):
        for view in ("syscall", "unified", "object"):
            for a, b in (("laptop", "vm"), ("vm", "laptop")):
                c = {r["test"]: r["accuracy"] for r in res["rows"] if (r["trained_on"], r["tested_on"], r["train"], r["view"], r["detector"])
                     == (a, b, "syscall", view, det)}
                out.append([det, view, f"{names[a]} $\\to$ {names[b]}", *(f"{c[p]:.2f}" for p in PATHS)])
    return rows(out)


def unseen_table(res):
    """An attack family that training never held, on the other machine: caught / benign flagged, over both directions
    and all families (lowest family in brackets)."""
    out = []
    for det in ("LR", "RF"):
        for view in ("syscall", "unified", "object"):
            cells = []
            for p in PATHS:
                rs = [r for r in res["unseen"] if (r["detector"], r["view"], r["test"]) == (det, view, p)]
                fam = {}
                for r in rs:
                    fam.setdefault(r["family"], []).append(r["recall"])
                low = min(float(np.mean(v)) for v in fam.values())
                cells.append(f"{np.mean([r['recall'] for r in rs]):.2f} ({low:.2f}) / {np.mean([r['fpr'] for r in rs]):.2f}")
            out.append([det, view, *cells])
    return rows(out)


def span(values, f="{:.2f}"):
    lo, hi = f.format(min(values)), f.format(max(values))
    return lo if lo == hi else f"{lo} to {hi}"


def rules_table(rules, products):
    out, ring = [], PATHS[1:]
    for b in dict.fromkeys(r["baseline"] for r in (rules or {}).get("paths", [])):
        r = {x["test"]: x for x in rules["paths"] if x["baseline"] == b}
        out.append([b, f"{r['syscall']['recall']:.2f} / {r['syscall']['fpr']:.2f}",
                    span([r[p]["recall"] for p in ring]) + " / " + span([r[p]["fpr"] for p in ring])])
    for q in (products or {}).get("products", []):
        for d in ("RF", "RF-all"):
            r = {x["test"]: x["auc"] for x in q["detectors"] if x["detector"] == d and "auc" in x}
            if r:
                out.append([f"{q['product']}, {'every path' if d == 'RF-all' else 'syscall path'}", f"{r['syscall']:.2f}",
                            span([r[p] for p in ring])])
    return rows(out)


def adaptive_table(res):
    out = []
    for m in dict.fromkeys(r["model"] for r in res["rows"]):
        for r in res["rows"]:
            if r["model"] == m and r["path"] == "all":
                fam = r.get("family_auc", {})
                out.append([m, r["level"], f"{r['auc']:.3f}"] + [f"{fam[a]['auc']:.2f}" if a in fam else "--" for a in ATTACKS])
    return rows(out)


def overhead_table(res):
    out = []
    for r in res["rows"]:
        if "loss" in r:
            out.append([r["engine"], r["cache"], r["condition"], f"{100 * r['loss']:.1f}\\%",
                        f"[{100 * r['ci'][0]:.1f}, {100 * r['ci'][1]:.1f}]"])
    return rows(out)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--results", type=Path, default=Path("docs/results/laptop"), help="results of the recordings")
    p.add_argument("--public", type=Path, default=Path("docs/results"), help="results of the public datasets")
    p.add_argument("-o", "--out", type=Path, default=Path("results/paper"))
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    missing = []

    def read(f, needed=True):
        if f.exists():
            return list(csv.DictReader(open(f))) if f.suffix == ".csv" else json.loads(f.read_text())
        if needed:
            missing.append(str(f))
        return None

    def put(name, text):
        (a.out / name).write_text(text)
        print(f"{a.out / name}: {text.count(chr(10))} rows")

    metrics, deep = read(a.results / "paired/metrics.csv"), read(a.results / "deep_models.json")
    if metrics:
        c = accuracy_cells(metrics, deep)
        put("accuracy.tex", accuracy_table(c))
        accuracy_figure(c, a.out / "accuracy.pdf")
    if r := read(a.results / "ablation.json"):
        put("ablation.tex", ablation_table(r))
    if s := read(a.results / "paired/summary.json"):
        put("families.tex", family_table(s))
    for regime in ("syscall", "all", "all_script"):  # all_script: threshold set on windows that hold a script
        if s := read(a.results / f"watch_eval_{regime}/summary.json", needed=regime != "all_script"):
            if s.get("unmatched_pairs"):
                print(f"WARNING: watch_eval_{regime} compares models with different training data: {s['unmatched_pairs']}")
            put(f"windows_{regime}.tex", window_table(s))
            window_figure(s, a.out / f"windows_{regime}.pdf")
    for x in ("", "_fold"):  # sequence models; "_fold": repetitions folded before the input is cut
        for regime in ("syscall", "all"):
            if s := read(a.results / f"watch_eval_deep{x}_{regime}/summary.json", needed=False):
                put(f"windows_deep{x}_{regime}.tex", window_table(s))
    for name, f in (("programs", "real_mixed_eval.json"), ("programs2", "real2_mixed_eval.json")):
        if r := read(a.results / f):
            put(f"{name}.tex", program_table(r))
    audit, ev = read(a.public / "public_audit.json"), read(a.public / "public_evaluation.json")
    if audit and ev:
        put("public.tex", public_table(audit, ev))
        put("public_change.tex", public_change_table(audit, ev))
    if r := read(a.public / "public_retrain.json"):
        put("public_retrain.tex", public_retrain_table(r))
    malware, casino = read(a.public / "malware_exposure.json"), read(a.public / "casinolimit_exposure.json")
    if malware or casino:
        put("exposure.tex", exposure_table(malware, casino))
    if r := read(a.public / "cross_machine.json"):
        put("machines.tex", machine_table(r))
        put("unseen.tex", unseen_table(r))
    rules, products = read(a.results / "rules.json"), read(a.results / "products.json")
    if rules or products:
        put("rules.tex", rules_table(rules, products))
    for name in ("adaptive", "adaptive_dir", "mmap_blind", "mmap_seen", "mmap_unified",
                 "truncate_blind", "truncate_seen", "truncate_unified"):
        if r := read(a.results / name / "adaptive.json", needed=name.startswith("adaptive")):
            put(f"{name}.tex", adaptive_table(r))
    if r := read(a.results / "overhead_fio.json"):
        put("overhead.tex", overhead_table(r))
    for f in missing:
        print(f"missing, skipped: {f}")


if __name__ == "__main__":
    main()
