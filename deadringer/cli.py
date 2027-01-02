"""Host intrusion detection across system calls and io_uring."""

import argparse
import os
from pathlib import Path

from . import __version__


def _place_options(c):
    c.add_argument("--place", action="append", default=[], metavar="CLASS=DIR",
                   help="more directories of a class (user, config, scratch), besides those of deadringer/places.py")
    c.add_argument("--secret", action="append", default=[], metavar="FILE", help="more secret files, likewise")


def _enforce_options(c):
    c.add_argument("--enforce", choices=["watched", "all", "audit"],
                   help="refuse opens of secret files in the kernel: to the watched processes, to every program not "
                        "allowed, or only report what 'all' would refuse (BPF LSM; syscall and io_uring alike)")
    c.add_argument("--allow", action="append", default=[], metavar="FILE",
                   help="with --enforce all|audit: programs that may open secret files, one path or glob per line "
                        "(default: deadringer/allow.txt)")


def _respond_options(c, with_model=False):
    c.add_argument("--respond", choices=["none", "kill"], default="none",
                   help="kill: kill each process at its first alarm (score, secret file, flow rule), not only report it")
    if with_model:
        c.add_argument("-m", "--model", help="with --respond kill: the model that judges (run --as-watched)")


def _allow(s, a):
    import glob
    if a.enforce not in ("all", "audit"):
        return
    files = a.allow or [str(Path(__file__).with_name("allow.txt"))]
    n = 0
    for f in files:
        for line in Path(f).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            for path in glob.glob(line) if line else []:
                n += s.allow(os.path.realpath(path))
    print(f"enforce {a.enforce}: {n} programs may open secret files")



def main(argv=None):
    p = argparse.ArgumentParser(prog="deadringer", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="is this machine ready?")

    c = sub.add_parser("collect", help="record a paired dataset (root)")
    c.add_argument("-o", "--out", default="data/pilot.jsonl.gz")
    c.add_argument("-n", "--pairs", type=int, default=300, help="scripts per class; each runs on 4 paths")
    c.add_argument("--first-seed", type=int, default=1)
    c.add_argument("--sensor", choices=["tracefs", "ebpf"], default="ebpf")
    c.add_argument("--mmap", action="store_true", help="also record file mappings (eBPF sensor; new tokens: do not mix "
                                                       "with recordings made without it)")
    c.add_argument("--truncate", action="store_true", help="also record truncation (likewise; Linux 6.2 or later)")

    c = sub.add_parser("evaluate", help="train and test all detectors on a dataset")
    c.add_argument("data", nargs="+", help="training recordings")
    c.add_argument("--repeats", type=int, default=10, help="refits on resampled training scripts")
    c.add_argument("--test", nargs="+", help="score these recordings instead of cross-validating (other seeds!)")
    c.add_argument("-o", "--out", default="results")

    c = sub.add_parser("demo", help="score fresh scripts on every path (root)")
    c.add_argument("--data", default="data/pilot.jsonl.gz", help="training data")
    c.add_argument("-n", type=int, default=25, help="scripts per class")
    c.add_argument("--attack", choices=["rewrite", "exfil", "sweep", "wipe", "beacon"], help="only this attack")
    c.add_argument("--first-seed", type=int, default=900001, help="use seeds outside the training data")
    c.add_argument("--sensor", choices=["tracefs", "ebpf"], default="ebpf")

    c = sub.add_parser("run", help="record any program: deadringer run -- fio job.fio (root)")
    c.add_argument("-o", "--out", help="save the recording as JSON")
    c.add_argument("--sensor", choices=["tracefs", "ebpf"], default="ebpf")
    c.add_argument("--as-watched", action="store_true", help="each process from its exec, with directory classes and byte "
                                                             "sizes, as watch --per-process sees it (record.record_watched)")
    _enforce_options(c)
    _respond_options(c, with_model=True)
    c.add_argument("argv", nargs="+", metavar="command")

    c = sub.add_parser("bench", help="measure the cost of the sensor (root)")
    c.add_argument("-o", "--out", default="results/overhead.json")
    c.add_argument("--repeats", type=int, default=15)

    c = sub.add_parser("train", help="train a detector and save it, for detect and watch")
    c.add_argument("data", nargs="+", help="recordings (.jsonl.gz) from collect or experiments")
    c.add_argument("-o", "--out", default="models/model.joblib")
    c.add_argument("--view", default="object", choices=["syscall", "concat", "unified", "object", "lsm", "lsm_once", "objdir", "object_nocount", "profile"])
    c.add_argument("--detector", default="RF", choices=["LR", "RF", "STIDE", "IForest", "PCA-LR", "SVM", "XGB", "Rules", "RingRule",
                                                    "GRU", "LSTM", "CNN", "Transformer", "BERT", "DeepLog"])
    c.add_argument("--paths", nargs="+", default=["syscall"], help="paths to train on, or: all")
    c.add_argument("--seed", type=int, default=0)
    c.add_argument("--epochs", type=int, default=12, help="sequence models only")
    c.add_argument("--secrets", action="store_true", help="also alarm when a program that calibration did not see doing so "
                                                          "opens a secret file (places.py); for watch --per-process")
    c.add_argument("--fold", action="store_true", help="sequence models only: fold repetitions before a long input is cut")

    c = sub.add_parser("detect", help="score one program with a saved model: detect -m M -- CMD (root)")
    c.add_argument("-m", "--model", required=True)
    c.add_argument("--threshold", type=float, help="alarm at or above this score (default: the model's own)")
    c.add_argument("argv", nargs="+", metavar="command")

    c = sub.add_parser("watch", help="score a running process every few seconds (root, eBPF sensor)")
    c.add_argument("-m", "--model", required=True)
    c.add_argument("--pid", type=int, required=True)
    c.add_argument("--interval", type=float, default=5.0, help="seconds per window")
    c.add_argument("--threshold", type=float, help="default: the calibrated one, else the detector's own")
    c.add_argument("--windows", type=int, default=0, help="stop after this many windows (0: never)")
    c.add_argument("--log", help="append one JSON line per window")
    c.add_argument("--min-events", type=int, default=50, help="skip windows with fewer events")
    c.add_argument("--per-process", action="store_true", help="judge each process on its own, for a busy host")
    _place_options(c)
    _enforce_options(c)
    _respond_options(c)

    c = sub.add_parser("calibrate", help="set a model's alarm threshold from normal work on this host")
    c.add_argument("-m", "--model", required=True)
    src = c.add_mutually_exclusive_group(required=True)
    src.add_argument("--pid", type=int, help="watch this process (doing only normal work) live (root)")
    src.add_argument("--data", nargs="+", help="score the benign recordings in these files instead")
    c.add_argument("--fpr", type=float, default=0.01, help="share of benign windows allowed to alarm")
    c.add_argument("--kill-fpr", type=float, default=0.0,
                   help="round 7, from recordings: also a threshold to kill at (--respond kill), at which at most this share "
                        "of benign scripts would be killed at 33%%, 66%% or the end of their events")
    c.add_argument("--windows", type=int, default=60, help="live: windows to record")
    c.add_argument("--interval", type=float, default=5.0, help="live: seconds per window, as for watch")
    c.add_argument("--min-events", type=int, default=50)
    c.add_argument("--per-process", action="store_true",
                   help="live: one threshold per program that ran, for `watch --per-process`; --fpr is not used")
    _place_options(c)
    c.add_argument("-o", "--out", help="write the calibrated model here (default: overwrite --model)")

    c = sub.add_parser("simulate", help="run one benign or simulated attack script, then clean up")
    c.add_argument("path", choices=["syscall", "uring", "uringq", "sqpoll"])
    c.add_argument("label", choices=["benign", "attack"])
    c.add_argument("--seed", type=int, default=7)
    c.add_argument("--attack", choices=["rewrite", "exfil", "sweep", "wipe", "beacon"])

    c = sub.add_parser("explore", help="PCA and factor analysis of recordings")
    c.add_argument("data", nargs="+")
    c.add_argument("-o", "--out", default="results/explore")
    c.add_argument("--factors", type=int, default=4)
    c.add_argument("--max", type=int, default=4000, help="episodes used: whole scripts, all paths, sampled at random")

    a = p.parse_args(argv)
    if a.cmd == "check":
        from .check import check
        raise SystemExit(check())
    if a.cmd == "collect":
        from .collect import collect, need_root
        from .sensors import SENSORS
        extra = a.mmap or a.truncate
        if extra and a.sensor != "ebpf":
            raise SystemExit("--mmap and --truncate need the eBPF sensor")
        need_root()
        with (SENSORS["ebpf"](mmap=a.mmap, truncate=a.truncate) if extra else SENSORS[a.sensor]()) as s:
            n = collect(s, a.out, a.pairs, a.first_seed)
        print(f"{n} episodes -> {a.out}")
    if a.cmd == "evaluate":
        from .evaluate import evaluate
        evaluate(a.data, Path(a.out), a.test, a.repeats)
    if a.cmd == "train":
        from .collect import load
        from .model import describe, save, train
        eps = [e for f in a.data for e in load(f)[1]]
        m = train(eps, a.view, a.detector, a.paths, a.seed, a.epochs, a.fold)
        m["secrets"] = a.secrets
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        save(m, a.out)
        print(f"{describe(m)}\n-> {a.out}")
    if a.cmd in ("detect", "watch"):
        from .collect import need_root
        from .model import describe, hooks, load, score
        from .sensors import EbpfSensor
        need_root()
        m = load(a.model)
        print(describe(m))
        per = a.cmd == "watch" and a.per_process
        with EbpfSensor(programs=per, enforce=getattr(a, "enforce", None),
                        kill=getattr(a, "respond", "none") == "kill" and bool(getattr(a, "enforce", None)), **hooks(m)) as s:
            if a.cmd == "watch":
                _allow(s, a)
                from .live import watch, watch_processes
                more = dict(place=a.place, secret=a.secret, respond=a.respond) if per else {}
                (watch_processes if per else watch)(s, m, a.pid, a.interval, a.threshold, a.log, a.windows, a.min_events, **more)
                return
            from .record import record, report
            e = record(s, a.argv)
        report(e)
        sc, alarm = score(m, [e], a.threshold)
        print(f"score {sc[0]:.3f}: {'ALARM' if alarm[0] else 'no alarm'}")
        raise SystemExit(2 if alarm[0] else 0)
    if a.cmd == "calibrate":
        from .model import calibrate, describe, hooks, load, save, score
        m = load(a.model)
        if a.per_process:
            from .collect import need_root
            from .live import calibrate_processes
            from .processes import calibrate_programs
            from .sensors import EbpfSensor
            if not a.pid:
                raise SystemExit("--per-process calibrates on a running process: give --pid")
            need_root()
            with EbpfSensor(programs=True, **hooks(m)) as s:
                seen, opened, flows = calibrate_processes(s, m, a.pid, a.interval, a.windows, a.min_events, a.place, a.secret)
            m = calibrate_programs(m, seen, secrets=opened, flows=flows)
            default = m.get("threshold") or 0.5
            up = sorted((p for p in m["programs"].values() if p["threshold"] > default), key=lambda p: -p["threshold"])
            print(f"{len(m['programs'])} programs; default threshold {default:.3f}, higher for {len(up)}:")
            for p in up:
                print(f"  {p['name']:<18}{p['windows']:>5} windows   highest {p['highest']:.3f}   threshold {p['threshold']:.3f}")
            save(m, a.out or a.model)
            print(f"{describe(m)}\n-> {a.out or a.model}")
            return
        if a.pid:
            from .collect import need_root
            from .live import calibrate_live
            from .sensors import EbpfSensor
            need_root()
            with EbpfSensor() as s:
                benign = calibrate_live(s, m, a.pid, a.interval, a.windows, a.min_events)
            source = f"live, {a.interval:g}s windows"
        else:
            from .collect import load as load_data
            eps = [e for f in a.data for e in load_data(f)[1] if e["label"] == 0 and not e.get("setup")]
            benign = score(m, eps, 1.0)[0].tolist() if eps else []
            source = "recordings: " + ", ".join(Path(f).name for f in a.data)
        m = calibrate(m, benign, a.fpr, source)
        if not a.pid and eps and a.kill_fpr:  # round 7: a stricter threshold to kill at, on what a watcher sees early
            from .model import threshold_for
            n = [len(e["events"]) for e in eps]
            early = [score(m, [{x: (v[:max(1, int(k * f))] if isinstance(v, list) and len(v) == k else v)
                                for x, v in e.items()} for e, k in zip(eps, n)], 1.0)[0] for f in (0.33, 0.66)]
            top = [max(a_, b_, c_) for a_, b_, c_ in zip(*early, benign)]
            m["kill_threshold"] = max(m["threshold"], threshold_for(top, a.kill_fpr))
            print(f"kill at score >= {m['kill_threshold']:.3f}: at most {a.kill_fpr:.1%} of these benign scripts would be "
                  f"killed at 33%, 66% or the end of their events")
        c = m["calibration"]
        print(f"{c['windows']} benign scores, highest {c['max_benign']:.3f}: alarm at score >= {m['threshold']:.3f}"
              f" (at most {a.fpr:.1%} of them would alarm)")
        if c["windows"] * a.fpr < 1:
            print(f"note: fewer than {int(round(1 / a.fpr))} scores, so the threshold is just above the highest one; "
                  "record more windows for a real false-alarm rate")
        save(m, a.out or a.model)
        print(f"{describe(m)}\n-> {a.out or a.model}")
    if a.cmd == "explore":
        import numpy as np
        from .collect import load
        from .explore import explore
        eps = [e for f in a.data for e in load(f)[1]]
        pairs = sorted({e["pair"] for e in eps})
        keep = set(np.random.default_rng(0).permutation(pairs)[:max(1, a.max * len(pairs) // len(eps))])
        explore([e for e in eps if e["pair"] in keep], a.out, n_factors=a.factors)
    if a.cmd == "simulate":
        import json
        import shutil
        import subprocess
        cmd = ["build/workload", a.path, str(a.seed), a.label] + ([a.attack] if a.attack else [])
        r = subprocess.run(cmd, input="x", capture_output=True, text=True)
        meta = json.loads(r.stdout.splitlines()[0])
        if Path(meta["dir"]).name.startswith("deadringer."):
            shutil.rmtree(meta["dir"], ignore_errors=True)
        print(f"{a.label} on {a.path}: {' -> '.join(meta['segments'])} (exit {r.returncode})")
        raise SystemExit(r.returncode)
    if a.cmd == "run":
        from .collect import need_root
        from .record import record, report
        from .sensors import SENSORS
        need_root()
        if a.as_watched:
            import json
            import platform
            from .record import record_watched
            from .sensors import EbpfSensor
            from .model import load
            rm = load(a.model) if a.model else None
            if a.respond == "kill" and rm is None:
                raise SystemExit("--respond kill needs -m MODEL")
            with EbpfSensor(programs=True, mmap=True, truncate=True, sizes=True, enforce=a.enforce,
                            kill=a.respond == "kill" and bool(a.enforce)) as s:
                _allow(s, a)
                e = record_watched(s, a.argv, model=rm, respond=a.respond if a.respond != "none" else None)
            e["enforce"] = a.enforce
            e["kernel"] = platform.release()
            if a.out:
                Path(a.out).parent.mkdir(parents=True, exist_ok=True)
                Path(a.out).write_text(json.dumps(e))
            print(f"{len(e['processes'])} processes, exit {e['exit']}" + (f" -> {a.out}" if a.out else ""))
            raise SystemExit(0 if e["exit"] == 0 else 1)
        with SENSORS[a.sensor]() as s:
            e = record(s, a.argv)
        report(e, a.out)
        raise SystemExit(e["exit"] if e["exit"] >= 0 else 1)
    if a.cmd == "bench":
        import json
        import platform
        from .bench import bench
        from .collect import need_root
        need_root()
        rows = bench(a.repeats)
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"kernel": platform.release(), "rows": rows}))
    if a.cmd == "demo":
        from .collect import need_root
        from .demo import demo
        need_root()
        demo(a.data, a.n, a.first_seed, a.sensor, a.attack)


if __name__ == "__main__":
    main()
