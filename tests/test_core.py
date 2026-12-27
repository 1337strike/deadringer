import json
import subprocess
import sys

import numpy as np
from pathlib import Path

import pytest

from deadringer.evaluate import metrics
from deadringer.ops import SEMANTIC, view_object, view_syscall, view_unified
from deadringer.sensors import TracefsSensor, number_objects

ROOT = Path(__file__).parent.parent

TRACE = """\
        workload-77      [001] .....  1.0: sys_enter: NR 257 (ffffff9c, 7ffe, 0, 0, 0, 0)
        workload-77      [001] .....  1.1: sys_enter: NR 426 (3, 1, 1, 1, 0, 0)
        workload-77      [001] .....  1.2: io_uring_submit_req: ring 0, req 0, user_data 0x0, opcode READ, flags 0x0, sq_thread 0
      iou-sqp-77-79      [000] .....  1.3: io_uring_submit_req: ring 0, req 0, user_data 0x0, opcode CLOSE, flags 0x0, sq_thread 1
        postgres-99      [000] .....  1.4: io_uring_submit_req: ring 0, req 0, user_data 0x0, opcode WRITE, flags 0x0, sq_thread 0
"""


def test_tracefs_keeps_the_process_and_its_sqpoll_thread_only():
    assert TracefsSensor.parse(TRACE, 77) == ["s:openat", "s:io_uring_enter", "u:READ", "u:CLOSE"]


def test_unified_view_is_the_same_on_both_paths():
    a = {"events": ["s:openat", "s:pread64", "s:sendto", "s:close"]}
    b = {"events": ["s:io_uring_setup", "u:OPENAT", "s:io_uring_enter", "u:READ", "u:SEND", "u:CLOSE"]}
    assert view_unified(a) == view_unified(b) == ["open", "read", "send", "close"]
    assert view_syscall(b) == ["io_uring_setup", "io_uring_enter"]


def test_object_view_ignores_interleaving():
    one = {"events": ["l:file_open", "l:file_read", "l:file_open", "l:file_read"], "objects": [1, 1, 2, 2]}
    two = {"events": ["l:file_open", "l:file_open", "l:file_read", "l:file_read"], "objects": [1, 2, 1, 2]}
    assert view_object(one) == view_object(two)


def test_object_ids_split_reused_kernel_memory():
    ev = ["l:file_open", "l:inode_unlink", "l:file_open", "s:close", "l:socket_connect", "l:socket_connect"]
    assert number_objects(ev, ["a", "a", "a", "0", "b", "b"]) == [1, 1, 2, 0, 3, 3]


def test_vocabulary_covers_every_operation_the_workload_uses():
    for op in ("OPENAT READ WRITE CLOSE FSYNC STATX RENAMEAT UNLINKAT SOCKET CONNECT SEND RECV TIMEOUT").split():
        assert "u:" + op in SEMANTIC


def test_metrics():
    m = metrics([1, 1, 0, 0], [1, 0, 1, 0])
    assert (m["tp"], m["fn"], m["fp"], m["tn"], m["f1"], m["fpr"]) == (1, 1, 1, 1, 0.5, 0.5)


@pytest.mark.parametrize("path", ["syscall", "uring", "uringq", "sqpoll"])
def test_workload_stays_in_its_own_directory(path, tmp_path):
    exe = ROOT / "build" / "workload"
    if not exe.exists():
        pytest.skip("run make first")
    canary = tmp_path / "docs"
    canary.mkdir()
    (canary / "0").write_text("keep")
    for seed in range(5):
        r = subprocess.run([exe, path, str(seed), "attack", "wipe"], input=b"x", cwd=tmp_path,
                           env={"TMPDIR": str(tmp_path)}, capture_output=True, timeout=30)
        assert r.returncode == 0, r.stderr
    assert (canary / "0").read_text() == "keep"
    assert all(p.name == "docs" or p.name.startswith("deadringer.") for p in tmp_path.iterdir())


def test_rewrite_moves_io_but_not_directory_listing():
    from experiments.public_data import rewrite
    t = ["execve", "openat", "fstat", "getdents64", "close", "openat", "read", "close", "futex"]
    head = ["execve", "openat", "fstat", "getdents64", "close", "io_uring_setup", "mmap", "mmap"]
    assert rewrite(t, "all") == head + ["io_uring_enter"] * 3 + ["futex"]
    assert rewrite(t, "all-sqpoll") == head + ["futex"]
    assert rewrite(["futex", "brk"], "all") == ["futex", "brk"]


def test_clean_drops_duplicates_and_conflicting_labels():
    from experiments.public_data import clean
    a, b, c = ["read"] * 4 + list("abcd"), list("efghijkl"), list("mnopqrst")
    rows = [(a, 0, ""), (["read"] + a, 1, ""), (b, 0, ""), (b, 0, ""), (c, 1, ""), (["x"], 0, "")]
    assert clean(rows) == [(b, 0, ""), (c, 1, "")]


def test_processes_are_read_one_after_the_other():
    ep = {"events": ["s:openat", "s:read", "s:close", "s:write"], "procs": [0, 1, 0, 1]}
    assert view_syscall(ep) == ["openat", "close", "read", "write"]


def test_holm():
    from deadringer.evaluate import holm
    assert holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])


def test_program_names_keep_cve_ids():
    from experiments.public_data import program
    assert program("emacs_20251205_110256") == "emacs"
    assert program("CVE-2025-32433-07") == "CVE-2025-32433"
    assert program("CVE-2023-2640_004_1113") == "CVE-2023-2640"
    assert program("edge_kuaishou_1732609933.742826") == "edge_kuaishou"


def test_sysdig_lines_are_parsed():
    from experiments.linuxhids26 import Capture
    rows = []

    class Out:
        def write(self, s):
            rows.append(__import__("json").loads(s))

        def flush(self):
            pass
    c = Capture("All_Samples_Data/28_run_io_uring/00original_data/x-1.json", Out(), 10, __import__("threading").Lock())
    lines = [
        '{"evt.cpu":0,"evt.dir":">","evt.info":"fd=3","evt.num":1,"evt.outputtime":1,"evt.type":"read","proc.name":"a","thread.tid":7}',
        '{"evt.cpu":0,"evt.dir":"<","evt.info":"res=0","evt.num":2,"evt.outputtime":2,"evt.type":"read","proc.name":"a","thread.tid":7}',
        '{"evt.cpu":0,"evt.dir":">","evt.info":"","evt.num":3,"evt.outputtime":3,"evt.type":"switch","proc.name":"a","thread.tid":7}',
        '{"evt.cpu":0,"evt.dir":">","evt.info":"","evt.num":4,"evt.outputtime":4,"evt.type":"nanosleep","proc.name":"sysdig","thread.tid":9}',
        '{"evt.cpu":0,"evt.dir":">","evt.info":"x","evt.num":5,"evt.outputtime":5,"evt.type":"pread","proc.name":"b \\"q\\"","thread.tid":8}',
    ]
    data = ("\n".join(lines) + "\n").encode()
    c.write(data[:50])
    c.write(data[50:])
    c.close()
    assert rows[0]["tokens"] == ["read", "pread64"] and rows[0]["tids"] == [7, 8]
    assert rows[0]["label"] == 0 and rows[0]["events"] == 5


def test_saved_model_round_trip(tmp_path):
    from deadringer.model import load, save, score, train
    eps = [{"pair": str(i), "path": "syscall", "label": i % 2, "segments": [],
            "events": ["s:openat", "s:read"] * 3 + (["s:unlinkat"] * 4 if i % 2 else ["s:close"] * 4)}
           for i in range(40)]
    m = train(eps, "syscall", "LR")
    save(m, tmp_path / "m.joblib")
    s, alarm = score(load(tmp_path / "m.joblib"), eps[:2])
    assert list(alarm) == [0, 1] and s[1] > s[0]


def test_calibrated_threshold_allows_at_most_the_target_share_of_benign_alarms():
    from deadringer.model import threshold_for
    s = np.linspace(0.1, 1.0, 10)
    assert (s >= threshold_for(s, 0.1)).sum() == 1
    assert (s >= threshold_for(s, 0.25)).sum() == 2
    assert (s >= threshold_for(s, 0.01)).sum() == 0
    assert (np.array([0.5, 0.5, 0.5]) >= threshold_for([0.5, 0.5, 0.5], 0.4)).sum() == 0  # ties never split


def test_score_uses_the_calibrated_threshold_unless_one_is_given():
    from deadringer.model import calibrate, score

    class Fixed:
        def score(self, X):
            return np.array([0.2, 0.4])

        def predict(self, X):
            return np.array([0, 0])

    m = {"detector": Fixed(), "view": "syscall"}
    eps = [{"events": ["s:read"]}, {"events": ["s:write"]}]
    assert score(m, eps)[1].tolist() == [0, 0]
    m = calibrate(m, [0.1, 0.3], 0.0, "test")
    assert m["calibration"]["windows"] == 2 and score(m, eps)[1].tolist() == [0, 1]
    assert score(m, eps, threshold=0.1)[1].tolist() == [1, 1]


def test_window_summary_counts_background_alarms_per_hour():
    from experiments.watch_eval import summarise
    rows = [{"model": "m", "kind": "script", "script_path": "uringq", "background": "fio-uring", "label": y,
             "score": s, "interval": 2.0} for y, s in ((0, 0.1), (0, 0.2), (1, 0.8), (1, 0.9))]
    rows += [{"model": "m", "kind": "noise", "script_path": "uringq", "background": "fio-uring", "label": 0,
              "score": s, "interval": 1800.0} for s in (0.1, 0.7)]
    r = summarise(rows, {"m": 0.5})[0]
    assert r["path"] == "all" and r["auc"] == 1.0
    assert r["calibrated"]["tpr"] == 1.0 and r["calibrated"]["fpr_benign_script"] == 0.0
    assert r["calibrated"]["noise_alarms"] == 1 and r["calibrated"]["noise_alarms_per_hour"] == 1.0


@pytest.mark.parametrize("name", ["CNN", "GRU", "LSTM", "Transformer", "BERT", "DeepLog"])
def test_sequence_models_learn_a_trivial_signal_and_survive_pickling(name):
    pytest.importorskip("torch")
    import pickle
    from deadringer.deep import DEEP
    rng = np.random.default_rng(0)
    X = [list(rng.choice(["open", "read", "close"], 30)) + (["connect", "send"] * 3 if i % 2 else [])
         for i in range(64)]
    y = np.arange(64) % 2
    d = DEEP[name](0, epochs=2, pretrain=1) if name == "BERT" else DEEP[name](0, epochs=2)
    d.fit(X, y)
    s = d.score(X)
    assert s.shape == (64,) and np.isfinite(s).all()
    assert np.allclose(pickle.loads(pickle.dumps(d)).score(X), s, atol=1e-5)


def test_rule_baselines_see_only_their_stream():
    from deadringer.detectors import RingRule, Rules
    from deadringer.ops import view_lsm, view_syscall
    syscall_attack = {"events": ["s:connect", "l:socket_connect"] * 30, "objects": [1] * 60}
    uring_attack = {"events": ["s:io_uring_setup"] + ["u:CONNECT", "l:socket_connect"] * 30, "objects": [1] * 61}
    benign = [{"events": ["s:connect", "l:socket_connect"] * k, "objects": [1] * 2 * k} for k in range(1, 6)]
    y = [0] * len(benign)
    on_calls = Rules().fit([view_syscall(e) for e in benign], y)
    on_lsm = Rules().fit([view_lsm(e) for e in benign], y)
    assert on_calls.predict([view_syscall(syscall_attack), view_syscall(uring_attack)]).tolist() == [1, 0]
    assert on_lsm.predict([view_lsm(syscall_attack), view_lsm(uring_attack)]).tolist() == [1, 1]
    assert RingRule().predict([view_syscall(syscall_attack), view_syscall(uring_attack)]).tolist() == [0, 1]


def test_fast_auc_matches_scikit_learn_with_ties():
    from sklearn.metrics import roc_auc_score
    from experiments.watch_eval import auc
    rng = np.random.default_rng(1)
    y, s = rng.integers(0, 2, 300), rng.integers(0, 10, 300) / 10
    assert abs(auc(y, s) - roc_auc_score(y, s)) < 1e-12


@pytest.mark.parametrize("adapt", ["slow", "mimic", "both", "mmap"])  # truncate needs Linux 6.9: tested below
def test_adaptive_attacks_run_on_every_path_and_stay_in_their_directory(adapt, tmp_path):
    exe = ROOT / "build" / "workload"
    if not exe.exists():
        pytest.skip("run make first")
    canary = tmp_path / "docs"
    canary.mkdir()
    (canary / "0").write_text("keep")
    for path in ("syscall", "uring", "uringq", "sqpoll"):
        for fam in ("rewrite", "exfil", "sweep", "wipe", "beacon"):
            r = subprocess.run([exe, path, "7", "attack", fam], input=b"x", cwd=tmp_path, capture_output=True,
                               env={"TMPDIR": str(tmp_path), "DEADRINGER_ADAPT": adapt}, timeout=30)
            assert r.returncode == 0, (path, fam, r.stderr)
    assert (canary / "0").read_text() == "keep"
    r = subprocess.run([exe, "syscall", "7", "attack"], input=b"x", capture_output=True,
                       env={"TMPDIR": str(tmp_path), "DEADRINGER_ADAPT": "nonsense"}, timeout=30)
    assert r.returncode != 0


def test_product_logs_are_parsed_into_tokens():
    from experiments.products import TAP_RULE, file_net, parse_falco, parse_tetragon, tetragon_policy
    falco = [json.dumps({"rule": TAP_RULE, "output_fields": {"evt.type": "pwrite", "proc.pid": 7, "proc.ppid": 1}}),
             json.dumps({"rule": "Read sensitive file untrusted", "output_fields": {"proc.pid": 7}}),
             "not json"]
    assert parse_falco(falco) == [(7, 1, "pwrite64", TAP_RULE), (7, None, None, "Read sensitive file untrusted")]
    tet = [json.dumps({"process_kprobe": {"process": {"pid": 9}, "parent": {"pid": 2},
                                          "function_name": "security_file_permission",
                                          "args": [{"file_arg": {"path": "/x"}}, {"int_arg": 2}]}}),
           json.dumps({"process_kprobe": {"process": {"pid": 9}, "function_name": "security_socket_connect"}}),
           json.dumps({"process_exec": {"process": {"pid": 9}}})]
    assert parse_tetragon(tet) == [(9, 2, "file_write"), (9, None, "socket_connect")]
    assert file_net("openat") and file_net("pwrite64") and file_net("file_open") and not file_net("mmap")
    pol = tetragon_policy("/w/build/workload")
    assert pol.count("- call:") == 8 and '"/w/build/workload"' in pol


def test_directory_classes_qualify_each_object():
    from deadringer.collect import classify, dir_classes
    from deadringer.ops import view_objdir, view_object
    ep = {"events": ["l:file_open", "l:file_write", "l:inode_rename", "l:file_open", "l:inode_unlink"],
          "objects": [1, 1, 1, 2, 2], "parents": [11, 11, 22, 33, 33]}
    classify(ep, {11: "scratch", 22: "user", 33: "user"})
    assert ep["dirs"] == ["scratch", "scratch", "user", "user", "user"] and "parents" not in ep
    v = view_objdir(ep)
    assert "in:user" in v and "in:scratch" not in v  # the rename moved object 1 into user files
    assert v.count("touch:user") == 2 and any(t.startswith("life@user:") for t in v)
    assert not any(t.startswith("in:") for t in view_object(ep))


def test_sandbox_directories_are_classified(tmp_path):
    from deadringer.collect import SANDBOX_CLASSES, dir_classes
    for d in SANDBOX_CLASSES:
        (tmp_path / d).mkdir()
    c = dir_classes(tmp_path)
    assert c[(tmp_path / "docs").stat().st_ino] == "user" and c[(tmp_path / "tmp").stat().st_ino] == "scratch"
    assert c[tmp_path.stat().st_ino] == "work"


def test_mapped_files_are_visible_to_the_object_view_only_with_the_hook():
    from deadringer.ops import token
    assert [token(2, 10), token(2, 11)] == ["l:file_mmap", "l:file_mmap_write"]
    old = [token(2, i) for i in range(10)]
    assert old[0] == "l:file_open" and old[9] == "l:socket_recvmsg"  # numbers of older recordings keep their meaning
    ep = {"events": ["s:openat", "l:file_open", "s:mmap", "l:file_mmap_write", "s:close"], "objects": [0, 1, 0, 1, 0]}
    assert "life:file_open>file_mmap_write" in view_object(ep)


def test_mmap_attack_leaves_no_reads_or_writes_of_files(tmp_path):
    """Every file of a mapped rewrite is overwritten and renamed, on every path."""
    exe = ROOT / "build" / "workload"
    if not exe.exists():
        pytest.skip("run make first")
    for path in ("syscall", "uring", "uringq", "sqpoll"):
        r = subprocess.run([exe, path, "7", "attack", "rewrite"], input=b"x", capture_output=True, timeout=30,
                           env={"TMPDIR": str(tmp_path), "DEADRINGER_ADAPT": "mmap"})
        assert r.returncode == 0, r.stderr
        done = list((Path(json.loads(r.stdout.splitlines()[0])["dir"]) / "docs").glob("*.x"))
        assert done and all(set(p.read_bytes()) == {ord("D")} for p in done if p.stat().st_size)


def _episode(kind, i, path):
    ring = path != "syscall"
    ops = {"benign": [("openat", "OPENAT"), ("read", "READ")], "attack": [("openat", "OPENAT"), ("unlinkat", "UNLINKAT")]}[kind]
    hooks = {"benign": ["file_open", "file_read"], "attack": ["file_open", "inode_unlink"]}[kind]
    ev, ob = ["s:io_uring_setup"] if ring else [], [0] if ring else []
    for o in range(1, 4 + i % 3):
        for (call, op), h in zip(ops, hooks):
            ev += ([f"u:{op}"] if ring else [f"s:{call}"]) + [f"l:{h}"]
            ob += [0, o]
    return {"pair": f"{kind}-{i}", "path": path, "label": int(kind == "attack"), "events": ev, "objects": ob,
            "segments": ["wipe" if i % 2 else "sweep"] if kind == "attack" else ["log"]}


def test_evaluation_reports_both_training_regimes():
    from deadringer.evaluate import run
    paths = ["syscall", "uring"]
    make = lambda lo, hi: [_episode(k, i, p) for i in range(lo, hi) for k in ("benign", "attack") for p in paths]  # noqa: E731
    r = run(make(0, 24), make(24, 36), progress=lambda *_: None)
    for part in ("tests", "held_out_family"):
        assert {x["train"] for x in r[part]} == {"syscall", "all"}
    cell = lambda v, t: next(x for x in r["rows"] if (x["detector"], x["view"], x["train"], x["test"]) == ("LR", v, t, "uring"))  # noqa: E731
    assert cell("object", "syscall")["accuracy"] == 1.0 and cell("syscall", "syscall")["accuracy"] == 0.5


def test_adaptive_scores_every_family_on_its_own():
    from experiments.adaptive import judge
    eps = [{"seed": i, "path": "uring", "label": 0, "level": "none", "family": None} for i in range(10)]
    eps += [{"seed": i, "path": "uring", "label": 1, "level": "mimic", "family": f} for i in range(10) for f in ("wipe", "exfil")]
    scores = [0.5] * 10 + [0.9, 0.5] * 10  # the wipe is caught, the exfiltration looks like benign work
    r = next(x for x in judge("m", scores, eps, 0.05) if x["path"] == "all")
    assert r["auc"] == 0.75 and r["family_auc"]["wipe"]["auc"] == 1.0 and r["family_auc"]["exfil"]["auc"] == 0.5
    assert r["family_auc"]["wipe"]["n"] == 10


def test_window_models_are_compared_on_equal_training_data():
    from experiments.watch_eval import model_pairs, unmatched
    pairs = model_pairs(["rf-object", "rf-syscall", "rf-unified", "lr-object"])
    assert pairs == [("rf-object", "rf-syscall"), ("rf-object", "rf-unified")]
    one, four = {"paths": ["syscall"], "episodes": 10}, {"paths": ["all"], "episodes": 40}
    assert unmatched(pairs, {"rf-object": four, "rf-syscall": one, "rf-unified": four}) == [("rf-object", "rf-syscall")]


def test_windows_with_too_few_events_get_no_verdict():
    from experiments.watch_eval import summarise
    rows = [{"model": "m", "kind": "script", "script_path": "uring", "background": "none", "label": y, "score": s,
             "interval": 2.0, "judged": j} for y, s, j in ((0, 0.1, 1), (1, 0.9, 1), (1, 0.0, 0))]
    r = summarise(rows, {"m": 0.5})[0]
    assert r["auc"] == 1.0 and r["attack_windows"] == 1 and r["script_windows_skipped"] == 1


def test_overhead_is_the_paired_loss():
    from experiments.overhead import command, iops, loss
    assert "--runtime=500ms" in command("d", "psync", "cached", 0.5, "8m")  # fio drops fractions of a second
    assert "--invalidate=0" in command("d", "psync", "cached", 1, "8m")  # else fio reads "cached" files from the disk
    m, (lo, hi) = loss([100, 200, 400], [50, 100, 200])
    assert m == lo == hi == 0.5
    assert iops('note: x\n{"jobs": [{"read": {"iops": 12.5}}]}') == 12.5


def test_repeated_connects_of_io_uring_count_once():
    from deadringer.ops import token, view_lsm, view_lsm_once
    ep = {"events": ["l:socket_connect", "l:socket_connect", "l:file_read", "l:file_read", "l:socket_connect"],
          "objects": [1, 1, 2, 2, 3]}
    assert view_lsm(ep).count("socket_connect") == 3
    assert view_lsm_once(ep) == ["socket_connect", "file_read", "file_read", "socket_connect"]
    assert token(2, 12) == "l:file_truncate"


def test_truncating_wipe_empties_files_and_keeps_their_names(tmp_path):
    import platform
    exe = ROOT / "build" / "workload"
    if not exe.exists():
        pytest.skip("run make first")
    new = tuple(int(x) for x in platform.release().split("-")[0].split(".")[:2]) >= (6, 9)
    for path in ("syscall", "uring", "uringq", "sqpoll") if new else ("syscall",):
        r = subprocess.run([exe, path, "7", "attack", "wipe"], input=b"x", capture_output=True, timeout=30,
                           env={"TMPDIR": str(tmp_path), "DEADRINGER_ADAPT": "truncate"})
        assert r.returncode == 0, r.stderr
        docs = Path(json.loads(r.stdout.splitlines()[0])["dir"]) / "docs"
        assert sum(p.stat().st_size == 0 for p in docs.iterdir()) >= 5


def test_paper_tables_come_from_the_result_files(tmp_path):
    """Every number of a table can be found in the shipped results."""
    r = subprocess.run([sys.executable, "experiments/paper.py", "--results", "docs/results", "-o", str(tmp_path)], cwd=ROOT,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    row = next(x for x in (tmp_path / "accuracy.tex").read_text().splitlines() if x.startswith("RF & object"))
    cells = row.replace(chr(92), "").split(" & ")
    import csv
    want = {(x["train"], x["test"]): float(x["accuracy"]) for x in csv.DictReader(open(ROOT / "docs/results/paired/metrics.csv"))
            if (x["detector"], x["view"]) == ("RF", "object")}
    assert [float(c) for c in cells[2:]] == pytest.approx(
        [want[t, p] for t in ("syscall", "all") for p in ("syscall", "uring", "uringq", "sqpoll")], abs=6e-4)
    hids = next(x for x in (tmp_path / "public.tex").read_text().splitlines() if x.startswith("Linux HIDS"))
    assert "62" in hids and "11" in hids  # LR, io_uring and SQPOLL
    assert "missing, skipped" in r.stdout and not (tmp_path / "adaptive.tex").exists()


def _recording(name, exploit, lines):
    import io, zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr(f"{name}.sc", "\n".join(lines) + "\n")
        z.writestr(f"{name}.json", str({"exploit": exploit, "exploit_name": "x" if exploit else ""}).replace("True", "true").replace("False", "false"))
        z.writestr(f"{name}.pcap", b"")
    return b.getvalue()


def test_lidds_recordings_are_read(tmp_path):
    import gzip, io, zipfile
    from experiments.lidds import parse_sc, pick, recording_label, recording_row, recordings, scenario_name, where
    lines = ["1631609 33 1300 apache2 1301 openat > dirfd=-100 name=/etc/passwd",
             "1631610 33 1300 apache2 1301 openat < fd=3",
             "1631611 33 1300 apache2 1302 pread > fd=3 size=10",
             "garbage"]
    assert parse_sc(lines, 10) == (["openat", "pread64"], [1301, 1302])
    rec_a, rec_n = _recording("a1", True, lines), _recording("n1", False, lines[:2])
    assert recording_label(rec_a) == (1, "x") and recording_label(rec_n) == (0, "")
    row = recording_row(rec_a, "a1", "CVE-2017-7529", "test", 10)
    assert row["label"] == 1 and row["tokens"] == ["openat", "pread64"] and row["file"] == "CVE-2017-7529/test/a1"
    arc = tmp_path / "CVE-2017-7529.zip"
    with zipfile.ZipFile(arc, "w") as z:
        z.writestr("CVE-2017-7529/training/n1.zip", rec_n)
        z.writestr("CVE-2017-7529/test/normal_and_attack/a1.zip", rec_a)
    got = dict(recordings(arc, "CVE-2017-7529.zip"))
    assert set(got) == {"CVE-2017-7529/training/n1.zip", "CVE-2017-7529/test/normal_and_attack/a1.zip"}
    assert where("CVE-2017-7529/test/normal_and_attack/a1.zip") == ("CVE-2017-7529", "test")
    assert where("training/n1.zip") == ("", "training") and scenario_name("x/Juice-Shop.tar.gz") == "Juice-Shop"
    kept = pick([("n1", 0), ("n2", 0), ("n3", 0), ("a1", 1)], 2)
    assert "a1" in kept and len(kept) == 3
