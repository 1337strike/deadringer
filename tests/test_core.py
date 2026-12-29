import json
import os
import subprocess
import sys

import numpy as np
from pathlib import Path, PurePosixPath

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


def test_weighted_auc_matches_repeating_the_windows():
    from experiments.live_tests import weighted_auc
    from experiments.watch_eval import auc
    rng = np.random.default_rng(2)
    y, s, w = rng.integers(0, 2, 80), rng.integers(0, 8, 80) / 8, rng.integers(0, 4, 80)
    assert abs(weighted_auc(y, s, w[None].astype(float))[0] - auc(np.repeat(y, w), np.repeat(s, w))) < 1e-12


def test_merge_joins_recordings_and_refuses_the_same_trial_twice(tmp_path):
    import gzip
    import json
    from deadringer.collect import load
    from experiments.watch_eval import merge
    files = []
    for k, b in enumerate(("none", "fio-psync")):
        meta = {"interval": 2.0, "iops": 1, "paths": ["syscall"], "backgrounds": [b], "n": 1, "n_cal": 0,
                "first_seed": k, "cal_seed": 0}
        row = {"stage": "test", "background": b, "script_path": "syscall", "seed": k, "script": "benign"}
        files.append(tmp_path / f"{b}.jsonl.gz")
        with gzip.open(files[-1], "wt") as f:
            f.write(json.dumps({"meta": meta}) + "\n" + json.dumps(row) + "\n")
    merge(files, tmp_path / "all.jsonl.gz")
    meta, rows = load(tmp_path / "all.jsonl.gz")
    assert meta["backgrounds"] == ["none", "fio-psync"] and [r["seed"] for r in rows] == [0, 1]
    with pytest.raises(SystemExit):
        merge([files[0], files[0]], tmp_path / "twice.jsonl.gz")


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


def test_adaptive_compares_every_model_with_the_unified_view():
    from experiments.adaptive import compare
    eps = [{"seed": i, "path": "uring", "label": y, "level": "mimic" if y else "none"} for i in range(20) for y in (0, 1)]
    good, blind = [float(e["label"]) for e in eps], [0.5] * 40
    r = compare({"u": blind, "o": good, "u+adaptive": good, "o+adaptive": good}, "u", eps)
    assert [(x["a"], x["b"], x["level"]) for x in r] == [("o", "u", "mimic"), ("o+adaptive", "u+adaptive", "mimic")]
    assert r[0]["delta_auc"] == 0.5 and r[0]["p_holm"] < 0.01 and r[1]["delta_auc"] == 0 and r[1]["p_holm"] == 1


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
    names = [x.split(" & ")[0] for x in (tmp_path / "public.tex").read_text().splitlines()]
    assert set(names[-2:]) == {"FHIDS", "PLAID"} and names.index("WordPress") < names.index("ADFA-LD")
    fhids = next(x for x in (tmp_path / "public.tex").read_text().splitlines() if x.startswith("FHIDS"))
    assert fhids.count("--") == 6  # audited only: no detector is judged on it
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


def test_every_public_dataset_has_a_role():
    from experiments.public_data import INFO, LOADERS, ROLE, ROLES, by_role, judged
    assert set(ROLE) == set(LOADERS) == set(INFO) and set(ROLE.values()) == set(ROLES)
    assert by_role(LOADERS)[0] == "LIDDS21"
    assert {n for n in LOADERS if not judged(n)} == {"FHIDS", "PLAID"} and all(judged(n, True) for n in LOADERS)


def test_audited_only_datasets_do_not_change_the_other_results(tmp_path, monkeypatch):
    from experiments import public_data as pd
    rng = np.random.default_rng(0)

    def make(calls, n):
        return [(list(rng.choice(calls[y], 30)), y, "") for y in (0, 1) for _ in range(n)]
    data = {n: make((["read", "openat", "mmap"], ["execve", "openat", "clone"]), 30) for n in ("FHIDS", "WORDPRESS", "LIDDS21")}
    monkeypatch.setattr(pd, "LOADERS", {n: (lambda cache, n=n: data[n]) for n in data})
    from deadringer import detectors
    monkeypatch.setattr(detectors, "DETECTORS", {k: detectors.DETECTORS[k] for k in ("LR", "RF")})
    pd.evaluate(tmp_path, tmp_path / "few.json", 20)
    pd.evaluate(tmp_path, tmp_path / "all.json", 20, audit_only_too=True)
    few, every = (json.loads((tmp_path / f).read_text()) for f in ("few.json", "all.json"))
    assert [r["dataset"] for r in few["own"]][0] == "LIDDS21" and {r["dataset"] for r in few["own"]} == {"LIDDS21", "WORDPRESS"}
    assert few["own"] == [r for r in every["own"] if r["dataset"] != "FHIDS"]


def test_scenarios_are_also_judged_unseen(tmp_path, monkeypatch):
    from experiments import public_data as pd
    rng = np.random.default_rng(0)
    data = [(list(rng.choice(["read", "openat", "mmap"] if y == 0 else ["execve", "openat", "clone"], 30)), y, f"S{s}")
            for s in range(3) for y in (0, 1) for _ in range(12)]
    monkeypatch.setattr(pd, "LOADERS", {"LIDDS21": lambda cache: data})
    pd.scenarios(tmp_path, tmp_path / "s.json", "LIDDS21")
    res = json.loads((tmp_path / "s.json").read_text())
    assert {r["split"] for r in res} == {"seen", "unseen"} and len(res) == 2 * 2 * 3 * 2
    assert all(r["original"] == r["label"] for r in res if r["split"] == "unseen")


def test_casinolimit_audit_events(tmp_path):
    from experiments.casinolimit import machine, measure, syscalls
    line = ('type=SYSCALL msg=audit({t}:{s}): arch=c000003e syscall={n} success=yes exit=0 a0=5 pid=7 '
            'comm="{c}" exe="/usr/bin/{c}" subj=? key="delete"{rest}\n')
    log = (line.format(t="17.1", s=10, n=82, c="mv", rest='\x1dARCH=x86_64 SYSCALL=rename AUID="u"')
           + "type=PATH msg=audit(17.1:10): item=0 name=\"x SYSCALL=read\"\n"
           + line.format(t="17.2", s=11, n=59, c="ls", rest="")          # not enriched: the number is used
           + line.format(t="17.3", s=12, n=257, c="cat", rest="")
           + line.format(t="17.4", s=13, n=41, c="nc", rest="")
           + line.format(t="99.4", s=13, n=42, c="nc", rest="")          # the serial restarted: ambiguous
           + line.format(t="17.5", s=99, n=1, c="no", rest="")).encode()  # not labelled
    want = {10: ("rename", "mv"), 11: ("execve", "ls"), 12: ("openat", "cat")}
    for size in (7, 100, len(log)):  # however the log is cut into chunks
        got, twice = syscalls((log[i:i + size] for i in range(0, len(log), size)), {10, 11, 12, 13})
        assert got == want and twice == {13}
    assert [machine(x) for x in ("start-94", "bastion.casinolimit.bzh", "meetingcam-94")] == ["start", "bastion", "meet"]
    r = measure([{"instance": "a", "calls": {"execve": 1, "openat": 8, "socket": 1},
                  "actions": [{"techniques": ["T1", "T3"], "calls": {"execve": 1, "openat": 1}},
                              {"techniques": ["T2"], "calls": {"openat": 8, "socket": 1}}]},
                 {"instance": "b", "calls": {"execve": 1}, "actions": [{"techniques": ["T1"], "calls": {"execve": 1}}]}])
    assert r["calls_movable"]["all"] == pytest.approx(9 / 11) and r["actions_gone"]["all"] == pytest.approx(1 / 3)
    assert r["calls_movable"]["median"] == pytest.approx(0.45) and r["actions_exec"]["median"] == pytest.approx(0.75)
    assert r["without_socket"]["actions_gone"]["all"] == 0 and r["by_technique"][0]["technique"] == "T1"


def test_casinolimit_counts_an_event_once(tmp_path):
    """Two labels on the same events are one action; an event of two actions is one call."""
    import zipfile
    from experiments.casinolimit import one_instance
    line = 'type=SYSCALL msg=audit(17.{s}:{s}): arch=c000003e syscall={n} pid=7 comm="nmap"\n'
    with zipfile.ZipFile(tmp_path / "syslogs.zip", "w") as z:
        z.writestr("syslogs/x/start-1/audit.log", "".join(line.format(s=s, n=n) for s, n in ((1, 59), (2, 41), (3, 41))))
        z.writestr("syslogs/x/meetingcam-1/audit.log", line.format(s=1, n=257))
    lab = {"a": {"technique": "T1", "auditd_events": {"start": ["1", "2"]}}, "b": {"technique": "T2", "auditd_events": {"start": ["2", "1"]}},
           "c": {"technique": "T3", "auditd_events": {"start": ["2", "3"], "meet": ["1"]}}}
    with zipfile.ZipFile(tmp_path / "syslogs_labels.zip", "w") as z:
        z.writestr("system_labels/x.json", json.dumps(lab))
    row, stats = one_instance((tmp_path, "x"))
    assert row["calls"] == {"execve": 1, "socket": 2, "openat": 1} and stats["found"] == stats["events"] == 4
    assert [(a["techniques"], a["calls"]) for a in row["actions"]] == [(["T1", "T2"], {"execve": 1, "socket": 1}),
                                                                       (["T3"], {"openat": 1, "socket": 2})]


def test_lidds_survives_broken_sessions(tmp_path, monkeypatch):
    """A scenario that fails does not stop the others, a second run adds only what is missing, and a file cut
    off in the middle loses the last scenario only."""
    import gzip, shutil, zipfile
    from experiments import lidds
    monkeypatch.setattr(lidds, "FEWEST", 2)
    lines = ["1631609 33 1300 apache2 1301 openat > a", "1631610 33 1300 Main Thread 1302 pread > fd=3 size=10"]
    names = ["CVE-1", "CVE-2", "CVE-3"]
    for s in names:
        with zipfile.ZipFile(tmp_path / f"{s}.zip", "w") as z:
            for split, stem, bad in (("training", "n1", False), ("test/normal_and_attack", "a1", True)):
                z.writestr(f"{s}/{split}/{stem}.zip", _recording(stem, bad, lines * 40))
    good = _recording("n", False, lines * 40)
    with zipfile.ZipFile(tmp_path / "CVE-3.zip", "a") as z:  # as in the published archives: a few cannot be read
        for i in range(12):
            z.writestr(f"CVE-3/training/m{i}.zip", good)
        z.writestr("CVE-3/training/empty.zip", b"")
        z.writestr("CVE-3/training/cut.zip", good[:len(good) // 2])
        z.writestr("__MACOSX/CVE-3/training/._n1.zip", b"\x00\x05\x16\x07")
    down = {"CVE-2.zip"}

    class Source(lidds.Folder):
        def fetch(self, todo, tmp, until=None):
            for n, f in super().fetch(todo, tmp, until):
                yield n, OSError("server away") if n in down else f
    dst, source = tmp_path / "out.jsonl.gz", Source(tmp_path)

    def scenarios():
        return [json.loads(x)["scenario"] for x in gzip.open(dst, "rt")]
    with pytest.raises(SystemExit, match="CVE-2.zip"):
        lidds.convert(dst, 1000, 50, source)
    assert scenarios() == ["CVE-1"] * 2 + ["CVE-3"] * 14
    rep = json.loads((tmp_path / "out_report.json").read_text())["CVE-3.zip"]
    assert (rep["recordings"], rep["kept"], rep["attacks"]) == (16, 14, 1)
    assert [PurePosixPath(u["recording"]).name for u in rep["unreadable"]] == ["empty.zip", "cut.zip"]
    down |= {"CVE-1.zip", "CVE-3.zip"}
    with pytest.raises(SystemExit, match="3 of 3"):  # a source that does not deliver is given up after two archives
        lidds.convert(tmp_path / "none.jsonl.gz", 1000, 50, source)
    down.clear()
    with pytest.raises(SystemExit, match="CVE-2.zip"):
        lidds.convert(dst, 1000, 50, source, until=1)  # no time left
    lidds.convert(dst, 1000, 50, source)
    assert sorted(scenarios()) == sorted(["CVE-1", "CVE-2"] * 2 + ["CVE-3"] * 14)
    assert all((tmp_path / f"{s}.zip").exists() for s in names)  # archives in a folder are the user's
    row = json.loads(gzip.open(dst, "rt").readline())
    assert row["tokens"][:2] == ["openat", "pread64"] and row["tids"][:2] == [1301, 1302]
    with zipfile.ZipFile(tmp_path / "CVE-9.zip", "w") as z:
        z.writestr("CVE-9/training/a.zip", good)
        z.writestr("CVE-9/training/b.zip", b"not a zip")
    with pytest.raises(ValueError, match="1 recordings read, 1 not"):  # half of them: not a few broken files
        lidds.one_archive(tmp_path / "CVE-9.zip", "CVE-9.zip", tmp_path / "m", 1000, 5)
    (tmp_path / "CVE-9.zip").unlink()
    dst.write_bytes(dst.read_bytes()[:-20])
    assert len(lidds.finished(dst)) == 2
    lidds.convert(dst, 1000, 50, source)
    assert sorted(scenarios()) == sorted(["CVE-1", "CVE-2"] * 2 + ["CVE-3"] * 14) and lidds.finished(dst) == set(names)


def test_lidds_archive_of_loose_files(tmp_path, monkeypatch):
    """One published archive holds its recordings unpacked, and an earlier version took it for a single recording."""
    import gzip, io, zipfile
    from experiments import lidds
    monkeypatch.setattr(lidds, "FEWEST", 5)
    with zipfile.ZipFile(tmp_path / "CVE-7.zip", "w") as z:
        for i in range(6):
            with zipfile.ZipFile(io.BytesIO(_recording(f"r{i}", i == 5, ["1 33 1300 a 1301 openat > x"] * 9))) as one:
                for n in one.namelist():
                    folder = "test/normal_and_attack" if i == 5 else "training"
                    z.writestr(f"CVE-7/{folder}/" + (f"r{i}/{n}" if i % 2 else n), one.read(n))
                    z.writestr(f"__MACOSX/CVE-7/{folder}/._{n}", b"\x00\x05")
        z.writestr("CVE-7/training/packed.zip", _recording("packed", False, ["1 33 1300 a 1301 read > x"] * 9))
    dst = tmp_path / "o.jsonl.gz"
    with gzip.open(dst, "wt") as f:  # what the earlier version left
        f.write(json.dumps({"scenario": "CVE-7", "label": 0, "tokens": ["read"], "tids": [1], "split": "", "file": "x"}) + "\n")
    lidds.convert(dst, 100, 50, lidds.Folder(tmp_path))
    rows = [json.loads(x) for x in gzip.open(dst, "rt")]
    assert len(rows) == 7 and sum(r["label"] for r in rows) == 1 and {r["scenario"] for r in rows} == {"CVE-7"}
    assert {r["split"] for r in rows} == {"training", "test"} and all(len(r["tokens"]) == 9 for r in rows)


PAGE = """<!doctype html><body><p>Loading</p><script>
const files = [["A-1.zip", "391.91 MB", "/A-1.zip"], ["A-12.zip", "1.26 GB", "/cut"], ["B.zip", "12.15 GB", "/stuck"]];
setTimeout(() => {
  document.body.innerHTML = '<table><tr><th>Name</th><th>Size</th></tr>' + files.map((f, i) =>
    `<tr><td><span>${f[0]}</span></td><td>${f[1]}</td><td><button onclick="go(${i})">Download</button></td></tr>`).join("") + '</table>';
}, 300);
async function go(i) {  // as Proton does: the page fetches the file itself and hands it to the browser
  const a = document.createElement("a");
  a.download = files[i][0];
  a.href = files[i][2] == "/stuck" ? "/stuck" : URL.createObjectURL(await (await fetch(files[i][2])).blob());
  a.click();
}</script>"""


def test_lidds_from_the_public_page(tmp_path):
    """The browser part, against a small copy of the page: names and sizes, a good, a cut off and a stuck download."""
    import http.server, threading, zipfile
    pytest.importorskip("playwright")
    from experiments import lidds
    with zipfile.ZipFile(tmp_path / "ok.zip", "w") as z:
        z.writestr("x", b"y" * 5000)
    good, tries = (tmp_path / "ok.zip").read_bytes(), []

    class Server(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            tries.append(self.path)
            body = {"/": PAGE.encode(), "/A-1.zip": good, "/cut": good[:-30], "/stuck": b"z" * 100}.get(self.path, b"")
            self.send_response(200)
            self.send_header("Content-Type", "text/html" if self.path == "/" else "application/octet-stream")
            self.send_header("Content-Length", str(10 ** 6 if self.path == "/stuck" else len(body)))
            self.end_headers()
            self.wfile.write(body)
            if self.path == "/stuck":
                self.wfile.flush()
                stop.wait(60)

        def log_message(self, *a):
            pass
    stop = threading.Event()
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    p = lidds.Proton(f"http://127.0.0.1:{s.server_port}/", stall=6, tries=2, page_timeout=15)
    try:
        listed = p.listing()
    except SystemExit as e:
        if "no browser" in str(e):
            pytest.skip("no Chromium")
        raise
    assert listed == [("A-1.zip", 391910000), ("A-12.zip", 1260000000), ("B.zip", 12150000000)]
    got = dict(p.fetch(["A-1.zip", "A-12.zip", "B.zip"], tmp_path))
    stop.set()
    s.shutdown()
    assert got["A-1.zip"].read_bytes() == good
    assert "not a whole archive" in str(got["A-12.zip"]) and "nothing arrived" in str(got["B.zip"])
    assert tries.count("/cut") == 2 and not list(tmp_path.glob("part.*"))


def test_deep_results_of_all_lanes_are_merged(tmp_path):
    from experiments.run_all import LANES, complete, merge, readable
    three = [Path(f"cnn-{v}.joblib") for v in ("object", "syscall", "unified")]
    assert complete([*three, Path("bert-object.joblib")]) == three
    pytest.importorskip("torch")
    from experiments.deep_models import MODELS
    assert sorted(m for x in LANES for m in x) == sorted(MODELS)
    from experiments.run_all import PUBLIC, trained
    f = tmp_path / "CNN.json.done"
    rows = {"paired": [{"model": "CNN", "view": v, "train": r, "seed": s} for v in ("syscall", "unified", "object")
                       for r in ("syscall", "all") for s in range(3)],
            "public": [{"model": "CNN", "dataset": d, "seed": 0} for d in PUBLIC[1:]]}
    f.write_text(json.dumps(rows))
    assert trained(f, "paired", "CNN", 3) and not trained(f, "paired", "CNN", 5) and not trained(f, "paired", "GRU", 1)
    assert not trained(f, "public", "CNN", 1) and not trained(f, "lidds", "CNN", 1) and not trained(tmp_path / "no", "paired", "CNN", 1)
    for m in "ab":
        (tmp_path / f"{m}.json").write_text(json.dumps({"paired": [m], "public": [m, m]}))
    assert merge(sorted(tmp_path.glob("*.json"))) == {"paired": ["a", "b"], "public": ["a", "a", "b", "b"]}
    import gzip
    (tmp_path / "x.gz").write_bytes(gzip.compress(b"x" * 999)[:-9])
    assert not readable(tmp_path / "x.gz")


def test_fold_keeps_what_a_busy_file_would_push_out():
    pytest.importorskip("torch")
    from deadringer.deep import MAXLEN, Deep, fold
    assert fold(list("aaaabcbcbcbcd")) == list("aabcbcd") and fold(list("abcd")) == list("abcd") and fold([]) == []
    busy = ["read", "write"] * 3000
    x = busy + ["open", "unlink"] + busy
    assert "unlink" not in Deep("CNN")._cut(x) and "unlink" in Deep("CNN", fold=True)._cut(x)
    assert len(Deep("CNN", fold=True)._cut([str(i) for i in range(5000)])) == MAXLEN
    short = ["a"] * 100
    assert Deep("CNN", fold=True)._cut(short) == short  # only inputs that would be cut are folded
    old = Deep("CNN")
    del old.fold  # a model saved before the option existed
    assert old._cut(short) == short


def test_ablation_variants_split_the_object_view():
    """The object view is its per-object part, a separator, and a tail that carries no order between objects."""
    from deadringer.ops import VIEWS
    from experiments.ablation import VARIANTS, per_object
    ep = {"events": ["s:openat", "l:file_open", "s:openat", "l:file_open", "l:file_read", "l:file_write", "s:read", "s:openat"],
          "objects": [None, 0, None, 1, 0, 1, None, None]}
    whole, part = VIEWS["object"](ep), per_object(ep)
    assert whole[:len(part)] == part and part[-2:] == ["|", "|"]
    assert whole[len(part):] == ["open_failed", "|", "|", "op:open", "op:open", "op:open", "op:read"]
    assert VARIANTS["lsm-flat"][0](ep) == ["file_open", "file_open", "file_read", "file_write"]  # time order, not grouped
    assert part[:2] == ["file_open", "file_read"]  # grouped


def test_retraining_on_moved_traces(tmp_path, monkeypatch):
    """The label sits in a call that io_uring cannot move, so training on moved traces must bring detection back."""
    import json
    import random
    from experiments import public_data as pd
    rng = random.Random(0)
    rows = []
    for i in range(240):
        t = rng.choices(["openat", "read", "write", "close", "futex", "brk"], k=60)
        if i % 2:
            t[rng.randrange(60)] = "ptrace"
        rows.append((t, i % 2, "s"))
    monkeypatch.setattr(pd, "LOADERS", {"LIDDS21": lambda cache: rows})
    pd.retrain(tmp_path, tmp_path / "r.json", 2000)
    r = {(x["detector"], x["rewrite"], x["trained_on"], x["tested_on"]): x for x in json.loads((tmp_path / "r.json").read_text())}
    assert len(r) == 2 * 2 * 6
    assert r["LR", "all", "original", "original"]["lost"] == 0
    assert r["LR", "all", "moved", "moved"]["ba"] > 0.9 and r["LR", "all", "both", "original"]["ba"] > 0.9
    assert all(0 <= x["twin"] <= 1 for x in r.values())


def test_no_counts_judges_script_windows_per_path():
    from experiments.no_counts import judge
    rows = [{"stage": "cal", "kind": "background", "script_path": "syscall", "label": 0, "score": i / 100} for i in range(40)]
    rows += [{"stage": "test", "kind": "script", "script_path": p, "label": y, "score": s}
             for p, sep in (("syscall", 0.9), ("uringq", 0.1)) for y, s in ((0, 0.2), (0, 0.3), (1, sep), (1, sep))]
    rows.append({"stage": "test", "kind": "background", "script_path": "syscall", "label": 0, "score": 1.0})
    r = judge(rows)
    assert r["auc_by_path"] == {"syscall": 1.0, "uringq": 0.0} and r["auc_worst"] == 0.0
    assert r["tpr"] == 0.5 and r["fpr_benign_script"] == 0.0


def test_background_cmd_build_and_fio():
    from experiments.watch_eval import background_cmd, BG_CHOICES
    assert "build" in BG_CHOICES and background_cmd("none", "/tmp/bg", 2000) == ""
    assert "--ioengine=psync" in background_cmd("fio-psync", "/tmp/bg", 2000)
    b = background_cmd("build", "/tmp/bg", 2000)
    assert b.endswith("&") and "cc -O2" in b and "/tmp/bg/b.c" in b and "io_uring" not in b


def test_cut_check_keeps_what_the_model_reads():
    from experiments.cut_check import fold_index, ring_requests
    x = list("aaaabababc")
    assert "".join(x[i] for i in fold_index(x)) == "aababc"
    ep = {"events": ["u:READ"] * 3 + [f"s:n{i}" for i in range(3000)], "procs": [1] * 3 + [0] * 1500 + [2] * 1500,
          "objects": [0] * 3003}
    assert ring_requests(ep) == (3, 0)  # processes 0 and 2 fill both halves
    assert ring_requests({**ep, "procs": [2] * 3 + [0] * 1500 + [1] * 1500})[1] == 2  # last, folded to two


def test_nocount_view_drops_only_the_counts():
    from deadringer.ops import VIEWS
    e = {"events": ["s:openat", "l:file_open", "s:read", "l:file_read", "s:read", "l:file_read", "s:close"],
         "objects": [0, 1, 0, 1, 0, 1, 0]}
    full, short = VIEWS["object"](e), VIEWS["object_nocount"](e)
    assert short and full[:len(short)] == short
    assert len(full) - len(short) == 2 + len(VIEWS["unified"](e))


def test_sensor_follows_children_past_the_old_limit():
    """A long watch must not go blind: finished processes leave the map (needs root and the eBPF sensor)."""
    import subprocess
    from deadringer.sensors import EbpfSensor
    if os.geteuid() != 0 or not Path("build/sensor").exists():
        pytest.skip("needs root and build/sensor")
    try:
        sensor = EbpfSensor().__enter__()
    except Exception as e:  # no BPF here
        pytest.skip(f"eBPF sensor does not start: {e}")
    try:
        p = subprocess.Popen(["/bin/bash", "-c", "read x; for i in $(seq 1500); do /bin/cat /etc/passwd >/dev/null; done"],
                             stdin=subprocess.PIPE, text=True)
        sensor.attach([p.pid])
        p.stdin.write("go\n")
        p.stdin.close()
        p.wait(300)
        assert len(set(sensor.stop()["procs"])) >= 1500
    finally:
        sensor.__exit__(None, None, None)


def test_each_process_is_judged_from_its_exec_on():
    from deadringer.processes import FILE, FORK, NAME, Processes
    name = lambda s: tuple(int.from_bytes(s.encode().ljust(16, b"\0")[i:i + 8], "little") for i in (0, 8))  # noqa: E731
    t = Processes(min_events=2, lookup=lambda pid: ("7:1", "sh"))
    t.add([(10, "s:read", "0"), (11, FORK, 10, 0), (11, "s:close", "0"), (11, "s:dup", "0"),
           (11, FILE, 99, 1), (11, NAME, *name("worker")), (11, "s:openat", "0"), (11, "l:file_open", "a"), (10, "s:read", "0")])
    got = {(p.pid, p.name, p.key): list(p.events) for p in t.judge()}
    assert got == {(11, "sh", "7:1"): ["s:close", "s:dup"], (11, "worker", "99:1:worker"): ["s:openat", "l:file_open"],
                   (10, "sh", "7:1"): ["s:read", "s:read"]}
    assert t.judge() == []  # nothing new
    assert not t.live[11].forked
    t.add([(11, "l:file_read", "a")])  # the next window adds to what the process did before
    assert [p.episode() for p in t.judge()] == [{"events": ["s:openat", "l:file_open", "l:file_read"], "objects": [0, 1, 1],
                                                 "path": None}]


def test_a_program_only_ever_raises_its_own_threshold():
    from deadringer.processes import Process, calibrate_programs, verdicts

    class Length:
        def score(self, X):
            return np.array([len(x) / 10 for x in X])
    m = calibrate_programs({"detector": Length(), "name": "LR", "view": "syscall"},
                           {"a:1": ("busy", [0.8] * 5), "b:1": ("calm", [0.1] * 5)})
    procs = [Process(k, key, "x", 100) for k, key in enumerate(("a:1", "b:1", "new:1"))]
    for p in procs:
        p.events.extend(["s:read"] * 7)
        p.addr.extend(["0"] * 7)
    assert [s >= t for _, s, t in verdicts(m, procs)] == [False, True, True]


def test_sensor_names_the_programs_of_a_shell():
    """The per-process watcher needs exec and fork events (needs root and the eBPF sensor)."""
    from deadringer.processes import Processes
    from deadringer.sensors import EbpfSensor
    if os.geteuid() != 0 or not Path("build/sensor").exists():
        pytest.skip("needs root and build/sensor")
    try:
        sensor = EbpfSensor(programs=True).__enter__()
    except Exception as e:  # no BPF here
        pytest.skip(f"eBPF sensor does not start: {e}")
    try:
        p = subprocess.Popen(["/bin/bash", "-c", "read x; /bin/cat /etc/passwd >/dev/null; /bin/ls / >/dev/null; sleep 1"],
                             stdin=subprocess.PIPE, text=True)
        sensor.attach([p.pid])
        t = Processes(min_events=1)
        t.register([p.pid])
        p.stdin.write("go\n")
        p.stdin.close()
        p.wait(60)
        t.add(sensor.stream())
        got = {q.name: q for q in t.judge() if not q.forked}
        assert {"bash", "cat", "ls", "sleep"} <= set(got)
        assert len({q.key for q in got.values()}) == len(got) and "l:file_read" in got["cat"].events
    finally:
        sensor.__exit__(None, None, None)


def test_the_last_events_of_a_process_stay_with_it():
    """They can arrive a window after it has ended, when nothing can be looked up any more."""
    from deadringer.processes import FILE, FORK, NAME, Processes
    pid = 2 ** 22 + 5  # above the highest process id Linux gives out
    t = Processes(min_events=1, lookup=lambda q: ("?", "?"))
    t.add([(pid, FORK, 1, 0), (pid, FILE, 5, 1), (pid, NAME, int.from_bytes(b"git", "little"), 0), (pid, "s:read", "0")])
    assert len(t.judge()) == 1
    t.forget_ended()
    t.add([(pid, "s:close", "0")])
    assert [(p.name, list(p.events)) for p in t.judge()] == [("git", ["s:read", "s:close"])]
    t.forget_ended()
    assert pid not in t.live
