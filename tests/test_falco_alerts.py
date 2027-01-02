import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "experiments"))
import products  # noqa: E402


def line(t, rule, **f):
    return json.dumps({"time": f"2027-01-02T09:00:{t:09.6f}Z", "rule": rule, "output_fields": f})


def tap(t, pid):
    return line(t, products.TAP_RULE, **{"proc.pid": pid, "evt.type": "openat"})


RUNS = [{"pid": 11, "path": "uringq", "seed": 1, "label": 0, "probe": True, "kind": "connect"},
        {"pid": 22, "path": "syscall", "seed": 2, "label": 0, "probe": True, "kind": "shadow"},
        {"pid": 33, "path": "syscall", "seed": 2, "label": 1, "probe": False, "kind": "wipe"},
        {"pid": 44, "path": "syscall", "seed": 2, "label": 1, "probe": False, "kind": "wipe"}]


def test_cmdline():
    assert products.run_cmdline(RUNS[1]) == "workload syscall 2 probe /etc/shadow"
    assert products.run_cmdline({"path": "uring", "seed": 3, "label": 1, "kind": None}) == "workload uring 3 attack"


def test_alert_goes_to_its_own_script_not_the_one_before():
    lines = [tap(1.0, 11), tap(1.5, 11), tap(1.8, 22), tap(2.4, 22), tap(3.0, 33), tap(3.5, 33), tap(4.0, 44),
             tap(4.5, 44),
             # just after script 11 ends: its cmdline names script 22
             line(1.6, "Read sensitive file untrusted", **{"proc.name": "workload",
                                                           "proc.cmdline": "workload syscall 2 probe /etc/shadow"}),
             # two scripts share a cmdline: time decides
             line(4.2, "Rule X", **{"proc.cmdline": "workload syscall 2 attack wipe"}),
             line(2.0, "Other host program", **{"proc.name": "sshd"}),
             line(1.2, "Rule with pid", **{"proc.pid": 11}),
             line(9.0, "Far away", **{"proc.cmdline": "workload syscall 2 probe /etc/shadow"})]
    got, lost = products.falco_alerts_by_pid(lines, RUNS)
    assert got == {22: ["Read sensitive file untrusted"], 44: ["Rule X"], 11: ["Rule with pid"]}
    assert lost == ["Far away"]


def test_ns():
    assert products._ns("1970-01-01T00:00:01.5Z") == 1_500_000_000
