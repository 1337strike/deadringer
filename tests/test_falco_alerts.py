import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "experiments"))
import products  # noqa: E402


def line(t, rule, **f):
    return json.dumps({"time": f"2027-01-02T09:00:{t:09.6f}Z", "rule": rule, "output_fields": f})


def test_alert_without_pid_goes_to_the_script_running_then():
    lines = [line(1.0, products.TAP_RULE, **{"proc.pid": 11, "evt.type": "openat"}),
             line(1.5, products.TAP_RULE, **{"proc.pid": 11, "evt.type": "close"}),
             line(5.0, products.TAP_RULE, **{"proc.pid": 22, "evt.type": "openat"}),
             line(5.4, "Read sensitive file untrusted", **{"proc.name": "workload", "fd.name": "/etc/shadow"}),
             line(5.6, products.TAP_RULE, **{"proc.pid": 22, "evt.type": "close"}),
             line(5.5, "Some rule", **{"proc.name": "sshd"}),
             line(9.0, "Read sensitive file untrusted", **{"proc.cmdline": "workload uring 1 probe /etc/shadow"}),
             line(1.2, "Rule with pid", **{"proc.pid": 11})]
    got, lost = products.falco_alerts_by_pid(lines, [11, 22])
    assert got == {22: ["Read sensitive file untrusted"], 11: ["Rule with pid"]}
    assert lost == ["Read sensitive file untrusted"]


def test_ns():
    assert products._ns("1970-01-01T00:00:01.5Z") == 1_500_000_000
