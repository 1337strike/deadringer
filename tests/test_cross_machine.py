"""The cross-machine experiment on synthetic recordings."""

import gzip
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_cross_machine_never_trains_on_the_held_out_family(tmp_path, monkeypatch):
    from deadringer.collect import ATTACKS, PATHS, load
    from experiments import cross_machine as cm
    src = Path(__file__).resolve().parent.parent / "data" / "laptop_test.jsonl.gz"
    meta, eps = load(src)
    pairs = [p for p in dict.fromkeys(e["pair"] for e in eps)]
    benign, attack = [p for p in pairs if p.startswith("benign")], [p for p in pairs if p.startswith("attack")]
    files = []
    for k in range(4):  # four disjoint sets of scripts stand for train and test of two machines
        keep = set(benign[k * 40:k * 40 + 40] + attack[k * 40:k * 40 + 40])
        files.append(tmp_path / f"{k}.jsonl.gz")
        with gzip.open(files[-1], "wt") as f:
            f.writelines(json.dumps(x) + "\n" for x in [{"meta": meta}, *(e for e in eps if e["pair"] in keep)])
    seen = []
    fit = cm.fit
    monkeypatch.setattr(cm, "fit", lambda det, data, view, rows: seen.append((data, rows)) or fit(det, data, view, rows))
    a, b, c, d = map(cm.Recordings, files)
    un = cm.unseen({"laptop": a, "vm": b}, {"laptop": c, "vm": d})
    assert len(seen) == 2 * 5 * 3 * 2 and all((x.path[i] == "syscall").all() for x, i in seen)
    per = len(cm.VIEW) * len(cm.MODELS)
    for n, (x, i) in enumerate(seen):
        assert not x.has[ATTACKS[n // per % 5]][i].any()
    assert all(r["trained_on"] != r["tested_on"] for r in un) and len(un) == 60 * len(PATHS)
    rows = cm.cross({"laptop": a}, {"vm": d})
    r = [x for x in rows if (x["view"], x["train"], x["detector"], x["test"]) == ("syscall", "syscall", "RF", "uring")]
    assert len(r) == 1 and r[0]["accuracy"] == pytest.approx(0.5)  # blind, on another machine too
    assert all(x["accuracy_lo"] <= x["accuracy"] <= x["accuracy_hi"] for x in rows)
    with pytest.raises(AssertionError, match="share scripts"):
        cm.cross({"laptop": a}, {"vm": a})
    from experiments.paper import machine_table, unseen_table
    res = {"rows": rows + cm.cross({"vm": b}, {"laptop": c}), "unseen": un}
    assert machine_table(res).count("\\\\\n") == 12 and unseen_table(res).count("\\\\\n") == 6
