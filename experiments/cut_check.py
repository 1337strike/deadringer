"""E6e: how much of a script does a sequence model still read in a live window?

    python experiments/cut_check.py             # about a minute

A sequence model reads the first and last halves of its input, after folding repetitions. The views list one process
after the other. Beside fio, which starts first, the script stands at the end and is read. A compiler keeps starting
processes, and what they do comes after the script.

The background here never uses io_uring, so on the paths uring and uringq every ring request in a window comes from the
script. This counts those requests in the unified view, before and after the cut.
"""

import argparse
import gzip
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deadringer.ops import SEMANTIC, TRANSPORT, _calls, view_unified  # noqa: E402

MAXLEN = 1024  # as in deadringer/deep.py


def fold_index(x, keep=2, longest=4):
    """The positions that deep.fold keeps."""
    idx = list(range(len(x)))
    for w in range(1, longest + 1):
        out, i = [], 0
        while i < len(idx):
            block, r = [x[k] for k in idx[i:i + w]], 1
            while len(block) == w and [x[k] for k in idx[i + r * w:i + (r + 1) * w]] == block:
                r += 1
            if r > keep:
                out += idx[i:i + w * keep]
                i += r * w
            else:
                out.append(idx[i])
                i += 1
        idx = out
    return idx


def ring_requests(ep):
    """Ring requests in the unified view of a window: all of them, and those a sequence model reads."""
    calls = [e for e in _calls(ep) if e not in TRANSPORT]
    tokens = [SEMANTIC.get(e, e[2:]) for e in calls]
    assert tokens == view_unified(ep)
    idx = fold_index(tokens) if len(tokens) > MAXLEN else list(range(len(tokens)))
    if len(idx) > MAXLEN:
        idx = idx[:MAXLEN // 2] + idx[-MAXLEN // 2:]
    return sum(e.startswith("u:") for e in calls), sum(calls[i].startswith("u:") for i in idx)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-n", type=int, default=60, help="windows per background")
    p.add_argument("-o", "--out", type=Path, default=Path("docs/results/kvm_build/cut_check.json"))
    a = p.parse_args()
    res = []
    for data, background in (("data/kvm_watch.jsonl.gz", "fio-psync"), ("data/kvm_watch_build.jsonl.gz", "build")):
        got = []
        with gzip.open(data, "rt") as f:
            next(f)
            for line in f:
                w = json.loads(line)
                if (w["stage"], w["kind"], w["background"]) == ("test", "script", background) and w["script_path"] in ("uring", "uringq"):
                    got.append(ring_requests(w))
                if len(got) == a.n:
                    break
        g = np.array(got)
        res.append({"data": data, "background": background, "windows": len(g), "requests_median": float(np.median(g[:, 0])),
                    "read_median": float(np.median(g[:, 1])), "windows_with_none_read": int((g[:, 1] == 0).sum())})
        print(res[-1])
    a.out.write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
