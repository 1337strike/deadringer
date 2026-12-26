"""Fresh scripts, four I/O paths, two detectors: the short version of the project."""

import numpy as np

from .collect import PATHS, episode, load
from .detectors import DETECTORS
from .ops import VIEWS, available_views
from .sensors import SENSORS

_IO = {"s:" + x for x in ("openat read pread64 write pwrite64 close fsync statx renameat2 unlinkat socket "
                          "connect sendto recvfrom").split()}


def demo(data, n, first_seed, sensor, attack=None):
    _, train = load(data)
    used = {e["pair"] for e in train}
    if any(f"{lab}-{s}" in used for lab in ("benign", "attack") for s in range(first_seed, first_seed + n)):
        raise SystemExit("These seeds are in the training data. Choose another --first-seed.")
    print(f"Running {n} benign and {n} attack scripts on 4 I/O paths ...")
    with SENSORS[sensor]() as s:
        live = [episode(s, p, seed, lab, behaviour=attack if lab == "attack" else None)
                for seed in range(first_seed, first_seed + n) for lab in ("benign", "attack") for p in PATHS]
    train = [e for e in train if e["path"] == "syscall"]
    y = np.array([e["label"] for e in train])
    best = [v for v in available_views(live[0]) if v in available_views(train[0])][-1]
    alarms = {}
    for view in ("syscall", best):
        d = DETECTORS["RF"]().fit([VIEWS[view](e) for e in train], y)
        alarms[view] = d.predict([VIEWS[view](e) for e in live])
    print("Random Forest, trained on the syscall path only.\n")
    print(f"{'':<10}{'file/net calls':>16}   {'syscall view':^24}   {best + ' view':^24}")
    print(f"{'I/O path':<10}{'per script':>16}   {'caught':>11}{'false alarm':>13}   {'caught':>11}{'false alarm':>13}")
    for p in PATHS:
        k = np.array([e["path"] == p for e in live])
        lab = np.array([e["label"] for e in live])
        seen = np.mean([sum(x in _IO for x in e["events"]) for e in live if e["path"] == p])
        row = f"{p:<10}{seen:>16.0f}"
        for a in alarms.values():
            row += f"   {f'{a[k & (lab == 1)].sum()}/{n}':>11}{f'{a[k & (lab == 0)].sum()}/{n}':>13}"
        print(row)
