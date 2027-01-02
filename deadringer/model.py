"""Train a detector once, save it, and use it on a live host.

A model file holds the detector, the name of its view and where it came from. It is a
pickle: load only model files that you made or trust.
"""

import datetime
import json
import platform

import joblib
import numpy as np

from . import __version__
from .ops import VIEWS


def build(detector, seed=0, epochs=12, fold=False, view="object"):
    if detector in ("GRU", "LSTM", "CNN", "Transformer", "BERT", "DeepLog"):
        from .deep import DEEP
        return DEEP[detector](seed, epochs=epochs, fold=fold)
    from .detectors import DETECTORS, EXTRA, Counts
    d = {**DETECTORS, **EXTRA}[detector]()
    return Counts(d.clf) if view == "profile" else d


def train(episodes, view, detector, paths=("syscall",), seed=0, epochs=12, fold=False):
    eps = [e for e in episodes if "all" in paths or e["path"] in paths]
    if not eps:
        raise SystemExit("no training episodes on the chosen paths")
    if view in ("object", "object_nocount", "lsm", "lsm_once", "objdir", "profile") and any("objects" not in e for e in eps):
        raise SystemExit(f"the {view} view needs recordings made with the eBPF sensor")
    if view == "profile" and detector not in ("LR", "RF", "XGB"):
        raise SystemExit("the profile view holds counts: use LR, RF or XGB")
    if view in ("objdir", "profile") and any("dirs" not in e for e in eps):
        raise SystemExit(f"the {view} view needs recordings from deadringer >= 0.8 (directory classes)")
    y = np.array([e["label"] for e in eps])
    det = build(detector, seed, epochs, fold, view).fit([VIEWS[view](e) for e in eps], y)
    return {"detector": det, "name": detector, "view": view, "paths": list(paths), "episodes": len(eps),
            "attacks": int(y.sum()), "created": datetime.datetime.now().isoformat(timespec="seconds"),
            "version": __version__, "python": platform.python_version()}


def hooks(model):
    """Which optional hooks the sensor needs: those of the recordings the model learned from."""
    if "hooks" in model:
        return dict(model["hooks"])
    return dict(mmap=model["view"] == "profile", truncate=model["view"] == "profile", sizes=bool(model.get("sizes")))


def save(model, path):
    joblib.dump(model, path, compress=3)


def load(path):
    m = joblib.load(path)
    if not isinstance(m, dict) or "detector" not in m:
        raise SystemExit(f"{path} is not a deadringer model")
    return m


def score(model, episodes, threshold=None):
    """Score of each episode, and whether it raises an alarm.

    The alarm threshold is, in this order: the one given, the one `calibrate` stored in
    the model, the detector's own.
    """
    det, X = model["detector"], [VIEWS[model["view"]](e) for e in episodes]
    s = det.score(X)
    if threshold is None:
        threshold = model.get("threshold")
    if threshold is None:
        alarm = det.predict(X)
    else:
        alarm = (s >= threshold).astype(int)
    return s, alarm


def threshold_for(benign, fpr):
    """Lowest threshold at which at most a fraction fpr of these benign scores alarm.

    Alarms fire at score >= threshold. With fewer than 1/fpr scores this is just above
    the highest benign score.
    """
    s = np.sort(np.asarray(benign, dtype=float))
    if not len(s):
        raise SystemExit("no benign scores to calibrate on")
    allowed = int(np.floor(fpr * len(s) + 1e-9))
    return float(np.nextafter(s[len(s) - allowed - 1], np.inf))


def calibrate(model, benign, fpr, source):
    """Store a threshold set from benign scores of this host."""
    t = threshold_for(benign, fpr)
    model = {**model, "threshold": t, "calibration": {
        "windows": len(benign), "fpr": fpr, "source": source, "max_benign": float(np.max(benign)),
        "created": datetime.datetime.now().isoformat(timespec="seconds")}}
    return model


def describe(model):
    keys = ("name", "view", "paths", "episodes", "attacks", "created", "version", "threshold")
    return json.dumps({k: model[k] for k in keys if k in model})
