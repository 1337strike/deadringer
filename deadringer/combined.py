"""Detectors named by a short spec, over whole episodes, so that one model can join detectors on different views.

    RF                  RF on the profile view (counts)
    LR+RF+XGB           the mean of their scores, on the profile view
    RF@object           RF on the object view
    LSTM@objdir         a sequence model (deadringer/deep.py) on the objdir view
    max(RF,RF@object)   the higher score of the parts: an alarm when any part would raise one

A model built from a spec has view "episode": it is handed whole episodes and picks its own views.
"""

import numpy as np

from .detectors import EXTRA, Counts, Mean, logistic
from .ops import VIEWS

DEEP = ("GRU", "LSTM", "CNN", "Transformer", "BERT", "DeepLog")


def classifiers():
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import MaxAbsScaler
    return {"LR": lambda: make_pipeline(MaxAbsScaler(), logistic(10)),
            "RF": lambda: RandomForestClassifier(200, random_state=42, n_jobs=-1),
            "XGB": lambda: EXTRA["XGB"]().clf}


def profile_detector(name):
    """LR, RF, XGB, or several joined by + (the mean of their scores), on the profile view."""
    c = classifiers()
    return Mean(*(Counts(c[n]()) for n in name.split("+"))) if "+" in name else Counts(c[name]())


def _part(part, seed, epochs):
    name, _, view = part.partition("@")
    view = view or "profile"
    if view == "profile":
        return view, profile_detector(name)
    if name in DEEP:
        from .deep import DEEP as NETS
        return view, NETS[name](seed, epochs=epochs)
    from .detectors import DETECTORS
    return view, {**DETECTORS, **EXTRA}[name]()


class Spec:
    def __init__(self, spec, seed=0, epochs=12):
        self.spec = spec
        inner = spec[4:-1] if spec.startswith("max(") and spec.endswith(")") else spec
        self.parts = [_part(p.strip(), seed, epochs) for p in inner.split(",")]

    @property
    def views(self):
        return sorted({v for v, _ in self.parts})

    def fit(self, eps, y):
        for v, d in self.parts:
            d.fit([VIEWS[v](e) for e in eps], y)
        return self

    def score(self, eps):
        return np.max([np.asarray(d.score([VIEWS[v](e) for e in eps])) for v, d in self.parts], axis=0)

    def predict(self, eps):
        return (self.score(eps) >= 0.5).astype(int)
