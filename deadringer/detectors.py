"""Detectors with one interface: fit(X, y), score(X), predict(X). X is a list of token lists.

LR and RF are supervised. STIDE and Isolation Forest learn from benign episodes only
and alarm above the 95th percentile of held-back benign scores.
"""

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

SEED = 42


def logistic(C=10):
    """LogisticRegression with strength C, on old and new scikit-learn (1.10 renamed C to alpha = 1/C)."""
    import inspect
    if "alpha" in inspect.signature(LogisticRegression).parameters:
        return LogisticRegression(alpha=1 / C, max_iter=2000)
    return LogisticRegression(C=C, max_iter=2000)


def _identity(x):
    return x


def _tfidf(ngrams=(1, 3), **kw):
    return TfidfVectorizer(analyzer="word", tokenizer=_identity, preprocessor=_identity, token_pattern=None,
                           lowercase=False, ngram_range=ngrams, sublinear_tf=True, **kw)


class Supervised:
    def __init__(self, clf, ngrams=(1, 3)):
        self.vec, self.clf = _tfidf(ngrams, min_df=2, max_features=5000), clf

    def fit(self, X, y):
        self.clf.fit(self.vec.fit_transform(X), y)
        return self

    def score(self, X):
        return self.clf.predict_proba(self.vec.transform(X))[:, 1]

    def predict(self, X):
        return (self.score(X) >= 0.5).astype(int)


class Counts:
    """A classifier on counts (view "profile") instead of token lists. Counts enter as log(1 + n)."""

    def __init__(self, clf):
        from sklearn.feature_extraction import DictVectorizer
        self.vec, self.clf = DictVectorizer(sparse=False), clf

    @staticmethod
    def _log(X):
        return [{k: np.log1p(v) for k, v in x.items()} for x in X]

    def fit(self, X, y):
        self.clf.fit(self.vec.fit_transform(self._log(X)), y)
        return self

    def score(self, X):
        return self.clf.predict_proba(self.vec.transform(self._log(X)))[:, 1]

    def predict(self, X):
        return (self.score(X) >= 0.5).astype(int)


class Mean:
    """The mean score of several detectors trained on the same data."""

    def __init__(self, *parts):
        self.parts = parts

    def fit(self, X, y):
        for p in self.parts:
            p.fit(X, y)
        return self

    def score(self, X):
        return np.mean([p.score(X) for p in self.parts], axis=0)

    def predict(self, X):
        return (self.score(X) >= 0.5).astype(int)


class NoveltyDetector:
    """Shared thresholding: every fourth benign episode only sets the threshold."""

    def fit(self, X, y):
        benign = [x for x, t in zip(X, y) if t == 0]
        self.fit_benign([x for i, x in enumerate(benign) if i % 4])
        self.threshold = np.quantile(self.score(benign[::4]), 0.95)
        return self

    def predict(self, X):
        return (self.score(X) > self.threshold).astype(int)


class Stide(NoveltyDetector):
    """Share of length-k windows never seen in benign training data (Forrest et al.)."""

    def __init__(self, k=6):
        self.k = k

    def _windows(self, x):
        return [tuple(x[i:i + self.k]) for i in range(max(1, len(x) - self.k + 1))]

    def fit_benign(self, X):
        self.known = {w for x in X for w in self._windows(x)}

    def score(self, X):
        return np.array([np.mean([w not in self.known for w in self._windows(x)]) for x in X])


class IForest(NoveltyDetector):
    def fit_benign(self, X):
        self.vec = _tfidf((1, 2), min_df=2, max_features=300)
        self.clf = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1).fit(self.vec.fit_transform(X))

    def score(self, X):
        return -self.clf.score_samples(self.vec.transform(X))


class PCAThenLR(Supervised):
    """TF-IDF, then TruncatedSVD (PCA for sparse features, without centring), then LR."""

    def __init__(self, k=50):
        from sklearn.decomposition import TruncatedSVD
        from sklearn.pipeline import make_pipeline
        self.vec = _tfidf((1, 3), min_df=2, max_features=5000)
        self.clf = make_pipeline(TruncatedSVD(k, random_state=SEED), logistic(10))

    def fit(self, X, y):
        self.clf.fit(self.vec.fit_transform(X), y)
        return self


class LinearSVM(Supervised):
    """Linear support vector machine on the same TF-IDF features; the score is the margin."""

    def __init__(self):
        from sklearn.svm import LinearSVC
        super().__init__(LinearSVC(C=1.0, class_weight="balanced", random_state=SEED))

    def score(self, X):
        return self.clf.decision_function(self.vec.transform(X))

    def predict(self, X):
        return (self.score(X) >= 0).astype(int)


def xgboost(seed=SEED):
    """Gradient-boosted trees (XGBoost) on the TF-IDF features. Colab has xgboost installed."""
    from xgboost import XGBClassifier
    return Supervised(XGBClassifier(n_estimators=400, max_depth=6, learning_rate=0.1, subsample=0.9,
                                    colsample_bytree=0.5, tree_method="hist", n_jobs=-1, random_state=seed,
                                    eval_metric="logloss"))


# Operations a hand-written rule would watch: writes, renames, deletions, connections and sends.
RULE_OPS = {"open", "write", "rename", "unlink", "truncate", "connect", "send", "sleep",
            "file_open", "file_write", "inode_rename", "inode_unlink", "socket_connect", "socket_sendmsg"}


class Rules:
    """Rate rules in the style of Falco or Tetragon: alarm when any watched operation occurs more
    often than in nearly all benign training episodes. Thresholds come from benign episodes only
    (per rule, the 99th percentile), as an operator would set them; attack labels are not used.

    The view decides what the rules can see: `syscall` (Falco: system calls only) or `lsm`
    (Tetragon with LSM hooks: also operations submitted through io_uring)."""

    def __init__(self, quantile=0.99):
        self.quantile = quantile

    @staticmethod
    def _counts(x):
        from collections import Counter
        from .ops import SEMANTIC
        return Counter(SEMANTIC.get("s:" + t, t) for t in x)

    def fit(self, X, y):
        benign = [self._counts(x) for x, t in zip(X, y) if t == 0]
        seen = sorted({k for c in benign for k in c} & RULE_OPS)
        self.limits = {k: float(np.quantile([c.get(k, 0) for c in benign], self.quantile)) for k in seen}
        return self

    def score(self, X):
        out = []
        for x in X:
            c = self._counts(x)
            out.append(max([c.get(k, 0) / (t + 1) for k, t in self.limits.items()] or [0.0]))
        return np.array(out)

    def predict(self, X):
        out = []
        for x in X:
            c = self._counts(x)
            out.append(int(any(c.get(k, 0) > t for k, t in self.limits.items())))
        return np.array(out)


class RingRule:
    """The rule shipped against io_uring evasion (Sysdig, ARMO): alarm on every io_uring_setup.
    Needs the syscall view. Learns nothing."""

    def fit(self, X, y):
        return self

    def score(self, X):
        return np.array([float("io_uring_setup" in x) for x in X])

    def predict(self, X):
        return self.score(X).astype(int)


DETECTORS = {
    "LR": lambda: Supervised(logistic(10)),
    "RF": lambda: Supervised(RandomForestClassifier(200, random_state=SEED, n_jobs=-1)),
    "STIDE": Stide,
    "IForest": IForest,
}
EXTRA = {"PCA-LR": PCAThenLR, "SVM": LinearSVM, "XGB": xgboost, "Rules": Rules, "RingRule": RingRule}  # trained by `deadringer train`, not part of every evaluation
