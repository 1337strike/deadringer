"""PCA and factor analysis of recordings: what drives the variation between episodes?

PCA (data-driven): the directions of largest variance in the TF-IDF features of a view.
If the I/O path dominates the first components, a detector trained on one path sees
the other path as a different world.

Factor analysis (model-driven): a few latent factors behind the operation counts of a
view, with varimax rotation so that each factor loads on few operations. Loadings name
the factors; mean factor scores per path and label say which factor moves with which.
"""

import json
from pathlib import Path

import numpy as np

from .ops import VIEWS


def _separation(Z, labels):
    """Silhouette of the groups in Z (from -1 to 1; above 0 means the groups separate)."""
    from sklearn.metrics import silhouette_score
    if len(set(labels)) < 2:
        return None
    n = min(len(Z), 3000)
    return float(silhouette_score(Z[:n], labels[:n]))


def lookalike_shift(Z, episodes, seed=0):
    """How far a script moves when only its I/O path changes, per path.

    Median distance between a script's syscall-path episode and the same script on
    another path, divided by the median distance between two unrelated episodes:
    0 means the path changes nothing, 1 means it changes as much as a different script.
    """
    rng = np.random.default_rng(seed)
    at = {(e["pair"], e["path"]): i for i, e in enumerate(episodes)}
    i, j = rng.integers(0, len(Z), (2, 5000))
    typical = np.median(np.linalg.norm(Z[i] - Z[j], axis=1))
    out = {}
    for p in ("uring", "uringq", "sqpoll"):
        d = [np.linalg.norm(Z[at[k, "syscall"]] - Z[at[k, p]]) for k, q in at if q == p and (k, "syscall") in at]
        if d:
            out[p] = float(np.median(d) / typical)
    return out


def pca(episodes, view, components=10, seed=0):
    from sklearn.decomposition import PCA

    from .detectors import _tfidf
    X = _tfidf((1, 2), min_df=2, max_features=2000).fit_transform([VIEWS[view](e) for e in episodes]).toarray()
    p = PCA(min(components, X.shape[1]), random_state=seed).fit(X)
    Z = p.transform(X)
    path, label = np.array([e["path"] for e in episodes]), np.array([e["label"] for e in episodes])
    return {"view": view, "explained": p.explained_variance_ratio_.tolist(), "Z": Z[:, :2], "path": path,
            "label": label, "shift": lookalike_shift(Z, episodes, seed),
            "label_separation": _separation(Z[:, :2], label)}


def _counts(episodes, view):
    vocab = sorted({t for e in episodes for t in VIEWS[view](e)})
    idx = {t: i for i, t in enumerate(vocab)}
    X = np.zeros((len(episodes), len(vocab)))
    for r, e in enumerate(episodes):
        for t in VIEWS[view](e):
            X[r, idx[t]] += 1
    return X, vocab


def factors(episodes, view="unified", n=4, top=6, min_share=0.01, seed=0):
    from sklearn.decomposition import FactorAnalysis
    from sklearn.preprocessing import StandardScaler
    X, vocab = _counts(episodes, view)
    keep = (X > 0).mean(0) >= min_share  # operations seen in at least 1% of episodes
    X, vocab = np.log1p(X[:, keep] / np.maximum(X.sum(1, keepdims=True), 1) * 1000), np.array(vocab)[keep]
    X = StandardScaler().fit_transform(X)
    fa = FactorAnalysis(n, rotation="varimax", random_state=seed).fit(X)
    S, L = fa.transform(X), fa.components_
    path, label = np.array([e["path"] for e in episodes]), np.array([e["label"] for e in episodes])
    out = []
    for k in range(n):
        order = np.argsort(-np.abs(L[k]))[:top]
        means = {f"{p}/{['benign', 'attack'][c]}": float(S[(path == p) & (label == c), k].mean())
                 for p in dict.fromkeys(path) for c in (0, 1) if ((path == p) & (label == c)).any()}
        out.append({"factor": k + 1, "loadings": [(str(vocab[i]), float(L[k, i])) for i in order],
                    "mean_score": means})
    return {"view": view, "operations": len(vocab), "factors": out,
            "noise_variance": float(np.mean(fa.noise_variance_))}


def plot_pca(results, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    colors = {"syscall": "#b5452c", "uring": "#d19a2a", "uringq": "#1f6f8b", "sqpoll": "#6a4c93"}
    fig, axes = plt.subplots(2, len(results), figsize=(3.2 * len(results), 6.2), layout="constrained", squeeze=False)
    for j, r in enumerate(results):
        for i, (key, title) in enumerate((("path", "coloured by I/O path"), ("label", "coloured by label"))):
            ax = axes[i, j]
            if key == "path":
                for p, c in colors.items():
                    k = r["path"] == p
                    ax.scatter(r["Z"][k, 0], r["Z"][k, 1], s=4, alpha=0.5, color=c, label=p, linewidths=0)
            else:
                for c, col, name in ((0, "#8a8a8a", "benign"), (1, "#c23b22", "attack")):
                    k = r["label"] == c
                    ax.scatter(r["Z"][k, 0], r["Z"][k, 1], s=4, alpha=0.5, color=col, label=name, linewidths=0)
            ev = r["explained"]
            ax.set_xlabel(f"PC1 ({ev[0]:.0%})", fontsize=8)
            ax.set_ylabel(f"PC2 ({ev[1]:.0%})", fontsize=8)
            if key == "path":
                sub = "lookalike shift " + "  ".join(f"{p} {v:.2f}" for p, v in r["shift"].items())
            else:
                sub = f"label silhouette {r['label_separation']:.2f}"
            ax.set_title(f"{r['view']} view, {title}\n{sub}", fontsize=7.5)
            ax.tick_params(labelsize=6)
            ax.spines[["top", "right"]].set_visible(False)
            if j == 0:
                ax.legend(fontsize=6, markerscale=3, frameon=False)
    fig.savefig(out, dpi=180)


def explore(episodes, out, views=("syscall", "unified", "object"), n_factors=4):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    views = [v for v in views if v != "object" or all("objects" in e for e in episodes[:1])]
    res = [pca(episodes, v) for v in views]
    plot_pca(res, out / "pca.png")
    fa = factors(episodes, "unified", n_factors)
    summary = {"pca": [{k: v for k, v in r.items() if k not in ("Z", "path", "label")} for r in res], "factor_analysis": fa}
    (out / "explore.json").write_text(json.dumps(summary, indent=1))
    print("PCA on TF-IDF features. Lookalike shift: how far a script moves in the first 10 components when only")
    print("its I/O path changes (0: not at all, 1: as far as an unrelated episode). Label silhouette: in PC1-PC2.")
    print(f"{'view':<10}{'PC1':>7}{'PC2':>7}{'first 10':>10}{'shift uring':>13}{'uringq':>8}{'sqpoll':>8}{'label':>8}")
    for r in summary["pca"]:
        e, sh = r["explained"], r["shift"]
        print(f"{r['view']:<10}{e[0]:>7.1%}{e[1]:>7.1%}{sum(e):>10.1%}"
              + "".join(f"{sh.get(p, float('nan')):>{w}.2f}" for p, w in (("uring", 13), ("uringq", 8), ("sqpoll", 8)))
              + f"{r['label_separation']:>8.2f}")
    print(f"\nfactor analysis of operation counts (unified view, {fa['operations']} operations, varimax)")
    for f in fa["factors"]:
        print(f"  factor {f['factor']}: " + ", ".join(f"{op} {w:+.2f}" for op, w in f["loadings"]))
        print("    mean score  " + "  ".join(f"{k} {v:+.2f}" for k, v in f["mean_score"].items()))
    print(f"\nwritten to {out}/ (pca.png, explore.json)")
