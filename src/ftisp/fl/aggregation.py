"""Aggregation rules. Each takes an (n_clients, n_params) array of updates and the clients'
sample counts, and returns one update vector."""

from collections.abc import Callable

import numpy as np

Aggregator = Callable[[np.ndarray, np.ndarray], np.ndarray]


def fedavg(updates: np.ndarray, weights: np.ndarray) -> np.ndarray:
    w = weights / weights.sum()
    return (w[:, None] * updates).sum(axis=0)


def coordinate_median(updates: np.ndarray, weights: np.ndarray) -> np.ndarray:
    return np.median(updates, axis=0)


def trimmed_mean(updates: np.ndarray, weights: np.ndarray, beta: float) -> np.ndarray:
    n = len(updates)
    k = int(np.floor(beta * n))
    if 2 * k >= n:
        raise ValueError(f"trim fraction {beta} removes every one of {n} updates")
    return np.sort(updates, axis=0)[k : n - k].mean(axis=0)


def pairwise_sq_distances(updates: np.ndarray) -> np.ndarray:
    u = updates.astype(np.float64)
    sq = (u * u).sum(axis=1)
    return np.maximum(sq[:, None] + sq[None, :] - 2.0 * (u @ u.T), 0.0)


def krum_scores(updates: np.ndarray, f: int) -> np.ndarray:
    n = len(updates)
    if n < 2 * f + 3:
        raise ValueError(f"Krum needs n >= 2f + 3; got n={n}, f={f}")
    m = n - f - 2
    d = pairwise_sq_distances(updates)
    np.fill_diagonal(d, np.inf)
    return np.sort(d, axis=1)[:, :m].sum(axis=1)


def krum(updates: np.ndarray, weights: np.ndarray, f: int) -> np.ndarray:
    return updates[int(np.argmin(krum_scores(updates, f)))].copy()


def multi_krum(updates: np.ndarray, weights: np.ndarray, f: int, m: int | None = None) -> np.ndarray:
    """Average the m updates with the best Krum scores.

    Classic Krum returns a single client's update, so it discards every other organization's data
    and its accuracy is capped by one local model. Averaging the top m recovers most of that
    utility while keeping the same Byzantine guarantee (Blanchard et al., 2017). Defaults to
    m = n - f - 2, the largest value the guarantee covers.
    """
    n = len(updates)
    scores = krum_scores(updates, f)
    if m is None:
        m = n - f - 2
    if not 1 <= m <= n - f - 2:
        raise ValueError(f"Multi-Krum needs 1 <= m <= n - f - 2 = {n - f - 2}; got m={m}")
    chosen = np.argsort(scores)[:m]
    w = weights[chosen]
    return ((w / w.sum())[:, None] * updates[chosen]).sum(axis=0)


def norm_clip(updates: np.ndarray, weights: np.ndarray) -> np.ndarray:
    """Server-side norm bounding (Sun et al., 2019): scale every update down to the median norm,
    then average. Stops a *boosted* update from dominating; does nothing against an attacker whose
    update is ordinary-sized, which is what our backdoor is."""
    u = updates.astype(np.float64)
    norms = np.linalg.norm(u, axis=1)
    bound = float(np.median(norms))
    scale = np.minimum(1.0, bound / np.maximum(norms, 1e-12))
    return fedavg(u * scale[:, None], weights)


def _cosine(u: np.ndarray) -> np.ndarray:
    unit = u / np.maximum(np.linalg.norm(u, axis=1, keepdims=True), 1e-12)
    return unit @ unit.T


def foolsgold_weights(history: np.ndarray, kappa: float = 1.0) -> np.ndarray:
    """FoolsGold contribution weights (Fung, Yoon & Beschastnikh, RAID 2020), Algorithm 1.

    Colluding attackers share one objective, so their accumulated updates point the same way;
    honest organizations with different data do not. Each client is down-weighted by its highest
    cosine similarity to any other client. "Pardoning" stops an honest client from being punished
    merely for resembling a client that is itself more suspicious.
    """
    n = len(history)
    cs = _cosine(history.astype(np.float64)) - np.eye(n)
    v = cs.max(axis=1)
    for i in range(n):
        for j in range(n):
            if i != j and v[j] > v[i]:
                cs[i, j] *= v[i] / v[j]
    wv = np.clip(1.0 - cs.max(axis=1), 0.0, 1.0)
    if wv.max() <= 0:
        return np.zeros(n)
    wv = wv / wv.max()
    wv[wv == 1.0] = 0.99
    with np.errstate(divide="ignore"):
        wv = kappa * (np.log(wv / (1.0 - wv)) + 0.5)
    wv[~np.isfinite(wv) & (wv > 0)] = 1.0
    return np.clip(np.nan_to_num(wv, neginf=0.0), 0.0, 1.0)


class FoolsGold:
    """Stateful FoolsGold aggregator. Similarity is measured on each client's *accumulated*
    updates, so a colluder cannot hide by looking ordinary in any single round.

    The final weight is FoolsGold's similarity weight times the client's declared sample share,
    so honest organizations are still weighted as in FedAvg.
    """

    def __init__(self, kappa: float = 1.0) -> None:
        self.kappa = kappa
        self.history: np.ndarray | None = None
        self.last_weights: np.ndarray | None = None

    def __call__(self, updates: np.ndarray, weights: np.ndarray) -> np.ndarray:
        u = updates.astype(np.float64)
        self.history = u.copy() if self.history is None else self.history + u
        wv = foolsgold_weights(self.history, self.kappa)
        self.last_weights = wv
        combined = wv * weights
        if combined.sum() <= 0:
            return np.zeros(updates.shape[1])
        return fedavg(u, combined)


def flame(updates: np.ndarray, weights: np.ndarray, noise: float = 0.0,
          rng: np.random.Generator | None = None) -> np.ndarray:
    """FLAME-style filtering (Nguyen et al., USENIX Security 2022): cluster updates by cosine
    distance with HDBSCAN, keep the majority cluster, clip survivors to the median norm, average.
    The optional noise term is FLAME's last step; it defaults off here so clustering and clipping
    can be measured on their own."""
    from sklearn.cluster import HDBSCAN

    u = updates.astype(np.float64)
    n = len(u)
    dist = np.clip(1.0 - _cosine(u), 0.0, 2.0)
    labels = HDBSCAN(
        min_cluster_size=n // 2 + 1, min_samples=1, metric="precomputed",
        allow_single_cluster=True, copy=True,
    ).fit_predict(dist)
    clustered = labels[labels >= 0]
    keep = (labels == np.bincount(clustered).argmax()) if len(clustered) else np.ones(n, bool)
    norms = np.linalg.norm(u, axis=1)
    bound = float(np.median(norms))
    scale = np.minimum(1.0, bound / np.maximum(norms, 1e-12))
    out = fedavg(u[keep] * scale[keep, None], weights[keep])
    if noise > 0:
        rng = rng or np.random.default_rng(0)
        out = out + rng.normal(0.0, noise * bound, size=out.shape)
    return out


class CollusionFilter:
    """Detect colluding clients by the similarity of their *deviations*, accumulated over rounds.

    Built on FoolsGold's idea — colluders share one objective, so their updates resemble each
    other while honest organizations with different data do not — with two changes that our
    measurements showed are necessary on a non-IID federation (report §7.2):

    1. **Centering.** Each round, the coordinate-wise median update is subtracted before the
       update is added to the client's history. Every organization's raw update contains the same
       "learn the task" direction; accumulated raw updates are therefore similar for everyone
       (cosine ≈ 0.64 between honest pairs at round 1), which drowns the colluder signal. After
       centering, honest pairs sit near zero and colluders stand out.
    2. **An outlier rule instead of FoolsGold's logit and pardoning.** A client is excluded when
       its highest similarity to any other client is a robust outlier — above the median by more
       than `z` scaled median absolute deviations, the same rule the project already uses to flag
       outlying updates. FoolsGold's pardoning step reliably let one colluder of a group through
       at full weight.

    Excluded clients are removed from that round's FedAvg; the rest keep their sample weights.
    """

    def __init__(self, z: float = 3.0) -> None:
        self.z = z
        self.history: np.ndarray | None = None
        self.last_flagged: np.ndarray | None = None
        self.last_similarity: np.ndarray | None = None

    def flag(self) -> np.ndarray:
        n = len(self.history)
        cs = _cosine(self.history) - 2.0 * np.eye(n)  # push the diagonal out of the max
        v = cs.max(axis=1)
        med = float(np.median(v))
        mad = 1.4826 * float(np.median(np.abs(v - med)))
        self.last_similarity = v
        return v > med + self.z * max(mad, 1e-6)

    def __call__(self, updates: np.ndarray, weights: np.ndarray) -> np.ndarray:
        u = updates.astype(np.float64)
        centered = u - np.median(u, axis=0)
        self.history = centered if self.history is None else self.history + centered
        flagged = self.flag()
        self.last_flagged = flagged
        keep = ~flagged
        return fedavg(u[keep], weights[keep])


def feature_clip(updates: np.ndarray, weights: np.ndarray,
                 shapes: list[tuple[int, int]]) -> np.ndarray:
    """Norm bounding at the granularity of input features, then FedAvg.

    A backdoor trigger is a narrow input pattern, so what the attacker teaches lands almost
    entirely in the first-layer weights of the trigger's features. The update's overall norm stays
    ordinary — which is why whole-update clipping does nothing — but on those few rows it is many
    times larger than any honest organization's (measured: 0.55 against 0.01–0.05 on
    `service=dns`). So each client's first-layer row for every input feature is clipped to the
    median of that row's norm across clients, and the rest of the update is clipped as one block
    to its median norm (which also bounds boosted updates).
    """
    u = updates.astype(np.float64).copy()
    fan_in, fan_out = shapes[0]
    first = u[:, : fan_in * fan_out].reshape(len(u), fan_in, fan_out)
    row_norms = np.linalg.norm(first, axis=2)                      # clients × features
    bound = np.median(row_norms, axis=0, keepdims=True)
    first *= np.minimum(1.0, bound / np.maximum(row_norms, 1e-12))[:, :, None]
    u[:, : fan_in * fan_out] = first.reshape(len(u), -1)
    rest = u[:, fan_in * fan_out :]
    rest_norms = np.linalg.norm(rest, axis=1)
    rest *= np.minimum(1.0, np.median(rest_norms) / np.maximum(rest_norms, 1e-12))[:, None]
    return fedavg(u, weights)


AGGREGATORS = (
    "fedavg", "median", "trimmed_mean", "krum", "multi_krum", "norm_clip", "flame", "foolsgold",
    "collusion", "feature_clip",
)


def make_aggregator(
    name: str, trim_beta: float = 0.3, krum_f: int = 3, krum_m: int | None = None,
    shapes: list[tuple[int, int]] | None = None,
) -> Aggregator:
    if name == "fedavg":
        return fedavg
    if name == "median":
        return coordinate_median
    if name == "trimmed_mean":
        return lambda u, w: trimmed_mean(u, w, trim_beta)
    if name == "krum":
        return lambda u, w: krum(u, w, krum_f)
    if name == "multi_krum":
        return lambda u, w: multi_krum(u, w, krum_f, krum_m)
    if name == "norm_clip":
        return norm_clip
    if name == "flame":
        return flame
    if name == "foolsgold":
        # A fresh instance per run: it remembers each client's history.
        return FoolsGold()
    if name == "collusion":
        return CollusionFilter()
    if name == "feature_clip":
        if not shapes:
            raise ValueError("feature_clip needs the model's layer shapes")
        return lambda u, w: feature_clip(u, w, shapes)
    raise ValueError(f"unknown aggregator: {name}")
