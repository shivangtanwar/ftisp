"""Differential privacy, at two granularities.

1. Update-level (``dp_mode="update"``, the original mechanism). Each client clips its whole
   update to L2-norm C and adds N(0, (sigma*C)^2 I) every round. What this protects is the
   *organization's dataset as a whole*: it is organization-level local DP, with sensitivity 2C
   when one dataset is replaced by any other. Its formal epsilon is computed in
   ``ftisp.fl.accountant`` and reported in docs/dp_accounting.md; at the noise levels used in
   the experiments it is far too large to be a meaningful guarantee. It gives no record-level
   guarantee beyond that, because one record is not clipped separately.

2. Per-sample DP-SGD (``dp_mode="sample"``, Abadi et al. 2016). Every local step Poisson-samples
   the client's records with rate q, clips each record's gradient to L2-norm C, sums, and adds
   N(0, (sigma*C)^2 I). Neighbouring datasets differ by adding or removing one record, the
   sensitivity of the clipped sum is C, and the RDP accountant gives a record-level (epsilon,
   delta) for everything the client ever sends.
"""

import numpy as np

from ftisp.models.mlp import MLP


def clip(update: np.ndarray, max_norm: float) -> np.ndarray:
    norm = float(np.linalg.norm(update))
    if norm <= max_norm or norm == 0.0:
        return update
    return update * (max_norm / norm)


def privatize(
    update: np.ndarray, max_norm: float, sigma: float, rng: np.random.Generator
) -> np.ndarray:
    clipped = clip(update, max_norm)
    if sigma <= 0:
        return clipped
    return clipped + rng.normal(0.0, sigma * max_norm, size=update.shape)


def dp_sgd_train(
    model: MLP,
    theta: np.ndarray,
    X: np.ndarray,
    y: np.ndarray,
    steps: int,
    q: float,
    lr: float,
    max_norm: float,
    sigma: float,
    rng: np.random.Generator,
) -> np.ndarray:
    """`steps` steps of Poisson-sampled DP-SGD; the accountant must be given the same q, steps.

    The noisy sum is divided by the *expected* batch size q*n, not the realised one: the realised
    size depends on which records were sampled, and dividing by it would leak that.
    """
    theta = theta.copy()
    n = len(y)
    expected_batch = max(q * n, 1e-12)
    for _ in range(steps):
        batch = np.flatnonzero(rng.random(n) < q)
        total = (
            model.clipped_grad_sum(theta, X[batch], y[batch], max_norm)
            if len(batch)
            else np.zeros(model.n_params)
        )
        if sigma > 0:
            total = total + rng.normal(0.0, sigma * max_norm, size=total.shape)
        theta -= (lr * total / expected_batch).astype(np.float32)
    return theta
