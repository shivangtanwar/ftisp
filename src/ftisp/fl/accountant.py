"""Rényi differential privacy (RDP) accounting for the Gaussian mechanisms the platform uses.

Two mechanisms are accounted for, each releasing f(D) + N(0, (z * Delta)^2 I) where Delta is the
L2 sensitivity of f and z the *noise multiplier*:

* the plain Gaussian mechanism (every record or every organization takes part in every release):
  RDP at order alpha is alpha / (2 z^2), for any real alpha > 1 (Mironov 2017, Prop. 7);
* the Poisson-subsampled Gaussian mechanism used by DP-SGD (each record joins each step
  independently with probability q), under add/remove-one neighbouring. At integer orders alpha
  its RDP is exactly (Mironov, Talwar & Zhang 2019, "Rényi Differential Privacy of the Sampled
  Gaussian Mechanism", Sec. 3.3)

      RDP(alpha) = 1/(alpha-1) * log sum_{k=0}^{alpha} C(alpha,k) (1-q)^(alpha-k) q^k
                                                       * exp((k^2 - k) / (2 z^2)),

  evaluated here as a log-sum-exp so it stays finite for small z and large alpha.

RDP composes by addition: T releases at order alpha cost T * RDP(alpha), also when each release
is chosen adaptively from the previous outputs (as federated rounds are).

Conversion to (epsilon, delta) uses the tighter bound of Canonne, Kamath & Steinke 2020
(Prop. 12; equivalently Balle et al. 2020, Thm. 21 / Asoodeh et al. 2021):

    epsilon = min_alpha  RDP(alpha) + log((alpha-1)/alpha) - (log delta + log alpha) / (alpha-1)

The classic bound epsilon = RDP(alpha) + log(1/delta) / (alpha-1) (Mironov 2017, Prop. 3) is
available with ``conversion="classic"``; it is looser and is what Abadi et al. 2016 used.

For the plain Gaussian there is also an *exact* answer: T-fold composition of a Gaussian
mechanism with multiplier z is mu-Gaussian DP with mu = sqrt(T) / z (Dong, Roth & Su 2019), and
its tight (epsilon, delta) curve is the analytic Gaussian mechanism of Balle & Wang 2018.
``gaussian_epsilon_exact`` computes it and serves as a check on the RDP route.
"""

from __future__ import annotations

import math

import numpy as np
from scipy.special import gammaln, log_ndtr

# Fractional orders close to 1 matter when epsilon is huge (weak noise); integers up to 256 and a
# few large orders matter when it is small. Subsampled-Gaussian RDP is only evaluated at the
# integer orders in this grid (fractional orders are simply skipped for it).
DEFAULT_ORDERS: tuple[float, ...] = tuple(
    sorted(
        set(np.round(1 + np.logspace(-3, 0, 60), 6).tolist())
        | {1.25, 1.5, 1.75, 2.25, 2.5, 3.5, 4.5}
        | set(float(a) for a in range(2, 257))
        | {320.0, 512.0, 768.0, 1024.0}
    )
)


def _orders(orders) -> np.ndarray:
    return np.asarray(DEFAULT_ORDERS if orders is None else orders, dtype=np.float64)


def rdp_gaussian(noise_multiplier: float, orders=None) -> np.ndarray:
    """RDP of one Gaussian release with noise std = noise_multiplier * sensitivity."""
    a = _orders(orders)
    if noise_multiplier <= 0:
        return np.full_like(a, np.inf)
    return a / (2.0 * noise_multiplier**2)


def _log_a_int(q: float, z: float, alpha: int) -> float:
    k = np.arange(alpha + 1, dtype=np.float64)
    log_binom = gammaln(alpha + 1) - gammaln(k + 1) - gammaln(alpha - k + 1)
    terms = log_binom + k * math.log(q) + (alpha - k) * math.log1p(-q) + (k * k - k) / (2 * z * z)
    m = terms.max()
    return float(m + math.log(np.exp(terms - m).sum()))


def rdp_subsampled_gaussian(q: float, noise_multiplier: float, orders=None) -> np.ndarray:
    """RDP of one Poisson-subsampled Gaussian release (add/remove-one neighbouring).

    Exact at integer orders; non-integer orders get +inf, so the conversion ignores them.
    """
    a = _orders(orders)
    if not 0 <= q <= 1:
        raise ValueError(f"sampling rate must be in [0, 1], got {q}")
    if q == 0:
        return np.zeros_like(a)
    if q == 1:
        return rdp_gaussian(noise_multiplier, a)
    if noise_multiplier <= 0:
        return np.full_like(a, np.inf)
    out = np.full_like(a, np.inf)
    for i, alpha in enumerate(a):
        if alpha == int(alpha) and alpha >= 2:
            out[i] = _log_a_int(q, noise_multiplier, int(alpha)) / (alpha - 1)
    return out


def rdp_to_epsilon(
    rdp: np.ndarray, delta: float, orders=None, conversion: str = "tight"
) -> tuple[float, float]:
    """Best (epsilon, order) over the order grid for a composed RDP curve."""
    a = _orders(orders)
    rdp = np.asarray(rdp, dtype=np.float64)
    if not 0 < delta < 1:
        raise ValueError(f"delta must be in (0, 1), got {delta}")
    with np.errstate(invalid="ignore", over="ignore"):
        if conversion == "tight":
            eps = rdp + np.log1p(-1.0 / a) - (math.log(delta) + np.log(a)) / (a - 1)
        elif conversion == "classic":
            eps = rdp + math.log(1.0 / delta) / (a - 1)
        else:
            raise ValueError(f"unknown conversion: {conversion}")
    eps = np.where(np.isfinite(rdp) & (a > 1), eps, np.inf)
    i = int(np.argmin(eps))
    return max(0.0, float(eps[i])), float(a[i])


def epsilon(
    noise_multiplier: float,
    steps: int,
    delta: float,
    q: float = 1.0,
    orders=None,
    conversion: str = "tight",
) -> float:
    """epsilon after `steps` (subsampled) Gaussian releases. q = 1 means no subsampling."""
    if steps <= 0:
        return 0.0
    rdp = rdp_subsampled_gaussian(q, noise_multiplier, orders)
    return rdp_to_epsilon(steps * rdp, delta, orders, conversion)[0]


def gaussian_epsilon_exact(noise_multiplier: float, steps: int, delta: float) -> float:
    """Tight epsilon for `steps` composed (non-subsampled) Gaussian releases.

    Composition is mu-GDP with mu = sqrt(steps)/z, and for mu-GDP
    delta(eps) = Phi(-eps/mu + mu/2) - e^eps Phi(-eps/mu - mu/2). Solved for eps by bisection,
    in log space so that very large mu (tiny noise) does not overflow.
    """
    if noise_multiplier <= 0:
        return math.inf
    mu = math.sqrt(steps) / noise_multiplier

    def log_delta(eps: float) -> float:
        la = float(log_ndtr(-eps / mu + mu / 2))
        lb = eps + float(log_ndtr(-eps / mu - mu / 2))
        if lb >= la:
            return -math.inf
        return la + math.log(-math.expm1(lb - la))

    target = math.log(delta)
    if log_delta(0.0) <= target:
        return 0.0
    lo, hi = 0.0, 1.0
    while log_delta(hi) > target:
        hi *= 2
    for _ in range(200):
        mid = 0.5 * (lo + hi)
        if log_delta(mid) > target:
            lo = mid
        else:
            hi = mid
    return hi


def noise_for_epsilon(
    target_epsilon: float,
    steps: int,
    delta: float,
    q: float = 1.0,
    orders=None,
    conversion: str = "tight",
    tol: float = 1e-4,
) -> float:
    """Smallest noise multiplier whose epsilon is at most `target_epsilon` (bisection).

    epsilon is decreasing in the noise multiplier, so the bisection is well defined.
    """
    if target_epsilon <= 0:
        raise ValueError("target epsilon must be positive")

    def eps(z: float) -> float:
        return epsilon(z, steps, delta, q, orders, conversion)

    lo, hi = 1e-3, 1.0
    while eps(hi) > target_epsilon:
        lo, hi = hi, hi * 2
        if hi > 1e6:
            raise ValueError("target epsilon unreachable")
    while hi - lo > tol * hi:
        mid = 0.5 * (lo + hi)
        if eps(mid) > target_epsilon:
            lo = mid
        else:
            hi = mid
    return hi


def dpsgd_schedule(n_records: int, batch_size: int, local_epochs: int) -> tuple[float, int]:
    """Sampling rate and steps per federated round for one client's Poisson DP-SGD.

    Each step includes every record independently with probability q = batch_size / n
    (expected batch size `batch_size`); one epoch is round(n / batch_size) steps.
    """
    if n_records <= 0:
        return 1.0, 0
    q = min(1.0, batch_size / n_records)
    steps = max(1, round(n_records / batch_size)) * local_epochs
    return q, steps
