import math

import numpy as np
import pytest

from ftisp.fl import accountant as A
from ftisp.fl.client import Client, TrainSettings
from ftisp.fl.dp import dp_sgd_train
from ftisp.models.mlp import MLP

INT_ORDERS = [float(a) for a in range(2, 129)]


# --- accountant ---------------------------------------------------------------------------


def test_gaussian_rdp_is_closed_form():
    orders = [1.5, 2.0, 10.0, 64.0]
    assert A.rdp_gaussian(2.0, orders) == pytest.approx([a / 8 for a in orders])
    # Without subsampling the subsampled formula must collapse to the plain Gaussian.
    assert A.rdp_subsampled_gaussian(1.0, 2.0, orders) == pytest.approx(A.rdp_gaussian(2.0, orders))


def test_subsampled_rdp_reduces_to_gaussian_closed_form_at_q_near_one():
    # The binomial expansion at q -> 1 must agree with alpha/(2 z^2) at integer orders.
    rdp = A.rdp_subsampled_gaussian(1 - 1e-12, 1.5, INT_ORDERS[:20])
    assert rdp == pytest.approx(A.rdp_gaussian(1.5, INT_ORDERS[:20]), rel=1e-6)


def test_gaussian_epsilon_matches_closed_form_classic_conversion():
    # Classic conversion for T Gaussian releases: min_a T a/(2z^2) + log(1/d)/(a-1); at the
    # optimum a* = 1 + sqrt(2 z^2 log(1/d) / T) this is T/(2z^2) + sqrt(2 T log(1/d)) / z.
    z, T, delta = 3.0, 10, 1e-5
    exact = T / (2 * z**2) + math.sqrt(2 * T * math.log(1 / delta)) / z
    orders = np.linspace(1.01, 50, 200000)
    eps = A.rdp_to_epsilon(T * A.rdp_gaussian(z, orders), delta, orders, "classic")[0]
    assert eps == pytest.approx(exact, rel=1e-6)


def test_rdp_route_upper_bounds_the_exact_gaussian_epsilon_and_is_close():
    for z, T in [(1.0, 1), (2.0, 30), (10.0, 30), (0.2, 30)]:
        exact = A.gaussian_epsilon_exact(z, T, 1e-5)
        rdp = A.epsilon(z, T, 1e-5)
        assert exact <= rdp <= exact * 1.15 + 0.1


def test_exact_gaussian_epsilon_satisfies_its_delta():
    from scipy.stats import norm

    z, T, delta = 4.0, 25, 1e-5
    eps = A.gaussian_epsilon_exact(z, T, delta)
    mu = math.sqrt(T) / z
    achieved = norm.cdf(-eps / mu + mu / 2) - math.exp(eps) * norm.cdf(-eps / mu - mu / 2)
    assert achieved == pytest.approx(delta, rel=1e-6)


def test_epsilon_is_monotone_in_noise_steps_and_sampling_rate():
    base = A.epsilon(1.0, 1000, 1e-5, q=0.01)
    assert A.epsilon(2.0, 1000, 1e-5, q=0.01) < base  # more noise
    assert A.epsilon(1.0, 4000, 1e-5, q=0.01) > base  # more steps
    assert A.epsilon(1.0, 1000, 1e-5, q=0.002) < base  # smaller sampling rate
    assert A.epsilon(1.0, 1000, 1e-3, q=0.01) < base  # weaker delta


def test_tight_conversion_never_worse_than_classic():
    for z, T, q in [(1.1, 1000, 0.01), (0.8, 100, 0.1), (5.0, 30, 1.0)]:
        assert A.epsilon(z, T, 1e-5, q) <= A.epsilon(z, T, 1e-5, q, conversion="classic")


def test_published_reference_abadi_2016():
    # Abadi et al., CCS 2016, Sec. 3.1: q = 0.01, sigma = 4, T = 10000, delta = 1e-5 gives
    # epsilon ~ 1.26 with the moments accountant (classic conversion, integer orders).
    assert A.epsilon(4.0, 10000, 1e-5, q=0.01, conversion="classic") == pytest.approx(1.26, abs=0.01)


def test_published_reference_tf_privacy_mnist():
    # TensorFlow Privacy MNIST tutorial: N = 60000, batch 256, z = 1.1, 60 epochs, delta = 1e-5
    # -> epsilon = 3.01 (classic conversion).
    steps = 60 * 60000 // 256
    eps = A.epsilon(1.1, steps, 1e-5, q=256 / 60000, conversion="classic")
    assert eps == pytest.approx(3.01, abs=0.02)


@pytest.mark.parametrize(
    "q,z,T", [(0.01, 4.0, 10000), (256 / 60000, 1.1, 14062), (0.05, 0.8, 500), (1.0, 2.0, 30)]
)
def test_matches_google_dp_accounting(q, z, T):
    dpa = pytest.importorskip("dp_accounting")
    acc = dpa.rdp.RdpAccountant(INT_ORDERS)
    event = dpa.GaussianDpEvent(z) if q == 1 else dpa.PoissonSampledDpEvent(q, dpa.GaussianDpEvent(z))
    acc.compose(event, T)
    assert A.epsilon(z, T, 1e-5, q=q, orders=INT_ORDERS) == pytest.approx(
        acc.get_epsilon(1e-5), rel=1e-6
    )


def test_noise_for_epsilon_inverts_epsilon():
    for target, q, steps in [(1.0, 1.0, 30), (3.0, 0.01, 3000), (8.0, 0.05, 600)]:
        z = A.noise_for_epsilon(target, steps, 1e-5, q=q)
        assert A.epsilon(z, steps, 1e-5, q=q) <= target
        assert A.epsilon(z * 0.99, steps, 1e-5, q=q) > target


# --- per-example gradients and DP-SGD -----------------------------------------------------


def _toy(n=40, d=6, k=3, seed=0):
    rng = np.random.default_rng(seed)
    model = MLP([d, 5, 4, k])
    theta = model.init(rng).astype(np.float64)
    X = rng.normal(size=(n, d))
    y = rng.integers(0, k, size=n)
    return model, theta, X, y


def test_per_example_gradients_sum_to_the_batch_gradient():
    model, theta, X, y = _toy()
    per = model.per_example_grads(theta, X, y)
    assert per.shape == (len(y), model.n_params)
    _, mean_grad = model.loss_and_grad(theta, X, y)
    assert per.sum(axis=0) == pytest.approx(mean_grad * len(y), rel=1e-4, abs=1e-5)
    # And each row is that example's own gradient.
    _, g3 = model.loss_and_grad(theta, X[3:4], y[3:4])
    assert per[3] == pytest.approx(g3, rel=1e-4, abs=1e-6)


def test_clipping_bounds_every_per_example_norm_and_matches_the_explicit_sum():
    model, theta, X, y = _toy(seed=1)
    per = model.per_example_grads(theta, X, y)
    norms = np.linalg.norm(per, axis=1)
    c = float(np.median(norms))
    scale = np.minimum(1.0, c / norms)
    clipped = per * scale[:, None]
    assert np.linalg.norm(clipped, axis=1).max() <= c * (1 + 1e-9)
    assert model.clipped_grad_sum(theta, X, y, c) == pytest.approx(clipped.sum(axis=0), rel=1e-9)
    # A huge clip leaves the sum untouched.
    assert model.clipped_grad_sum(theta, X, y, 1e9) == pytest.approx(per.sum(axis=0), rel=1e-9)


def test_dp_sgd_without_noise_or_clipping_is_ordinary_sgd_on_the_same_batches():
    model, theta, X, y = _toy(n=60, seed=2)
    theta = theta.astype(np.float32)
    q, steps, lr = 0.2, 15, 0.1
    out = dp_sgd_train(model, theta, X, y, steps, q, lr, 1e9, 0.0, np.random.default_rng(5))

    rng, ref = np.random.default_rng(5), theta.copy()
    for _ in range(steps):
        batch = np.flatnonzero(rng.random(len(y)) < q)
        if len(batch):
            _, g = model.loss_and_grad(ref, X[batch], y[batch])
            ref -= (lr * g.astype(np.float64) * len(batch) / (q * len(y))).astype(np.float32)
    assert out == pytest.approx(ref, rel=1e-4, abs=1e-6)


def test_dp_sgd_noise_has_the_calibrated_scale():
    # With q = 1 every record is in every batch, so two runs differ only in their noise:
    # each step is lr * N(0, (sigma C)^2) / n, and the difference of two has sqrt(2) that std.
    rng = np.random.default_rng(3)
    model = MLP([30, 40, 3])  # ~1400 parameters: enough coordinates for a stable std estimate
    theta = model.init(rng)
    X, y = rng.normal(size=(50, 30)), rng.integers(0, 3, size=50)
    a = dp_sgd_train(model, theta, X, y, 1, 1.0, 1.0, 2.0, 3.0, np.random.default_rng(0))
    b = dp_sgd_train(model, theta, X, y, 1, 1.0, 1.0, 2.0, 3.0, np.random.default_rng(1))
    diff = (a - b).astype(np.float64) * 50
    assert np.std(diff) == pytest.approx(6.0 * math.sqrt(2), rel=0.15)


def test_honest_client_uses_dp_sgd_and_malicious_client_does_not():
    from ftisp.attacks.poisoning import LabelFlipClient

    model, theta, X, y = _toy(n=80, seed=4)
    theta = theta.astype(np.float32)
    plain = TrainSettings(1, 0.05, 16)
    dp = TrainSettings(1, 0.05, 16, per_sample_dp=True, dp_clip=0.5, dp_sigma=500.0)
    honest = Client(0, X, y)
    u_plain = honest.local_update(model, theta, plain, np.random.default_rng(0), 1)
    u_dp = honest.local_update(model, theta, dp, np.random.default_rng(0), 1)
    assert np.linalg.norm(u_dp) > 5 * np.linalg.norm(u_plain)  # dominated by the noise

    bad = LabelFlipClient(1, X, y, boost=1.0, start_round=1)
    b_plain = bad.local_update(model, theta, plain, np.random.default_rng(0), 1)
    b_dp = bad.local_update(model, theta, dp, np.random.default_rng(0), 1)
    assert np.array_equal(b_plain, b_dp)


def test_federation_in_sample_mode_reports_growing_epsilon():
    from ftisp.config import make_config
    from ftisp.data.loaders import Dataset
    from ftisp.fl.server import run_federation

    rng = np.random.default_rng(0)
    X = rng.normal(size=(600, 8)).astype(np.float32)
    y = (X[:, 0] > 0).astype(int)
    fields = Dataset.__dataclass_fields__
    kwargs = dict(X_train=X, y_train=y, X_test=X[:100], y_test=y[:100], classes=["Normal", "Attack"],
                  features=[f"f{i}" for i in range(8)])
    data = Dataset(**{k: v for k, v in kwargs.items() if k in fields})
    cfg = make_config(n_clients=3, rounds=3, hidden=(8,), batch_size=32, dp_mode="sample",
                      dp_sample_clip=1.0, dp_sample_sigma=1.0, partition="iid")
    run = run_federation(cfg, data)
    eps = [r["dp_epsilon"] for r in run["history"]]
    assert all(e is not None for e in eps) and eps[0] < eps[1] < eps[2]
    acc = run["dp_accounting"]
    expected = max(
        A.epsilon(1.0, 3 * s, 1e-5, q=q) for q, s in zip(acc["q"], acc["steps_per_round"])
    )
    assert eps[-1] == pytest.approx(expected, rel=1e-9)
