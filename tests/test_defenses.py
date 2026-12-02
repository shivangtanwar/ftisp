"""Backdoor defenses: norm clipping, FLAME-style clustering, FoolsGold, the centered collusion
filter, and feature clipping."""

import numpy as np
import pytest

from ftisp.fl.aggregation import (
    AGGREGATORS,
    CollusionFilter,
    FoolsGold,
    feature_clip,
    fedavg,
    flame,
    foolsgold_weights,
    make_aggregator,
    norm_clip,
)


def _colluders(n_honest=7, n_bad=3, dim=200, spread=0.2, seed=0):
    """Dissimilar honest updates (as non-IID organizations produce) plus colluders sharing one
    objective — the structure measured on real backdoor updates."""
    rng = np.random.default_rng(seed)
    honest = rng.normal(0, 1, (n_honest, dim))
    direction = rng.normal(0, 1, dim)
    bad = direction + rng.normal(0, spread, (n_bad, dim))
    return np.vstack([honest, bad]), direction


def _alignment(vector, direction):
    return float(vector @ direction / np.linalg.norm(vector) / np.linalg.norm(direction))


def test_foolsgold_zeroes_colluders_and_keeps_honest():
    updates, _ = _colluders()
    wv = foolsgold_weights(updates)
    assert np.all(wv[7:] == 0.0)
    assert np.all(wv[:7] > 0.9)


def test_foolsgold_aggregate_does_not_follow_the_colluders():
    updates, direction = _colluders()
    weights = np.ones(len(updates))
    aggregate = FoolsGold()(updates, weights)
    assert _alignment(fedavg(updates, weights), direction) > 0.5
    assert abs(_alignment(aggregate, direction)) < 0.15


def test_foolsgold_leaves_dissimilar_honest_clients_alone():
    rng = np.random.default_rng(1)
    updates = rng.normal(0, 1, (10, 200))
    assert np.all(foolsgold_weights(updates) > 0.9)


def test_foolsgold_accumulates_history_across_rounds():
    agg = make_aggregator("foolsgold")
    updates, _ = _colluders()
    agg(updates, np.ones(10))
    agg(updates, np.ones(10))
    assert np.allclose(agg.history, 2 * updates)


def test_each_run_gets_a_fresh_foolsgold_history():
    assert make_aggregator("foolsgold") is not make_aggregator("foolsgold")


def test_foolsgold_respects_declared_sample_weights_for_honest_clients():
    rng = np.random.default_rng(2)
    updates = rng.normal(0, 1, (6, 50))
    weights = np.array([1.0, 1, 1, 1, 1, 5])
    out = FoolsGold()(updates, weights)
    assert out == pytest.approx(fedavg(updates, weights), rel=1e-6)


def test_norm_clip_bounds_a_boosted_update():
    updates, _ = _colluders()
    updates[7:] *= 50
    weights = np.ones(len(updates))
    clipped = norm_clip(updates, weights)
    median_norm = np.median(np.linalg.norm(updates, axis=1))
    assert np.linalg.norm(clipped) <= median_norm + 1e-9
    assert np.linalg.norm(fedavg(updates, weights)) > 10 * median_norm


def test_norm_clip_is_fedavg_when_nothing_exceeds_the_median():
    updates = np.ones((5, 4))
    assert norm_clip(updates, np.ones(5)) == pytest.approx(fedavg(updates, np.ones(5)))


def test_flame_drops_an_obvious_minority_cluster():
    rng = np.random.default_rng(3)
    shared = rng.normal(0, 1, 100)
    honest = shared + rng.normal(0, 0.3, (7, 100))  # honest clients agree with each other
    bad = -shared + rng.normal(0, 0.3, (3, 100))
    out = flame(np.vstack([honest, bad]), np.ones(10))
    assert _alignment(out, shared) > 0.9


SHAPES = [(10, 15)]  # first layer: 10 input features x 15 units = 150 of the 200 parameters


def test_feature_clip_bounds_an_outsized_input_feature_row():
    rng = np.random.default_rng(4)
    updates = rng.normal(0, 0.01, (10, 200))
    trigger = updates[7:, 3 * 15 : 4 * 15]       # input feature 3, attacker rows
    trigger += 1.0                                # a trigger: one feature, ordinary total norm
    honest_row = np.median(np.linalg.norm(updates[:, 45:60], axis=1))
    out = feature_clip(updates, np.ones(10), SHAPES)
    assert np.linalg.norm(out[45:60]) <= honest_row + 1e-9
    assert np.linalg.norm(fedavg(updates, np.ones(10))[45:60]) > 10 * honest_row


def test_feature_clip_leaves_ordinary_rows_unchanged():
    updates = np.ones((5, 200))
    assert feature_clip(updates, np.ones(5), SHAPES) == pytest.approx(np.ones(200))


def test_collusion_filter_excludes_colluders_once_their_history_accumulates():
    updates, direction = _colluders()
    agg = CollusionFilter()
    for _ in range(3):
        out = agg(updates, np.ones(10))
    assert agg.last_flagged[7:].all() and not agg.last_flagged[:7].any()
    assert abs(_alignment(out, direction)) < 0.2


def test_collusion_filter_flags_nobody_in_an_honest_federation():
    rng = np.random.default_rng(5)
    agg = CollusionFilter()
    for _ in range(5):
        agg(rng.normal(0, 1, (10, 200)), np.ones(10))
    assert not agg.last_flagged.any()


@pytest.mark.parametrize("name", AGGREGATORS)
def test_every_aggregator_returns_one_finite_update(name):
    updates, _ = _colluders()
    out = make_aggregator(name, krum_f=2, shapes=SHAPES)(updates, np.ones(len(updates)))
    assert out.shape == (updates.shape[1],)
    assert np.all(np.isfinite(out))
