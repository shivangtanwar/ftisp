import numpy as np
import pytest

from ftisp.config import make_config
from ftisp.data.loaders import Dataset
from ftisp.fl.quarantine import MIN_ACTIVE, Quarantine
from ftisp.fl.server import run_federation


def test_kicks_only_after_enough_flags_in_a_row():
    q = Quarantine(5, after=3)
    assert q.observe(1, range(5), [True, True, False, False, False]) == []
    assert q.observe(2, range(5), [True, False, False, False, False]) == []  # org 1's streak resets
    assert q.observe(3, range(5), [True, True, False, False, False]) == [0]
    assert q.kicked_in == {0: 3}
    assert q.active() == [1, 2, 3, 4]


def test_flags_during_warmup_do_not_count():
    q = Quarantine(4, after=2, warmup=3)
    for r in range(1, 4):
        assert q.observe(r, range(4), [True, False, False, False]) == []
    assert q.streaks[0] == 0
    assert q.observe(4, range(4), [True, False, False, False]) == []
    assert q.observe(5, range(4), [True, False, False, False]) == [0]


def test_off_never_kicks_but_still_counts_streaks():
    q = Quarantine(4, after=0)
    for r in range(1, 6):
        assert q.observe(r, range(4), [True, False, False, False]) == []
    assert q.streaks[0] == 5
    assert q.active() == [0, 1, 2, 3]


def test_never_shrinks_the_federation_below_the_minimum():
    q = Quarantine(MIN_ACTIVE + 1, after=1)
    kicked = q.observe(1, range(MIN_ACTIVE + 1), [True] * (MIN_ACTIVE + 1))
    assert len(kicked) == 1
    assert len(q.active()) == MIN_ACTIVE


def test_rejects_negative_threshold():
    with pytest.raises(ValueError):
        Quarantine(3, after=-1)


def _toy_data(rng: np.random.Generator) -> Dataset:
    # Class 0 is Normal; two attack classes separable on the first features.
    def make(n):
        y = rng.integers(0, 3, size=n)
        X = rng.normal(0, 1, size=(n, 6)).astype(np.float32)
        X[np.arange(n), y] += 3.0
        return X, y

    X_train, y_train = make(3000)
    X_test, y_test = make(600)
    return Dataset(
        X_train=X_train, y_train=y_train, X_test=X_test, y_test=y_test,
        classes=["Normal", "A", "B"], features=[f"f{i}" for i in range(6)],
    )


def _run(**overrides) -> dict:
    cfg = make_config(
        n_clients=8, rounds=8, hidden=(8,), partition="iid", attack="label_flip",
        n_malicious=2, boost=10.0, attack_start_round=2, quarantine_warmup=0, **overrides,
    )
    return run_federation(cfg, _toy_data(np.random.default_rng(0)))


def test_federation_kicks_boosted_attackers_and_stops_using_them():
    result = _run(quarantine_after=2)
    kicked = {int(k) for k in result["kicked_in"]}
    assert kicked == set(result["malicious"])
    last = result["history"][-1]
    for c in last["clients"]:
        if c["cid"] in kicked:
            assert c["update_norm"] is None and not c["flagged"]
    assert not last["attack_active"]


def test_quarantine_off_changes_nothing():
    result = _run()
    assert result["kicked_in"] == {}
    assert all(c["update_norm"] is not None for c in result["history"][-1]["clients"])


def test_quarantine_is_refused_with_secure_aggregation():
    cfg = make_config(secure_agg=True, quarantine_after=3)
    with pytest.raises(ValueError, match="kick"):
        run_federation(cfg, _toy_data(np.random.default_rng(0)))


def test_similarity_flags_colluders_but_not_uniformly_similar_honest_updates():
    from ftisp.eval.metrics import similarity_scores

    rng = np.random.default_rng(5)
    honest = rng.normal(size=(7, 50))
    goal = rng.normal(size=50)
    colluders = goal + 0.3 * rng.normal(size=(3, 50))
    best, closest, flagged = similarity_scores(np.vstack([honest, colluders]))
    assert flagged.tolist() == [False] * 7 + [True] * 3
    assert set(closest[7:].tolist()) <= {7, 8, 9}

    # IID-like: everyone shares one direction. Nobody stands out, so nobody is flagged.
    alike = goal + 0.3 * rng.normal(size=(10, 50))
    assert not similarity_scores(alike)[2].any()


def _backdoor_run(**overrides) -> dict:
    cfg = make_config(
        n_clients=8, rounds=6, hidden=(8,), partition="dirichlet", alpha=0.5, attack="label_flip",
        n_malicious=2, boost=1.0, attack_start_round=2, quarantine_warmup=0, **overrides,
    )
    return run_federation(cfg, _toy_data(np.random.default_rng(0)))


def test_collusion_filter_leaves_out_flagged_updates_only_when_on():
    off = _backdoor_run()
    on = _backdoor_run(collusion_filter=True)
    assert not any(c["left_out"] for r in off["history"] for c in r["clients"])
    for r in on["history"]:
        for c in r["clients"]:
            assert c["left_out"] == (c["twin_of"] is not None)


def test_collusion_filter_is_refused_with_secure_aggregation():
    with pytest.raises(ValueError, match="collusion"):
        run_federation(make_config(secure_agg=True, collusion_filter=True), _toy_data(np.random.default_rng(0)))
