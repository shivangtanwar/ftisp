import numpy as np
import pytest

from ftisp.config import make_config
from ftisp.fl.secure_agg import aggregate_masked, generate_keys, mask_update
from ftisp.fl.secure_groups import MIN_EVIDENCE, GroupDetective, make_groups
from ftisp.fl.server import run_federation
from tests.test_quarantine import _toy_data


def test_groups_cover_everyone_once_and_never_leave_anyone_alone():
    rng = np.random.default_rng(0)
    for n in range(2, 12):
        groups = make_groups(list(range(n)), 2, rng)
        assert sorted(c for g in groups for c in g) == list(range(n))
        assert all(len(g) >= 2 for g in groups)


def test_a_group_mask_cancels_within_the_group_only():
    keys = [generate_keys(c) for c in range(4)]
    rng = np.random.default_rng(1)
    updates = rng.normal(size=(4, 20))
    group = [1, 3]
    peers = {c: keys[c].public for c in group}
    masked = [mask_update(c, keys[c], peers, 7, updates[c]) for c in group]
    assert np.allclose(aggregate_masked(masked), updates[1] + updates[3], atol=1e-4)
    # A single masked update reveals nothing usable about the plain one.
    assert not np.allclose(aggregate_masked([masked[0]]), updates[1], atol=1.0)


def test_detective_kicks_the_one_always_in_odd_groups_and_stops_at_its_limit():
    det = GroupDetective(6, warmup=0, max_kicks=1)
    kicked = []
    for r in range(1, 3 * MIN_EVIDENCE):
        groups = make_groups([c for c in range(6) if c not in kicked], 2, np.random.default_rng(r))
        odd = np.array([10.0 if 0 in g else 0.1 * (k % 2) for k, g in enumerate(groups)])
        culprit = det.observe(r, groups, odd)
        if culprit is not None:
            kicked.append(culprit)
    assert kicked == [0]


def test_detective_ignores_warmup_rounds():
    det = GroupDetective(4, warmup=10, max_kicks=3)
    for r in range(1, 11):
        assert det.observe(r, [[0, 1], [2, 3]], np.array([50.0, 0.0])) is None
    assert det.suspicion(0) is None


def test_secure_groups_run_end_to_end_and_match_plain_averages():
    cfg = make_config(
        n_clients=8, rounds=4, hidden=(8,), partition="iid", secure_agg=True, secure_group_size=2,
    )
    result = run_federation(cfg, _toy_data(np.random.default_rng(0)))
    for r in result["history"]:
        assert r["secure_agg_error"] < 1e-3
        groups = {tuple(c["group"]) for c in r["clients"]}
        assert sorted(c for g in groups for c in g) == list(range(8))


@pytest.mark.parametrize("overrides", [{"secure_group_size": 2}, {"secure_agg": True, "secure_group_size": 1}])
def test_secure_groups_reject_unsafe_settings(overrides):
    with pytest.raises(ValueError):
        run_federation(make_config(**overrides), _toy_data(np.random.default_rng(0)))
