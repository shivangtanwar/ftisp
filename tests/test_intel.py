import json

import numpy as np
import pytest

from ftisp.data.loaders import Dataset
from ftisp.intel.feed import (
    K_ANONYMITY,
    FeatureView,
    Indicator,
    _round_sig,
    extract,
    merge,
    to_stix,
)

# Numeric features: one useful, one sensitive (TTL), one noise. Then a one-hot proto column.
FEATURES = ["sbytes", "sttl", "dur", "proto=tcp", "proto=udp", "proto=other"]


def _dataset(n_normal=400, n_attack=200, n_rare=K_ANONYMITY - 1, seed=0) -> Dataset:
    rng = np.random.default_rng(seed)
    n = n_normal + n_attack + n_rare
    y = np.array([0] * n_normal + [1] * n_attack + [2] * n_rare)
    sbytes = np.where(y == 1, rng.uniform(100, 200, n), rng.uniform(1000, 5000, n))
    sttl = np.where(y == 1, 254.0, 31.0)  # perfectly separating, but sensitive: must not be shared
    dur = rng.uniform(0, 1, n)
    raw = np.column_stack([sbytes, sttl, dur])
    logged = np.log1p(raw)
    mean, std = logged.mean(axis=0), logged.std(axis=0)
    proto_udp = (y == 1) | (rng.random(n) < 0.1)
    X = np.column_stack([(logged - mean) / std, ~proto_udp, proto_udp, np.zeros(n)]).astype(np.float32)
    return Dataset(
        X_train=X, y_train=y, X_test=X, y_test=y, classes=["Normal", "Evil", "Rare"],
        features=FEATURES, numeric_mean=mean, numeric_std=std,
    )


@pytest.mark.parametrize(
    "x, up, expected", [(2.0, False, 2.0), (2.0, True, 2.0), (123.0, False, 120.0), (123.0, True, 130.0), (0.0, True, 0.0)]
)
def test_rounding_goes_outward_and_keeps_exact_values(x, up, expected):
    assert _round_sig(x, up) == pytest.approx(expected)


def test_raw_values_round_trip_through_the_preprocessing():
    data = _dataset()
    raw = FeatureView(data).raw(data.X_train)
    assert raw[:, 1].min() == pytest.approx(31.0, rel=1e-4)
    assert raw[:, 1].max() == pytest.approx(254.0, rel=1e-4)


def test_organization_shares_a_rule_that_separates_its_attack_from_normal():
    data = _dataset()
    view = FeatureView(data)
    (ind,) = extract(view, data.X_train, data.y_train, np.random.default_rng(0))
    assert ind.attack == 1
    assert ind.categorical == {"proto": "udp"}
    lo, hi = ind.numeric["sbytes"]
    assert 100 <= lo and hi <= 200
    hit = view.matches(ind, data.X_train)
    assert hit[data.y_train == 1].mean() > 0.6
    assert hit[data.y_train == 0].mean() == 0.0


def test_never_shares_sensitive_features_or_rare_classes():
    data = _dataset()
    inds = extract(FeatureView(data), data.X_train, data.y_train, np.random.default_rng(0))
    assert all("sttl" not in i.numeric for i in inds)  # TTL would reveal network topology
    assert all(i.attack != 2 for i in inds)  # fewer than K_ANONYMITY flows: withheld
    assert all(i.n_flows % 10 == 0 for i in inds)  # counts are noised and rounded


def _report(lo, hi):
    return [Indicator(1, {"sbytes": (lo, hi)}, {"proto": "udp"}, 100)]


def test_median_merge_resists_a_liar_and_mean_does_not():
    honest = [_report(100, 200), _report(110, 190), _report(105, 210)]
    liar = _report(1000, 5000)
    (median,) = merge(honest + [liar], "median")
    (mean,) = merge(honest + [liar], "mean")
    assert median.numeric["sbytes"][1] < 300
    assert mean.numeric["sbytes"][1] > 1000
    assert median.reporters == 4


def test_needs_corroboration_before_publishing():
    assert merge([_report(100, 200)]) == []


def test_stix_bundle_is_consistent_and_names_no_organization():
    (shared,) = merge([_report(100, 200), _report(110, 190)])
    bundle = to_stix([shared], ["Normal", "Evil"], n_orgs=10)
    ids = {o["id"] for o in bundle["objects"]}
    kinds = [o["type"] for o in bundle["objects"]]
    assert kinds.count("indicator") == 1 and kinds.count("attack-pattern") == 1
    rel = next(o for o in bundle["objects"] if o["type"] == "relationship")
    assert rel["source_ref"] in ids and rel["target_ref"] in ids
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert ind["pattern"].startswith("[") and "network-traffic:protocols[*] = 'udp'" in ind["pattern"]
    assert ind["confidence"] == 20
    text = json.dumps(bundle)
    assert "Org " not in text and "cid" not in text
