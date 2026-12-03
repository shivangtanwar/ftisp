"""Threat-intel feed: the readable half of "threat intelligence sharing".

The federated model shares what organizations learned as 6,698 numbers nobody can read. This
module shares it as indicators an analyst can read and a firewall can match, such as
"proto = udp and sbytes 100-1,100 and dur 0-0.0001 s → DoS", without sharing any traffic.

1. extract   each organization summarizes the attacks it saw in its own traffic
2. anonymize only summaries leave the organization: a class needs at least K_ANONYMITY flows,
             ranges are percentiles rounded outward to 2 significant figures, the flow count
             gets Laplace noise and is rounded, and topology-revealing features are never used
3. merge     the server combines the submissions per attack type. A lying organization can
             submit fake intel, so merging has the same choice as model aggregation: a mean
             (dragged by liars) or a median (robust), and kicked-out organizations are ignored
4. publish   a STIX 2.1-style bundle of indicator, attack-pattern and relationship objects
"""

import math
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

import numpy as np

from ftisp.data.loaders import NORMAL, Dataset

K_ANONYMITY = 25       # never describe an attack class seen in fewer flows than this
TOP_NUMERIC = 3        # numeric features per indicator
CATEGORY_SHARE = 0.8   # a categorical value joins the indicator if this share of flows has it
LOW_Q, HIGH_Q = 10, 90  # each numeric range covers the middle 80% of the class's flows
COUNT_EPSILON = 1.0    # Laplace noise on the reported flow count
MIN_REPORTERS = 2      # publish an indicator only when this many organizations report it
MAX_OWN_FALSE_ALARM = 0.05  # an organization withholds a rule matching more of its own Normal

# TTLs reveal how many hops away the sensor sits, TCP base sequence numbers and window sizes
# fingerprint hosts, and ct_* counters reveal local traffic volume. None of them is shared.
SENSITIVE = {"sttl", "dttl", "stcpb", "dtcpb", "swin", "dwin"}
NAMESPACE = uuid.UUID("5d1c2f0e-6f5b-4c38-9a77-0c1e3f4b2a10")  # stable STIX ids across runs


@dataclass
class Indicator:
    attack: int
    numeric: dict[str, tuple[float, float]]  # feature -> (low, high), raw units
    categorical: dict[str, str]              # column -> value, e.g. proto -> udp
    n_flows: int                             # noisy, rounded


@dataclass
class SharedIndicator(Indicator):
    reporters: int = 0
    coverage: float | None = None      # share of this attack's test flows the rule matches
    precision: float | None = None     # share of matched test flows that are this attack
    false_alarm: float | None = None   # share of Normal test flows the rule matches
    extra: dict = field(default_factory=dict)


class FeatureView:
    """Reads raw feature values out of the model's preprocessed matrix."""

    def __init__(self, data: Dataset):
        self.data = data
        self.numeric = [f for f in data.features if "=" not in f]
        self.shareable = [
            i for i, f in enumerate(self.numeric) if f not in SENSITIVE and not f.startswith("ct_")
        ]
        self.columns: dict[str, list[tuple[int, str]]] = {}
        for j, name in enumerate(data.features):
            if "=" in name:
                col, value = name.split("=", 1)
                self.columns.setdefault(col, []).append((j, value))

    def raw(self, X: np.ndarray) -> np.ndarray:
        raw = np.maximum(self.data.raw_numeric(X), 0.0)  # every UNSW-NB15 field is >= 0
        raw[raw < 1e-6] = 0.0  # the float32 round-trip leaves ~1e-7 where the value was 0
        # ...and 1.9999998 where it was 2. Six significant figures restores the recorded values.
        positive = raw > 0
        scale = 10.0 ** (np.floor(np.log10(raw, where=positive, out=np.zeros_like(raw))) - 5)
        return np.where(positive, np.round(raw / scale) * scale, 0.0)

    def category(self, X: np.ndarray, col: str) -> np.ndarray:
        idx = [j for j, _ in self.columns[col]]
        values = np.array([v for _, v in self.columns[col]], dtype=object)
        return values[np.argmax(X[:, idx], axis=1)]

    def matches(self, ind: Indicator, X: np.ndarray, raw: np.ndarray | None = None) -> np.ndarray:
        raw = self.raw(X) if raw is None else raw
        hit = np.ones(len(X), dtype=bool)
        for name, (lo, hi) in ind.numeric.items():
            v = raw[:, self.numeric.index(name)]
            hit &= (v >= lo) & (v <= hi)
        for col, value in ind.categorical.items():
            hit &= self.category(X, col) == value
        return hit


def _round_sig(x: float, up: bool) -> float:
    """Round to 2 significant figures, outward, so rounding never narrows a range."""
    if x == 0:
        return 0.0
    step = 10 ** (math.floor(math.log10(abs(x))) - 1)
    # round() first: the float32 round-trip turns 2 into 1.9999998, which would floor to 1.9.
    return float((math.ceil if up else math.floor)(round(x / step, 4)) * step)


def _noisy_count(n: int, rng: np.random.Generator) -> int:
    return max(0, int(round((n + rng.laplace(0, 1 / COUNT_EPSILON)) / 10) * 10))


def _range(values: np.ndarray) -> tuple[float, float]:
    lo, hi = np.percentile(values, [LOW_Q, HIGH_Q])
    return _round_sig(float(lo), up=False), _round_sig(float(hi), up=True)


def _ranges(view: FeatureView, raw: np.ndarray, names) -> dict[str, tuple[float, float]]:
    return {n: _range(raw[:, view.numeric.index(n)]) for n in names}


def _categories(view: FeatureView, X: np.ndarray) -> dict[str, str]:
    """The dominant value of each categorical column, when most of these flows share it."""
    cats = {}
    for col in view.columns:
        values, counts = np.unique(view.category(X, col), return_counts=True)
        top = int(np.argmax(counts))
        if values[top] != "other" and counts[top] / len(X) >= CATEGORY_SHARE:
            cats[col] = str(values[top])
    return cats


def _select(
    view: FeatureView, ranges: dict, cats: dict, X_normal: np.ndarray, raw_normal: np.ndarray
) -> dict:
    """Greedily keep the ranges that rule out the most of this organization's own Normal
    traffic: a rule that also matches Normal flows is useless as intel. Returns the ranges and
    the share of Normal flows the finished rule still matches."""
    alive = np.ones(len(X_normal), dtype=bool)
    for col, value in cats.items():
        alive &= view.category(X_normal, col) == value
    keep: dict[str, tuple[float, float]] = {}
    for _ in range(TOP_NUMERIC):
        best, best_alive = None, alive
        for name, (lo, hi) in ranges.items():
            if name in keep:
                continue
            v = raw_normal[:, view.numeric.index(name)]
            left = alive & (v >= lo) & (v <= hi)
            if best is None or left.sum() < best_alive.sum():
                best, best_alive = name, left
        if best is None:
            break  # fewer shareable features than TOP_NUMERIC
        keep[best] = ranges[best]
        alive = best_alive
    return keep, float(alive.mean())


def extract(
    view: FeatureView, X: np.ndarray, y: np.ndarray, rng: np.random.Generator
) -> list[Indicator]:
    """One organization's indicators, computed on its own traffic and its own incident labels."""
    raw = view.raw(X)
    normal = y == NORMAL
    shareable = [view.numeric[i] for i in view.shareable]
    out = []
    for c in np.unique(y):
        rows = y == c
        if c == NORMAL or rows.sum() < K_ANONYMITY:
            continue
        ranges = _ranges(view, raw[rows], shareable)
        cats = _categories(view, X[rows])
        if normal.sum() >= K_ANONYMITY:
            ranges, own_false_alarm = _select(view, ranges, cats, X[normal], raw[normal])
            if own_false_alarm > MAX_OWN_FALSE_ALARM:
                continue  # too vague to be worth sharing: it would mostly flag normal traffic
        else:
            # No Normal traffic of its own to compare against: keep the tightest ranges.
            spread = {n: hi - lo for n, (lo, hi) in ranges.items()}
            ranges = {n: ranges[n] for n in sorted(spread, key=spread.get)[:TOP_NUMERIC]}
        out.append(Indicator(int(c), ranges, cats, _noisy_count(int(rows.sum()), rng)))
    return out


def forge(view: FeatureView, X: np.ndarray, y: np.ndarray, honest: list[Indicator]) -> list[Indicator]:
    """Fake intel from a lying organization: its real indicators, with the ranges and categories
    swapped for its Normal traffic. Anyone who blocks on them blocks legitimate traffic."""
    normal = y == NORMAL
    if normal.sum() < K_ANONYMITY:
        return honest
    raw = view.raw(X[normal])
    cats = _categories(view, X[normal])
    return [
        Indicator(ind.attack, _ranges(view, raw, ind.numeric), cats, ind.n_flows) for ind in honest
    ]


def merge(
    submissions: list[list[Indicator]], method: str = "median", min_reporters: int = MIN_REPORTERS
) -> list[SharedIndicator]:
    """Combine every organization's indicators into one per attack type."""
    if method not in ("median", "mean"):
        raise ValueError(f"unknown merge method: {method}")
    combine = np.median if method == "median" else np.mean
    by_attack: dict[int, list[Indicator]] = {}
    for org in submissions:
        for ind in org:
            by_attack.setdefault(ind.attack, []).append(ind)

    shared = []
    for attack, reports in sorted(by_attack.items()):
        if len(reports) < min_reporters:
            continue
        votes: dict[str, int] = {}
        for r in reports:
            for name in r.numeric:
                votes[name] = votes.get(name, 0) + 1
        chosen = sorted(votes, key=lambda n: (-votes[n], n))[:TOP_NUMERIC]
        numeric = {}
        for name in chosen:
            pairs = np.array([r.numeric[name] for r in reports if name in r.numeric])
            numeric[name] = (float(combine(pairs[:, 0])), float(combine(pairs[:, 1])))
        categorical = {}
        for col in {c for r in reports for c in r.categorical}:
            values = [r.categorical.get(col) for r in reports]
            best = max(set(values) - {None}, key=values.count)
            if values.count(best) * 2 > len(reports):
                categorical[col] = best
        shared.append(
            SharedIndicator(
                attack, numeric, categorical, sum(r.n_flows for r in reports), reporters=len(reports)
            )
        )
    return shared


def score(view: FeatureView, shared: list[SharedIndicator], X: np.ndarray, y: np.ndarray) -> dict:
    """Measure each indicator, and the feed as a whole, on held-out traffic."""
    raw = view.raw(X)
    normal = y == NORMAL
    any_hit = np.zeros(len(X), dtype=bool)
    for ind in shared:
        hit = view.matches(ind, X, raw)
        any_hit |= hit
        ind.coverage = float(hit[y == ind.attack].mean()) if np.any(y == ind.attack) else None
        ind.precision = float((y[hit] == ind.attack).mean()) if hit.any() else None
        ind.false_alarm = float(hit[normal].mean())
    return {
        "attacks_caught": float(any_hit[~normal].mean()),
        "false_alarm": float(any_hit[normal].mean()),
    }


def _fmt(x: float) -> str:
    return f"{x:.3g}"


def describe(ind: Indicator) -> str:
    parts = [f"{col} = {value}" for col, value in sorted(ind.categorical.items())]
    parts += [f"{name} {_fmt(lo)}–{_fmt(hi)}" for name, (lo, hi) in ind.numeric.items()]
    return " and ".join(parts) or "(no condition)"


def stix_pattern(ind: Indicator) -> str:
    # proto maps onto STIX's own protocols property; the rest are UNSW-NB15 fields, which STIX
    # has no names for, so they are custom x_unsw_ properties.
    terms = []
    for col, value in sorted(ind.categorical.items()):
        prop = "protocols[*]" if col == "proto" else f"x_unsw_{col}"
        terms.append(f"network-traffic:{prop} = '{value}'")
    for name, (lo, hi) in ind.numeric.items():
        terms.append(f"network-traffic:x_unsw_{name} >= {_fmt(lo)}")
        terms.append(f"network-traffic:x_unsw_{name} <= {_fmt(hi)}")
    return "[" + " AND ".join(terms) + "]"


def to_stix(shared: list[SharedIndicator], classes: list[str], n_orgs: int) -> dict:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    sid = lambda kind, key: f"{kind}--{uuid.uuid5(NAMESPACE, f'{kind}:{key}')}"  # noqa: E731
    feed = sid("identity", "ftisp")
    objects: list[dict] = [{
        "type": "identity", "spec_version": "2.1", "id": feed, "created": now, "modified": now,
        "name": "FTISP federation", "identity_class": "system",
        "description": "Aggregated, anonymized indicators. No member organization is named.",
    }]
    for ind in shared:
        name = classes[ind.attack]
        pattern_id = sid("attack-pattern", name)
        indicator_id = sid("indicator", f"{name}:{stix_pattern(ind)}")
        objects += [
            {
                "type": "attack-pattern", "spec_version": "2.1", "id": pattern_id,
                "created": now, "modified": now, "created_by_ref": feed, "name": name,
            },
            {
                "type": "indicator", "spec_version": "2.1", "id": indicator_id,
                "created": now, "modified": now, "created_by_ref": feed,
                "name": f"{name} traffic", "description": describe(ind),
                "indicator_types": ["malicious-activity"],
                "pattern": stix_pattern(ind), "pattern_type": "stix", "valid_from": now,
                "confidence": round(100 * ind.reporters / n_orgs),
                "x_ftisp_reporters": ind.reporters,
                "x_ftisp_flows_approx": ind.n_flows,
            },
            {
                "type": "relationship", "spec_version": "2.1",
                "id": sid("relationship", f"{indicator_id}>{pattern_id}"),
                "created": now, "modified": now, "relationship_type": "indicates",
                "source_ref": indicator_id, "target_ref": pattern_id,
            },
        ]
    return {"type": "bundle", "id": sid("bundle", now), "objects": objects}


def build_feed(
    data: Dataset,
    clients: list,
    seed: int,
    kicked: set[int] | None = None,
    method: str = "median",
    liars_lie: bool = True,
) -> dict:
    """Run the whole sharing round after training: every active organization submits, liars
    (the federation's malicious clients) submit fake intel, and the server merges and scores."""
    view = FeatureView(data)
    kicked = kicked or set()
    submissions, liars = [], 0
    for c in clients:
        if c.cid in kicked:
            continue
        honest = extract(view, c.X, c.y, np.random.default_rng([seed, 900 + c.cid]))
        if c.malicious and liars_lie:
            submissions.append(forge(view, c.X, c.y, honest))
            liars += 1
        else:
            submissions.append(honest)
    shared = merge(submissions, method)
    overall = score(view, shared, data.X_test, data.y_test)
    return {
        "method": method,
        "submitters": len(submissions),
        "liars_included": liars,
        "kicked_ignored": sorted(kicked),
        **overall,
        "indicators": [
            {
                "attack": data.classes[i.attack],
                "rule": describe(i),
                "reporters": i.reporters,
                "coverage": i.coverage,
                "precision": i.precision,
                "false_alarm": i.false_alarm,
            }
            for i in shared
        ],
        "stix": to_stix(shared, data.classes, len(clients)),
    }
