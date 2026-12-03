import time
from collections.abc import Callable

import numpy as np

from ftisp.attacks.backdoor import BackdoorClient, apply_trigger, trigger_columns
from ftisp.attacks.poisoning import LabelFlipClient
from ftisp.config import Config
from ftisp.data.loaders import NORMAL, Dataset, load_unsw_nb15
from ftisp.data.partition import partition
from ftisp.eval.metrics import evaluate, outlier_scores, similarity_scores
from ftisp.fl.aggregation import make_aggregator
from ftisp.fl.client import Client, TrainSettings
from ftisp.fl.dp import privatize
from ftisp.fl.quarantine import Quarantine
from ftisp.fl.secure_agg import aggregate_masked, generate_keys, mask_update
from ftisp.fl.secure_groups import GroupDetective, make_groups
from ftisp.models.mlp import MLP

RoundCallback = Callable[[dict], None]


def _rng(cfg: Config, stream: int) -> np.random.Generator:
    # Independent streams keep partition, init and attacker choice identical across scenarios
    # that differ only in aggregator or attack, so comparisons are controlled.
    return np.random.default_rng([cfg.seed, stream])


def build_clients(cfg: Config, data: Dataset) -> list[Client]:
    parts = partition(data.y_train, cfg.n_clients, cfg.partition, cfg.alpha, _rng(cfg, 0))
    if cfg.holdout > 0 or cfg.shard_size > 0:
        # Keep members and non-members from the same client distribution, so a membership
        # attack is not just measuring non-IID shift against the global test set.
        shuffled = [_rng(cfg, 500 + i).permutation(idx) for i, idx in enumerate(parts)]
        keep = 1 - cfg.holdout
        parts = [
            idx[: min(int(len(idx) * keep), cfg.shard_size or len(idx))] for idx in shuffled
        ]
    malicious: set[int] = set()
    if cfg.attack != "none" and cfg.n_malicious > 0:
        # An adversary compromises the organizations that see the most attack traffic:
        # relabelling those to Normal is what actually blinds the shared detector.
        counts = np.array([np.bincount(data.y_train[idx], minlength=data.n_classes) for idx in parts])
        attack_share = 1.0 - counts[:, NORMAL] / counts.sum(axis=1)
        malicious = set(np.argsort(-attack_share)[: cfg.n_malicious].tolist())

    clients: list[Client] = []
    for cid, idx in enumerate(parts):
        X, y = data.X_train[idx], data.y_train[idx]
        if cid not in malicious:
            clients.append(Client(cid, X, y, holdout=cfg.holdout))
        elif cfg.attack == "label_flip":
            clients.append(
                LabelFlipClient(
                    cid, X, y, holdout=cfg.holdout, boost=cfg.boost,
                    start_round=cfg.attack_start_round,
                )
            )
        elif cfg.attack == "backdoor":
            clients.append(
                BackdoorClient(
                    cid, X, y, holdout=cfg.holdout, features=data.features,
                    poison_rate=cfg.poison_rate, boost=cfg.boost,
                    start_round=cfg.attack_start_round,
                )
            )
        else:
            raise ValueError(f"unknown attack: {cfg.attack}")
    return clients


def run_federation(
    cfg: Config,
    data: Dataset | None = None,
    on_round: RoundCallback | None = None,
    on_start: RoundCallback | None = None,
    capture_arrays: bool = False,
) -> dict:
    if cfg.secure_agg and cfg.aggregator != "fedavg":
        raise ValueError(
            "secure aggregation hides individual updates from the server, so it cannot be "
            "combined with median/trimmed-mean/Krum, which need to compare updates"
        )
    if cfg.secure_agg and cfg.collusion_filter:
        raise ValueError(
            "secure aggregation hides individual updates from the server, so it cannot compare "
            "them for collusion"
        )
    if cfg.secure_group_size and not cfg.secure_agg:
        raise ValueError("secure groups are a form of secure aggregation: turn secure_agg on")
    if cfg.secure_group_size == 1:
        raise ValueError("a secure group of 1 would show the server that organization's update")
    if cfg.secure_agg and cfg.quarantine_after > 0:
        raise ValueError(
            "secure aggregation hides individual updates from the server, so it cannot flag "
            "or kick out an organization"
        )
    data = data or load_unsw_nb15(cfg.data_dir)
    clients = build_clients(cfg, data)
    model = MLP([data.n_features, *cfg.hidden, data.n_classes])
    theta = model.init(_rng(cfg, 1))
    quarantine = Quarantine(len(clients), cfg.quarantine_after, cfg.quarantine_warmup)
    detective = (
        GroupDetective(len(clients), cfg.quarantine_warmup, max_kicks=cfg.krum_f)
        if cfg.secure_group_size else None
    )
    group_rng = _rng(cfg, 700)
    settings = TrainSettings(cfg.local_epochs, cfg.lr, cfg.batch_size)
    client_rngs = [_rng(cfg, 100 + c.cid) for c in clients]
    weights = np.array([c.n_samples for c in clients], dtype=np.float64)
    share = weights / weights.sum()

    # The backdoor is scored on attack flows carrying the trigger: success means the model
    # calls them Normal. Clean attack flows are scored too, as the reference.
    backdoor_eval = None
    if cfg.attack == "backdoor":
        columns = trigger_columns(data.features)
        attack_flows = data.y_test != NORMAL
        backdoor_eval = (
            apply_trigger(data.X_test[attack_flows], columns),
            data.y_test[attack_flows],
        )

    dp_active = cfg.dp_sigma > 0 or cfg.clip_norm > 0
    if cfg.secure_agg:
        keys = [generate_keys(c.cid) for c in clients]
        publics = [k.public for k in keys]

    result = {
        "config": cfg.to_dict(),
        "classes": data.classes,
        "malicious": [c.cid for c in clients if c.malicious],
        "client_class_counts": [
            np.bincount(c.y, minlength=data.n_classes).tolist() for c in clients
        ],
        "history": [],
        "kicked_in": quarantine.kicked_in,
    }
    if on_start:
        on_start({k: v for k, v in result.items() if k != "history"})

    theta_before_last = theta
    for r in range(1, cfg.rounds + 1):
        start = time.perf_counter()
        theta_before_last = theta
        # Kicked-out organizations take no further part; everything below works on the rest.
        active = quarantine.active()
        updates = np.stack(
            [clients[i].local_update(model, theta, settings, client_rngs[i], r) for i in active]
        )
        # DP is a client-side measure: an attacker simply does not apply it.
        if dp_active:
            updates = np.stack(
                [
                    u
                    if clients[i].malicious
                    else privatize(u, cfg.clip_norm, cfg.dp_sigma, client_rngs[i])
                    for u, i in zip(updates, active)
                ]
            )

        similarity, closest, twins = similarity_scores(updates)
        # Drop this round's suspected colluders before aggregating, unless too few would remain.
        use = np.ones(len(active), dtype=bool)
        if cfg.collusion_filter and len(active) - twins.sum() >= 3:
            use = ~twins
        # Krum needs n >= 2f + 3, so the assumed attacker count shrinks with the federation.
        krum_f = cfg.krum_f
        if quarantine.enabled or cfg.collusion_filter:
            krum_f = min(cfg.krum_f, (int(use.sum()) - 3) // 2)
        aggregate = make_aggregator(cfg.aggregator, cfg.trim_beta, krum_f)

        secure_error = None
        groups, group_of, group_odd, group_left_out = None, {}, None, None
        if detective:
            # Each group's members mask only among themselves: the server learns group averages.
            groups = make_groups(active, cfg.secure_group_size, group_rng)
            position = {cid: k for k, cid in enumerate(active)}
            group_means, group_weights = [], []
            for g, members in enumerate(groups):
                weight = weights[members].sum()
                peers = {cid: publics[cid] for cid in members}
                masked = [
                    mask_update(cid, keys[cid], peers, r, updates[position[cid]] * weights[cid] / weight)
                    for cid in members
                ]
                group_means.append(aggregate_masked(masked))
                group_weights.append(weight)
                for cid in members:
                    group_of[cid] = g
            group_means, group_weights = np.stack(group_means), np.array(group_weights)
            exact = np.stack([
                (weights[m][:, None] * updates[[position[c] for c in m]]).sum(axis=0) / weights[m].sum()
                for m in groups
            ])
            secure_error = float(np.abs(group_means - exact).max())
            group_odd, group_left_out = detective.judge(group_means)
            keep = ~group_left_out if (~group_left_out).any() else np.ones(len(groups), dtype=bool)
            gw = group_weights[keep]
            aggregate_delta = (gw[:, None] * group_means[keep]).sum(axis=0) / gw.sum()
        elif cfg.secure_agg:
            # Quarantine is refused with secure aggregation, so every client is active here.
            masked = [
                mask_update(c.cid, keys[i], publics, r, updates[i] * share[i])
                for i, c in enumerate(clients)
            ]
            aggregate_delta = aggregate_masked(masked)
            secure_error = float(
                np.linalg.norm(aggregate_delta - (share[:, None] * updates).sum(axis=0))
            )
        else:
            aggregate_delta = aggregate(updates[use], weights[active][use])

        theta = (theta + aggregate_delta).astype(np.float32)
        dist, flagged = outlier_scores(updates)
        suspicious = flagged | twins if cfg.collusion_filter else flagged
        newly_kicked = quarantine.observe(r, active, suspicious.tolist())
        if detective:
            culprit = detective.observe(r, groups, group_odd)
            if culprit is not None:
                quarantine.kick(culprit, r)
                newly_kicked = [culprit]
        position = {cid: k for k, cid in enumerate(active)}
        client_records = []
        for i, c in enumerate(clients):
            k = position.get(i)
            client_records.append(
                {
                    "cid": c.cid,
                    "n_samples": c.n_samples,
                    "malicious": c.malicious,
                    "update_norm": None if k is None else float(np.linalg.norm(updates[k])),
                    "outlier_score": None if k is None else float(dist[k]),
                    "flagged": False if k is None else bool(flagged[k]),
                    "similarity": None if k is None else float(similarity[k]),
                    "twin_of": (
                        int(active[closest[k]]) if k is not None and twins[k] else None
                    ),
                    "left_out": k is not None and not use[k],
                    "group": (
                        sorted(groups[group_of[i]]) if detective and i in group_of else None
                    ),
                    "group_odd": bool(group_left_out[group_of[i]]) if detective and i in group_of else None,
                    "suspicion": detective.suspicion(i) if detective else None,
                    "flag_streak": quarantine.streaks[i],
                    "kicked_in": quarantine.kicked_in.get(i),
                }
            )
        record = {
            "round": r,
            **evaluate(model, theta, data.X_test, data.y_test, data.n_classes),
            "attack_active": any(
                c.malicious and c.is_active(r) and c.cid in position  # type: ignore[attr-defined]
                for c in clients
            ),
            "backdoor_success": (
                float((model.predict(theta, backdoor_eval[0]) == NORMAL).mean())
                if backdoor_eval
                else None
            ),
            "secure_agg_error": secure_error,
            "newly_kicked": newly_kicked,
            "clients": client_records,
            "seconds": round(time.perf_counter() - start, 3),
        }
        result["history"].append(record)
        if on_round:
            on_round(record)

    if capture_arrays:
        result["arrays"] = {
            "theta": theta,
            "theta_before": theta_before_last,
            "updates": updates,
            "clients": clients,
        }
    return result
