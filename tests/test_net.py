"""The multi-host federation: mutual TLS, identity binding, signature checks, dropout, and
equivalence with the in-process protocol. Synthetic data and a tiny model keep this fast."""

import asyncio
import json
import os
import ssl
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from ftisp.config import make_config
from ftisp.data.loaders import Dataset
from ftisp.fl.server import run_federation
from ftisp.net.coordinator import Coordinator, EvalSet
from ftisp.net.org import Faults, OrgProcess
from ftisp.net.pki import make_pki, org_name
from ftisp.net.protocol import Channel, client_context
from ftisp.net.shards import load_manifest, prepare_shards

ROOT = Path(__file__).resolve().parents[1]
N_ORGS = 4


def synthetic(seed: int = 0, n_train: int = 800, n_test: int = 200, d: int = 6, k: int = 3):
    rng = np.random.default_rng(seed)
    centers = rng.normal(0, 2, (k, d))

    def draw(n):
        y = rng.integers(0, k, n)
        return (centers[y] + rng.normal(0, 1, (n, d))).astype(np.float32), y.astype(np.int64)

    X_tr, y_tr = draw(n_train)
    X_te, y_te = draw(n_test)
    return Dataset(X_tr, y_tr, X_te, y_te, [f"c{i}" for i in range(k)], [f"f{i}" for i in range(d)])


def small_config(**overrides):
    base = dict(n_clients=N_ORGS, rounds=3, hidden=(8,), partition="iid", seed=7, batch_size=32)
    return make_config(**{**base, **overrides})


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    path = tmp_path_factory.mktemp("pki")
    make_pki(path, [org_name(i) for i in range(N_ORGS)])
    return path


def prepare(tmp_path, cfg, data):
    shards = tmp_path / "shards"
    prepare_shards(cfg, data, shards)
    return shards


def coordinator_for(shards, pki, data, **kw):
    manifest, cfg = load_manifest(shards)
    roster = json.loads((pki / "roster.json").read_text())
    return Coordinator(
        cfg, manifest, EvalSet(data.X_test, data.y_test), pki, port=0,
        round_timeout=kw.pop("round_timeout", 10.0), register_timeout=10.0, roster=roster,
        log=lambda s: None, **kw,
    )


def org_for(shards, pki, port, org, **kw):
    return OrgProcess(
        shard=shards / f"{org}.npz", ca=pki / "ca.pem", cert=pki / org / "client.pem",
        key=pki / org / "client.key", signing_key=pki / org / "signing.key",
        host="127.0.0.1", port=port, log=lambda s: None, connect_timeout=5.0, **kw,
    )


async def federate(shards, pki, data, faults=None, n=N_ORGS, **kw):
    coord = coordinator_for(shards, pki, data, **kw)
    task = asyncio.create_task(coord.run())
    await coord.ready.wait()
    orgs = [
        org_for(shards, pki, coord.bound_port, org_name(i), faults=(faults or {}).get(org_name(i), Faults()))
        for i in range(n)
    ]
    summaries = await asyncio.gather(*(o.run() for o in orgs))
    return await task, summaries, coord


# ---------------------------------------------------------------------------- (a) TLS layer
async def _handshake_then_hello(port, ctx):
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname="localhost")
    ch = Channel(reader, writer)
    await ch.send({"type": "hello", "org": "org01", "cid": 0, "signing_key": "00" * 32})
    return await ch.recv()


@pytest.mark.parametrize("who", ["no_cert", "foreign_ca"])
def test_tls_rejects_clients_without_a_federation_certificate(tmp_path, pki, who):
    cfg, data = small_config(), synthetic()
    shards = prepare(tmp_path, cfg, data)

    async def scenario():
        coord = coordinator_for(shards, pki, data)
        coord.register_timeout = 1.0
        task = asyncio.create_task(coord.run())
        await coord.ready.wait()
        if who == "no_cert":
            ctx = client_context(pki / "ca.pem", None, None)
        else:
            rogue = make_pki(tmp_path / "rogue", ["org01"])
            # Trusts the real coordinator, but presents a certificate from another CA.
            ctx = client_context(pki / "ca.pem", rogue / "org01" / "client.pem", rogue / "org01" / "client.key")
        with pytest.raises((ssl.SSLError, ConnectionError, asyncio.IncompleteReadError)):
            await _handshake_then_hello(coord.bound_port, ctx)
        with pytest.raises(RuntimeError, match="no organization registered"):
            await task
        assert coord.registry.members == []
        # Refused during the handshake: the application layer never saw the connection.
        assert coord.rejections == []

    asyncio.run(scenario())


# ---------------------------------------------------------------------------- (b) CN binding
def test_certificate_name_must_match_the_registered_organization(tmp_path, pki):
    cfg, data = small_config(rounds=1), synthetic()
    shards = prepare(tmp_path, cfg, data)

    async def scenario():
        coord = coordinator_for(shards, pki, data)
        coord.register_timeout = 2.0
        task = asyncio.create_task(coord.run())
        await coord.ready.wait()
        # org02 holds a valid certificate, but tries to register as org01.
        impostor = org_for(shards, pki, coord.bound_port, "org02", claim_name="org01")
        summary = await impostor.run()
        assert not summary["registered"]
        assert "certificate is for 'org02'" in summary["reason"]
        honest = [org_for(shards, pki, coord.bound_port, org_name(i)) for i in range(N_ORGS)]
        await asyncio.gather(*(o.run() for o in honest))
        result = await task
        assert result["registered"] == [org_name(i) for i in range(N_ORGS)]
        assert any("certificate is for" in r["reason"] for r in result["rejections"])

    asyncio.run(scenario())


# ---------------------------------------------------------------------------- (c) signatures
def test_tampered_and_replayed_updates_are_rejected_and_audited(tmp_path, pki):
    cfg, data = small_config(rounds=3), synthetic()
    shards = prepare(tmp_path, cfg, data)
    faults = {"org02": Faults(tamper_round=2), "org03": Faults(replay_round=3)}
    result, summaries, _ = asyncio.run(federate(shards, pki, data, faults=faults))

    audit = {a["name"]: a for a in result["audit"]}
    assert audit["org02"]["rejected"] == 1 and audit["org02"]["accepted"] == 2
    assert audit["org03"]["rejected"] == 1 and audit["org03"]["accepted"] == 2
    assert audit["org01"]["rejected"] == 0 and audit["org01"]["accepted"] == 3
    r2, r3 = result["history"][1], result["history"][2]
    assert "org02" not in r2["responders"] and len(r2["responders"]) == N_ORGS - 1
    assert "org03" not in r3["responders"]
    assert all(h["status"] == "ok" for h in result["history"])
    # The organization is told why.
    acks = {s["org"]: s["acks"] for s in summaries}
    assert [a["accepted"] for a in acks["org02"]] == [True, False, True]
    assert "signature" in acks["org03"][2]["reason"]


def test_an_update_cannot_claim_another_organization(tmp_path, pki):
    cfg, data = small_config(rounds=2), synthetic()
    shards = prepare(tmp_path, cfg, data)
    result, _, _ = asyncio.run(
        federate(shards, pki, data, faults={"org04": Faults(wrong_org_round=2)})
    )
    assert "org04" not in result["history"][1]["responders"]
    assert any("authenticated as org04" in r["reason"] for r in result["rejections"])


# ---------------------------------------------------------------------------- (d) equivalence
@pytest.mark.parametrize(
    "overrides",
    [
        # label flipping + DP noise: float64 updates on the wire, a malicious org that skips DP
        dict(attack="label_flip", n_malicious=1, boost=3.0, dp_sigma=0.05, attack_start_round=2),
        dict(aggregator="median"),
        dict(secure_agg=True),
    ],
    ids=["fedavg-poison-dp", "median", "secure-agg"],
)
def test_networked_run_matches_in_process_run(tmp_path, pki, overrides):
    cfg, data = small_config(**overrides), synthetic()
    shards = prepare(tmp_path, cfg, data)
    ref = run_federation(cfg, data=data, capture_arrays=True)
    result, _, _ = asyncio.run(federate(shards, pki, data))
    np.testing.assert_array_equal(result["theta"], ref["arrays"]["theta"])
    assert [h["accuracy"] for h in result["history"]] == [h["accuracy"] for h in ref["history"]]
    assert result["malicious"] == ref["malicious"]


def test_separate_os_processes_match_in_process_run(tmp_path, pki):
    """The same check with each organization a real subprocess talking TLS over loopback."""
    cfg, data = small_config(rounds=2), synthetic()
    shards = prepare(tmp_path, cfg, data)
    ref = run_federation(cfg, data=data, capture_arrays=True)

    async def scenario():
        coord = coordinator_for(shards, pki, data)
        task = asyncio.create_task(coord.run())
        await coord.ready.wait()
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "OMP_NUM_THREADS": "1"}
        procs = [
            await asyncio.create_subprocess_exec(
                sys.executable, str(ROOT / "scripts" / "run_multihost.py"), "--role", "org",
                "--org", org_name(i), "--certs", str(pki),
                "--shard", str(shards / f"{org_name(i)}.npz"), "--port", str(coord.bound_port),
                env=env, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
            )
            for i in range(N_ORGS)
        ]
        result = await task
        for p in procs:
            _, err = await p.communicate()
            assert p.returncode == 0, err.decode()
        return result

    result = asyncio.run(scenario())
    np.testing.assert_array_equal(result["theta"], ref["arrays"]["theta"])


# ---------------------------------------------------------------------------- (e) dropout
def test_dropout_fedavg_continues_with_the_responders(tmp_path, pki):
    cfg, data = small_config(rounds=3), synthetic()
    shards = prepare(tmp_path, cfg, data)
    result, _, _ = asyncio.run(federate(shards, pki, data, faults={"org03": Faults(drop_round=2)}))
    statuses = [h["status"] for h in result["history"]]
    assert statuses == ["ok", "ok", "ok"]
    r2 = result["history"][1]
    assert "org03" not in r2["responders"] and len(r2["responders"]) == N_ORGS - 1
    assert {c["org"]: c["outcome"] for c in r2["clients"]}["org03"] == "dropped"
    assert "org03" not in result["history"][2]["participants"]


def test_dropout_breaks_secure_aggregation_and_is_reported(tmp_path, pki):
    cfg, data = small_config(rounds=3, secure_agg=True), synthetic()
    shards = prepare(tmp_path, cfg, data)
    result, _, _ = asyncio.run(federate(shards, pki, data, faults={"org03": Faults(drop_round=2)}))
    h1, h2, h3 = result["history"]
    assert h1["status"] == "ok"
    assert h2["status"] == "failed"
    assert "masks do not cancel" in h2["error"]
    # What the server would have used is noise, not a model update.
    assert h2["secure_agg_residual_norm"] > 1e3
    # The model was left untouched by the failed round.
    assert h2["accuracy"] == h1["accuracy"]
    # The survivors re-key among themselves and the next round completes.
    assert h3["status"] == "ok" and "org03" not in h3["participants"]


def test_straggler_past_the_deadline_is_left_out(tmp_path, pki):
    cfg, data = small_config(rounds=2), synthetic()
    shards = prepare(tmp_path, cfg, data)
    result, _, _ = asyncio.run(
        federate(
            shards, pki, data, round_timeout=1.0,
            faults={"org01": Faults(stall_round=1, stall_seconds=1.5)},
        )
    )
    r1, r2 = result["history"]
    assert {c["org"]: c["outcome"] for c in r1["clients"]}["org01"] == "timeout"
    # Its late round-1 update arrives during round 2 and is refused as stale.
    assert any(r["org"] == "org01" and "stale" in r["reason"] for r in result["rejections"])
