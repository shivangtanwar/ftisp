"""An organization process: holds one shard, one TLS identity and one signing key, and trains.

It loads only its own shard, connects to the coordinator over mutual TLS, registers its Ed25519
signing key, and then for each round: trains with the same `Client` / `LabelFlipClient` /
`BackdoorClient` class and the same random stream (`[seed, 100 + cid]`) as the in-process run,
applies DP clipping/noise client-side (malicious organizations skip it, as in-process), masks the
update if secure aggregation is on, signs it, and submits it.

Fault injection for demonstrations (all off by default):

* `drop_round`   — train, then exit without submitting (a crash mid-round);
* `stall_round`  — train, then sleep `stall_seconds` before submitting (a straggler);
* `tamper_round` — sign the update, then alter one value before sending (integrity failure);
* `replay_round` — send the previous round's update and signature again (replay).

Malicious organizations import the attack modules lazily, so an honest organization's process
never loads pandas and stays small.
"""

import asyncio
import ssl
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from ftisp.fl.client import Client, TrainSettings
from ftisp.fl.dp import privatize
from ftisp.fl.identity import Organization
from ftisp.fl.secure_agg import generate_keys, mask_update
from ftisp.models.mlp import MLP
from ftisp.net.pki import load_signing_key
from ftisp.net.protocol import Channel, client_context, signable
from ftisp.net.shards import load_shard


def make_client(meta: dict, cfg, X: np.ndarray, y: np.ndarray) -> Client:
    kind, cid = meta["kind"], meta["cid"]
    if kind == "honest":
        return Client(cid, X, y, holdout=cfg.holdout)
    if kind == "LabelFlipClient":
        from ftisp.attacks.poisoning import LabelFlipClient

        return LabelFlipClient(
            cid, X, y, holdout=cfg.holdout, boost=cfg.boost, start_round=cfg.attack_start_round
        )
    if kind == "BackdoorClient":
        from ftisp.attacks.backdoor import BackdoorClient

        return BackdoorClient(
            cid, X, y, holdout=cfg.holdout, features=meta["features"],
            poison_rate=cfg.poison_rate, boost=cfg.boost, start_round=cfg.attack_start_round,
        )
    raise ValueError(f"unknown client kind {kind!r}")


@dataclass
class Faults:
    drop_round: int | None = None
    stall_round: int | None = None
    stall_seconds: float = 0.0
    tamper_round: int | None = None
    replay_round: int | None = None
    wrong_org_round: int | None = None


@dataclass
class OrgProcess:
    shard: Path
    ca: Path
    cert: Path | None
    key: Path | None
    host: str
    port: int
    signing_key: Path | None = None
    server_name: str = "localhost"
    claim_name: str | None = None  # register under a different name (CN-mismatch demo)
    faults: Faults = field(default_factory=Faults)
    connect_timeout: float = 30.0
    log: object = print

    async def _connect(self, ctx: ssl.SSLContext) -> Channel:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.connect_timeout
        while True:
            try:
                reader, writer = await asyncio.open_connection(
                    self.host, self.port, ssl=ctx, server_hostname=self.server_name
                )
                return Channel(reader, writer)
            except (ConnectionRefusedError, OSError):
                if loop.time() > deadline:
                    raise
                await asyncio.sleep(0.2)

    async def run(self) -> dict:
        meta, cfg, X, y = load_shard(self.shard)
        name, cid = meta["org"], meta["cid"]
        client = make_client(meta, cfg, X, y)
        model = MLP([meta["n_features"], *cfg.hidden, meta["n_classes"]])
        settings = TrainSettings(cfg.local_epochs, cfg.lr, cfg.batch_size)
        rng = np.random.default_rng([cfg.seed, 100 + cid])  # the in-process stream for this org
        dp_active = cfg.dp_sigma > 0 or cfg.clip_norm > 0
        identity = (
            Organization(name, load_signing_key(self.signing_key))
            if self.signing_key
            else Organization.create(name)
        )
        x_keys = generate_keys(cid) if cfg.secure_agg else None
        declared = client.n_samples * (cfg.weight_inflation if client.malicious else 1.0)

        channel = await self._connect(client_context(self.ca, self.cert, self.key))
        await channel.send(
            {
                "type": "hello",
                "org": self.claim_name or name,
                "cid": cid,
                "signing_key": identity.public_bytes.hex(),
                "x25519": x_keys.public.hex() if x_keys else None,
                "declared_samples": declared,
            }
        )
        welcome, _ = await channel.recv()
        summary = {"org": name, "registered": bool(welcome.get("accepted")), "rounds": 0,
                   "acks": [], "reason": welcome.get("reason")}
        if not welcome.get("accepted"):
            self.log(f"[{name}] registration refused: {welcome.get('reason')}")
            await channel.close()
            return summary

        previous: tuple[np.ndarray, bytes] | None = None
        f = self.faults
        while True:
            header, payload = await channel.recv()
            kind = header["type"]
            if kind == "shutdown":
                break
            if kind == "ack":
                summary["acks"].append(
                    {"round": header["round"], "accepted": header["accepted"],
                     "reason": header.get("reason")}
                )
                continue
            if kind != "round":
                continue

            r = header["round"]
            theta = payload.astype(np.float32, copy=False)
            update = client.local_update(model, theta, settings, rng, r)
            if dp_active and not client.malicious:
                update = privatize(update, cfg.clip_norm, cfg.dp_sigma, rng)
            if cfg.secure_agg:
                publics = [bytes.fromhex(p["x25519"]) for p in header["participants"]]
                # Position in the round's participant list (sorted by cid) plays the role of the
                # client index in `mask_update`: lower position adds the pair mask, higher subtracts.
                # np.float64, not a Python float: in-process multiplies by a float64 scalar, which
                # upcasts the update before fixed-point encoding; a Python float would not (NEP 50).
                update = mask_update(
                    header["position"], x_keys, publics, r, update * np.float64(header["share"])
                )
            signature = identity.sign(r, signable(update))
            summary["rounds"] += 1

            if r == f.drop_round:
                self.log(f"[{name}] simulated crash in round {r}: exiting without submitting")
                channel.writer.transport.abort()
                summary["dropped_at"] = r
                return summary
            if r == f.stall_round:
                self.log(f"[{name}] stalling {f.stall_seconds:.0f}s in round {r}")
                await asyncio.sleep(f.stall_seconds)
            sent_update, sent_sig = update, signature
            if r == f.tamper_round:
                # Flip a single bit of the payload after signing: the smallest possible change.
                sent_update = update.copy()
                sent_update.view(np.uint8)[0] ^= 1
                self.log(f"[{name}] tampering with its signed update in round {r}")
            if r == f.replay_round and previous is not None:
                sent_update, sent_sig = previous
                self.log(f"[{name}] replaying its round {r - 1} update in round {r}")
            claimed = name
            if r == f.wrong_org_round:
                claimed = "org01" if name != "org01" else "org02"
            await channel.send(
                {"type": "update", "round": r, "org": claimed, "signature": sent_sig.hex()},
                sent_update,
            )
            previous = (update, signature)

        await channel.close()
        return summary
