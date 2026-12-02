"""The coordinator: a mutual-TLS server that runs the federation protocol over the network.

It executes the same protocol as `fl.server.run_federation`, but the organizations are separate
processes (or hosts) that it reaches only through sockets:

1. **Registration.** A connection only exists if the TLS handshake succeeded, which requires a
   client certificate signed by the federation CA. The organization then sends `hello` with its
   name and Ed25519 signing key. The name must equal the certificate's common name (a valid
   certificate for org03 cannot register as org05), must be on the roster, and, if a roster of
   pinned signing keys is configured, the key must match it. The key goes into the existing
   `fl.identity.Registry`.
2. **Rounds.** Broadcast theta; collect signed updates until every participant has answered, the
   per-round deadline passes, or the connection drops. Every update is verified with
   `Registry.verify` against the *current* round number, so tampered, replayed (previous-round)
   or mis-attributed updates are rejected and counted.
3. **Aggregation** with the configured rule (`make_aggregator`), over the responders. In secure
   aggregation mode the coordinator only ever sees masked vectors; if a participant is missing,
   its pairwise masks cannot cancel, so the round is declared failed and the model is not
   updated (the dropout limitation of our simplified Bonawitz protocol, shown rather than
   asserted).
4. **Evaluation** on the held-out test set, and a round record in the `run_federation` format
   plus transport fields (status, bytes on the wire, per-org outcome).
"""

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from ftisp.attacks.backdoor import apply_trigger, trigger_columns
from ftisp.config import Config
from ftisp.data.loaders import NORMAL
from ftisp.eval.metrics import evaluate, outlier_scores
from ftisp.fl.aggregation import make_aggregator
from ftisp.fl.identity import Registration, Registry
from ftisp.fl.secure_agg import aggregate_masked
from ftisp.models.mlp import MLP
from ftisp.net.protocol import Channel, ProtocolError, peer_common_name, server_context, signable

Log = Callable[[str], None]


@dataclass
class Member:
    org: str
    cid: int
    channel: Channel
    declared_samples: float
    x25519: str | None
    connected: bool = True


@dataclass
class EvalSet:
    X: np.ndarray
    y: np.ndarray


@dataclass
class Coordinator:
    cfg: Config
    manifest: dict
    test: EvalSet
    certs: Path
    host: str = "127.0.0.1"
    port: int = 0
    round_timeout: float = 120.0
    register_timeout: float = 120.0
    roster: dict[str, str] | None = None  # org -> pinned Ed25519 public key (hex)
    log: Log = print

    registry: Registry = field(default_factory=Registry)
    members: dict[str, Member] = field(default_factory=dict)
    rejections: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.cfg.secure_agg and self.cfg.aggregator != "fedavg":
            raise ValueError("secure aggregation can only be combined with fedavg")
        self.expected = {o["org"]: o["cid"] for o in self.manifest["orgs"]}
        self.malicious = set(self.manifest.get("malicious", []))
        self._queue: asyncio.Queue = asyncio.Queue()
        self._all_registered = asyncio.Event()
        self._channels: list[Channel] = []
        self.ready = asyncio.Event()
        self.bound_port: int | None = None

    # ---------------------------------------------------------------- registration
    def _reject(self, stage: str, org: str | None, reason: str, round_no: int | None = None) -> str:
        self.rejections.append({"stage": stage, "org": org, "round": round_no, "reason": reason})
        self.log(f"  REJECT [{stage}] {org or '?'}: {reason}")
        return reason

    def _check_hello(self, cn: str | None, hello: dict) -> str | None:
        org = hello.get("org")
        if hello.get("type") != "hello":
            return "first message must be hello"
        if cn is None:
            return "no client certificate"  # unreachable with CERT_REQUIRED; kept as a guard
        if org != cn:
            return f"certificate is for {cn!r} but it tried to register as {org!r}"
        if org not in self.expected:
            return f"{org!r} is not on the federation roster"
        if hello.get("cid") != self.expected[org]:
            return f"{org!r} claimed index {hello.get('cid')}, roster says {self.expected[org]}"
        if org in self.registry.members:
            return f"{org!r} is already registered"
        key = hello.get("signing_key", "")
        if self.roster is not None and self.roster.get(org) != key:
            return f"signing key for {org!r} does not match the pinned roster"
        if self.cfg.secure_agg and not hello.get("x25519"):
            return "secure aggregation needs an X25519 public key"
        try:
            self.registry.register(Registration(org, bytes.fromhex(key)))
        except ValueError as e:
            return f"bad signing key: {e}"
        return None

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        channel = Channel(reader, writer)
        self._channels.append(channel)
        cn = peer_common_name(writer)
        try:
            hello, _ = await asyncio.wait_for(channel.recv(), self.register_timeout)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ProtocolError, ConnectionError, ValueError) as e:
            self._reject("register", cn, f"no valid hello: {type(e).__name__}")
            await channel.close()
            return
        reason = self._check_hello(cn, hello)
        if reason:
            self._reject("register", hello.get("org") or cn, reason)
            try:
                await channel.send({"type": "welcome", "accepted": False, "reason": reason})
            except (ConnectionError, OSError):
                pass
            await channel.close()
            return

        org = hello["org"]
        member = Member(
            org, int(hello["cid"]), channel, float(hello["declared_samples"]), hello.get("x25519")
        )
        self.members[org] = member
        await channel.send({"type": "welcome", "accepted": True, "members": len(self.members)})
        self.log(f"  registered {org} (cid {member.cid}, cert CN {cn}, "
                 f"declares {member.declared_samples:.0f} samples)")
        if len(self.members) == len(self.expected):
            self._all_registered.set()

        # From here on this task is the connection's reader; the round loop consumes the queue.
        try:
            while True:
                header, payload = await channel.recv()
                await self._queue.put((org, header, payload))
        except (asyncio.IncompleteReadError, ConnectionError, ProtocolError, OSError, ValueError) as e:
            member.connected = False
            await self._queue.put((org, None, type(e).__name__))
            await channel.close()

    # ---------------------------------------------------------------- rounds
    async def _collect(self, r: int, participants: list[Member], n_params: int):
        pending = {m.org for m in participants}
        received: dict[str, np.ndarray] = {}
        outcome: dict[str, str] = {}
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.round_timeout
        while pending:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                org, header, payload = await asyncio.wait_for(self._queue.get(), remaining)
            except asyncio.TimeoutError:
                break
            if header is None:
                if org in pending:
                    pending.discard(org)
                    outcome[org] = "dropped"
                    self.log(f"  {org} disconnected during round {r} ({payload})")
                continue
            reason = self._check_update(r, org, header, payload, n_params, org in pending)
            member = self.members[org]
            if reason is None:
                received[org] = payload
                outcome[org] = "accepted"
                pending.discard(org)
            elif org in pending and header.get("round") == r:
                # A bad update for this round is final: the organization does not get a retry.
                outcome[org] = "rejected"
                pending.discard(org)
            if member.connected:
                try:
                    await member.channel.send(
                        {"type": "ack", "round": r, "accepted": reason is None, "reason": reason}
                    )
                except (ConnectionError, OSError):
                    pass
        for org in pending:
            outcome[org] = "timeout"
            self.log(f"  {org} missed the round {r} deadline ({self.round_timeout:.0f}s)")
        return received, outcome

    def _check_update(self, r, org, header, payload, n_params, is_pending) -> str | None:
        if header.get("type") != "update":
            return self._reject("update", org, f"unexpected {header.get('type')!r} message", r)
        claimed = header.get("round")
        if not is_pending and claimed == r:
            return self._reject("update", org, "duplicate update for this round", r)
        if header.get("org") != org:
            # The connection is bound to a certificate; an update cannot speak for someone else.
            return self._reject(
                "update", org, f"connection authenticated as {org} but update claims "
                f"{header.get('org')!r}", r,
            )
        want = "<u4" if self.cfg.secure_agg else None
        if payload is None or len(payload) != n_params:
            return self._reject("update", org, "update has the wrong shape", r)
        if want and payload.dtype != np.uint32:
            return self._reject("update", org, "secure aggregation expects a masked update", r)
        if not want and payload.dtype.kind != "f":
            return self._reject("update", org, "expected a float update", r)
        try:
            signature = bytes.fromhex(header.get("signature", ""))
        except ValueError:
            signature = b""
        # Always verify against the round we are in, never the round the message claims.
        if not self.registry.verify(org, r, signable(payload), signature):
            why = "stale update replayed from round " + str(claimed) if claimed != r else (
                "signature does not match the update (tampered, replayed or wrong key)"
            )
            return self._reject("update", org, why, r)
        if not is_pending:
            return self._reject("update", org, "update arrived outside its round", r)
        return None

    # ---------------------------------------------------------------- main loop
    async def run(self) -> dict:
        cfg = self.cfg
        n_classes = self.manifest["n_classes"]
        model = MLP([self.manifest["n_features"], *cfg.hidden, n_classes])
        theta = model.init(np.random.default_rng([cfg.seed, 1]))  # stream 1, as in-process
        aggregate = make_aggregator(cfg.aggregator, cfg.trim_beta, cfg.krum_f)

        backdoor_eval = None
        if cfg.attack == "backdoor":
            attack_flows = self.test.y != NORMAL
            backdoor_eval = apply_trigger(
                self.test.X[attack_flows], trigger_columns(self.manifest["features"])
            )

        server = await asyncio.start_server(
            self._on_connect, self.host, self.port, ssl=server_context(self.certs)
        )
        self.bound_port = server.sockets[0].getsockname()[1]
        self.ready.set()
        self.log(f"coordinator listening on {self.host}:{self.bound_port} (mutual TLS); "
                 f"waiting for {len(self.expected)} organizations")
        try:
            await asyncio.wait_for(self._all_registered.wait(), self.register_timeout)
        except asyncio.TimeoutError:
            missing = sorted(set(self.expected) - set(self.members))
            self.log(f"  registration deadline passed; missing {missing}")
        if not self.members:
            server.close()
            raise RuntimeError("no organization registered")

        result = {
            "config": cfg.to_dict(),
            "mode": "multihost",
            "classes": self.manifest["classes"],
            "malicious": sorted(self.malicious),
            "client_class_counts": self.manifest.get("client_class_counts"),
            "registered": self.registry.members,
            "history": [],
        }
        for r in range(1, cfg.rounds + 1):
            start = time.perf_counter()
            sent0 = sum(c.bytes_sent for c in self._channels)
            recv0 = sum(c.bytes_received for c in self._channels)
            participants = sorted(
                (m for m in self.members.values() if m.connected), key=lambda m: m.cid
            )
            if not participants:
                self.log("  every organization has gone; stopping")
                break
            declared = np.array([m.declared_samples for m in participants], dtype=np.float64)
            shares = declared / declared.sum()
            roster = [{"org": m.org, "cid": m.cid, "x25519": m.x25519} for m in participants]
            for pos, m in enumerate(participants):
                header = {"type": "round", "round": r, "position": pos}
                if cfg.secure_agg:
                    header |= {"participants": roster, "share": float(shares[pos])}
                try:
                    await m.channel.send(header, theta)
                except (ConnectionError, OSError):
                    m.connected = False

            received, outcome = await self._collect(r, participants, len(theta))
            accepted = [m for m in participants if m.org in received]
            status, error, residual = "ok", None, None
            updates = None
            if cfg.secure_agg:
                if len(accepted) != len(participants):
                    missing = [m.org for m in participants if m.org not in received]
                    if accepted:
                        noise = aggregate_masked([received[m.org] for m in accepted])
                        residual = float(np.linalg.norm(noise))
                    status = "failed"
                    error = (
                        f"secure aggregation cannot complete: {len(accepted)} of "
                        f"{len(participants)} masked updates arrived (missing {missing}). Their "
                        f"pairwise masks do not cancel, so the sum is noise (norm "
                        f"{residual if residual is not None else float('nan'):.3g}); the round is "
                        f"discarded and the model is unchanged"
                    )
                else:
                    delta = aggregate_masked([received[m.org] for m in participants])
            else:
                if not accepted:
                    status, error = "failed", "no valid update arrived"
                else:
                    updates = np.stack([received[m.org] for m in accepted])
                    weights = np.array([m.declared_samples for m in accepted], dtype=np.float64)
                    try:
                        delta = aggregate(updates, weights)
                    except ValueError as e:
                        status, error = "failed", f"aggregator refused the responders: {e}"
            if status == "ok":
                theta = (theta + delta).astype(np.float32)
            else:
                self.log(f"  ROUND {r} FAILED: {error}")

            per_org = {}
            if updates is not None and len(updates) >= 2:
                dist, flagged = outlier_scores(updates)
                for i, m in enumerate(accepted):
                    per_org[m.org] = {
                        "update_norm": float(np.linalg.norm(updates[i])),
                        "outlier_score": float(dist[i]),
                        "flagged": bool(flagged[i]),
                    }
            record = {
                "round": r,
                "status": status,
                "error": error,
                **evaluate(model, theta, self.test.X, self.test.y, n_classes),
                "attack_active": any(
                    m.cid in self.malicious for m in participants
                ) and r >= cfg.attack_start_round and cfg.attack != "none",
                "backdoor_success": (
                    float((model.predict(theta, backdoor_eval) == NORMAL).mean())
                    if backdoor_eval is not None
                    else None
                ),
                "secure_agg_residual_norm": residual,
                "participants": [m.org for m in participants],
                "responders": [m.org for m in accepted],
                "clients": [
                    {
                        "cid": m.cid,
                        "org": m.org,
                        "declared_samples": m.declared_samples,
                        "malicious": m.cid in self.malicious,
                        "outcome": outcome.get(m.org, "timeout"),
                        **per_org.get(m.org, {}),
                    }
                    for m in participants
                ],
                "bytes_sent": sum(c.bytes_sent for c in self._channels) - sent0,
                "bytes_received": sum(c.bytes_received for c in self._channels) - recv0,
                "seconds": round(time.perf_counter() - start, 3),
            }
            result["history"].append(record)
            self.log(
                f"round {r:3d} {status:6s} acc {record['accuracy']:6.1%}  "
                f"responders {len(accepted)}/{len(participants)}  "
                f"wire {(record['bytes_sent'] + record['bytes_received']) / 1e6:6.2f} MB  "
                f"{record['seconds']:.2f}s"
            )

        for m in self.members.values():
            if m.connected:
                try:
                    await m.channel.send({"type": "shutdown", "reason": "federation complete"})
                except (ConnectionError, OSError):
                    pass
        for m in self.members.values():
            await m.channel.close()
        server.close()
        try:
            await asyncio.wait_for(server.wait_closed(), 5.0)
        except asyncio.TimeoutError:
            pass

        result["audit"] = self.registry.audit()
        result["rejections"] = self.rejections
        result["theta"] = theta  # stripped by callers before writing JSON
        return result
