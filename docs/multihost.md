# Multi-host federation over mutual TLS

The report (§8, §9.1) names the main gap in the original prototype: the ten organizations were ten
objects in one Python process, so no attack ever crossed a real trust boundary. This deliverable
rebuilds the federation as separate processes that talk only over the network, using mutual TLS
and the Ed25519 identity layer (§6.8). It runs the same protocol, and gives the same model to the
last bit.

Code: `src/ftisp/net/` (`pki.py`, `protocol.py`, `coordinator.py`, `org.py`, `shards.py`),
launcher `scripts/run_multihost.py`, tests `tests/test_net.py`.

## Architecture

```
          trusted setup (once, offline)                      run time
 ┌───────────────────────────────────────┐
 │ run_multihost.py --role prepare       │
 │  • build_clients(cfg, data): same     │   pki/ca.pem, coordinator.pem/.key
 │    seed, partition, malicious choice  │──────────────┐
 │  • one .npz shard per organization    │  shards/test.npz, manifest.json
 │  • CA + server cert + 1 client cert   │──────────┐   │
 │    per org (CN = org name)            │          │   │
 │  • 1 Ed25519 signing key per org,     │          ▼   ▼
 │    public halves pinned in roster.json│   ┌──────────────────────────────┐
 └───────────────┬───────────────────────┘   │ COORDINATOR (host A)         │
                 │ pki/orgNN/ + shards/orgNN │  TLS server, CERT_REQUIRED   │
                 ▼                           │  Registry (fl.identity)      │
 ┌──────────────────────────────┐            │  make_aggregator(cfg)        │
 │ ORGANIZATION orgNN (host B…) │  TLS 1.3   │  secure_agg.aggregate_masked │
 │  own shard only (~1 MB)      │◄══════════►│  evaluate() on test set      │
 │  client.pem/.key (CN=orgNN)  │  mutual    └──────────────────────────────┘
 │  signing.key (Ed25519)       │  auth            ▲    ▲    ▲
 │  Client/LabelFlip/Backdoor   │                  ║    ║    ║   … one TLS connection
 │  rng = [seed, 100+cid]       │                  ║    ║    ║       per organization
 │  DP clip/noise, X25519 masks │            org01 org02 … org10
 └──────────────────────────────┘

 per round:  coordinator ──round(r, theta[, participants, share])──► every live org
             org: train → DP → (mask) → sign(r, payload) ──update──► coordinator
             coordinator: verify(org, r) → aggregate responders → evaluate → ack
```

Wire format (`protocol.py`): 4-byte header length, JSON header, raw little-endian array payload
(`<f4` theta / update, `<f8` when DP noise makes the update float64, `<u4` for masked updates).
Messages: `hello`, `welcome`, `round`, `update`, `ack`, `shutdown`. Standard library only
(`asyncio` + `ssl`); no new dependencies.

## Trust boundaries and what each control guarantees

There are now three boundaries: the network between hosts, the coordinator's acceptance of a
*participant*, and its acceptance of an *update*.

| Control | Guarantees | Does not guarantee |
|---|---|---|
| **TLS 1.3, server cert** | Organizations talk to the real coordinator (cert signed by the federation CA, hostname checked); updates and the model are confidential and integrity-protected in transit. | Nothing about what the coordinator does with them; it still sees every plaintext update unless secure aggregation is on. |
| **Mutual TLS (`CERT_REQUIRED`)** | Only holders of a CA-issued client certificate get a connection at all; anyone else is refused during the handshake, before any application code runs (test (a)). | That the holder is honest. A compromised organization has a valid certificate. |
| **CN ↔ name binding** | The name an organization registers under is the one in its certificate: org02's valid certificate cannot register as org01 (test (b)). Every later update is attributed to the authenticated connection; an update claiming another name is refused. | |
| **Ed25519 signature per update** (existing `fl.identity`) | Integrity and origin of each update at the application layer, bound to the round number: a 1-bit change after signing, or last round's update resent, is rejected and counted in the registry audit (test (c)). Unlike TLS, the signature outlives the connection, so it is attributable in a log or through a relay that terminates TLS. With `roster.json` pinned, a registration must match both the certificate and the pre-issued signing key. | Honesty of the content. An authenticated organization can still sign a poisoned update — the `poison_fedavg` run below is fully authenticated and still destroys the model. |
| **Roster / CA issuance** | Membership is decided by whoever runs the CA. | **Sybil resistance.** If the CA issues many certificates to one actor, that actor has many identities. Identity makes a Sybil attack *accountable* (every update traces to a certificate) but not impossible; that still needs a cost or vetting at issuance. |

Other honest limits: no certificate revocation (CRL/OCSP); certificates are 7-day demo credentials
with keys on disk unencrypted; the coordinator is trusted for availability and (without secure
aggregation) for confidentiality of individual updates.

## Partial availability and dropout

Each round has a deadline (`--round-timeout`). A missing organization is either *dropped* (its
connection closed) or *timed out* (still connected, too slow); a late update is refused as stale
next round, because it is always verified against the current round.

* **FedAvg / robust aggregators:** the round aggregates over the responders, weighted by their
  declared sample counts; the dropped organization is no longer a participant afterwards. If the
  responders are too few for the rule (e.g. Krum needs `n ≥ 2f + 3`), the round fails with the
  aggregator's error and the model is not changed.
* **Secure aggregation:** organizations exchange X25519 public keys through the coordinator (in the
  `hello` and in each round's participant list) and mask locally with the unchanged
  `secure_agg.mask_update`. If any participant's masked update is missing, the pairwise masks it
  shared with everyone else cannot cancel. The coordinator detects the missing participant, shows
  what it would have aggregated — noise with norm ~1.5×10⁶ against real updates of norm < 1 — and
  **fails the round loudly**, leaving the model unchanged. The survivors re-key over the new
  participant list and the next round completes. This is the dropout limitation of our simplified
  Bonawitz protocol (§8), now demonstrated rather than asserted; the real fix is Bonawitz et al.'s
  Shamir-shared mask seeds, which we did not implement.

## How to run

Prerequisites: the repo's virtualenv, and the dataset in `data/unsw-nb15/`. Set
`OMP_NUM_THREADS` low (the launcher defaults organization processes to 1 thread).

### On one machine (11 real OS processes over 127.0.0.1)

```bash
python scripts/run_multihost.py --local 10 --scenario baseline_noniid --rounds 10 --compare
```

The launcher partitions once in a separate process (so the ~400 MB full-dataset load is released
before the federation starts), issues fresh certificates, starts the coordinator and one process
per organization, and writes `results/multihost/<tag>.json` (the `run_federation` record format
plus transport fields) and `<tag>.md`. Organization logs go to `/tmp/ftisp-multihost/logs/<tag>/`.
`--compare` then runs the in-process `run_federation` with the same seed and rounds and records
the difference. Fault injection: `--drop ORG@ROUND` (crash after training), `--stall ORG@ROUND
--stall-seconds S` (straggler), `--tamper ORG@ROUND` (flip one bit after signing),
`--replay ORG@ROUND` (resend the previous round's update and signature). `--secure-agg` forces
secure aggregation on.

### On separate hosts

```bash
# 1. On a trusted machine: shards + PKI. --san lists the coordinator's DNS names / IPs.
python scripts/run_multihost.py --role prepare --scenario baseline_noniid --n 10 \
    --workdir /srv/fed --san coord.example.org,10.0.0.5

# 2. Distribute. Coordinator: pki/ca.pem, pki/coordinator.{pem,key}, pki/roster.json,
#    shards/test.npz, shards/manifest.json. Organization orgNN: pki/ca.pem, pki/orgNN/,
#    shards/orgNN.npz — and nothing belonging to anyone else. pki/ca.key stays offline.

# 3. Coordinator host
python scripts/run_multihost.py --role coordinator --certs /srv/fed/pki \
    --shards /srv/fed/shards --host 0.0.0.0 --port 8443 --rounds 10 --round-timeout 120

# 4. Each organization host
python scripts/run_multihost.py --role org --org org03 --certs /srv/fed/pki \
    --shard /srv/fed/shards/org03.npz --host 10.0.0.5 --port 8443 --server-name coord.example.org
```

The coordinator waits up to `--register-timeout` seconds for the roster, then runs with whoever
registered. Only TCP 8443 needs to be open towards the coordinator; organizations accept no
inbound connections.

## Measurements (UNSW-NB15, 10 organizations, seed 42)

One laptop, 11 processes over loopback, `OMP_NUM_THREADS=1` per organization, while other heavy
experiments were running on the same machine (so absolute times are noisy). "Wire" is
application bytes per round, both directions, excluding TLS record overhead. Model: 6,698
parameters (26.8 KB as float32).

| Run | Rounds | Final acc. (multi-host) | Final acc. (in-process) | max \|Δθ\| | Mean round (s) multi-host / in-process | Wire / round |
|---|---:|---:|---:|---:|---:|---:|
| `baseline_noniid` | 10 | 0.7911 | 0.7911 | 0 | 0.69 / 2.28 | 539 KB |
| `poison_krum` (attack from round 10) | 12 | 0.7719 | 0.7719 | 0 | 0.70 / 2.25 | 539 KB |
| `poison_fedavg` (attack from round 10) | 12 | 0.4494 | 0.4494 | 0 | 0.66 / 1.88 | 539 KB |
| `baseline_noniid` + secure aggregation | 5 | 0.7697 | 0.7697 | 0 | 0.72 / 2.20 | 550 KB |

Every round's accuracy matched too (max per-round difference 0): the networked federation is
**bit-identical** to the in-process one, including label-flipping clients and secure aggregation.
Multi-host rounds are faster because the ten organizations train in parallel processes; the
in-process simulator trains them one after another. Peak memory: an honest organization process
60 MB, a malicious one 87 MB (the attack module imports pandas), the coordinator 349 MB (test set,
scikit-learn) — against ~400 MB for every process if each loaded the full CSVs.

Fault demonstrations (5 rounds, `baseline_noniid`):

| Run | What happened |
|---|---|
| `--tamper org02@2 --replay org05@3` | Round 2: org02's update rejected ("signature does not match the update"), aggregated over 9/10. Round 3: org05's replayed round-2 update rejected. Registry audit: org02 4 accepted / 1 rejected, org05 4/1, everyone else 5/0. All rounds completed; final accuracy 0.7697. |
| `--drop org04@3` (FedAvg) | Round 3 aggregated over 9/10 responders; rounds 4–5 ran with 9 participants. All rounds ok; final accuracy 0.7445 (org04's data is gone). Wire per round falls from 539 KB to 485 KB. |
| `--secure-agg --drop org04@3` | Round 3 **failed**: "9 of 10 masked updates arrived (missing ['org04']). Their pairwise masks do not cancel, so the sum is noise (norm 1.56e+06); the round is discarded and the model is unchanged." Accuracy stayed at the round-2 value (0.7142); the 9 survivors re-keyed and rounds 4–5 completed (final 0.7477). |

Reproduce (each run takes 10–30 s, including the one-off partition):

```bash
export OMP_NUM_THREADS=2
python scripts/run_multihost.py --local 10 --scenario baseline_noniid --rounds 10 --compare
python scripts/run_multihost.py --local 10 --scenario poison_krum --rounds 12 --compare
python scripts/run_multihost.py --local 10 --scenario poison_fedavg --rounds 12 --compare
python scripts/run_multihost.py --local 10 --scenario baseline_noniid --rounds 5 --secure-agg --compare
python scripts/run_multihost.py --local 10 --scenario baseline_noniid --rounds 5 --tamper org02@2 --replay org05@3
python scripts/run_multihost.py --local 10 --scenario baseline_noniid --rounds 5 --drop org04@3
python scripts/run_multihost.py --local 10 --scenario baseline_noniid --rounds 5 --secure-agg --drop org04@3
```

Tests: `python -m pytest -q tests/test_net.py` (12 tests, under 10 s, synthetic data): TLS refuses
no-certificate and foreign-CA clients; CN mismatch refused; tampered, replayed and mis-attributed
updates refused and audited; bit-identical results to `run_federation` for FedAvg + label flipping
+ DP noise, coordinate median and secure aggregation, plus once with every organization a real
subprocess; dropout under FedAvg and secure aggregation; a straggler past the deadline.

## Not done, and caveats

* **Not run on physically separate machines** for these measurements: all numbers are loopback on
  one host, so they show protocol cost, not WAN latency. The `--role` commands above are how to do
  it; nothing in the code assumes loopback.
* Runs are 10–12 rounds, not the 30 of the in-process experiments, to keep them short on a shared
  machine. Equivalence is per round, so the first 12 rounds are the same rounds the 30-round
  results contain.
* Secure-aggregation dropout is detected and reported, not recovered within the round (no
  Shamir-shared mask seeds). A dropped organization is not re-admitted in a later round.
* The per-round deadline is a fixed timeout; there is no adaptive straggler handling.
* `manifest.json` tells the coordinator which organizations are malicious, but only to score the
  experiment (`attack_active`, per-org table); no decision depends on it.
* PKI is a demo: one-level CA, keys unencrypted on disk, no revocation, 7-day validity.
