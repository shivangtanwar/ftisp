# FTISP — Federated Threat Intelligence Sharing Platform

Final-year B.Tech CSE (Cyber Security) project for **SAD — Security Attack and Defense**.

A federated learning platform that lets multiple organizations jointly train a shared
network-intrusion detection model **without sharing raw telemetry**, with the security
attacks against that federation implemented, and the defenses against them demonstrated.

## Start here

New to the project? Read **[`docs/project_guide.md`](docs/project_guide.md)** — everything from the
basics (what federated learning is, why it matters) through to the results, plus the questions
you're likely to be asked. About 20 minutes, no prior knowledge assumed.

**Live demo:** https://sad.shivang.me (behind a username/password; see
[`docs/deployment.md`](docs/deployment.md)).

## Problem

Organizations cannot safely share threat intelligence today: raw telemetry leaks their
network topology, victims, and customers. Federated Learning (FL) allows collaborative
model training where only model updates are exchanged, never raw data. But the federation
itself is an attack surface — a malicious participant can poison the shared model, and a
curious server can infer private information from updates.

## What this project does

- Simulates **N organizations**, each holding a private, **non-IID** slice of network-flow data.
- Trains a local intrusion detector per organization and aggregates updates with **FedAvg**.
- **Imposes attacks**: label-flip poisoning, a trigger-based backdoor, membership inference,
  gradient inversion (DLG), weight inflation and a Sybil participant.
- **Defends**: robust aggregation (median, trimmed-mean, Krum, Multi-Krum), differential privacy
  (update clipping + Gaussian noise), secure aggregation (X25519 + pairwise masking), and an
  Ed25519 identity layer that makes every update attributable.
- Streams results to a **live dashboard** (FastAPI + Chart.js).

## Status

**Mid-term (14 Oct):** six attacks (label-flip poisoning, backdoor, membership inference,
gradient inversion, weight inflation, Sybil), robust aggregation, differential privacy, secure
aggregation, an Ed25519 identity layer, the live dashboard, report and decks.

**End-term:** the report's §9 commitments, delivered and measured —

- **A backdoor defense.** FoolsGold (similarity-based, Fung et al. 2020), with server-side norm
  clipping and FLAME-style clustering as baselines. See [`results/seeds.md`](results/seeds.md).
- **Statistical rigour.** Every experiment re-run over five seeds and reported as mean ± standard
  deviation, with paired comparisons between defenses.
- **Formal DP accounting.** A Rényi-DP accountant giving a real ε, and a per-sample DP-SGD mode.
- **A real multi-process federation.** Organizations as separate processes over mutual TLS, with
  Ed25519 signatures enforced on the wire.

## Layout

```
src/ftisp/     core library (data, models, fl, attacks, eval, api, net)
scripts/       runnable entry points (simulation, dashboard)
configs/       experiment configuration (YAML)
docs/          synopsis, timeline, responsibility matrix, threat model, slides
tests/         unit tests
results/       generated plots and logs (gitignored)
```

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/fetch_data.py       # download UNSW-NB15 (not committed)
```

## Run

```bash
python scripts/run_simulation.py --scenario poison_krum   # one scenario, round by round
python scripts/run_experiments.py                         # poisoning vs defenses -> results/
python scripts/run_backdoor.py                            # backdoor attack -> results/
python scripts/run_privacy.py                             # membership inference + DP -> results/
python scripts/run_dlg.py                                 # gradient inversion -> results/
python scripts/run_sybil.py                               # Sybil + weight inflation -> results/
python scripts/run_seeds.py                               # every experiment over 5 seeds -> results/seeds/
python scripts/summarize_seeds.py                         # mean ± std tables and figures -> results/seeds.md
python scripts/build_deck.py                              # full documentation deck -> docs/deck.html
python scripts/build_presentation.py                      # the 10-slide deck you present -> docs/presentation.html
python scripts/run_dp_accounting.py                       # formal ε + DP-SGD -> results/dp_accounting.md
python scripts/run_multihost.py --local 10 --compare      # networked federation over mutual TLS
python scripts/run_dashboard.py                           # live dashboard on :8000
pytest -q                                                 # unit tests
```

`--scenario` accepts any file in `configs/scenarios/`. The dashboard lets you pick an
aggregator, turn the poisoning on and off, and watch each organization's update get flagged
(or not) round by round.

## Results so far

Plain FedAvg is destroyed by three poisoned organizations: attacks detected falls from 93% to
5% and accuracy drops 31 points. Median, trimmed mean and Krum all hold, and none of them ever
flags an honest organization. Membership inference is at chance at federation scale and only
bites when a small organization's model overfits — where DP noise removes it. Numbers, figures
and caveats are in [`results/`](results/README.md).
