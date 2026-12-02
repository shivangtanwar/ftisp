# Project Timeline — FTISP

**Start:** Mon 12 Oct 2026 · **Mid-term evaluation (A1):** Wed 14 Oct 2026 · **End-term evaluation:** Dec 2026

## Phases

| Phase | Dates | Work | Deliverable / exit criterion |
|---|---|---|---|
| **0. Planning & setup** | 12–14 Oct | Problem definition, threat model, architecture, repo scaffold | Synopsis, timeline, responsibility matrix; mid-term presentation |
| **1. Data & model** | 15–18 Oct | UNSW-NB15 loader + preprocessing; Dirichlet/shard non-IID partitioning; MLP classifier; local training | One client trains and evaluates locally; partition statistics plotted |
| **2. Federated core** | 19–21 Oct | Server orchestrator, client workers, FedAvg, per-round logging | Convergence plot: IID vs non-IID |
| **3. Attacks** | 22–28 Oct | Label-flip + update-scaling poisoning; membership-inference attack | Accuracy-collapse plot; MIA ROC curve |
| **4. Defenses** | 29 Oct–4 Nov | Median, trimmed-mean, Krum; DP (clip + noise); secure aggregation (X25519 + masking) | Robustness curve vs malicious fraction; DP trade-off curve; secure-agg correctness tests |
| **5. Dashboard & report** | 5–9 Nov | FastAPI + WebSocket + Chart.js dashboard; full experiment run; report | Live demo; all result figures; draft report |
| **6. Final prep** | 10–12 Nov | Slides, demo script, rehearsal, buffer | Final presentation |
| **7. End-term extensions** | after mid-term → Dec | Deliver the report's §9 commitments: a backdoor defense, statistical rigour over seeds, formal DP accounting, a real multi-host federation | Each item implemented, tested and measured; report, deck and dashboard updated |

## Gantt

```mermaid
gantt
    title FTISP timeline
    dateFormat YYYY-MM-DD
    axisFormat %d %b
    section Planning
    Planning & setup          :done,   p0, 2026-10-12, 3d
    Mid-term evaluation (A1)  :milestone, m1, 2026-10-14, 0d
    section Build
    Data & model              :        p1, 2026-10-15, 4d
    Federated core            :        p2, 2026-10-19, 3d
    Attacks                   :        p3, 2026-10-22, 7d
    Defenses                  :        p4, 2026-10-29, 7d
    section Delivery
    Dashboard & report        :        p5, 2026-11-05, 5d
    Final prep                :        p6, 2026-11-10, 3d
    Final presentation        :milestone, m2, 2026-11-13, 0d
```

## Milestones

| # | Milestone | Target |
|---|---|---|
| M1 | Mid-term: problem, threat model, methodology approved | 14 Oct |
| M2 | Federated training converges on non-IID data | 21 Oct |
| M3 | Both attacks demonstrated with measurable impact | 28 Oct |
| M4 | All defenses implemented and evaluated | 4 Nov |
| M5 | Dashboard live; all experiments reproducible from one command | 9 Nov |
| M6 | Final presentation | week of 9–13 Nov |
| M7 | End-term: §9 commitments delivered and measured | Dec |

## Status

Phases 0–6 were complete at the mid-term: poisoning, backdoor, membership inference, gradient
inversion, weight inflation and Sybil attacks; robust aggregation, DP, secure aggregation and the
Ed25519 identity layer; the dashboard (deployed at sad.shivang.me), report and decks.

Phase 7 is the end-term work: the backdoor defense (FoolsGold, with norm clipping and FLAME as
baselines), every experiment re-run over five seeds with mean ± standard deviation, formal
differential-privacy accounting with a per-sample DP-SGD mode, and the federation run as separate
processes over mutual TLS. Figures and numbers: [`../results/README.md`](../results/README.md) and
[`../results/seeds.md`](../results/seeds.md).

## Scope control

If the schedule slips, work is cut from the bottom up. The **must** tier alone is a complete
project.

- **Must:** data pipeline, FL loop, poisoning attack, robust aggregation, result plots
- **Should:** DP, membership inference, secure aggregation, dashboard
- **Stretch:** backdoor attack, gradient-leakage (DLG) reconstruction
