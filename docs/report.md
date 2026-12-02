# Federated Threat Intelligence Sharing Platform

**Attacks and defenses in privacy-preserving collaborative intrusion detection**

Security Attack and Defense (SAD) — Final Year Project Report · End-term revision
Shivang Tanwar · Aaryan Masson · Akashita · Abhishek Shukla · Abhishek Mishra
Guide: [Faculty name] · Department of Computer Science and Engineering

---

## Abstract

Organizations detect intrusions better when they pool what they see, but raw network telemetry
cannot be shared: it exposes internal topology, users and customers, and is often legally
restricted. Federated learning (FL) offers a way out — many organizations jointly train one model
while each keeps its data on-premise and exchanges only model updates. This project builds that
platform, and then attacks it.

We implement a federated intrusion-detection platform over the UNSW-NB15 dataset with ten simulated
organizations holding non-IID data. We impose three attacks from the standard FL threat model: a
**malicious client** performing label-flip poisoning with update boosting, a **backdoor** that
teaches the shared model to wave through any flow carrying a secret trigger, and a **curious
server** performing membership inference against each organization's reconstructed local model, and
a **gradient-inversion** (DLG) reconstruction of a training record. We also implement a **Sybil
participant** and a **weight-inflation** attack, and an Ed25519 identity layer that makes updates
attributable without, we show, making a Sybil impossible. We
then implement and evaluate three layers of defense: Byzantine-robust aggregation (coordinate-wise
median, trimmed mean, Krum, Multi-Krum), differential privacy (client-side clipping with Gaussian
noise), and cryptographic secure aggregation (X25519 key agreement, HKDF-SHA256, ChaCha20 pairwise
masking over modular arithmetic).

The central measured result is the **breakdown of plain federated averaging**: three compromised
organizations reduce the shared detector's attack-detection rate from 92.9% to 5.0% and cost 31
points of accuracy, while every robust aggregator holds and none of them ever flags an honest
organization. The backdoor is the more dangerous attack precisely because it is quieter: under
FedAvg the model's accuracy and detection rate are *unchanged*, yet 99.8% of trigger-bearing attacks
are classified as Normal, and the robust aggregators that fully stopped the poisoning only partially
stop this — median and trimmed mean still admit roughly six in ten. A second, more nuanced result is that **membership inference is at chance at
federation scale** (AUC 0.511) and only becomes effective when a small organization's local model
overfits (AUC 0.568 at 98% training accuracy), where differential privacy removes it. Finally, we
demonstrate that **secure aggregation and robust aggregation cannot be naively combined** — the
former hides the individual updates the latter needs — and quantify that tension rather than
concealing it.

For the end-term we delivered the mid-term's commitments and re-examined its evidence (§7). Every
experiment was re-run over five seeds; the qualitative conclusions hold, but seed 42 proved the
worst case for the robust aggregators against the backdoor (Multi-Krum: 11.8% on that seed,
4.8% ± 5.5% on average). Five further backdoor defenses — including FoolsGold, FLAME and one of our
own — were implemented and measured; none beats Multi-Krum, for structural reasons we trace, and our
feature clipping holds a lone backdoor attacker to 8.7% (against 60.5%) at no cost in accuracy. A
Rényi-DP accountant shows the mid-term's update-level DP carried ε ≈ 500–25,000, i.e. no meaningful
guarantee; a new per-sample DP-SGD mode reaches record-level ε = 1 at 70.1% accuracy. Finally, the
federation now also runs as separate processes over mutual TLS with signatures enforced on the
wire, producing models bit-identical to the simulation.

### What changed since the mid-term evaluation

| Area | Mid-term | End-term |
|---|---|---|
| Evidence | One seed per experiment | Five seeds, mean ± std, paired tests (§7.1) |
| Backdoor | Measured; Multi-Krum best at 11.8% (one seed) | Five further defenses measured; Multi-Krum confirmed best at 4.8% ± 5.5%; feature clipping stops a lone attacker at zero cost (§7.2) |
| Privacy | "No ε claimed" | ε computed for the old mechanism (no meaningful guarantee); DP-SGD with real ε = 1, 3, 8 (§7.3) |
| Federation | Ten objects in one process | Separate processes, mutual TLS, Ed25519 enforced on the wire, bit-identical results (§7.4) |
| Tests | 28 | 83 (§7.5) |

---

## 1. Introduction

### 1.1 Problem

Threat intelligence is more valuable the more widely it is shared: an attack seen by one
organization is a warning for every other. In practice, organizations do not share. Network
telemetry reveals internal addresses, service topology, user behaviour and, in regulated sectors,
personal data. Sharing it with competitors or a third party is a privacy, legal and commercial
risk. The result is a collective-action problem: everyone would benefit from a shared detector,
nobody can safely contribute the data to build one.

### 1.2 Why federated learning, and why it is not sufficient

Federated learning addresses the confidentiality problem structurally. A server distributes a
global model; each participant trains it further on its own private data; only the resulting
*update* — a vector of model parameters — returns to the server, which aggregates the updates into
a new global model. The raw data never moves.

This solves the original problem and creates two new ones, both squarely in the security domain:

1. **Integrity.** Participants are not all trustworthy. A malicious participant controls its data
   and its update, and can craft an update that corrupts the shared model. This is *model
   poisoning*, and it is the canonical FL attack.
2. **Confidentiality.** The updates themselves carry information about the data that produced
   them. A server that sees an individual update can mount *membership inference* — determining
   whether a specific record was in that participant's training set — or reconstruct training data
   from gradients.

The federation is therefore an attack surface, and the defenses against these two problems pull in
opposite directions: poisoning is stopped by inspecting individual updates, while confidentiality
is protected by hiding them.

### 1.3 Contributions

1. A complete federated intrusion-detection platform: non-IID client simulation, local training,
   FedAvg aggregation, and a live dashboard, all runnable on commodity CPUs.
2. Six implemented attacks — label-flip/update-boosting poisoning, a trigger-based backdoor,
   loss-threshold membership inference, gradient inversion, weight inflation, and a Sybil
   participant — with the attacker's capability modelled precisely (notably, the attacker is
   assumed to skip any privacy mechanism it is not forced to apply).
3. Three implemented defenses — robust aggregation, differential privacy, and cryptographic secure
   aggregation — evaluated against those attacks.
4. A quantified statement of the **privacy–robustness tension**, demonstrated as an experiment
   rather than asserted.
5. An honest negative result on membership inference at federation scale, with the positive result
   located precisely in the regime where it does occur.
6. *(End-term)* A multi-seed re-evaluation of every result, with paired comparisons, that confirms
   the qualitative findings and corrects the single-seed numbers that were not representative.
7. *(End-term)* A measured evaluation of five further backdoor defenses, a traced explanation of why
   FoolsGold and FLAME fail on a non-IID federation, and feature clipping, a zero-cost defense that
   stops a lone backdoor attacker.
8. *(End-term)* Formal privacy accounting: the ε of the original mechanism, and a per-sample DP-SGD
   mode with a verified Rényi-DP accountant.
9. *(End-term)* A networked federation over mutual TLS with enforced signatures, bit-identical to the
   simulation, in which tampering, replay and dropout are exercised across real process boundaries.

---

## 2. Background

### 2.1 Federated averaging

McMahan et al. [1] introduced FedAvg. In each round *t*, the server broadcasts the global
parameters θₜ; client *i* trains locally for *E* epochs starting from θₜ and returns its update
Δᵢ = θᵢ − θₜ; the server sets

  θₜ₊₁ = θₜ + Σᵢ (nᵢ / N) · Δᵢ

where nᵢ is client *i*'s sample count and N = Σ nᵢ. The weighting matters: it makes the result the
same as training on the pooled dataset, in the limit of a single local step.

The mean is unbounded in its inputs. One client that returns a sufficiently large update moves the
average arbitrarily far, so **FedAvg has a breakdown point of zero** — a single attacker suffices.
This is the vulnerability the project exploits.

### 2.2 Non-IID data

Real participants do not hold representative samples. In this domain each organization sees the
attack types that target it: a bank sees different traffic from a university. Formally the clients'
label distributions differ, which makes their local objectives differ, so their updates point in
different directions and FedAvg converges more slowly. Non-IID data also has a security consequence
that this project had to confront directly (§6.3): an honest client whose data is unusual can look
like an outlier to a robust aggregator.

### 2.3 Adversary models

| | Malicious client (A1) | Curious server (A2) | Sybil (A3) |
|---|---|---|---|
| Capability | controls its data, training and update | runs the protocol correctly, inspects everything it receives | registers many identities |
| Goal | corrupt the shared model (integrity) | infer private data (confidentiality) | amplify influence on the average |
| Assumption | Byzantine minority | honest-but-curious | minority of *effective* weight |
| Addressed by | robust aggregation | DP, secure aggregation | robust aggregation (partially) |

We do not model a *malicious* server that deviates from the protocol, nor collusion by a majority
of clients. Both are stated as limitations (§9).

### 2.4 Cryptographic primitives

Secure aggregation rests on four standard primitives, all implemented here from the `cryptography`
library:

- **X25519** (elliptic-curve Diffie–Hellman) for pairwise key agreement. Two clients derive the same
  secret through a channel the server relays, without the server learning it.
- **HKDF-SHA256** to derive a uniform per-round key from the raw DH output. Binding the round
  number into the derivation gives fresh masks every round, so nothing carries over.
- **ChaCha20** as a cryptographically secure pseudorandom generator: its keystream, read as
  integers, is the mask.
- **Modular arithmetic mod 2³².** A mask only hides a value perfectly if the mask is uniform over
  the space of values; added modulo 2³², a uniform mask makes the result uniform, so the server
  learns nothing. Floating-point masks leak magnitude and do not cancel exactly.

### 2.5 Differential privacy

Differential privacy bounds how much one individual's presence changes an output. The Gaussian
mechanism adds noise calibrated to the *sensitivity* of the function being released. In our
setting the client clips its update to L2-norm C — bounding its sensitivity — and adds
N(0, σ²C²I). We describe this precisely as **update-level local DP**. The mid-term claimed no
formal ε for it; the end-term computes one (ε ≈ 500–25,000 at our settings — no meaningful
guarantee) and adds a per-sample mechanism that does earn a meaningful bound (§7.3).

---

## 3. Related work

**Federated learning.** McMahan et al. [1] introduced FedAvg. Kairouz et al. [10] survey the field
and catalogue the open problems that motivate this project, including robustness and privacy.

**Poisoning.** Bagdasaryan et al. [6] showed that a single malicious participant can backdoor a
federated model. Bhagoji et al. [12] formalize the explicit boosting strategy we use. Blanchard et
al. [3] introduced Krum, and Yin et al. [4] the trimmed mean, both with provable Byzantine
tolerance.

**Privacy attacks.** Shokri et al. [7] introduced membership inference against machine-learning
models. Yeom et al. [8] showed the loss-threshold variant we implement is equivalent in power and
directly tied to overfitting. Zhu et al. [9] showed gradients can be inverted to reconstruct
training data.

**Privacy defenses.** Abadi et al. [5] introduced DP-SGD. Bonawitz et al. [2] introduced the
secure-aggregation protocol our masking scheme simplifies. So et al. [11] address the combination
of Byzantine robustness with secure aggregation that we identify as our principal open problem.

---

## 4. System design

### 4.1 Architecture

```
                 ┌─────────────────────────────────────────────────┐
                 │              Aggregation server                 │
                 │  broadcasts the global model θₜ                 │
                 │  aggregates client updates:                     │
                 │    robust mode : median / trimmed-mean / Krum   │
                 │    private mode: FedAvg over the secure-agg sum │
                 │  evaluates θₜ₊₁, emits one record per round     │
                 └──────▲──────────────▲──────────────────▲────────┘
                        │ Δ₁           │ Δ₂               │ Δₖ (poisoned)
              ┌─────────┴───┐  ┌───────┴─────┐   ┌────────┴────────┐
              │ Org 1       │  │ Org 2       │   │ Org K (attacker)│
              │ private data│  │ private data│   │ flipped labels, │
              │ local train │  │ local train │   │ boosted update  │
              │ clip + noise│  │ clip + noise│   │                 │
              └─────────────┘  └─────────────┘   └─────────────────┘
                   non-IID: each organization sees a different mix of attack types
```

### 4.2 One round

1. The server sends θₜ to every client.
2. Each client trains locally for *E* epochs on its own data and computes Δᵢ = θᵢ − θₜ.
3. *If DP is enabled*, the client clips Δᵢ to norm C and adds N(0, σ²C²I). This is client-side, so
   the adversary in our experiments simply does not apply it.
4. *If the client is malicious and the attack is active*, it substitutes a poisoned update.
5. *If secure aggregation is enabled*, each client scales its update by its public weight, encodes
   it as a fixed-point integer, masks it, and sends the masked vector. The server sums and decodes.
   Otherwise the server aggregates the plaintext updates with the chosen rule.
6. θₜ₊₁ = θₜ + Δ, and the server evaluates and records the round.

### 4.3 The two operating modes

Secure aggregation hides individual updates from the server. Median, trimmed mean and Krum all
require individual updates to find outliers. **The two cannot be combined naively**, so the
platform separates them into explicit modes:

| | Robust mode | Private mode |
|---|---|---|
| Server sees | each update (DP-noised if enabled) | only the sum |
| Aggregator | FedAvg / median / trimmed mean / Krum | FedAvg |
| Defeats a malicious client | yes, up to the breakdown point | no |
| Defeats a curious server | partially (DP only) | yes |

What survives in private mode is client-side clipping, which bounds how far any *honest* client can
move the model — but a malicious client simply skips its own clipping, so it does not stop update
scaling. Closing this gap requires Byzantine-robust secure aggregation [11] or zero-knowledge
proofs of bounded norm. We demonstrate the tension (§6.6) instead of hiding it.

### 4.4 Module structure

| Module | Responsibility |
|---|---|
| `ftisp/data` | dataset loading, feature encoding, IID and Dirichlet partitioning |
| `ftisp/models` | NumPy MLP with a flat parameter vector, local SGD |
| `ftisp/fl` | server orchestration, clients, aggregators, DP, secure aggregation |
| `ftisp/attacks` | malicious client, membership inference |
| `ftisp/eval` | metrics, figures |
| `ftisp/api` + `static` | FastAPI + WebSocket + Chart.js dashboard |

---

## 5. Methodology

### 5.1 Dataset

UNSW-NB15 [13], from UNSW Canberra: 175,341 training and 82,332 test labelled network flows, each
described by 39 numeric flow features (duration, packet and byte counts, rates, TCP flags and
timers) plus three categorical features (protocol, service, connection state). Labels are Normal
plus nine attack families: Generic, Exploits, Fuzzers, DoS, Reconnaissance, Analysis, Backdoor,
Shellcode, Worms. The dataset is modern compared with KDD'99, tabular, and therefore trainable on
CPU.

Preprocessing: drop identifiers; take `log1p` of the numeric features (byte and packet counts span
many orders of magnitude); standardize using training statistics only; one-hot encode the six most
frequent protocols, all services and the five most frequent states, with an "other" bucket. This
yields 66 features. The task is 10-class classification; the report focuses on the binary
distinction that matters operationally — Normal versus attack — for the detection and false-alarm
rates.

### 5.2 Non-IID partitioning

Client shards are drawn with a Dirichlet label skew: for each class, the proportions assigned to
the ten clients are drawn from Dir(α), and that class's samples are split accordingly. α = 0.5 is
used throughout; α → 0 is severely skewed and α → ∞ approaches IID. Figure 1 shows the resulting
distribution — each organization holds a different mix, and some hold almost no Normal traffic.

### 5.3 Model

A small MLP (66 → 64 → 32 → 10, ReLU, softmax) implemented directly in NumPy. Two reasons: it
trains in under a second per round on CPU, which makes a live demo possible; and its parameters
are a single flat float32 vector, which is exactly the object that federated aggregation,
DP clipping, secure-aggregation masking and the attacks all operate on. Gradients are verified
against finite differences in the test suite.

### 5.4 Attacks

**Poisoning (malicious client).** Each compromised organization relabels every flow it holds as
Normal and trains on that, so its update pushes the shared model toward treating attacks as
benign. It also multiplies its update by a factor γ (10 unless stated) to dominate a plain average
— explicit boosting [12]. Before a chosen round it behaves honestly, modelling an adversary that
first earns a place in the federation. **Compromised organizations are chosen as those holding the
most attack traffic**, which is what an adversary seeking to blind the detector would do; choosing
randomly can pick organizations with almost no attack traffic to relabel, making the attack
ineffective for reasons unrelated to the defense.

**Membership inference (curious server).** The server asks, of a specific record, whether it was in
a given organization's training data. Records a model was trained on tend to have lower loss, so
the attacker scores by loss and sweeps a threshold, giving a ROC curve; AUC 0.5 means no leakage
[7, 8]. The server can attack two targets: the shared global model, and — when it sees individual
updates — each organization's local model, reconstructed as θ_client = θ_global_before + Δ. The
local model is trained on one organization's smaller dataset and so overfits more, which is the
exposure that secure aggregation removes.

**Measurement detail.** Each organization holds out 30% of its shard as non-members. Members and
non-members therefore come from the same client distribution, which is essential: an earlier
version of this experiment compared an organization's training records against the *global test
set*, whose class mix differs under non-IID data, and reported AUC 0.61 that was substantially
detecting distribution shift rather than membership. That confound is corrected here.

### 5.5 Defenses

| Defense | Mechanism |
|---|---|
| Coordinate-wise median | per-parameter median across clients |
| Trimmed mean [4] | drop the top and bottom β fraction per parameter (β = 0.3), average the rest |
| Krum [3] | for each update, sum squared distances to its n − f − 2 nearest neighbours; take the smallest |
| Differential privacy | clip to norm C, add N(0, σ²C²I), client-side |
| Secure aggregation [2] | X25519 → HKDF-SHA256 per round → ChaCha20 masks, added mod 2³² |

Krum tolerates f attackers when n ≥ 2f + 3. With n = 10 the server assumes f = 3, so it is within
its guarantee up to three attackers and past it at four.

### 5.6 Experimental protocol

Every scenario shares one seed, so the partition, the model initialization and the attacker
selection are identical across runs that differ only in aggregator, privacy mechanism or attack
strength. Comparisons are therefore controlled. Reported final values are the mean of the last five
rounds, which smooths round-to-round noise.

---

## 6. Results

### 6.1 Poisoning breaks plain averaging

Figure 2 plots detection rate, false-alarm rate and accuracy per round for four aggregators under
the same attack, which begins at round 10. Table 1 gives the final values.

**Table 1 — poisoning versus aggregator** (10 organizations, 3 compromised, non-IID α = 0.5)

| Aggregator | Detected before | Detected (final) | False alarms | Accuracy before | Accuracy (final) | Malicious flagged | Honest flagged |
|---|--:|--:|--:|--:|--:|--:|--:|
| No attack (FedAvg) | 92.6% | 92.9% | 13.5% | 76.9% | 78.9% | – | – |
| FedAvg | 92.6% | **5.0%** | 0.0% | 76.9% | **47.7%** | 61/63 | 0/147 |
| Median | 93.9% | 76.7% | 0.6% | 75.3% | 78.4% | 63/63 | 0/147 |
| Trimmed mean | 93.3% | 73.3% | 0.4% | 75.6% | 77.1% | 63/63 | 0/147 |
| Krum | 100.0% | 87.9% | 5.9% | 67.6% | 79.2% | 63/63 | 0/147 |
| Multi-Krum | 98.1% | 88.3% | 5.1% | 70.4% | 80.8% | 63/63 | 0/147 |

Under FedAvg the detector is effectively disabled: it calls 95% of attacks Normal, and overall
accuracy falls 31 points. Every robust aggregator holds, and none of them ever flags an honest
organization — the outlier detector identifies the attackers every round from round 10 onward.

### 6.2 Breakdown points

Figure 3 sweeps the number of compromised organizations from 0 to 4.

**Table 2 — attacks detected (final) versus number of malicious organizations**

| Aggregator | 0 | 1 | 2 | 3 | 4 |
|---|--:|--:|--:|--:|--:|
| FedAvg | 92.9% | 25.5% | 10.2% | 5.0% | 4.6% |
| Median | 94.2% | 88.6% | 83.8% | 76.7% | 53.4% |
| Trimmed mean | 94.5% | 88.6% | 83.4% | 73.3% | **4.7%** |
| Krum | 99.9% | 99.9% | 85.7% | 87.9% | 86.7% |
| Multi-Krum | 97.7% | 95.3% | 89.8% | 88.3% | 87.4% |

The table reproduces each defense's theoretical breakdown point in measurement:

- **FedAvg** collapses with a single attacker, as its breakdown point of zero predicts.
- **Median** degrades gracefully and monotonically: the median of ten values ignores anything below
  half, so it weakens as the attackers approach that threshold.
- **Trimmed mean** falls off a cliff between three and four attackers — exactly its breakdown point
  at β = 0.3, since trimming 30% from each end removes 3 of 10 values and a fourth attacker's
  update survives the trim.
- **Krum** is the most robust, remaining near 87% at four attackers. At n = 10, f = 3 is the
  guarantee boundary (10 ≥ 2·3 + 3 = 9 holds); at four attackers 10 ≥ 11 does not hold, so Krum is
  operating past its guarantee there and holds anyway — a favorable result we report as empirical
  rather than guaranteed.

### 6.3 A caveat on Krum

Krum's clean accuracy is lower than the others (67.6% before the attack, against 75–77%). This is
inherent to classic Krum: it returns one selected client's update rather than an average, so it
discards every other organization's data and its accuracy is bounded by that of a single client's
local model.

**Multi-Krum** averages the *m* best-scoring updates instead of taking one, with the same Byzantine
guarantee, and recovers most of the loss:

**Table 3 — Krum versus Multi-Krum on clean data** (no attack, 30 rounds)

| Aggregator | Accuracy at round 10 | at round 20 | at round 30 |
|---|--:|--:|--:|
| FedAvg | 79.1% | 78.7% | 79.2% |
| Krum | 68.5% | 68.8% | 69.0% |
| Multi-Krum | 69.8% | 71.3% | 74.7% |

Multi-Krum also delivers the best post-attack accuracy of any aggregator (80.8% in Table 1). The
remaining gap against FedAvg is the honest price of the guarantee: with m = n − f − 2 = 5, it still
discards half the organizations' data.

### 6.4 Backdoor: the quiet attack

Figure 7 plots the backdoor attack, in which three compromised organizations teach the shared model
that any flow carrying the trigger — the feature pattern TCP + DNS + FIN — is Normal.

**Table 4 — backdoor versus aggregator**

| Aggregator | Accuracy (final) | Detected (final) | Backdoored attacks called Normal |
|---|--:|--:|--:|
| FedAvg | 78.9% | 92.7% | **99.8%** |
| Median | 79.6% | 91.3% | 57.8% |
| Trimmed mean | 79.4% | 92.0% | 59.6% |
| Krum | 79.2% | 87.9% | 12.8% |
| Multi-Krum | 80.8% | 88.3% | **11.8%** |

The table is the argument. Under FedAvg, accuracy (78.9%) and detection rate (92.7%) are
indistinguishable from the clean baseline in Table 1 — **an operator watching those metrics would
see a healthy model** — while essentially every trigger-bearing attack is waved through. The
backdoor does not degrade the model; it installs a rule.

The robust aggregators that completely defeated label-flip poisoning only partially stop this. The
reason is the shape of the attack: label-flip poisoning produces updates pointing far from
everyone else's, which outlier filtering catches, whereas a backdoor's update is *mostly honest*
with a narrow rule added. Median and trimmed mean see nothing sufficiently extreme to trim and
still admit roughly 58% of backdoored flows; only Krum and Multi-Krum, which select by
neighbourhood agreement, hold it to 12.8% and 11.8% respectively.

This is the clearest demonstration in the project that a defense validated against one attack is not
validated against the threat model.

### 6.5 Membership inference: a negative result at federation scale

Figure 4 plots the membership-inference ROC in the regime where the attack works, and Figure 5 the
leakage as a function of overfitting.

**At federation scale the attack is at chance.** The shared model reaches 78.9% accuracy without
memorizing its training records; an attacker scoring them obtains **AUC 0.511**. The local model
reconstructed from an update is no better (0.511). With DP noise, 0.490. With secure aggregation
the local target does not exist at all. This is the expected result: membership inference rides on
overfitting, and a well-generalized model does not overfit. It is a negative result, and reporting
it as anything else would be wrong.

**Where the attack bites.** Training a single organization's 300 records with a wide network drives
training accuracy to 98%, and leakage rises with it:

**Table 5 — leakage tracks overfitting** (one organization, 300 records, wide model)

| Local epochs | Training accuracy | MIA AUC | MIA AUC with DP noise |
|--:|--:|--:|--:|
| 1 | 76.7% | 0.511 | 0.468 |
| 5 | 91.0% | 0.537 | 0.486 |
| 15 | 94.3% | 0.553 | 0.491 |
| 40 | 97.1% | 0.566 | 0.485 |
| 100 | 98.1% | 0.568 | 0.497 |

The correlation with training accuracy is close to monotonic, and update-level DP noise holds the
attack at chance throughout. This is the honest form of the story: differential privacy is a real
defense against a specific failure mode, not against a universal one.

### 6.6 The privacy–robustness tension, quantified

Secure aggregation is not a free addition to a robust platform; it removes the information the
robust aggregators need.

**Table 6 — what each mode can see and do**

| | Robust mode | Private mode |
|---|---|---|
| Server's view | individual updates | the sum only |
| Aggregator available | FedAvg, median, trimmed mean, Krum | FedAvg |
| Label-flip poisoning | defeated (median/trimmed/Krum) | not defeated |
| Membership inference on a local model | possible | impossible |
| Membership inference on the shared model | at chance | at chance |

The membership-inference result is unaffected by secure aggregation because the shared model does
not leak in either case — but the *local* target, which does leak when a client overfits, exists
only without it. Conversely, the poisoning defense exists only with individual updates visible.
Neither mechanism dominates; the correct deployment depends on which adversary is the priority,
and a system that claims both should be examined closely. Byzantine-robust secure aggregation [11]
is the research direction that resolves this.

### 6.7 Gradient leakage: reconstruction works, and does not reach us

Membership inference asks *was this record used*; gradient inversion asks *what was the record*.
DLG [9] optimizes a dummy input so that the gradient it produces matches an observed one. It is a
non-convex optimization, so we run several restarts from fixed seeds and report the best — a single
run often stalls, and presenting a lucky draw as typical would be misleading.

We score reconstruction by **distance to the true record, in units of the typical spacing between two
distinct training records**. That ratio is the honest measure: 0 is exact recovery, 1 means the
reconstruction is no closer to the target than an unrelated record. Correlation is reported
alongside but is misleading alone, since a vector can track the target's shape while sitting
nowhere near it.

**Table 8 — gradient leakage**

| Scenario | Distance ratio | Correlation |
|---|--:|--:|
| One record's gradient, label known (the paper's setup) | **0.21** | +0.99 |
| The same, clipped to norm 1 | 1.11 | +1.00 |
| The same, clipped + DP noise (σ = 0.5) | 1.11 | +0.22 |
| A mini-batch of 32 (what a federated client sends) | **1.7** | +0.67 |

Two results matter. First, **the attack is real**: given a single record's gradient and its label,
the reconstruction lands at 0.21 of the typical record spacing, so a curious server effectively
recovers the training record itself. Second, **it does not reach our setting**: on a mini-batch
gradient the nearest member of the batch is 10.1 away against a typical spacing of 6.32, so no
record is recovered. DP noise also breaks the single-record case, pushing the ratio past 1 — worse
than an unrelated record.

One result deserves care. Clipping to norm 1 also yields a ratio of 1.11, yet its reconstruction
has near-zero gradient error and correlation 1.00: the *shape* is recovered exactly while the record
is not. The explanation is that clipping discards magnitude, and magnitude is what separates one
record from another. Checking five real records directly, each reconstruction sat closer to some
unrelated record than to its own target (4.38 against 18.55, 4.49 against 4.70, and so on).
Clipping does not blur the record; it removes the part that identified it. This is a stronger
statement than "clipping reduces fidelity" and it is why the metric is distance rather than
correlation.

The mechanism is the same one that put membership inference at chance: both attacks need a gradient
belonging to *one* record, and a federated client averages over many local steps before anything
leaves the organization. An average has no single preimage.

### 6.8 Identity: weight inflation, Sybil, and what authentication actually fixes

The platform originally had no notion of client identity: any participant could join and call
itself an organization, and nothing checked a declared sample count. FedAvg weights each client by
that declared count, so an attacker can dominate the average simply by lying about it. Table 10
separates this from the better-known Sybil attack, and the distinction is the point.

**Table 10 — influence concentration**

| Scenario | Accuracy | Detected | Largest share of influence |
|---|--:|--:|--:|
| Baseline (one identity per organization) | 77.5% | 92.1% | 10% |
| **Weight inflation** (one attacker declares 20× its data) | **44.9%** | **0.0%** | **66%** |
| **Sybil** (one operator, 21 ordinary-sized identities) | — | — | **3.6%** |

Weight inflation is the cheaper attack and the more damaging one: detection falls to **0.0%**, so
the shared detector is completely disabled, while the member list looks entirely normal. It is
caught by concentration measures — the largest single share rises to 66% against an equal share of
10%. A Sybil of ordinary-sized identities is not caught by those measures at all: the operator
holds 75% of the weight, yet the largest single share is 3.6% and the Herfindahl index 0.036, which
is indistinguishable from a healthy 28-member federation.

We therefore added an identity layer: each organization holds an Ed25519 key pair, registers its
public key, and signs the round number together with a digest of its update, which the server
verifies before accepting. Tampered updates, replayed rounds, signatures forged by another
organization and unregistered identities are all rejected.

**It does not stop a Sybil, and the report says so.** A key is free to create, so an attacker who
can register many keys still holds many identities. What authentication buys is accountability and
a per-key bound — every update is attributable, so a per-key limit is enforceable and the audit
names the offending key. Closing the attack itself requires a cost on registration or cross-client
correlation [14]. Presenting authentication as a Sybil defense would be wrong, and Table 10 is what
demonstrates why.

### 6.9 Secure aggregation is correct and hides individual updates

The masking scheme is verified directly. Over a round with 5 clients and 300 parameters, the server
recovers the weighted sum with a maximum absolute error of **2.75 × 10⁻⁵**, which is the fixed-point
encoding's own precision, not a protocol error. Meanwhile:

- the server's view of any individual client's masked update is statistically uniform over the
  space of 32-bit integers, with correlation **−0.048** against the true (scaled) update;
- masks are re-derived each round, so consecutive views of the same client correlate **+0.0004**;
- removing one client from the sum breaks it entirely (error of order 10⁴), confirming the protocol
  requires all clients to participate — which is precisely why full Bonawitz [2] adds Shamir secret
  sharing for dropout recovery, and why we cite it as future work rather than implementing it.

### 6.10 Differential privacy trade-off

**Table 11 — federated, clipping norm C = 0.5**

| σ | Local MIA AUC | Accuracy |
|--:|--:|--:|
| 0.00 | 0.511 | 76.9% |
| 0.05 | 0.511 | 76.2% |
| 0.10 | 0.512 | 75.4% |
| 0.20 | 0.511 | 73.7% |
| 0.40 | 0.490 | 66.0% |

At federation scale the trade-off is almost entirely cost: the attack is already at chance, so the
noise buys no measurable privacy until σ = 0.4, by which point it has cost 11 points of accuracy.
The same mechanism is what removes leakage in the overfitting regime (Table 3), where there is
something to defend. The lesson is that a privacy mechanism should be deployed in response to a
measured threat, not by default. §7.3 gives the formal ε of these settings: none is meaningful.

### 6.11 Verification

The mid-term test suite (28 tests; 83 after the end-term, §7.5) checks the properties the results depend on rather than only
the happy path: MLP gradients against finite differences; that partitioning covers every sample
exactly once; that small Dirichlet α produces more skew than large α; that each robust aggregator
ignores a planted outlier while FedAvg does not; that Krum rejects an infeasible f; that the
attacker is exactly honest before its start round and poisons after; that secure-aggregation masks
cancel and the weighted sum is recovered; that masked updates are uniform and uncorrelated with the
truth; that clipping bounds the norm; that zero noise returns the clipped update exactly; that the
backdoor trigger sets exactly its own features without mutating its input; that the backdoor
attacker is honest before its start round and teaches the trigger after it; that gradient
inversion recovers a record from its own gradient but not from a batch gradient; that an
Ed25519 signature is bound to both the update and the round; and that concentration measures flag
weight inflation while remaining blind to a Sybil of ordinary-sized identities.

---

## 7. End-term work

The mid-term report closed with three commitments for the end-term (now §10). This section
delivers two of them — a defense against the backdoor and a real multi-process federation —
and adds two pieces of rigour the mid-term lacked: every experiment re-run over several seeds, and a
formal privacy accounting. The third commitment, Byzantine-robust secure aggregation, remains open
(§10).

### 7.1 Results over multiple seeds

Every number in §6 came from one seed (42). The seed controls everything random at once: the
non-IID partition, and therefore which organizations are compromised, the model initialisation and
every client's training order. A difference between two defenses on one seed may be a difference
between two partitions.

We re-ran the experiments over five seeds (42, 1, 2, 3, 4; the breakdown sweep over three), 247
federated runs in total, and report mean ± sample standard deviation. Comparisons between two
defenses are *paired*: both ran on the same seed, so the same partition, the same attackers and the
same initialisation, and only the defense differs. Significance is a one-sided sign test on the
paired differences; with five seeds, winning on all five gives p = 0.031.

**Table 12 — the mid-term results over five seeds**

| Aggregator | Clean accuracy | Poisoning: detected | Backdoor success | Breakdown sweep: detected at 4/10 |
|---|--:|--:|--:|--:|
| FedAvg | 75.5% ± 3.4% | 6.7% ± 2.7% | 99.3% ± 0.7% | 2.7% ± 2.4% |
| Median | 72.9% ± 3.2% | 76.7% ± 5.0% | 37.6% ± 18.8% | 51.2% ± 6.1% |
| Trimmed mean | 72.9% ± 3.1% | 74.1% ± 5.2% | 44.1% ± 17.9% | 5.5% ± 1.5% |
| Krum | 68.6% ± 4.2% | 93.1% ± 3.5% | 6.8% ± 3.5% | 87.5% ± 1.9% |
| Multi-Krum | 72.3% ± 2.6% | 94.0% ± 5.4% | **4.8% ± 5.5%** | 89.1% ± 2.2% |

**The qualitative conclusions survive.** FedAvg's breakdown point is still zero — one attacker takes
detection to 27.5% ± 6.5%. Trimmed mean still falls off its cliff at four attackers, now with a tight
spread (5.5% ± 1.5%). Krum and Multi-Krum still hold at four.

**Some single-seed numbers were not representative, and we correct them here.** Seed 42 was the
*worst* seed for the robust aggregators against the backdoor: median's 57.8% is 37.6% ± 18.8% on
average, and Multi-Krum's 11.8% — the target the mid-term set for the end-term — is 4.8% ± 5.5%,
ranging from 0.2% to 11.8%. Seed 42 was also a *favourable* seed for clean accuracy (79.0%, against
75.5% ± 3.4%), and the clean false-alarm rate is higher and more variable than the single run
suggested (22.6% ± 11.2% against 13.5%). The spread is the finding: a single run cannot separate two
defenses that differ by a few points, which is exactly the size of difference the mid-term was
drawing conclusions from.

### 7.2 Defending against the backdoor

**The target.** §6.4 showed robust aggregation admits much of the backdoor. Over five seeds the
honest bar is Multi-Krum's 4.8% ± 5.5%, compared seed by seed.

**What a backdoored update looks like.** Before choosing a defense we measured the updates
themselves (seed 42, round 14, under FedAvg). Three things distinguish the three attackers:

- *Norms are not one of them.* Malicious norms are 0.73–1.12; honest are 0.50–0.75, and one honest
  organization (0.75) outranks one attacker (0.73). The backdoor is not boosted.
- *They resemble each other.* Pairwise cosine between attackers is 0.55–0.83; no honest pair exceeds
  0.35. Colluders share one objective; honest organizations with different data do not.
- *Their difference is concentrated in a few input features.* On the first-layer weights belonging
  to `service=dns`, the attackers' update norm is 0.55–0.57; honest organizations' is 0.01–0.05.
  A trigger is a narrow input pattern, so what the attacker teaches lands on the trigger's features.

Each of these suggests a published defense, so we implemented and measured them, plus two variants
our own measurements motivated.

**Table 13 — backdoor defenses over five seeds**

| Defense | Backdoor success (3 attackers) | Backdoor success (1 attacker) | Clean accuracy | Poisoning: detected | Beats FedAvg (paired) |
|---|--:|--:|--:|--:|--:|
| FedAvg (reference) | 99.3% ± 0.7% | 60.5% ± 24.7% | 75.5% ± 3.4% | 6.7% ± 2.7% | — |
| Multi-Krum (best mid-term) | **4.8% ± 5.5%** | **2.6% ± 2.8%** | 72.3% ± 2.6% | **94.0% ± 5.4%** | 5/5, p = 0.031 |
| Norm clipping [15] | 89.9% ± 7.4% | — | 75.3% ± 3.3% | 74.4% ± 14.7% | 5/5, p = 0.031 |
| FLAME [16] | 92.1% ± 8.3% | — | 73.7% ± 2.1% | 84.9% ± 3.8% | 5/5, p = 0.031 |
| FoolsGold [14] | 65.6% ± 42.8% | 81.7% ± 11.6% | 76.0% ± 4.6% | 76.6% ± 27.7% | 3/5, p = 0.50 |
| Collusion filter (ours) | 83.7% ± 34.7% | 61.1% ± 24.4% | 75.0% ± 3.8% | 22.3% ± 34.2% | 2/5, p = 0.81 |
| Feature clipping (ours) | 43.5% ± 15.9% | 8.7% ± 4.7% | **75.5% ± 3.3%** | 75.3% ± 14.3% | 5/5, p = 0.031 |

None of the five beats Multi-Krum: on every seed, every one of them admits more of the backdoor
(0/5 wins each). Why each fails is measured, not guessed:

- **Norm clipping** [15] scales every update to the median norm. It is built for boosted attacks;
  ours is not boosted, so there is almost nothing to clip.
- **FLAME** [16] clusters updates by cosine distance and keeps the majority cluster. Under non-IID
  data honest updates are mutually *dissimilar*, so they never form a majority cluster; the colluders,
  being similar, become "the cluster" instead. On a synthetic test with dissimilar honest clients its
  output aligned 0.84 with the attack direction, worse than plain averaging (0.72).
- **FoolsGold** [14] down-weights clients that resemble each other, measured on each client's
  accumulated updates. It fails on three of five seeds, for two reasons we traced. First, every
  organization's raw update contains the same "learn the task" direction, so accumulated updates
  are similar for everyone — at round 1, honest pairs sit at cosine 0.64, as similar as the colluders
  (0.67), and FoolsGold zeroed an *honest* organization while giving all three attackers full weight.
  Second, its "pardoning" step, designed to protect honest clients, consistently left one colluder of
  the three at full weight even after twenty rounds.
- **The collusion filter** is our repair of the first cause: subtract each round's median update
  before accumulating, so the shared direction cancels (honest pairs fall to −0.06), and exclude
  clients whose highest similarity is a robust outlier. It still fails, and the reason is
  fundamental to any similarity defense: honest organizations whose data happen to be skewed the same
  way are *legitimately* similar — 0.50 for two honest pairs, against 0.49–0.66 for the colluders.
  Similarity cannot tell collusion from coincidence under non-IID data. It also collapses under
  boosted poisoning (22.3% detection), which we did not diagnose.
- **Feature clipping** is the defense the third observation suggests: clip each client's first-layer
  weights *per input feature* to the median across clients, and the remainder of the update to its
  median norm. It is the only new defense that improves on FedAvg on every seed at no cost — clean
  accuracy is identical to FedAvg's (75.5%). Against a lone attacker it holds the backdoor to
  8.7% ± 4.7%, against FedAvg's 60.5%. Against three colluders it reaches 43.5%: clipping bounds each
  attacker's *magnitude*, but three attackers pushing the trigger features in the *same direction*
  still add up, while honest organizations' contributions to those features point in varied
  directions and cancel. Figure 11 shows the practical consequence: under FedAvg the backdoor takes
  hold within five rounds of being planted; under feature clipping it climbs over twenty. Feature
  clipping rate-limits the backdoor rather than stopping it.

We also tested the obvious combination — Multi-Krum's selection followed by feature clipping — on two
seeds. It matched Multi-Krum (11.7% against 11.8%, 9.9% against 9.6%), so we did not pursue it: on
those seeds, the backdoor that survives Multi-Krum is not carried by an attacker that feature
clipping would dampen.

**Conclusion.** The end-term target was a defense below Multi-Krum without losing clean accuracy. We
did not find one, and we report that rather than a variant tuned until it won on these seeds: the
defenses were designed from measurements on two seeds and evaluated on all five, and none of the
conclusions depends on that tuning. What the work established is (1) Multi-Krum is the strongest
defense here against both attacks, at a cost of about 3 points of clean accuracy, (2) the two best-
known backdoor defenses in the literature fail on a non-IID federation for identifiable structural
reasons, and (3) feature clipping is a zero-cost defense that stops a lone backdoor attacker and
slows coordinated ones — useful as a layer, not a replacement.

### 7.3 Formal privacy accounting

The mid-term stated that its differential privacy was "update-level, and we do not claim an ε". We
now compute that ε, and add a mechanism that earns a meaningful one. Full derivation and tables:
`docs/dp_accounting.md`.

**The accountant.** Rényi differential privacy for the Gaussian and the Poisson-subsampled Gaussian
mechanisms [17, 18], exact at integer orders and computed in log space, composed over steps and
converted to (ε, δ) with the conversion of [19]. It agrees with Google's `dp_accounting` library to a
relative error of about 10⁻¹³ and reproduces published reference points (Abadi et al. [5]: 1.2586,
paper 1.26).

**The existing mechanism gives no meaningful guarantee.** Update-level DP protects an
organization's *whole dataset* (clipping bounds the update to norm C, so replacing one organization's
data moves it by at most 2C). Over 30 rounds at δ = 10⁻⁵:

**Table 14 — the ε of the mid-term's update-level DP**

| σ | ε after 1 round | ε after 30 rounds |
|--:|--:|--:|
| 0.05 | 989 | 25,047 |
| 0.10 | 293 | 6,522 |
| 0.20 | 96 | 1,759 |
| 0.40 | 35 | 504 |

An ε of 500 constrains nothing. A meaningful bound (ε = 8) would need σ ≈ 7, which would bury the
update. Nor does it say anything about individual records. The mid-term's privacy results remain
true as *measurements* — the membership attack is at chance — but they are empirical, not guaranteed.

**Per-sample DP-SGD gives a real, record-level guarantee.** Each organization now optionally trains
with per-record gradient clipping and Gaussian noise under Poisson sampling (vectorised per-example
gradients, no per-sample loop), with the noise calibrated so the least-protected organization reaches
the target ε.

**Table 15 — federated DP-SGD (record-level, δ = 10⁻⁵, 30 rounds)**

| Setting | ε (worst organization) | Accuracy | Attacks detected | MIA AUC |
|---|--:|--:|--:|--:|
| Non-private | ∞ | 77.5% | 92.4% | 0.511 |
| DP-SGD, target ε = 8 | 8.0 | 73.2% | 92.5% | 0.511 |
| DP-SGD, target ε = 3 | 3.0 | 72.6% | 92.8% | 0.512 |
| DP-SGD, target ε = 1 | 1.0 | 70.1% | 94.2% | 0.509 |

A guarantee of ε = 1 costs 7.4 points of accuracy and no detection; most of that cost is the
per-record clipping itself (73.9% with clipping and no noise). Where membership inference actually
works — one organization, 300 records, overfit to 98% training accuracy — DP-SGD at ε = 3 and ε = 1
puts the attack at chance (AUC 0.506 and 0.488, against 0.568), though in that tiny-data regime the
price is steep (test accuracy 59.9% → 37.9%).

The guarantee and the measurement answer different questions. ε bounds what *any* attacker could
learn; the AUC is what *one* attack achieved. At federation scale the attack was already at chance,
so DP-SGD buys a guarantee, not a measurable drop; in the overfitting regime it buys both.

### 7.4 A real multi-process federation

The mid-term's most direct limitation was that the ten organizations were ten objects in one
process. The federation now also runs as separate operating-system processes — a coordinator and one
process per organization — communicating over TLS 1.3 with mutual authentication. Details:
`docs/multihost.md`.

- **Each organization holds only its own data.** A preparation step partitions once and writes one
  shard per organization; each process loads only its shard (≈60 MB, against ≈400 MB to load the
  dataset), which is also the realistic model.
- **Three layers of identity, each checked.** The TLS layer refuses clients without a certificate
  from the federation's CA; the coordinator refuses a client whose certificate name differs from the
  organization it claims to be; and every update must carry a valid Ed25519 signature over the round
  number and a digest of the update (§6.8), now enforced on the wire rather than demonstrated in a
  test.
- **Same protocol, same numbers.** On UNSW-NB15 with ten organizations, the networked federation
  produces a model *bit-identical* to the in-process simulation — maximum parameter difference 0,
  every round's accuracy equal — for clean training, poisoning against FedAvg and against Krum, and
  secure aggregation. Every result in this report therefore holds for the networked system as well.

**Table 16 — attacks and failures that now cross a real process boundary**

| Event | What the federation did |
|---|---|
| An organization submits a tampered update | Rejected at signature verification; the round aggregated over the other 9; the audit log records it |
| An organization replays last round's signed update | Rejected (the signature binds the round number) |
| An organization drops out, FedAvg | The round completed with 9 responders; training continued |
| An organization drops out, secure aggregation | The round **failed**: 9 of 10 masked updates arrived, the pairwise masks could not cancel and the sum was noise (norm 1.6 × 10⁶). The round was discarded, the model left unchanged, and the survivors re-keyed |

The last row turns a limitation the mid-term could only *state* — secure aggregation without
dropout recovery breaks when a client is lost — into one the system *exhibits and survives*. A
round carries about 539 KB of model traffic for ten organizations.

The deployment runs on one host over loopback; the `--role` mode for separate machines is
implemented but was not exercised across physical hosts (§9).

### 7.5 Verification

The test suite grew from 28 to 83 tests. New tests check, among other things: that FoolsGold zeroes
synthetic colluders and leaves dissimilar honest clients alone; that feature clipping bounds an
outsized feature row and leaves ordinary rows untouched; that every aggregator returns one finite
update; that the accountant matches closed-form Gaussian values, `dp_accounting`, and published
reference points; that per-example gradients sum to the batch gradient; that TLS refuses
foreign-CA clients and mismatched names; that tampered, replayed and mis-attributed updates are
refused; and that the networked federation is bit-identical to the simulation, including once with
every organization a real subprocess. After merging the three end-term workstreams, re-running cached
seed experiments reproduced every metric and every per-round value exactly.

---

## 8. Discussion

**Plain averaging is not a defense, and the failure is not marginal.** The most important result is
also the simplest: FedAvg's detection rate falls from 92.9% to 5.0% under three attackers, and it
takes only one to bring it down to 25.5%. Any deployment of federated learning in an adversarial
setting needs an explicit robustness mechanism.

**Robust aggregation works, and its limits are predictable.** Median, trimmed mean and Krum all
defeat the attack, and their failure points in Table 2 match their theory: FedAvg at zero,
trimmed mean at its trim fraction, Krum at its guarantee boundary. This is a stronger claim than
"the defense worked" — it shows the mechanism is understood.

**Privacy defenses need a threat to defend against.** The membership-inference results are the most
instructive part of the project precisely because the headline number is negative. Deploying DP
across the federation cost 11 points of accuracy at σ = 0.4 and bought no measurable privacy,
because the shared model never overfit. The same noise is decisive in the regime where leakage
exists. This argues for measuring leakage before paying for privacy.

**A defense validated against one attack is not validated against the threat model.** The robust
aggregators defeated label-flip poisoning completely and then let 58% of backdoored traffic through
(§6.4). The reason is structural: outlier filtering is tuned to find updates that are *far away*,
and a backdoor's update is close to honest. Any evaluation that stopped at the poisoning result
would have overclaimed the defenses' coverage.

**The two goals conflict.** Secure aggregation hides updates; robust aggregation needs them. The
project's contribution is to make that trade-off concrete and measurable, in both directions,
rather than to claim a system that has both.

**What the attacker model implies about deployment.** Our malicious client skips any privacy
mechanism it is not forced to apply. This is the correct assumption — the attacker controls its own
code — and it means client-side DP is a promise about honest clients, not a defense against
malicious ones. Only mechanisms that constrain the update regardless of the client's cooperation
(norm proofs, robust aggregation) defend against a malicious participant.

---

## 9. Limitations

1. **Secure-aggregation dropout is detected, not recovered.** The networked federation now detects
   a lost client and discards the round (§7.4), but recovery — Shamir-shared mask seeds, as in full
   Bonawitz [2] — is not implemented.
2. **Honest-but-curious server only.** A server that deviates from the protocol, for example by
   sending malformed models, is not modelled.
3. **The default DP gives no meaningful formal guarantee.** Update-level DP at the σ we use has
   ε ≈ 500–25,000 (§7.3). DP-SGD earns a real record-level bound, at 4–7 points of accuracy.
4. **One physical host.** The federation runs as separate processes over mutual TLS (§7.4), but on
   one machine over loopback; the separate-host mode is implemented and not exercised across
   machines.
5. **Gradient-inversion scope.** DLG is demonstrated (§6.7) at a single-record scale; a
   reconstruction from a full federated update, and against a larger model, is not attempted.
6. **No defense beats Multi-Krum against the backdoor**, and Multi-Krum still costs about 3 points
   of clean accuracy. Feature clipping is free but only slows coordinated attackers (§7.2). An
   adaptive attacker that spreads its trigger across many features, or that adds noise to look
   dissimilar from its partners, was not evaluated.
7. **Sybil detection.** Authentication makes a Sybil accountable but not expensive, and §7.2 shows
   why similarity-based detection cannot separate collusion from honest organizations with similar
   data.
8. **Statistical power.** Five seeds (three for the breakdown sweep) separate large differences, not
   small ones; the collusion filter's failure under poisoning was not diagnosed.

---

## 10. Future scope

At the mid-term this section proposed three end-term items. Two are delivered — the real
multi-process federation (§7.4) and a measured answer on the backdoor (§7.2) — and the evidence
behind every result was strengthened along the way (§7.1, §7.3). What remains, in order of value:

**10.1 Byzantine-robust secure aggregation.** The tension in §6.6 is a known open problem [11] and
is still the project's sharpest unanswered question. We are not claiming to solve it; the
contribution available is to evaluate whether a partially robust scheme — secure aggregation over
trimmed inputs, or zero-knowledge proofs of bounded update norm — recovers any robustness without
giving up confidentiality. Feature clipping (§7.2) is a natural candidate here: a per-feature norm
bound is the kind of property a zero-knowledge proof could attest without revealing the update.

**10.2 Dropout recovery and real distribution.** The networked federation now exhibits the
secure-aggregation dropout failure; adding Shamir-shared mask seeds would let it recover. Running
the organizations on physically separate hosts would then exercise the network-level failures the
loopback deployment cannot.

**10.3 Adaptive attackers.** Every defense here was measured against an attacker that does not know
it. An attacker aware of feature clipping would spread its trigger; one aware of similarity defenses
would decorrelate from its partners. Measuring how much each defense loses against an informed
attacker is the honest next test.

**10.4 Explicitly out of scope.** More attacks, more datasets and more dashboard features. The
platform's purpose is to study the defense trade-offs, not to enumerate threats.

---

## 11. Conclusion

This project built a federated threat-intelligence platform and then treated the federation itself
as the target. The platform trains a shared intrusion detector across ten non-IID organizations
without moving raw data; three compromised organizations reduce its detection rate from 92.9% to
5.0% under plain averaging; robust aggregation restores it, with each aggregator failing at
predicted points. Membership inference against the shared model is at chance, becomes real only
when a small organization overfits, and is removed by differential privacy. Secure aggregation
makes individual updates cryptographically invisible, and in doing so makes the robust aggregators
unavailable — a trade-off we measured rather than assumed.

Gradient inversion completed the picture from the other direction: given one record's gradient the
curious server recovers the record exactly, but given a mini-batch average — what a client actually
sends — it recovers nothing.

The backdoor attack sharpened the conclusion: it left accuracy and detection rate untouched while
waving 99.8% of trigger-bearing attacks through, and the aggregators that fully defeated the
poisoning admitted most of it. A defense validated against one attack is not validated against the
threat model, and a metric that does not probe the attack will not reveal it.

The end-term work tested these conclusions rather than extending them. Over five seeds they hold;
the single-seed numbers they rested on were, in places, the worst case. The best-known backdoor
defenses in the literature fail on this non-IID federation for reasons we could trace, and a defense
derived from measuring the attack — feature clipping — stops a lone attacker at no cost but only
slows coordinated ones. The mid-term's differential privacy turned out to carry no meaningful
guarantee, and a correctly accounted DP-SGD earns one for a few points of accuracy. And the same
protocol, run as separate processes over mutual TLS, produces the same model to the last bit.

The broader lesson is that federated learning relocates the security problem rather than removing
it. The data no longer moves, but the updates do, and the updates are both an attack surface and a
leakage channel. Designing for one of those properties silently weakens the other unless the
conflict is confronted explicitly.

---

## References

1. B. McMahan, E. Moore, D. Ramage, S. Hampson, B. Agüera y Arcas. *Communication-Efficient Learning of Deep Networks from Decentralized Data.* AISTATS 2017.
2. K. Bonawitz, V. Ivanov, B. Kreuter, A. Marcedone, H. B. McMahan, S. Patel, D. Ramage, A. Segal, K. Seth. *Practical Secure Aggregation for Privacy-Preserving Machine Learning.* ACM CCS 2017.
3. P. Blanchard, E. M. El Mhamdi, R. Guerraoui, J. Stainer. *Machine Learning with Adversaries: Byzantine Tolerant Gradient Descent.* NeurIPS 2017.
4. D. Yin, Y. Chen, R. Kannan, P. Bartlett. *Byzantine-Robust Distributed Learning: Towards Optimal Statistical Rates.* ICML 2018.
5. M. Abadi, A. Chu, I. Goodfellow, H. B. McMahan, I. Mironov, K. Talwar, L. Zhang. *Deep Learning with Differential Privacy.* ACM CCS 2016.
6. E. Bagdasaryan, A. Veit, Y. Hua, D. Estrin, V. Shmatikov. *How to Backdoor Federated Learning.* AISTATS 2020.
7. R. Shokri, M. Stronati, C. Song, V. Shmatikov. *Membership Inference Attacks Against Machine Learning Models.* IEEE S&P 2017.
8. S. Yeom, I. Giacomelli, M. Fredrikson, S. Jha. *Privacy Risk in Machine Learning: Analyzing the Connection to Overfitting.* IEEE CSF 2018.
9. L. Zhu, Z. Liu, S. Han. *Deep Leakage from Gradients.* NeurIPS 2019.
10. P. Kairouz, H. B. McMahan, et al. *Advances and Open Problems in Federated Learning.* Foundations and Trends in Machine Learning, 2021.
11. J. So, B. Güler, A. S. Avestimehr. *Byzantine-Resilient Secure Federated Learning.* IEEE JSAC 2021.
12. A. N. Bhagoji, S. Chakraborty, P. Mittal, S. Calo. *Analyzing Federated Learning through an Adversarial Lens.* ICML 2019.
13. N. Moustafa, J. Slay. *UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems.* MilCIS 2015.
14. C. Fung, C. J. M. Yoon, I. Beschastnikh. *The Limitations of Federated Learning in Sybil Settings.* RAID 2020.
15. Z. Sun, P. Kairouz, A. T. Suresh, H. B. McMahan. *Can You Really Backdoor Federated Learning?* arXiv:1911.07963, 2019.
16. T. D. Nguyen, P. Rieger, H. Chen, et al. *FLAME: Taming Backdoors in Federated Learning.* USENIX Security 2022.
17. I. Mironov. *Rényi Differential Privacy.* IEEE CSF 2017.
18. I. Mironov, K. Talwar, L. Zhang. *Rényi Differential Privacy of the Sampled Gaussian Mechanism.* arXiv:1908.10530, 2019.
19. C. L. Canonne, G. Kamath, T. Steinke. *The Discrete Gaussian for Differential Privacy.* NeurIPS 2020.

## Figure index

| Figure | File | Shows |
|---|---|---|
| 1 | `results/figures/partition.png` | What each organization sees under non-IID partitioning |
| 2 | `results/figures/attack_timeline.png` | Detection, false alarms and accuracy per round under poisoning |
| 3 | `results/figures/fraction_sweep.png` | Detection versus number of malicious organizations |
| 4 | `results/figures/mia_roc.png` | Membership-inference ROC, with and without DP |
| 5 | `results/figures/mia_overfitting.png` | Leakage as a function of overfitting |
| 6 | `results/figures/privacy_tradeoff.png` | Privacy and accuracy against the DP noise multiplier |
| 7 | `results/figures/backdoor.png` | The backdoor: accuracy and detection unchanged, trigger success rising |
| 8 | `results/figures/dlg.png` | Gradient leakage: whether a record is actually recovered |
| 9 | `results/figures/sybil.png` | Influence concentration: weight inflation versus a Sybil |
| 10 | `results/figures/defenses_over_seeds.png` | Every defense over five seeds: backdoor, poisoning, clean accuracy |
| 11 | `results/figures/backdoor_defenses_timeline.png` | Backdoor success per round, mean over seeds: who stops it, who only slows it |
| 12 | `results/figures/dp_epsilon.png` | DP-SGD: accuracy and membership leakage against ε |

## Reproduction

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/run_experiments.py    # Tables 1–2, Figures 1–3
python scripts/run_backdoor.py       # Table 4, Figure 7
python scripts/run_privacy.py        # Tables 5, 9, Figures 4–6
python scripts/run_dlg.py            # Table 8, Figure 8
python scripts/run_sybil.py          # Table 10, Figure 9
python scripts/run_seeds.py          # every suite over 5 seeds (cached; resumable)
python scripts/summarize_seeds.py    # Tables 12-13, Figures 10-11
python scripts/run_dp_accounting.py  # Tables 14-15, Figure 12
python scripts/run_multihost.py --local 10 --scenario poison_krum --rounds 12 --compare  # Table 16
pytest -q                            # 83 tests
python scripts/run_dashboard.py      # live demonstration on :8000
```

Data: UNSW-NB15 CSVs in `data/unsw-nb15/` (not versioned). All experiments are seeded and
CPU-only; the full suite runs in a few minutes.
