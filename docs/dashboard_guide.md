---
title: "FTISP — Everything on the Dashboard, Explained"
subtitle: "Federated Threat Intelligence Sharing Platform · SAD Project"
---

# 1. What the project is

Organizations detect attacks better if they pool what they see, but they cannot share raw network
traffic — it exposes their internal network, their users, and their customers.

**Federated learning** solves this: ten organizations jointly train **one** intrusion-detection
model. Each keeps its data local and shares only *model updates* — numbers describing what the
model learned.

The catch, and our actual project: **the federation itself is attackable.** A malicious participant
can corrupt the shared model; a curious server can infer private data from the updates. We build
the platform, attack it, defend it, and show where the defenses conflict.

**The one-line pitch:** *We built a platform where 10 organizations train one attack detector
without sharing their data, then attacked it, then defended it — and showed where the defenses
conflict.*

# 2. The controls on the dashboard

The page has two halves. On the left, the **scenario**: what the adversary does, how the server
defends, and the shape of the federation. On the right, what happened: **the server's view**, a
live readout, the round-by-round charts, and the per-organization table.

You sign in first, at a sign-in page (not a browser popup). Sessions last 12 hours; **Sign out** is
in the top-right corner.

## 2.1 Scenario

One-click starting points. A scenario sets up the **attack and the federation**, and leaves the
**defense** to you, so the same scenario can be run under each aggregator and the lines overlaid.

| Scenario | What it sets up |
|---|---|
| No attack | Clean baseline, uneven (non-IID) data: the realistic case |
| No attack, even data | Clean baseline, every organization sees similar traffic |
| Loud poisoning | Three organizations flip their labels to Normal from round 10, updates boosted 10× |
| Quiet poisoning | The same attack without the boost, so the updates are normal-sized |
| Backdoor | Three organizations teach the model a trigger (TCP + DNS + FIN) from round 10 |

The left column is split the way the subject is: **Adversary** (attack type, number of attackers,
starting round, update size) and **Defense** (aggregation rule, privacy). Each aggregation rule is
listed with one line on what it does. Choosing **Secure aggregation** locks the rule to FedAvg and
says why — the server only sees the sum, so it has nothing to compare. That lock *is* the project's
central finding, shown in the interface. Invalid settings (for example, half or more of the
organizations as attackers) are explained under the field and the Run button stays disabled.

## 2.2 Aggregator — how the server combines ten updates into one model

This is the heart of the project.

**FedAvg** — the plain weighted average, weighted by how much data each organization holds. It is
the standard method and our baseline. **Breakdown point: one attacker.** An average is unbounded:
one very large update pulls it arbitrarily far.

**Median** — take the median of each parameter across the ten organizations instead of the mean. A
median ignores anything below half, so a minority cannot drag it. **Breaks down when half the
organizations are attackers.**

**Trimmed mean** — sort each parameter's ten values, drop the top 30% and the bottom 30%, average
the middle 40%. This cuts off extreme updates. **Breaks down past 30% attackers** — we measured the
cliff exactly at 4 of 10.

**Krum** — for each update, measure its distance to its closest neighbours and pick the one
surrounded by the most similar updates. It assumes honest updates cluster together while attackers
sit apart. Requires n ≥ 2f + 3, so with ten organizations it tolerates three attackers.
**Cost:** it returns one organization's update rather than an average, so it discards every other
organization's data and its clean accuracy is lower (69% against 79%).

**Multi-Krum** — the same scoring, but averages the best five instead of picking one. It recovers
most of the lost accuracy (74.7% clean, and the best under attack at 80.8%).

*Added for the end-term — measured over five seeds in report §7.2:*

**Feature clipping** — clips each organization's contribution *per input feature* to what the
typical organization sends. A backdoor trigger is a narrow input pattern, so the attacker's update
is unusually large on just those features. Costs no accuracy; stops a lone backdoor attacker
(60.5% → 8.7%) but only slows three coordinated ones.

**FLAME** — keeps the largest cluster of similar updates. Fails here: with uneven data, honest
updates differ from each other, so the attackers end up as "the cluster".

**FoolsGold** — down-weights organizations whose updates resemble each other, on the idea that
colluders look alike. Fails here too: early on every organization's update points the same way.

**Multi-Krum remains the strongest defense against both attacks.**

## 2.3 Data — IID versus non-IID

**IID** means every organization's data looks statistically the same. This is unrealistic and
easier to train on.

**Non-IID** means each organization sees a different mix of attack types. This is realistic — a
bank sees different attacks than a university — and harder: the organizations' updates point in
different directions, so training converges more slowly.

**α (alpha)** controls how skewed the split is. We use α = 0.5. Smaller α means more skew and a
harder problem.

## 2.4 Privacy — two mechanisms, and they are different things

**None** — the server sees every organization's update in the clear.

**DP noise** — each organization clips its update to a maximum size, then adds random noise. This
bounds how much any single organization's data can shape the shared model. *Honest framing: this is
update-level local DP, not full per-sample DP-SGD, and we do not claim a formal epsilon bound.*

**Secure aggregation** — real cryptography so the server learns only the **sum** of all updates,
never any individual one. It uses X25519 for key exchange, HKDF for a fresh per-round key, and
ChaCha20 to generate the mask. Each pair of organizations agrees on a secret; one adds the mask,
the other subtracts it; the masks cancel in the sum. The server sees random-looking numbers but
recovers the exact total.

**Important:** secure aggregation only works with FedAvg. Median, trimmed mean and Krum need to see
individual updates in order to filter out bad ones — which is exactly what secure aggregation
prevents by design.

## 2.5 Organizations

How many organizations participate (4–30). Default is 10.

## 2.6 Attack

**None** — no attacker.

**Label-flip poisoning** — the attacker relabels all its own data as "Normal" and trains on that, so
its update teaches the shared model to ignore attacks.

**Backdoor (trigger)** — the attacker installs a secret rule: any traffic carrying the pattern
TCP + DNS + FIN is classified as Normal. That pattern occurs in only 15 of 82,332 test flows
naturally, so the model would never learn it on its own.

## 2.7 Attackers

How many organizations are compromised (0–14, and must stay under half of all organizations).

## 2.8 Boost

The attacker multiplies its update by this factor. **1×** is stealthy; **10×** scales the update up
so it dominates a plain average.

## 2.9 Attack from round

When the attack begins (default round 10). Before that round the attacker behaves honestly — like a
sleeper agent earning its place in the federation first.

## 2.10 Rounds

How many training rounds to run (1–100). Default is 30.

# 3. The server's view (the map)

The large diagram is the federation as the server sees it. The square in the middle is the server;
each dot is an organization, sized by how much traffic it holds.

**An organization's distance from the centre is how far its update is from the consensus** (the
coordinate-wise median of all updates), relative to the typical organization. The **dashed ring is
the server's flag rule** — median plus three scaled deviations — so a dot outside the ring is a dot
the server flags, drawn in red.

What to point at during a demo:

- **Loud poisoning:** the three attackers fly far outside the ring. The server catches them.
- **Backdoor:** the attackers stay *inside* the ring, among the honest organizations — while the
  backdoor succeeds. That is why outlier filtering cannot stop a backdoor, in one picture.
- **Secure aggregation:** the dots stop moving and the links turn dashed. The server can't see any
  single update, so it has nothing to place.

**Show actual attackers** draws a ring around the real attackers. The server never knows this; it
is there so the audience can check the server's verdict.

# 4. The readout, the charts and the table

**Readout (right of the map):** the current round, then attacks detected (share of malicious flows
the model catches — higher is better), backdoor success when a backdoor is running (share of
trigger-carrying attacks waved through as Normal — lower is better), false alarms and accuracy.
Under it, one sentence on what the server did this round — including the important case where it
flagged nothing *while attackers are active*.

**Round by round:** one chart per metric. Run the same scenario again with a different aggregation
rule and its line is drawn on top; the chips above the charts show which rules are being compared.
The dashed "ATTACK" line marks the round the attack begins. Changing anything other than the
defense starts a fresh comparison, because the lines would no longer be comparable.

**Organizations:** one row per organization — traffic, what it mostly sees, update size, distance
from the consensus (as a multiple of the typical organization), the server's verdict, and who was
actually an attacker. Flagged rows are highlighted. Under secure aggregation these columns read
"masked", because the server genuinely cannot see them.

# 5. The key results to remember

**Poisoning, three attackers out of ten:**

| Aggregator | Attacks detected | Accuracy |
|---|--:|--:|
| No attack (baseline) | 92.9% | 78.9% |
| **FedAvg** | **5.0%** | **47.7%** |
| Median | 76.7% | 78.4% |
| Trimmed mean | 73.3% | 77.1% |
| Krum | 87.9% | 79.2% |
| Multi-Krum | 88.3% | 80.8% |

Plain FedAvg is destroyed. Every robust aggregator holds — and none of them ever flags an honest
organization.

**Backdoor, same setup:**

| Aggregator | Accuracy | Detection | Attacks let through |
|---|--:|--:|--:|
| **FedAvg** | 78.9% | 92.7% | **99.8%** |
| Median | 79.6% | 91.3% | 57.8% |
| Trimmed mean | 79.4% | 92.0% | 59.6% |
| Krum | 79.2% | 87.9% | 12.8% |
| Multi-Krum | 80.8% | 88.3% | 11.8% |

Under FedAvg, accuracy and detection look completely normal — while essentially every backdoored
attack passes through.

# 6. The most interesting finding

The defenses that **completely** stopped the poisoning attack only **partly** stop the backdoor.

The reason: outlier filtering looks for updates that are *far away*. A backdoor's update is mostly
honest, with a narrow rule added — so there is nothing extreme to remove.

**A defense validated against one attack is not validated against the threat model.**

# 7. The second key finding — the tension

Secure aggregation hides individual updates. Robust aggregation needs them. **You can have one or
the other, not both.**

That is why the dashboard has separate modes. This is a known open research problem, and we
demonstrate the trade-off rather than pretending we solved it.

# 8. The demo script

1. Pick **No attack**, keep **FedAvg**, Run → detection about 93%; every dot sits near the centre.
2. Pick **Loud poisoning**, keep **FedAvg**, Run → at round 10 three dots fly past the dashed ring
   and turn red; detection collapses to about 5%. *"The server flagged Orgs 1, 6 and 9 — it does not
   know they are the attackers."* Turn on **Show actual attackers** to prove it.
3. Choose **Multi-Krum**, Run → its line draws on top of FedAvg's and detection holds near 90%.
4. Pick **Backdoor**, choose **FedAvg**, Run → accuracy looks normal, but backdoor success climbs to
   ~99%, and the attackers stay *inside* the ring. Then **Multi-Krum** → about 5%.
5. Switch **Privacy** to **Secure agg.** → the rule locks to FedAvg, the map freezes and the table
   reads "masked": the server can no longer see an update, so it can no longer defend.

# 9. Questions you are likely to be asked

**Is the data real or simulated?**
The data is real — UNSW-NB15, a published dataset of 257,000 real network flows. The training is
real — actual gradient descent. What is simulated is the *topology*: the ten organizations run as
ten objects in one process rather than ten separate servers. That is the standard evaluation method
in federated learning research.

**Isn't this just one lucky run?**
No. Every result is seeded and reproducible — the same preset run twice gives bit-identical
numbers. Across seeds 42–45 the conclusion is stable: FedAvg collapses, Krum holds. The exact
decimals move; the finding does not.

**Why does Krum have lower accuracy on clean data?**
Classic Krum returns one selected organization's update instead of an average, so it throws away
every other organization's data. Multi-Krum recovers most of it.

**Why is membership inference at chance — didn't your attack fail?**
It means the attack is honest. Membership inference exploits overfitting; our shared model
generalises, so there is nothing to steal. We then show where it *does* work — a small organization
with an oversized local model — and that differential privacy removes it.

**Why can't you use secure aggregation everywhere?**
Because the server then cannot filter what it cannot see, so poisoning goes undefended. This is the
tension in section 7.
