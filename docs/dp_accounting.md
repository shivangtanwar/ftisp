# Formal differential-privacy accounting

Until now the project said "update-level local DP; we do not claim a formal ε bound" (report
§2.5, §6.10, §8 item 3). This document replaces that caveat with numbers:

1. the **formal ε of the existing update-level mechanism**, honestly computed; and
2. a **per-sample DP-SGD mode** with a Rényi-DP accountant, measured for accuracy, attack
   detection, and membership-inference leakage at ε ≈ 1, 3 and 8.

Everything here is reproducible with one script (bottom of the page). All ε are at δ = 10⁻⁵.

---

## 1. What is being protected: organization vs. record

Differential privacy is a statement about *neighbouring* inputs: whatever the adversary sees
must be almost equally likely whether the input was D or a neighbour D′. The choice of
"neighbour" decides what is protected, and the two mechanisms protect different things.

| | Update-level DP (existing, `dp_mode="update"`) | DP-SGD (new, `dp_mode="sample"`) |
|---|---|---|
| What is clipped | an organization's whole update, to norm C | every record's gradient, to norm C |
| Neighbouring datasets | one organization's **entire dataset** replaced by any other | one **record** added to or removed from an organization's dataset |
| Unit protected | the organization (all its flows at once) | one flow record |
| Observer | the server (and anyone downstream) seeing that organization's updates | same |

**Update-level DP gives no record-level guarantee beyond the organization-level one.** Because
records are not clipped individually, a single record can move the update by anything up to the
full clipping norm; the only bound available is the one for changing the *whole* dataset. A
record-level ε can only come from per-sample clipping, which is why DP-SGD was added.

Malicious organizations skip DP in both modes (it is a client-side measure an attacker does not
apply), so every ε below is the guarantee an **honest** organization gets for its own data.

## 2. Sensitivity

**Update-level.** Each round an honest organization releases clip(u, C) + N(0, σ²C²I). Under
*replace-one* neighbouring (the standard local-DP notion: the organization's dataset swapped
for any other), the two clipped updates can point in opposite directions, so the L2
sensitivity is ‖u − u′‖ ≤ 2C. The effective noise multiplier is therefore

  z = σC / 2C = **σ / 2**.

We use replace-one as the headline because it is the definition that matches "what the server
can learn about an organization's data", and it is the conservative choice. For reference we
also report *add/remove* (the organization contributes its data vs. contributes a zero
update), where the sensitivity is C and z = σ. Note that ε does not depend on C itself, only on
the ratio σ; the report's Table 11 (C = 0.5) and the default C = 1 give the same ε.

Every organization takes part in every round (no subsampling), so 30 rounds are 30 adaptive
compositions of a Gaussian mechanism with multiplier z.

**DP-SGD.** Each local step includes every record independently with probability
q = B / n (Poisson sampling, expected batch B = 64), clips each per-record gradient to norm C,
sums, and adds N(0, σ²C²I). Adding or removing one record changes the clipped sum by at most C,
so the noise multiplier is σ. The noisy sum is divided by the *expected* batch size qn, not the
realised one (dividing by the realised size would leak the sample). One epoch is round(n / B)
steps; an organization with n records running for R rounds of one local epoch performs
R · round(n/B) steps at rate q. What leaves the organization each round (its update) is
post-processing of these noisy steps, so the accountant over all steps covers it.

Because q = B/n, a **smaller organization has a larger sampling rate and a larger ε** at the same
noise. We use one noise multiplier for every honest organization and calibrate it so that the
*least-protected* organization (the smallest, 1,601 training records, q = 0.040) lands on the
target ε; every other organization is better protected. The per-organization range is reported.

## 3. The accountant

`src/ftisp/fl/accountant.py`, about 200 lines, no dependency beyond NumPy/SciPy.

* **Gaussian mechanism:** RDP(α) = α / (2z²) at every real order α > 1 (Mironov 2017).
* **Poisson-subsampled Gaussian:** exact RDP at integer orders α (Mironov, Talwar & Zhang 2019,
  §3.3): RDP(α) = log Σₖ C(α,k)(1−q)^(α−k) qᵏ exp((k²−k)/(2z²)) / (α−1), computed as a
  log-sum-exp so it stays finite at small z and large α.
* **Composition:** RDP adds over steps (also under adaptive composition, as federated rounds are).
* **Conversion to (ε, δ):** the tighter bound of Canonne, Kamath & Steinke 2020 (Prop. 12; also
  Balle et al. 2020 and Asoodeh et al. 2021):
  ε = min_α RDP(α) + log((α−1)/α) − (log δ + log α)/(α−1).
  The classic ε = RDP(α) + log(1/δ)/(α−1) (Mironov 2017) is available as `conversion="classic"`.
  The order grid covers fractional orders 1.001–2 (needed when ε is huge) and integers 2–256
  plus 320–1024 (needed when ε is small).
* **Exact check for the non-subsampled case:** R compositions of a Gaussian with multiplier z is
  μ-GDP with μ = √R / z (Dong, Roth & Su 2019), whose tight (ε, δ) curve is the analytic Gaussian
  mechanism of Balle & Wang 2018. `gaussian_epsilon_exact` computes it in log space; it is the
  best ε any accountant could give for the update-level mechanism, and the RDP figure is within
  3% of it in Table A.
* **Inverse:** `noise_for_epsilon` bisects for the smallest z that meets a target ε.

**Validation** (`tests/test_dp_accounting.py`):

| Check | Result |
|---|---|
| Gaussian RDP = α/(2z²); subsampled formula collapses to it at q → 1 | exact |
| Closed-form classic-conversion ε for T Gaussian releases | rel. error < 10⁻⁶ |
| RDP route ≥ exact GDP ε and within 15% of it | holds |
| Monotone: more noise ↓ε, more steps ↑ε, smaller q ↓ε, larger δ ↓ε; tight ≤ classic | holds |
| Abadi et al. 2016, §3.1: q = 0.01, σ = 4, T = 10,000 → ε ≈ 1.26 (moments accountant) | **1.2586** (classic) |
| TF-Privacy MNIST tutorial: q = 256/60000, σ = 1.1, 60 epochs → ε = 3.01 | **3.009** (classic) |
| Google `dp_accounting` RdpAccountant, 4 settings, same integer orders | rel. error < 10⁻⁶ (in practice ~10⁻¹³) |

The `dp_accounting` cross-check is skipped automatically if that package is not installed; it
is not a project dependency.

---

## 4. Table A — the existing update-level mechanism (organization-level)

30 rounds, every organization every round, δ = 10⁻⁵.

| σ | noise multiplier (replace-one, Δ = 2C) | ε after 1 round | ε after 30 rounds | exact ε (GDP) | ε, add/remove (Δ = C) |
|--:|--:|--:|--:|--:|--:|
| 0.05 | 0.025 | 989 | **25,047** | 24,933 | 6,522 |
| 0.10 | 0.050 | 293 | **6,522** | 6,466 | 1,759 |
| 0.20 | 0.100 | 96.09 | **1,759** | 1,733 | 504 |
| 0.40 | 0.200 | 35.09 | **504** | 491 | 157 |

σ (relative to C) needed for a meaningful organization-level guarantee over 30 rounds:

| target ε | σ (replace-one) | σ (add/remove) |
|--:|--:|--:|
| 8 | 7.0 | 3.5 |
| 3 | 16.4 | 8.2 |
| 1 | 44.3 | 22.2 |

The RDP column is the headline (replace-one, Δ = 2C, z = σ/2); "exact ε" is the tight GDP value for the same mechanism, so no better accountant can change the picture.

**What this means.** These are not meaningful privacy guarantees. ε = 504 at the strongest
setting the project uses (σ = 0.4) bounds the likelihood ratio by e⁵⁰⁴ — no constraint at all.
Even a *single* round at σ = 0.4 is ε ≈ 35. This is not a bug in the accounting: it is what
"protect an organization's entire dataset with noise of 0.2× the sensitivity" means. A
meaningful organization-level guarantee over 30 rounds would need noise σ ≈ 7–44 times the
clipping norm, which would bury the update entirely (the report's Table 11 already shows
accuracy falling 11 points at σ = 0.4).

So the earlier results stand as **empirical** statements — at federation scale membership
inference is at chance (AUC ≈ 0.51) with or without the noise — but the update-level noise
provides **no meaningful formal guarantee**, and the report's previous wording ("we do not
claim an ε bound") was correct to avoid claiming one. (`scripts/run_privacy.py` uses 25 rounds,
not 30; there the ε at σ = 0.05/0.1/0.2/0.4 is 20,955 / 5,476 / 1,487 / 430 — the same story.)
The Table 5 "DP noise" in the report (N(0, 0.15²) added once to a standalone model's weights)
has no clipping and therefore no bounded sensitivity at all: no ε can be stated for it.

## 5. Table B — DP-SGD in the federation (record-level)

baseline_noniid (10 organizations, Dirichlet α = 0.5), 30% of each organization's records held out as non-members, 30 rounds, one local epoch, expected batch 64, per-record clip C = 3. The non-private row is the existing baseline exactly as before (update-level clipping at C = 1, no noise).

Accuracy, detection and F1 are means of the last 5 rounds. ε is for the least-protected honest organization (range across organizations in brackets). MIA is the loss-threshold attack on organization 1's members vs. its held-out records.

| Setting | noise multiplier | ε (worst org) [range] | Accuracy | Detection | Macro-F1 | MIA AUC, local model | MIA AUC, shared model |
|---|--:|--:|--:|--:|--:|--:|--:|
| Non-private (existing baseline) | – | ∞ | 77.5% | 92.4% | 0.361 | 0.512 | 0.511 |
| DP-SGD, clipping only | 0.00 | ∞ | 73.9% | 92.7% | 0.347 | 0.509 | 0.510 |
| DP-SGD, target eps 8 | 1.01 | 8.00 [2.05–8.00] | 73.2% | 92.5% | 0.342 | 0.512 | 0.511 |
| DP-SGD, target eps 3 | 1.84 | 3.00 [0.83–3.00] | 72.6% | 92.8% | 0.341 | 0.513 | 0.512 |
| DP-SGD, target eps 1 | 4.55 | 1.00 [0.29–1.00] | 70.1% | 94.2% | 0.338 | 0.510 | 0.509 |

Organization 1 (the attacked one) is also the least-protected: 1,601 training records, q = 0.040, 25 steps per round, 750 steps in total. The largest organization (15,519 records, q = 0.0041) gets ε = 0.29 / 0.83 / 2.05 at the three settings.

## 6. Table C — one overfitting organization (record-level)

The setting where the attack works (report Table 5): one organization's 300 records, 70% members / 30% non-members, a wide 512-256 network, 100 epochs, lr 0.05, batch 32. Same split and initialisation as `scripts/run_privacy.py`; test accuracy is on the full UNSW-NB15 test set. ± is the standard deviation over 3 training seeds.

Poisson rate q = 0.152, 700 steps, clip 3.0, lr 0.05. Mean over 3 training seeds.

| Setting | noise multiplier | ε | Train accuracy | Test accuracy | MIA AUC |
|---|--:|--:|--:|--:|--:|
| Non-private | – | ∞ | 98.4% | 59.9% | 0.568 ± 0.002 |
| DP-SGD, clipping only | 0.00 | ∞ | 94.0% | 59.9% | 0.544 ± 0.001 |
| DP-SGD, target eps 8 | 2.71 | 8.00 | 79.7% | 45.3% | 0.545 ± 0.031 |
| DP-SGD, target eps 3 | 6.13 | 3.00 | 68.3% | 37.9% | 0.506 ± 0.025 |
| DP-SGD, target eps 1 | 16.39 | 1.00 | 55.9% | 31.5% | 0.488 ± 0.031 |

## 7. Conclusion

**Plain-language summary.**

1. **The existing update-level DP gives no meaningful formal guarantee.** It protects each
   organization's dataset as a whole, and at the noise levels the project uses
   (σ = 0.05–0.4 for 30 rounds) the organization-level ε is between about **500 and 25,000**.
   An ε that large constrains nothing. A meaningful bound (ε ≤ 8) would need noise 3.5–7× the
   clipping norm (depending on the neighbouring notion), which would bury the update. It also says nothing about individual
   records. The earlier privacy results remain true as *measurements* — the membership attack
   is at chance at federation scale — but they are empirical, not guaranteed.

2. **Per-sample DP-SGD gives a real, record-level guarantee at modest cost in the federation.**
   With one noise multiplier calibrated for the least-protected organization, the federation
   reaches **ε = 8, 3 and 1** (δ = 10⁻⁵) at **73.2%, 72.6% and 70.1%** accuracy, against 77.5%
   without DP — and attack detection stays at 92–94% throughout. Most of the cost is the
   per-record clipping itself (73.9% with clipping and no noise); the noise for ε = 1 costs
   another 3.8 points. Larger organizations get a stronger guarantee for free (ε as low as 0.29).

3. **Where membership inference actually works, DP-SGD stops it.** On one organization's 300 records, trained to overfit, the attack reaches
   AUC 0.568. Clipping alone lowers it to 0.544; ε = 8 leaves it about there (0.545); at
   **ε = 3 and ε = 1 it is at chance (0.506, 0.488)**. The price is steep in this tiny-data
   regime: test accuracy falls from 59.9% to 37.9% (ε = 3) and 31.5% (ε = 1).

4. **The guarantee and the measurement answer different questions.** ε bounds what *any*
   attacker could learn in the worst case; the AUC is what *one* attack achieved. At federation
   scale the attack was already at chance without DP (AUC ≈ 0.51 in every row of Table B), so
   DP-SGD there buys a *guarantee*, not a measurable drop. In the overfitting regime it buys
   both. An ε = 1 guarantee caps any membership attacker's advantage (TPR − FPR) at
   (e¹ − 1 + 2δ)/(e¹ + 1) ≈ 0.46; the observed attack is far below that ceiling, as expected
   of a worst-case bound.

**For the report:** the sentence "we do not claim a formal ε bound" can be replaced by "the
update-level mechanism provides organization-level ε ≈ 500 at σ = 0.4 (30 rounds, δ = 10⁻⁵),
i.e. no meaningful formal guarantee; the per-sample DP-SGD mode provides record-level ε = 1 at
70.1% accuracy (vs. 77.5%), with membership inference at chance.

## 8. Caveats

* **Hyper-parameters.** The clipping norm C = 3 was chosen from a three-value probe
  (C ∈ {1, 3, 10}, 10 rounds) against test accuracy; the learning rate (0.05) and batch size (64)
  are the project's existing ones. As is common practice, the privacy cost of that tuning is not
  accounted.
* **Single training run per federated setting**, one seed. Membership AUCs in the federation
  differ in the third decimal, which is within noise. Table C averages three training seeds on a
  fixed split of 210 members / 90 non-members; with DP noise the AUC varies by ±0.03 (s.d.)
  across seeds, so ε = 8 vs. clipping-only, and ε = 3 vs. ε = 1, are not distinguishable.
* **Threat model.** ε is the guarantee against an observer of an honest organization's updates
  (the honest-but-curious server, or anyone who sees the shared model). It assumes the
  organization's random sampling and noise are secret and correctly generated.
* **Poisson sampling is implemented as analysed**: each step draws a Bernoulli(q) mask over the
  organization's records, so the accountant and the code agree. The update-level mechanism is
  unchanged; with the default configuration (`dp_mode="update"`) every existing result is
  bit-identical (checked by hashing full run records before and after the change).
* **Integer orders only for the subsampled Gaussian.** Fractional orders would tighten ε very
  slightly; the published reference points match to three significant figures without them.

## 9. Reproduce

```bash
python -m pytest -q tests/test_dp_accounting.py   # accountant and DP-SGD tests
python scripts/run_dp_accounting.py               # full: ~10 min on CPU
python scripts/run_dp_accounting.py --quick       # 10 rounds, 40 epochs, 1 seed: ~2 min
```

Outputs: `results/dp_accounting.md` (the tables), `results/runs/dp_accounting.json` (every
number, including per-organization sampling rates and ε), `results/figures/dp_epsilon.png`.

To train with DP-SGD in any scenario, override the configuration, e.g.

```python
load_scenario("baseline_noniid", dp_mode="sample", dp_sample_clip=3.0, dp_sample_sigma=1.0)
```

Each round record then carries `dp_epsilon` (cumulative ε of the least-protected honest
organization) and the run result carries `dp_accounting` (per-organization q, steps per round
and ε).

## References

* M. Abadi et al., "Deep Learning with Differential Privacy", CCS 2016.
* I. Mironov, "Rényi Differential Privacy", CSF 2017.
* I. Mironov, K. Talwar, L. Zhang, "Rényi Differential Privacy of the Sampled Gaussian Mechanism", arXiv:1908.10530, 2019.
* C. Canonne, G. Kamath, T. Steinke, "The Discrete Gaussian for Differential Privacy", NeurIPS 2020 (Prop. 12).
* B. Balle, G. Barthe, M. Gaboardi, J. Hsu, T. Sato, "Hypothesis Testing Interpretations and Rényi Differential Privacy", AISTATS 2020.
* B. Balle, Y.-X. Wang, "Improving the Gaussian Mechanism for Differential Privacy: Analytical Calibration and Optimal Denoising", ICML 2018.
* J. Dong, A. Roth, W. Su, "Gaussian Differential Privacy", JRSS-B 2022 (arXiv 2019).
