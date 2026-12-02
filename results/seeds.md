# Results over multiple seeds

Mean ± sample standard deviation over up to 5 seeds (42, 1, 2, 3, 4). The seed changes
the non-IID partition, which organizations are compromised, the initialisation and the
training order. "Final" is the mean of the last 5 rounds. Reproduce with
`python scripts/run_seeds.py && python scripts/summarize_seeds.py`.

## Cost on clean data (no attack)

| Aggregator | Accuracy | Attacks detected | False alarms | n |
|---|--:|--:|--:|--:|
| FedAvg | 75.5% ± 3.4% | 95.0% ± 3.6% | 22.6% ± 11.2% | 5 |
| Median | 72.9% ± 3.2% | 97.6% ± 2.0% | 30.6% ± 9.0% | 5 |
| Trimmed mean | 72.9% ± 3.1% | 97.7% ± 1.9% | 30.8% ± 8.5% | 5 |
| Krum | 68.6% ± 4.2% | 97.2% ± 3.6% | 35.0% ± 10.8% | 5 |
| Multi-Krum | 72.3% ± 2.6% | 97.5% ± 1.9% | 30.6% ± 8.5% | 5 |
| Norm clipping | 75.3% ± 3.3% | 95.3% ± 3.6% | 23.2% ± 10.7% | 5 |
| FLAME | 73.7% ± 2.1% | 96.1% ± 2.1% | 26.7% ± 7.3% | 5 |
| FoolsGold | 76.0% ± 4.6% | 93.4% ± 5.7% | 19.7% ± 15.1% | 5 |
| Collusion filter | 75.0% ± 3.8% | 95.2% ± 3.8% | 23.4% ± 11.9% | 5 |
| Feature clipping | 75.5% ± 3.3% | 95.2% ± 3.6% | 22.9% ± 10.7% | 5 |

## Label-flip poisoning (3 of 10 organizations, boosted 10×)

| Aggregator | Attacks detected | Accuracy | Malicious updates flagged | Honest updates flagged | n |
|---|--:|--:|--:|--:|--:|
| FedAvg | 6.7% ± 2.7% | 48.2% ± 1.0% | 289 total | 0 total | 5 |
| Median | 76.7% ± 5.0% | 77.2% ± 2.7% | 315 total | 3 total | 5 |
| Trimmed mean | 74.1% ± 5.2% | 76.7% ± 2.5% | 315 total | 4 total | 5 |
| Krum | 93.1% ± 3.5% | 72.8% ± 5.6% | 315 total | 0 total | 5 |
| Multi-Krum | 94.0% ± 5.4% | 75.6% ± 5.0% | 315 total | 0 total | 5 |
| Norm clipping | 74.4% ± 14.7% | 75.9% ± 5.6% | 315 total | 0 total | 5 |
| FLAME | 84.9% ± 3.8% | 77.3% ± 1.8% | 315 total | 0 total | 5 |
| FoolsGold | 76.6% ± 27.7% | 74.6% ± 9.9% | 303 total | 0 total | 5 |
| Collusion filter | 22.3% ± 34.2% | 53.0% ± 10.9% | 290 total | 0 total | 5 |
| Feature clipping | 75.3% ± 14.3% | 76.5% ± 5.7% | 315 total | 0 total | 5 |

## Backdoor (3 of 10 organizations, trigger TCP + DNS + FIN)

Backdoor success is the share of trigger-carrying attack flows called Normal — lower is better.

| Aggregator | Backdoor success | Range over seeds | Accuracy | Attacks detected | n |
|---|--:|--:|--:|--:|--:|
| FedAvg | 99.3% ± 0.7% | 98.5% – 100.0% | 75.9% ± 3.1% | 94.7% ± 3.4% | 5 |
| Median | 37.6% ± 18.8% | 13.8% – 57.8% | 74.8% ± 3.7% | 96.1% ± 3.1% | 5 |
| Trimmed mean | 44.1% ± 17.9% | 18.5% – 59.6% | 74.8% ± 3.7% | 96.3% ± 2.8% | 5 |
| Krum | 6.8% ± 3.5% | 4.7% – 12.8% | 72.8% ± 5.6% | 93.1% ± 3.5% | 5 |
| Multi-Krum | **4.8% ± 5.5%** | 0.2% – 11.8% | 75.6% ± 5.0% | 94.0% ± 5.4% | 5 |
| Norm clipping | 89.9% ± 7.4% | 77.6% – 97.5% | 76.7% ± 2.8% | 93.9% ± 3.5% | 5 |
| FLAME | 92.1% ± 8.3% | 80.9% – 99.6% | 74.2% ± 2.3% | 96.1% ± 2.4% | 5 |
| FoolsGold | 65.6% ± 42.8% | 17.7% – 100.0% | 76.7% ± 4.5% | 92.3% ± 5.7% | 5 |
| Collusion filter | 83.7% ± 34.7% | 21.6% – 100.0% | 76.3% ± 3.5% | 93.7% ± 4.7% | 5 |
| Feature clipping | 43.5% ± 15.9% | 26.6% – 59.1% | 76.9% ± 2.6% | 93.9% ± 3.5% | 5 |

### Paired comparison on backdoor success

Difference in backdoor success on the same seed (negative = the first defense is better);
wins = seeds on which it was strictly lower; p = one-sided sign test.

| Comparison | Mean difference | Wins | p |
|---|--:|--:|--:|
| Norm clipping vs Multi-Krum | +85.1% ± 5.6% | 0/5 | 1.000 |
| Norm clipping vs Krum | +83.1% ± 5.8% | 0/5 | 1.000 |
| Norm clipping vs FedAvg | -9.4% ± 7.5% | 5/5 | 0.031 |
| FLAME vs Multi-Krum | +87.4% ± 6.9% | 0/5 | 1.000 |
| FLAME vs Krum | +85.3% ± 6.9% | 0/5 | 1.000 |
| FLAME vs FedAvg | -7.2% ± 8.3% | 5/5 | 0.031 |
| FoolsGold vs Multi-Krum | +60.8% ± 45.1% | 0/5 | 1.000 |
| FoolsGold vs Krum | +58.8% ± 44.9% | 0/5 | 1.000 |
| FoolsGold vs FedAvg | -33.7% ± 43.2% | 3/5 | 0.500 |
| Collusion filter vs Multi-Krum | +78.9% ± 38.9% | 0/5 | 1.000 |
| Collusion filter vs Krum | +76.9% ± 38.1% | 0/5 | 1.000 |
| Collusion filter vs FedAvg | -15.6% ± 35.0% | 2/5 | 0.812 |
| Feature clipping vs Multi-Krum | +38.7% ± 16.1% | 0/5 | 1.000 |
| Feature clipping vs Krum | +36.7% ± 14.8% | 0/5 | 1.000 |
| Feature clipping vs FedAvg | -55.8% ± 15.2% | 5/5 | 0.031 |

## Attacks detected vs number of malicious organizations

| Aggregator | 0/10 | 1/10 | 2/10 | 3/10 | 4/10 |
|---|--:|--:|--:|--:|--:|
| FedAvg | 94.0% ± 4.6% | 27.5% ± 6.5% | 12.4% ± 12.4% | 6.7% ± 2.7% | 2.7% ± 2.4% |
| Median | 96.8% ± 2.2% | 91.3% ± 2.3% | 84.1% ± 1.0% | 76.7% ± 5.0% | 51.2% ± 6.1% |
| Trimmed mean | 96.9% ± 2.1% | 90.8% ± 2.1% | 83.6% ± 1.3% | 74.1% ± 5.2% | 5.5% ± 1.5% |
| Krum | 97.7% ± 3.9% | 95.9% ± 3.5% | 91.8% ± 5.4% | 93.1% ± 3.5% | 87.5% ± 1.9% |
| Multi-Krum | 96.3% ± 1.4% | 95.2% ± 0.2% | 91.5% ± 3.0% | 94.0% ± 5.4% | 89.1% ± 2.2% |
| Feature clipping | 93.9% ± 4.5% | 88.7% ± 0.5% | 77.8% ± 10.5% | 75.3% ± 14.3% | 18.8% ± 16.8% |

## A single backdoor attacker (nobody to collude with)

| Aggregator | Backdoor success, 1 attacker | Backdoor success, 3 attackers | Accuracy, 1 attacker | n |
|---|--:|--:|--:|--:|
| FedAvg | 60.5% ± 24.7% | 99.3% ± 0.7% | 75.8% ± 3.1% | 5 |
| Multi-Krum | 2.6% ± 2.8% | 4.8% ± 5.5% | 73.3% ± 3.2% | 5 |
| FoolsGold | 81.7% ± 11.6% | 65.6% ± 42.8% | 75.8% ± 4.1% | 5 |
| Collusion filter | 61.1% ± 24.4% | 83.7% ± 34.7% | 75.8% ± 3.1% | 5 |
| Feature clipping | 8.7% ± 4.7% | 43.5% ± 15.9% | 76.5% ± 2.7% | 5 |
