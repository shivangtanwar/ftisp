"""Secure groups: robust defense and secure aggregation together.

    python scripts/run_secure_groups.py

The project's main finding was that robust aggregation and secure aggregation cannot be
combined: the server either sees each update (and can filter) or only the total (and cannot).
Secure groups sit in between: the server sees only the averages of random pairs, reshuffled
every round, and finds cheaters by which pairs keep looking odd. Every scenario runs with plain
secure aggregation and with secure pairs, over four seeds.
"""

import argparse
import json
from pathlib import Path

import numpy as np

from ftisp.config import load_scenario
from ftisp.data.loaders import load_unsw_nb15
from ftisp.fl.server import run_federation

TAIL = 5
SEEDS = (42, 1, 2, 3)
SCENARIOS = {
    "poison_fedavg": ("Label-flip poisoning, boosted ×10", "detection_rate"),
    "poison_stealthy_fedavg": ("Label-flip poisoning, not boosted", "detection_rate"),
    "backdoor_fedavg": ("Backdoor (lower is better)", "backdoor_success"),
    "baseline_noniid": ("No attack", "detection_rate"),
}


def tail_mean(result: dict, metric: str) -> float:
    return float(np.mean([r[metric] for r in result["history"][-TAIL:]]))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path("results"))
    args = parser.parse_args()
    data = load_unsw_nb15()
    runs_dir = args.out / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    rows = []
    for scenario, (title, metric) in SCENARIOS.items():
        for seed in SEEDS:
            out = {}
            for mode, extra in (("total", {}), ("pairs", {"secure_group_size": 2})):
                cfg = load_scenario(scenario, seed=seed, secure_agg=True, **extra)
                res = run_federation(cfg, data)
                tag = f"secure_{mode}_{scenario}_seed{seed}"
                (runs_dir / f"{tag}.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
                out[mode] = res
            mal = set(out["pairs"]["malicious"])
            kicked = {int(c): rnd for c, rnd in out["pairs"]["kicked_in"].items()}
            caught = sum(c in mal for c in kicked)
            wrong = sorted(c + 1 for c in kicked if c not in mal)
            rows.append((title, seed, tail_mean(out["total"], metric), tail_mean(out["pairs"], metric),
                         tail_mean(out["pairs"], "accuracy"), f"{caught} of {len(mal)}" if mal else "–",
                         ", ".join(f"Org {c}" for c in wrong) or "none"))
            print(f"  {scenario:24s} seed {seed:2d}  total {rows[-1][2]:6.1%}  pairs {rows[-1][3]:6.1%}  "
                  f"kicked {sorted(c + 1 for c in kicked) or '-'}  attackers {sorted(c + 1 for c in mal) or '-'}")

    lines = [
        "# Secure groups: robust defense under secure aggregation",
        "",
        "The server never sees one organization's update. Plain secure aggregation shows it only",
        "the total; secure pairs show it the average of random pairs, reshuffled each round. Each",
        "organization's suspicion is the mean oddness (robust z) of its last 6 pairs; the server",
        "kicks the clear outlier (robust z > 3 and suspicion > 5), resets the evidence, and stops",
        "after 3 kicks, the attacker count Krum also assumes. Odd pairs are left out of the",
        f"aggregate. 10 organizations, 3 attackers from round 10, mean of the last {TAIL} rounds.",
        "",
        "| Scenario | Seed | Secure agg (total only) | Secure pairs | Accuracy (pairs) | Attackers kicked | Honest kicked |",
        "|---|--:|--:|--:|--:|--:|---|",
    ]
    lines += [f"| {t} | {s} | {a:.1%} | {b:.1%} | {acc:.1%} | {k} | {w} |" for t, s, a, b, acc, k, w in rows]
    lines += [
        "",
        "Privacy cost: the server learns pair averages instead of one total, so a server colluding",
        "with one member of a pair learns the other's update. Detection cost: an honest",
        "organization whose data is unusual enough looks like a cheater to this method.",
        "",
    ]
    (args.out / "secure_groups.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {args.out / 'secure_groups.md'}")


if __name__ == "__main__":
    main()
