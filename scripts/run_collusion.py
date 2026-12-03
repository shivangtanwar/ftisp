"""Collusion check: catching attackers who look normal one at a time.

    python scripts/run_collusion.py
    python scripts/run_collusion.py --quick

A backdoor update, or an unboosted poisoned one, is close to the honest consensus, so outlier
filtering misses it. But the attackers share one goal, so their updates point the same way. The
collusion check leaves out any update unusually similar to another organization's, and its flags
count toward auto-kick. Each attack runs with no defense, auto-kick only, the check only, and both.
"""

import argparse
import json
from pathlib import Path

import numpy as np

from ftisp.config import load_scenario
from ftisp.data.loaders import load_unsw_nb15
from ftisp.eval.plots import AGG_LABELS
from ftisp.fl.aggregation import AGGREGATORS
from ftisp.fl.server import run_federation

TAIL = 5
KICK_AFTER = 3
VARIANTS = {
    "none": {},
    "kick": {"quarantine_after": KICK_AFTER},
    "check": {"collusion_filter": True},
    "both": {"collusion_filter": True, "quarantine_after": KICK_AFTER},
}
ATTACKS = {
    "backdoor": ("backdoor_fedavg", "backdoor_success", "Backdoor success (lower is better)"),
    "poison_stealthy": ("poison_stealthy_fedavg", "detection_rate", "Attacks detected (higher is better)"),
}


def tail_mean(result: dict, metric: str) -> float:
    return float(np.mean([r[metric] for r in result["history"][-TAIL:]]))


def left_out(result: dict, malicious: bool) -> int:
    bad = set(result["malicious"])
    return sum(
        c["left_out"] for r in result["history"] for c in r["clients"] if (c["cid"] in bad) == malicious
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path("results"))
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    overrides = {"rounds": 14, "attack_start_round": 6} if args.quick else {}

    data = load_unsw_nb15()
    runs_dir = args.out / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    def run(tag: str, scenario: str, **extra) -> dict:
        result = run_federation(load_scenario(scenario, **{**overrides, **extra}), data)
        (runs_dir / f"{tag}.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
        return result

    results = {}
    for attack, (scenario, metric, _) in ATTACKS.items():
        for agg in AGGREGATORS:
            for variant, extra in VARIANTS.items():
                tag = f"collusion_{attack}_{agg}_{variant}"
                results[attack, agg, variant] = res = run(tag, scenario, aggregator=agg, **extra)
                print(f"  {tag:44s} {metric} {tail_mean(res, metric):6.1%}  "
                      f"kicked {sorted(int(c) + 1 for c in res['kicked_in']) or '-'}")

    # False positives: both defenses on, nobody attacking.
    clean = {
        name: run(f"collusion_{name}_both", name, **VARIANTS["both"])
        for name in ("baseline_noniid", "baseline_iid")
    }

    lines = [
        "# Collusion check: catching attackers who look normal one at a time",
        "",
        "Each round the server measures every update's cosine similarity to its closest other",
        "update, and leaves out those unusually close to another one (robust z above 3, and",
        "cosine above 0.5). Under non-IID data honest organizations' updates barely align; three",
        "attackers pushing the same backdoor or poison do. The check's flags also count toward",
        f"auto-kick ({KICK_AFTER} flagged rounds in a row, after a 5-round warm-up). 10",
        f"organizations, 3 attackers from round 10, seed 42, mean of the last {TAIL} rounds.",
        "",
    ]
    for attack, (scenario, metric, label) in ATTACKS.items():
        lines += [
            f"## {scenario.replace('_fedavg', '').replace('_', ' ').capitalize()}: {label}",
            "",
            "| Aggregator | No defense | Auto-kick | Collusion check | Both | Accuracy (both) | "
            "Attacker updates left out (check) | Honest updates left out (check) | Kicked (both) |",
            "|---|--:|--:|--:|--:|--:|--:|--:|---|",
        ]
        for agg in AGGREGATORS:
            r = {v: results[attack, agg, v] for v in VARIANTS}
            bad = set(r["both"]["malicious"])
            kicked = ", ".join(
                f"Org {int(c) + 1}{'' if int(c) in bad else ' (honest!)'} ({rnd})"
                for c, rnd in sorted(r["both"]["kicked_in"].items(), key=lambda kv: int(kv[0]))
            )
            lines.append(
                f"| {AGG_LABELS[agg]} | "
                + " | ".join(f"{tail_mean(r[v], metric):.1%}" for v in VARIANTS)
                + f" | {tail_mean(r['both'], 'accuracy'):.1%} | {left_out(r['check'], True)} | "
                f"{left_out(r['check'], False)} | {kicked or 'none'} |"
            )
        lines.append("")
    lines += [
        "## False positives: both defenses on, no attack",
        "",
        "| Data | Honest updates left out | Organizations kicked | Accuracy |",
        "|---|--:|--:|--:|",
    ]
    for name, res in clean.items():
        lines.append(
            f"| {'Non-IID' if 'noniid' in name else 'IID'} | "
            f"{left_out(res, False)} of {sum(len(r['clients']) for r in res['history'])} | "
            f"{len(res['kicked_in'])} | {tail_mean(res, 'accuracy'):.1%} |"
        )
    lines += [
        "",
        "Limits: the check needs at least two attackers with the same goal, and an attacker who",
        "adds noise to decorrelate from its partners would weaken the signal. It also cannot run",
        "under secure aggregation, which hides the individual updates it compares.",
        "",
    ]
    (args.out / "collusion.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {args.out / 'collusion.md'}")


if __name__ == "__main__":
    main()
