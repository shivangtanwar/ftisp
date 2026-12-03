"""Auto-kick: does remembering who was flagged help each defense?

    python scripts/run_quarantine.py
    python scripts/run_quarantine.py --quick

Every aggregator runs each attack twice: with the stateless flag only (the original design), and
with auto-kick, which removes an organization once it is flagged 3 rounds in a row.
"""

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from ftisp.config import load_scenario  # noqa: E402
from ftisp.data.loaders import load_unsw_nb15  # noqa: E402
from ftisp.eval.plots import AGG_LABELS  # noqa: E402
from ftisp.fl.aggregation import AGGREGATORS  # noqa: E402
from ftisp.fl.server import run_federation  # noqa: E402

TAIL = 5  # same smoothing as run_experiments.py: final values are the mean of the last rounds
KICK_AFTER = 3
ATTACKS = {
    "poison": ("Label-flip poisoning, boosted ×10", "detection_rate", "Attacks detected"),
    "poison_stealthy": ("Label-flip poisoning, not boosted", "detection_rate", "Attacks detected"),
    "backdoor": ("Backdoor (TCP + DNS + FIN trigger)", "backdoor_success", "Backdoor success (lower is better)"),
}


def tail_mean(result: dict, metric: str) -> float:
    return float(np.mean([r[metric] for r in result["history"][-TAIL:]]))


def scenario(attack: str, agg: str) -> tuple[str, dict]:
    # The per-aggregator presets differ only in the aggregator, and not every one exists
    # (no stealthy or backdoor Multi-Krum preset), so start from the FedAvg preset and swap it.
    return f"{attack}_fedavg", {"aggregator": agg}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path("results"))
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    overrides = {"rounds": 14, "attack_start_round": 6} if args.quick else {}

    data = load_unsw_nb15()
    runs_dir, fig_dir = args.out / "runs", args.out / "figures"
    runs_dir.mkdir(parents=True, exist_ok=True)
    fig_dir.mkdir(parents=True, exist_ok=True)

    results: dict[tuple[str, str, int], dict] = {}
    for attack in ATTACKS:
        for agg in AGGREGATORS:
            name, extra = scenario(attack, agg)
            for kick in (0, KICK_AFTER):
                cfg = load_scenario(name, **{**overrides, **extra, "quarantine_after": kick})
                result = run_federation(cfg, data)
                results[attack, agg, kick] = result
                tag = f"{attack}_{agg}_kick{kick}"
                (runs_dir / f"{tag}.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
                print(f"  {tag:36s} detected {tail_mean(result, 'detection_rate'):6.1%}  "
                      f"kicked {sorted(int(c) + 1 for c in result['kicked_in']) or '-'}")

    lines = [
        "# Auto-kick: giving the server a memory",
        "",
        "The server's outlier flag judges every round on its own, so an attacker flagged in round 10",
        f"is accepted again in round 11. With auto-kick, an organization flagged {KICK_AFTER} rounds",
        "in a row is removed from the federation for good. 10 organizations, 3 attackers, seed 42,",
        f"non-IID data. Values are the mean of the last {TAIL} rounds.",
        "",
    ]
    for attack, (title, metric, label) in ATTACKS.items():
        lines += [
            f"## {title}",
            "",
            f"| Aggregator | {label}: flag only | {label}: auto-kick | Accuracy: flag only | "
            "Accuracy: auto-kick | Attackers kicked (round) | Honest orgs kicked |",
            "|---|--:|--:|--:|--:|---|--:|",
        ]
        for agg in AGGREGATORS:
            off, on = results[attack, agg, 0], results[attack, agg, KICK_AFTER]
            malicious = set(on["malicious"])
            kicked = {int(c): r for c, r in on["kicked_in"].items()}
            bad = ", ".join(f"Org {c + 1} ({r})" for c, r in sorted(kicked.items()) if c in malicious)
            honest = sum(c not in malicious for c in kicked)
            lines.append(
                f"| {AGG_LABELS[agg]} | {tail_mean(off, metric):.1%} | {tail_mean(on, metric):.1%} | "
                f"{tail_mean(off, 'accuracy'):.1%} | {tail_mean(on, 'accuracy'):.1%} | "
                f"{bad or 'none'} | {honest} |"
            )
        lines.append("")
    (args.out / "quarantine.md").write_text("\n".join(lines), encoding="utf-8")

    fig, ax = plt.subplots(figsize=(7, 4))
    for kick, style, label in ((0, "--", "FedAvg, flag only"), (KICK_AFTER, "-", "FedAvg + auto-kick")):
        hist = results["poison", "fedavg", kick]["history"]
        ax.plot([r["round"] for r in hist], [r["detection_rate"] for r in hist], style, label=label,
                color="#2a78d6", linewidth=2)
    start = results["poison", "fedavg", 0]["config"]["attack_start_round"]
    ax.axvline(start - 0.5, color="#898781", linewidth=1)
    ax.text(start - 0.3, 0.05, "poisoning starts", color="#898781", fontsize=9)
    kicked_round = min(results["poison", "fedavg", KICK_AFTER]["kicked_in"].values(), default=None)
    if kicked_round:
        ax.axvline(kicked_round + 0.5, color="#d03b3b", linewidth=1)
        ax.text(kicked_round + 0.7, 0.15, "attackers kicked out", color="#d03b3b", fontsize=9)
    ax.set(xlabel="Round", ylabel="Attacks detected", ylim=(0, 1))
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.legend(loc="lower left", frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(fig_dir / "quarantine_fedavg.png", dpi=150)
    print(f"wrote {args.out / 'quarantine.md'} and {fig_dir / 'quarantine_fedavg.png'}")


if __name__ == "__main__":
    main()
