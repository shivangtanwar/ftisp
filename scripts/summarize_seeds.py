"""Turn the cached multi-seed runs into tables (results/seeds.md) and figures.

    python scripts/summarize_seeds.py

Reads results/seeds/*.json written by run_seeds.py. Every value is mean ± sample standard
deviation over seeds, with the number of seeds. Comparisons between two defenses are *paired*:
both ran on the same seed, so the same partition, the same compromised organizations and the
same initialisation, and only the defense differs. That removes most of the seed-to-seed noise
from the comparison itself.
"""

import argparse
import json
from math import comb
from pathlib import Path

import numpy as np

from ftisp.eval.plots import AGG_LABELS, plot_mean_timeline, plot_seed_spread

ORIGINAL = ["fedavg", "median", "trimmed_mean", "krum", "multi_krum"]
DEFENSES = ["norm_clip", "flame", "foolsgold", "collusion", "feature_clip"]
ORDER = ORIGINAL + DEFENSES


def load(cache: Path) -> dict[str, dict[int, dict]]:
    runs: dict[str, dict[int, dict]] = {}
    for path in sorted(cache.glob("*.json")):
        run = json.loads(path.read_text())
        runs.setdefault(run["tag"], {})[run["seed"]] = run
    return runs


def values(runs, tag, key) -> list[float]:
    return [r[key] for _, r in sorted(runs.get(tag, {}).items()) if r.get(key) is not None]


def cell(v: list[float], bold: bool = False) -> str:
    if not v:
        return "–"
    text = f"{np.mean(v):.1%} ± {np.std(v, ddof=1):.1%}" if len(v) > 1 else f"{v[0]:.1%}"
    return f"**{text}**" if bold else text


def paired(runs, tag_a, tag_b, key) -> dict | None:
    a, b = runs.get(tag_a, {}), runs.get(tag_b, {})
    seeds = sorted(set(a) & set(b))
    if not seeds:
        return None
    diff = np.array([a[s][key] - b[s][key] for s in seeds])
    wins = int((diff < 0).sum())
    # One-sided sign test: chance of at least this many wins if neither defense were better.
    p = sum(comb(len(seeds), k) for k in range(wins, len(seeds) + 1)) / 2 ** len(seeds)
    return {"n": len(seeds), "mean": float(diff.mean()), "std": float(diff.std(ddof=1)) if len(seeds) > 1 else 0.0,
            "wins": wins, "p": p}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path("results"))
    args = parser.parse_args()
    runs = load(args.out / "seeds")
    fig_dir = args.out / "figures"
    n_seeds = max((len(v) for v in runs.values()), default=0)
    lines = [
        "# Results over multiple seeds",
        "",
        f"Mean ± sample standard deviation over up to {n_seeds} seeds (42, 1, 2, 3, 4). The seed changes",
        "the non-IID partition, which organizations are compromised, the initialisation and the",
        "training order. \"Final\" is the mean of the last 5 rounds. Reproduce with",
        "`python scripts/run_seeds.py && python scripts/summarize_seeds.py`.",
        "",
    ]

    if any(t.startswith("clean_") for t in runs):
        lines += [
            "## Cost on clean data (no attack)",
            "",
            "| Aggregator | Accuracy | Attacks detected | False alarms | n |",
            "|---|--:|--:|--:|--:|",
        ]
        for agg in ORDER:
            t = f"clean_{agg}"
            if t in runs:
                lines.append(f"| {AGG_LABELS[agg]} | {cell(values(runs, t, 'accuracy'))} | "
                             f"{cell(values(runs, t, 'detection_rate'))} | "
                             f"{cell(values(runs, t, 'false_alarm_rate'))} | {len(runs[t])} |")
        lines.append("")

    if any(t.startswith("poison_") and "_k" not in t for t in runs):
        lines += [
            "## Label-flip poisoning (3 of 10 organizations, boosted 10×)",
            "",
            "| Aggregator | Attacks detected | Accuracy | Malicious updates flagged | Honest updates flagged | n |",
            "|---|--:|--:|--:|--:|--:|",
        ]
        for agg in ORDER:
            t = f"poison_{agg}"
            if t in runs:
                rs = list(runs[t].values())
                lines.append(
                    f"| {AGG_LABELS[agg]} | {cell(values(runs, t, 'detection_rate'))} | "
                    f"{cell(values(runs, t, 'accuracy'))} | "
                    f"{sum(r['flagged_malicious'] for r in rs)} total | "
                    f"{sum(r['flagged_honest'] for r in rs)} total | {len(rs)} |")
        lines.append("")

    if any(t.startswith("backdoor_") and "_k" not in t for t in runs):
        lines += [
            "## Backdoor (3 of 10 organizations, trigger TCP + DNS + FIN)",
            "",
            "Backdoor success is the share of trigger-carrying attack flows called Normal — lower is better.",
            "",
            "| Aggregator | Backdoor success | Range over seeds | Accuracy | Attacks detected | n |",
            "|---|--:|--:|--:|--:|--:|",
        ]
        bd = {a: values(runs, f"backdoor_{a}", "backdoor_success") for a in ORDER}
        best = min((np.mean(v), a) for a, v in bd.items() if v)[1] if any(bd.values()) else None
        for agg in ORDER:
            t = f"backdoor_{agg}"
            if t in runs:
                v = bd[agg]
                lines.append(
                    f"| {AGG_LABELS[agg]} | {cell(v, bold=agg == best)} | "
                    f"{min(v):.1%} – {max(v):.1%} | {cell(values(runs, t, 'accuracy'))} | "
                    f"{cell(values(runs, t, 'detection_rate'))} | {len(v)} |")
        lines.append("")
        comparisons = [(d, b) for d in DEFENSES for b in ("multi_krum", "krum", "fedavg")]
        rows = []
        for d, b in comparisons:
            p = paired(runs, f"backdoor_{d}", f"backdoor_{b}", "backdoor_success")
            if p:
                rows.append(f"| {AGG_LABELS[d]} vs {AGG_LABELS[b]} | {p['mean']:+.1%} ± {p['std']:.1%} | "
                            f"{p['wins']}/{p['n']} | {p['p']:.3f} |")
        if rows:
            lines += [
                "### Paired comparison on backdoor success",
                "",
                "Difference in backdoor success on the same seed (negative = the first defense is better);",
                "wins = seeds on which it was strictly lower; p = one-sided sign test.",
                "",
                "| Comparison | Mean difference | Wins | p |",
                "|---|--:|--:|--:|",
                *rows,
                "",
            ]

    sweep_aggs = [a for a in ORDER if any(t.startswith(f"poison_{a}_k") for t in runs)]
    if sweep_aggs:
        ks = [0, 1, 2, 3, 4]
        lines += [
            "## Attacks detected vs number of malicious organizations",
            "",
            "| Aggregator | " + " | ".join(f"{k}/10" for k in ks) + " |",
            "|---|" + "--:|" * len(ks),
        ]
        for agg in sweep_aggs:
            row = []
            for k in ks:
                t = f"poison_{agg}" if k == 3 else f"poison_{agg}_k{k}"
                row.append(cell(values(runs, t, "detection_rate")))
            lines.append(f"| {AGG_LABELS[agg]} | " + " | ".join(row) + " |")
        lines.append("")

    adaptive = [a for a in ORDER if f"backdoor_{a}_k1" in runs]
    if adaptive:
        lines += [
            "## A single backdoor attacker (nobody to collude with)",
            "",
            "| Aggregator | Backdoor success, 1 attacker | Backdoor success, 3 attackers | Accuracy, 1 attacker | n |",
            "|---|--:|--:|--:|--:|",
        ]
        for agg in adaptive:
            lines.append(
                f"| {AGG_LABELS[agg]} | {cell(values(runs, f'backdoor_{agg}_k1', 'backdoor_success'))} | "
                f"{cell(values(runs, f'backdoor_{agg}', 'backdoor_success'))} | "
                f"{cell(values(runs, f'backdoor_{agg}_k1', 'accuracy'))} | "
                f"{len(runs[f'backdoor_{agg}_k1'])} |")
        lines.append("")

    (args.out / "seeds.md").write_text("\n".join(lines))
    print(f"wrote {args.out / 'seeds.md'}")

    panels = []
    if any(t.startswith("backdoor_") for t in runs):
        panels.append(("Backdoor success (lower is better)",
                       {a: values(runs, f"backdoor_{a}", "backdoor_success") for a in ORDER}))
    if any(t.startswith("poison_") for t in runs):
        panels.append(("Attacks detected under poisoning",
                       {a: values(runs, f"poison_{a}", "detection_rate") for a in ORDER}))
    if any(t.startswith("clean_") for t in runs):
        panels.append(("Accuracy with no attack",
                       {a: values(runs, f"clean_{a}", "accuracy") for a in ORDER}))
    if panels:
        order = [a for a in ORDER if any(p[1].get(a) for p in panels)]
        plot_seed_spread(panels, order, fig_dir / "defenses_over_seeds.png",
                         note=f"Each dot is one seed; the black tick is the mean. Up to {n_seeds} seeds.")
        print(f"wrote {fig_dir / 'defenses_over_seeds.png'}")

    shown = ["fedavg", "median", "multi_krum", "flame", "foolsgold", "feature_clip"]
    series = {a: [r["per_round"]["backdoor_success"] for r in runs.get(f"backdoor_{a}", {}).values()]
              for a in shown}
    if any(series.values()):
        start = 10
        plot_mean_timeline(series, start, "Backdoor success per round, mean over seeds",
                           "backdoor planted", fig_dir / "backdoor_defenses_timeline.png")
        print(f"wrote {fig_dir / 'backdoor_defenses_timeline.png'}")


if __name__ == "__main__":
    main()
