"""Threat-intel feed: readable, anonymized indicators shared after federated training.

    python scripts/run_intel.py

Three of the ten organizations lie: they submit their Normal traffic dressed up as attack
indicators. The feed is built four ways, to show what each defense buys.
"""

import argparse
import json
from pathlib import Path

from ftisp.config import load_scenario
from ftisp.data.loaders import load_unsw_nb15
from ftisp.fl.server import run_federation
from ftisp.intel.feed import K_ANONYMITY, MAX_OWN_FALSE_ALARM, MIN_REPORTERS, build_feed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path("results"))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    data = load_unsw_nb15()
    # Who gets kicked out comes from a real run with auto-kick, not from ground truth.
    cfg = load_scenario("poison_fedavg_kick")
    result = run_federation(cfg, data, capture_arrays=True)
    clients = result["arrays"]["clients"]
    kicked = {int(c) for c in result["kicked_in"]}
    liars = sorted(c.cid for c in clients if c.malicious)

    variants = {
        "Honest organizations only (reference)": dict(liars_lie=False),
        "Liars included, plain average": dict(method="mean"),
        "Liars included, median": dict(method="median"),
        "Auto-kicked organizations ignored, median": dict(method="median", kicked=kicked),
    }
    feeds = {}
    for label, kw in variants.items():
        feeds[label] = build_feed(data, clients, cfg.seed, **kw)
        f = feeds[label]
        print(f"  {label:44s} caught {f['attacks_caught']:6.1%}  false alarms {f['false_alarm']:6.1%}")

    published = feeds["Auto-kicked organizations ignored, median"]
    (args.out / "intel.stix.json").write_text(json.dumps(published["stix"], indent=2), encoding="utf-8")

    lines = [
        "# Threat-intel feed",
        "",
        "After training, each organization summarizes the attacks it saw as readable rules and",
        "shares only those summaries. Anonymization: an attack type needs at least",
        f"{K_ANONYMITY} flows, ranges cover the middle 80% of flows and are rounded outward to 2",
        "significant figures, flow counts get Laplace noise (ε = 1) and are rounded to 10, and",
        "TTLs, TCP sequence numbers, window sizes and ct_* counters are never used. An",
        f"organization withholds any rule that matches more than {MAX_OWN_FALSE_ALARM:.0%} of its own",
        f"Normal traffic, and the server publishes a rule only when {MIN_REPORTERS}+ organizations",
        "report that attack type.",
        "",
        f"Liars: organizations {', '.join(str(c + 1) for c in liars)} (the poisoning attackers) submit",
        "their Normal traffic as attack indicators. Auto-kick removed organizations "
        f"{', '.join(str(c + 1) for c in sorted(kicked)) or 'none'} during training.",
        "Measured on the held-out UNSW-NB15 test set, seed 42.",
        "",
        "| Feed | Attacks caught by the rules | False alarms on Normal traffic | Rules published |",
        "|---|--:|--:|--:|",
    ]
    for label, f in feeds.items():
        lines.append(f"| {label} | {f['attacks_caught']:.1%} | {f['false_alarm']:.1%} | {len(f['indicators'])} |")
    lines += [
        "",
        "## Published rules (kicked organizations ignored, median merge)",
        "",
        "| Attack type | Rule | Reported by | Catches | False alarms |",
        "|---|---|--:|--:|--:|",
    ]
    for ind in published["indicators"]:
        cov = "–" if ind["coverage"] is None else f"{ind['coverage']:.0%}"
        lines.append(
            f"| {ind['attack']} | `{ind['rule']}` | {ind['reporters']} | {cov} | {ind['false_alarm']:.1%} |"
        )
    lines += [
        "",
        "The rules are a readable summary, not a replacement for the federated model: they catch",
        "fewer attacks at more false alarms. Their value is that an analyst can read them and any",
        "STIX-aware tool can import them (`intel.stix.json`).",
        "",
    ]
    (args.out / "intel.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {args.out / 'intel.md'} and {args.out / 'intel.stix.json'}")


if __name__ == "__main__":
    main()
