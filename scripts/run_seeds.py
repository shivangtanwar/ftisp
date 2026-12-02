"""Run experiments over several seeds and report mean ± standard deviation.

    python scripts/run_seeds.py                       # every suite, 5 seeds
    python scripts/run_seeds.py --suite backdoor      # one suite
    python scripts/run_seeds.py --seeds 42 1 2 --workers 4

Every number the mid-term reported came from a single seed. This script reruns the experiments
over several seeds, so that differences between defenses can be told apart from run-to-run noise.

The seed changes everything random at once: the non-IID partition (and so which organizations are
compromised), the model initialisation and every client's training order. Seed 42 is always
included, so the original single-seed numbers are one of the samples.

Each (scenario, overrides, seed) run is cached as a small JSON file under results/seeds/, so an
interrupted sweep resumes where it stopped and adding a seed only runs the new seed.
"""

import os

# Set before numpy loads its BLAS: each worker gets a few threads instead of all of them.
os.environ.setdefault("OMP_NUM_THREADS", "2")

import argparse  # noqa: E402
import json  # noqa: E402
import multiprocessing as mp  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

import numpy as np  # noqa: E402

from ftisp.config import load_scenario  # noqa: E402
from ftisp.data.loaders import load_unsw_nb15  # noqa: E402
from ftisp.fl.server import run_federation  # noqa: E402

TAIL = 5
DEFAULT_SEEDS = (42, 1, 2, 3, 4)
ORIGINAL = ("fedavg", "median", "trimmed_mean", "krum", "multi_krum")
DEFENSES = ("norm_clip", "flame", "foolsgold", "collusion", "feature_clip")
ALL_AGGS = ORIGINAL + DEFENSES

# (tag, scenario, overrides). Tags are stable keys for the cache and the summary tables.
SUITES: dict[str, list[tuple[str, str, dict]]] = {
    "clean": [(f"clean_{a}", "baseline_noniid", {"aggregator": a}) for a in ALL_AGGS],
    "poison": [(f"poison_{a}", f"poison_{a}", {}) for a in ALL_AGGS],
    "backdoor": [(f"backdoor_{a}", f"backdoor_{a}", {}) for a in ALL_AGGS],
    "sweep": [
        (f"poison_{a}_k{k}", f"poison_{a}", {"n_malicious": k})
        for a in ORIGINAL + ("feature_clip",)
        for k in (0, 1, 2, 4)
    ],
    # The limit of a similarity defense: a single attacker has nobody to resemble.
    "adaptive": [
        (f"backdoor_{a}_k1", f"backdoor_{a}", {"n_malicious": 1})
        for a in ("fedavg", "multi_krum", "foolsgold", "collusion", "feature_clip")
    ],
}

_DATA = None


def _summarise(result: dict) -> dict:
    hist = result["history"]
    tail = hist[-TAIL:]
    start = result["config"]["attack_start_round"]
    out = {
        "accuracy": float(np.mean([r["accuracy"] for r in tail])),
        "detection_rate": float(np.mean([r["detection_rate"] for r in tail])),
        "false_alarm_rate": float(np.mean([r["false_alarm_rate"] for r in tail])),
        "macro_f1": float(np.mean([r["macro_f1"] for r in tail])),
        "malicious": result["malicious"],
        "per_round": {
            "accuracy": [r["accuracy"] for r in hist],
            "detection_rate": [r["detection_rate"] for r in hist],
        },
    }
    if hist[0]["backdoor_success"] is not None:
        out["backdoor_success"] = float(np.mean([r["backdoor_success"] for r in tail]))
        out["per_round"]["backdoor_success"] = [r["backdoor_success"] for r in hist]
    attacked = [c for r in hist[start - 1:] for c in r["clients"]]
    out["flagged_malicious"] = sum(c["flagged"] for c in attacked if c["malicious"])
    out["flagged_honest"] = sum(c["flagged"] for c in attacked if not c["malicious"])
    return out


def _run(job: tuple[str, str, dict, int, str]) -> tuple[str, int, float]:
    tag, scenario, overrides, seed, cache = job
    start = time.perf_counter()
    cfg = load_scenario(scenario, seed=seed, **overrides)
    summary = _summarise(run_federation(cfg, _DATA))
    summary["tag"], summary["seed"] = tag, seed
    Path(cache).write_text(json.dumps(summary))
    return tag, seed, time.perf_counter() - start


def collect(cache_dir: Path, tags: list[str], seeds: list[int]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for tag in tags:
        runs = [cache_dir / f"{tag}__s{s}.json" for s in seeds]
        out[tag] = [json.loads(p.read_text()) for p in runs if p.exists()]
    return out


def mean_std(runs: list[dict], key: str) -> tuple[float, float, int]:
    values = [r[key] for r in runs if r.get(key) is not None]
    if not values:
        return float("nan"), float("nan"), 0
    return float(np.mean(values)), float(np.std(values, ddof=1)) if len(values) > 1 else 0.0, len(values)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--suite", nargs="*", default=list(SUITES), choices=list(SUITES))
    parser.add_argument("--seeds", nargs="*", type=int, default=list(DEFAULT_SEEDS))
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--out", type=Path, default=Path("results"))
    args = parser.parse_args()

    cache_dir = args.out / "seeds"
    cache_dir.mkdir(parents=True, exist_ok=True)
    jobs = []
    for suite in args.suite:
        for tag, scenario, overrides in SUITES[suite]:
            for seed in args.seeds:
                path = cache_dir / f"{tag}__s{seed}.json"
                if not path.exists():
                    jobs.append((tag, scenario, overrides, seed, str(path)))
    print(f"{len(jobs)} runs to do ({args.workers} workers); cached runs are skipped", flush=True)

    if jobs:
        global _DATA
        _DATA = load_unsw_nb15()
        # Fork after loading: workers share the dataset copy-on-write instead of each loading it.
        ctx = mp.get_context("fork")
        done = 0
        with ctx.Pool(args.workers) as pool:
            for tag, seed, seconds in pool.imap_unordered(_run, jobs):
                done += 1
                print(f"  [{done}/{len(jobs)}] {tag} seed {seed}  {seconds:.0f}s", flush=True)
    print("done", flush=True)


if __name__ == "__main__":
    main()
