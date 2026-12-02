"""Formal differential-privacy accounting: what epsilon the platform's DP actually buys.

    python scripts/run_dp_accounting.py
    python scripts/run_dp_accounting.py --quick

Three parts.

A. The existing update-level mechanism (clip each organization's update to C, add
   N(0, (sigma C)^2) every round, 30 rounds, every organization every round). Its formal epsilon
   is pure arithmetic: no training needed. It protects an organization's dataset as a whole.

B. Per-sample DP-SGD in the federation (dp_mode="sample"), on baseline_noniid with a 30%
   holdout so membership inference can be scored. One noise multiplier for every honest
   organization, calibrated so the *least*-protected one (the smallest dataset, which has the
   largest sampling rate) lands on the target epsilon.

C. The setting where membership inference actually bites (one organization, 300 records, a wide
   model, 100 epochs; the same setup as Table 5 of the report), trained with DP-SGD at the same
   targets.
"""

import argparse
import json
import time
from pathlib import Path

import numpy as np

from ftisp.attacks.membership_inference import reconstruct_local, roc
from ftisp.config import load_scenario
from ftisp.data.loaders import load_unsw_nb15
from ftisp.data.partition import dirichlet_partition
from ftisp.eval.plots import plot_dp_epsilon
from ftisp.fl import accountant as A
from ftisp.fl.dp import dp_sgd_train
from ftisp.fl.server import build_clients, run_federation
from ftisp.models.mlp import MLP, sgd_train

DELTA = 1e-5
TARGETS = [8.0, 3.0, 1.0]
UPDATE_SIGMAS = [0.05, 0.1, 0.2, 0.4]
TARGET_ORG = 0  # organization whose membership privacy is attacked (as in run_privacy.py)


def fmt_eps(e: float | None) -> str:
    if e is None or not np.isfinite(e):
        return "∞"
    return f"{e:,.0f}" if e >= 100 else f"{e:.2f}"


# --- A. update-level ----------------------------------------------------------------------


def update_level_table(rounds: int) -> dict:
    """Organization-level epsilon of clip-to-C + N(0, (sigma C)^2), `rounds` times.

    Replace-one neighbouring (one organization's dataset swapped for any other): two clipped
    updates differ by at most 2C, so the noise multiplier is sigma C / 2C = sigma / 2.
    Add/remove (organization present with data vs. contributing a zero update): sensitivity C,
    multiplier sigma. Full participation, no subsampling: plain Gaussian composition.
    """
    rows = []
    for sigma in UPDATE_SIGMAS:
        z = sigma / 2
        rows.append({
            "sigma": sigma,
            "noise_multiplier_replace": z,
            "eps_one_round": A.epsilon(z, 1, DELTA),
            "eps": A.epsilon(z, rounds, DELTA),
            "eps_exact": A.gaussian_epsilon_exact(z, rounds, DELTA),
            "eps_add_remove": A.epsilon(sigma, rounds, DELTA),
        })
    needed = []
    for target in [8.0, 3.0, 1.0]:
        z = A.noise_for_epsilon(target, rounds, DELTA)
        needed.append({"target": target, "sigma_replace": 2 * z, "sigma_add_remove": z})
    return {"rounds": rounds, "delta": DELTA, "rows": rows, "needed": needed}


# --- B. federated DP-SGD ------------------------------------------------------------------


def federated_leakage(run: dict, model: MLP) -> dict:
    arrays = run["arrays"]
    client = arrays["clients"][TARGET_ORG]
    members, non_members = client.members(), client.non_members()
    theta_local = reconstruct_local(arrays["theta_before"], arrays["updates"][TARGET_ORG])
    return {
        "global": roc(model, arrays["theta"], members, non_members)["auc"],
        "local": roc(model, theta_local, members, non_members)["auc"],
    }


def summarize(run: dict, model: MLP, label: str, noise: float | None, seconds: float) -> dict:
    last = run["history"][-5:]
    leak = federated_leakage(run, model)
    acc = run.get("dp_accounting")
    eps = acc["epsilon"] if acc else None
    return {
        "setting": label,
        "noise_multiplier": noise,
        "eps_worst": run["history"][-1].get("dp_epsilon") if acc else None,
        "eps_range": [min(eps), max(eps)] if eps and None not in eps else None,
        "accuracy": float(np.mean([r["accuracy"] for r in last])),
        "detection_rate": float(np.mean([r["detection_rate"] for r in last])),
        "macro_f1": float(np.mean([r["macro_f1"] for r in last])),
        "mia_global": leak["global"],
        "mia_local": leak["local"],
        "seconds": round(seconds, 1),
    }


def federated_dpsgd(data, rounds: int, clip: float) -> dict:
    base = dict(rounds=rounds, holdout=0.3)
    cfg = load_scenario("baseline_noniid", **base)
    model = MLP([data.n_features, *cfg.hidden, data.n_classes])
    schedule = [
        A.dpsgd_schedule(c.n_members, cfg.batch_size, cfg.local_epochs)
        for c in build_clients(cfg, data)
        if not c.malicious
    ]
    rows = []

    def go(label, noise, **kw):
        start = time.perf_counter()
        run = run_federation(load_scenario("baseline_noniid", **base, **kw), data,
                             capture_arrays=True)
        row = summarize(run, model, label, noise, time.perf_counter() - start)
        rows.append(row)
        print(f"   {label:28s} eps {fmt_eps(row['eps_worst']):>6s}  accuracy {row['accuracy']:.1%}"
              f"  detection {row['detection_rate']:.1%}  MIA local {row['mia_local']:.3f}"
              f"  global {row['mia_global']:.3f}  ({row['seconds']}s)", flush=True)

    go("Non-private (existing baseline)", None)
    go("DP-SGD, clipping only", 0.0, dp_mode="sample", dp_sample_clip=clip, dp_sample_sigma=0.0)
    for target in TARGETS:
        # One multiplier for everyone, set by the organization that needs the most noise.
        z = max(A.noise_for_epsilon(target, rounds * steps, DELTA, q=q) for q, steps in schedule)
        go(f"DP-SGD, target eps {target:g}", z, dp_mode="sample", dp_sample_clip=clip,
           dp_sample_sigma=z)
    return {
        "rounds": rounds, "clip": clip, "delta": DELTA,
        "sampling": [{"q": q, "steps_per_round": s} for q, s in schedule],
        "rows": rows,
    }


# --- C. one overfitting organization ------------------------------------------------------


def standalone_dpsgd(data, epochs: int, seeds: list[int], clip: float) -> dict:
    """Same split and model as run_privacy.overfitting_experiment, trained with DP-SGD."""
    parts = dirichlet_partition(data.y_train, 10, 0.5, np.random.default_rng([42, 0]))
    idx = np.random.default_rng(0).permutation(parts[TARGET_ORG])[:300]
    X, y = data.X_train[idx], data.y_train[idx]
    cut = int(len(y) * 0.7)
    members, non_members = (X[:cut], y[:cut]), (X[cut:], y[cut:])
    model = MLP([data.n_features, 512, 256, data.n_classes])
    theta0 = model.init(np.random.default_rng(1))
    lr, batch = 0.05, 32
    q, steps = A.dpsgd_schedule(cut, batch, epochs)

    def measure(theta):
        return (
            float((model.predict(theta, members[0]) == members[1]).mean()),
            float((model.predict(theta, data.X_test) == data.y_test).mean()),
            roc(model, theta, members, non_members)["auc"],
        )

    settings = [("Non-private", None), ("DP-SGD, clipping only", 0.0)] + [
        (f"DP-SGD, target eps {t:g}", A.noise_for_epsilon(t, steps, DELTA, q=q)) for t in TARGETS
    ]
    rows = []
    for label, z in settings:
        per_seed = []
        for seed in seeds:
            rng = np.random.default_rng(2 + seed)
            if z is None:
                theta = sgd_train(model, theta0, *members, epochs, lr, batch, rng)
            else:
                theta = dp_sgd_train(model, theta0, *members, steps, q, lr, clip, z, rng)
            per_seed.append(measure(theta))
        arr = np.array(per_seed)
        eps = None if z is None or z == 0 else A.epsilon(z, steps, DELTA, q=q)
        rows.append({
            "setting": label, "noise_multiplier": z, "eps": eps,
            "train_accuracy": float(arr[:, 0].mean()), "test_accuracy": float(arr[:, 1].mean()),
            "mia_auc": float(arr[:, 2].mean()), "mia_auc_sd": float(arr[:, 2].std()),
            "mia_auc_seeds": arr[:, 2].tolist(),
        })
        r = rows[-1]
        print(f"   {label:28s} eps {fmt_eps(eps):>6s}  train {r['train_accuracy']:.1%}  "
              f"test {r['test_accuracy']:.1%}  MIA {r['mia_auc']:.3f} ± {r['mia_auc_sd']:.3f}",
              flush=True)
    return {"records": 300, "members": cut, "epochs": epochs, "q": q, "steps": steps,
            "clip": clip, "lr": lr, "seeds": seeds, "rows": rows}


# --- report -------------------------------------------------------------------------------


def markdown(a: dict, b: dict, c: dict) -> str:
    out = ["# Formal differential-privacy accounting", "",
           "Generated by `scripts/run_dp_accounting.py`. All epsilons at delta = 1e-5, RDP "
           "accountant with the Canonne-Kamath-Steinke 2020 conversion (see "
           "docs/dp_accounting.md).", ""]
    out += [f"## Table A - existing update-level DP ({a['rounds']} rounds, organization-level)",
            "",
            "| sigma | noise multiplier (replace-one, Δ = 2C) | ε after 1 round | "
            f"ε after {a['rounds']} rounds | exact ε (GDP) | ε, add/remove (Δ = C) |",
            "|--:|--:|--:|--:|--:|--:|"]
    for r in a["rows"]:
        out.append(f"| {r['sigma']:.2f} | {r['noise_multiplier_replace']:.3f} | "
                   f"{fmt_eps(r['eps_one_round'])} | **{fmt_eps(r['eps'])}** | "
                   f"{fmt_eps(r['eps_exact'])} | {fmt_eps(r['eps_add_remove'])} |")
    out += ["", f"sigma needed for a meaningful guarantee over {a['rounds']} rounds:", "",
            "| target ε | sigma (replace-one) | sigma (add/remove) |", "|--:|--:|--:|"]
    for r in a["needed"]:
        out.append(f"| {r['target']:g} | {r['sigma_replace']:.1f} | {r['sigma_add_remove']:.1f} |")

    out += ["", f"## Table B - federated DP-SGD on baseline_noniid ({b['rounds']} rounds, "
            f"clip {b['clip']}, record-level)", "",
            "Accuracy, detection and F1 are means of the last 5 rounds. ε is for the least-"
            "protected honest organization (range across organizations in brackets). MIA is the "
            "loss-threshold attack on organization 1's members vs. its held-out records.", "",
            "| Setting | noise multiplier | ε (worst org) [range] | Accuracy | Detection | "
            "Macro-F1 | MIA AUC, local model | MIA AUC, shared model |",
            "|---|--:|--:|--:|--:|--:|--:|--:|"]
    for r in b["rows"]:
        rng = (f" [{fmt_eps(r['eps_range'][0])}–{fmt_eps(r['eps_range'][1])}]"
               if r["eps_range"] else "")
        z = "–" if r["noise_multiplier"] is None else f"{r['noise_multiplier']:.2f}"
        out.append(f"| {r['setting']} | {z} | {fmt_eps(r['eps_worst'])}{rng} | "
                   f"{r['accuracy']:.1%} | {r['detection_rate']:.1%} | {r['macro_f1']:.3f} | "
                   f"{r['mia_local']:.3f} | {r['mia_global']:.3f} |")

    out += ["", f"## Table C - one overfitting organization ({c['records']} records, "
            f"{c['epochs']} epochs, wide model, record-level)", "",
            f"Poisson rate q = {c['q']:.3f}, {c['steps']} steps, clip {c['clip']}, lr {c['lr']}. "
            f"Mean over {len(c['seeds'])} training seed(s).", "",
            "| Setting | noise multiplier | ε | Train accuracy | Test accuracy | MIA AUC |",
            "|---|--:|--:|--:|--:|--:|"]
    for r in c["rows"]:
        z = "–" if r["noise_multiplier"] is None else f"{r['noise_multiplier']:.2f}"
        sd = f" ± {r['mia_auc_sd']:.3f}" if len(c["seeds"]) > 1 else ""
        out.append(f"| {r['setting']} | {z} | {fmt_eps(r['eps'])} | {r['train_accuracy']:.1%} | "
                   f"{r['test_accuracy']:.1%} | {r['mia_auc']:.3f}{sd} |")
    return "\n".join(out) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path("results"))
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--clip", type=float, default=3.0, help="per-example clipping norm")
    args = parser.parse_args()
    rounds = 10 if args.quick else 30
    epochs = 40 if args.quick else 100
    seeds = [0] if args.quick else [0, 1, 2]

    print(f"A. existing update-level DP ({30} rounds)")
    a = update_level_table(30)
    for r in a["rows"]:
        print(f"   sigma {r['sigma']:.2f}: eps {fmt_eps(r['eps'])} "
              f"(exact {fmt_eps(r['eps_exact'])}, one round {fmt_eps(r['eps_one_round'])})")

    data = load_unsw_nb15()
    print(f"B. federated DP-SGD, baseline_noniid, {rounds} rounds")
    b = federated_dpsgd(data, rounds, args.clip)
    print(f"C. one organization, 300 records, {epochs} epochs")
    c = standalone_dpsgd(data, epochs, seeds, args.clip)

    runs_dir, fig_dir = args.out / "runs", args.out / "figures"
    runs_dir.mkdir(parents=True, exist_ok=True)
    (runs_dir / "dp_accounting.json").write_text(json.dumps(
        {"update_level": a, "federated": b, "standalone": c}, indent=1))
    (args.out / "dp_accounting.md").write_text(markdown(a, b, c))

    dp_b = [r for r in b["rows"] if r["eps_worst"] is not None]
    dp_c = [r for r in c["rows"] if r["eps"] is not None]
    plot_dp_epsilon({
        "Federation (organization 1)": {
            "eps": [r["eps_worst"] for r in dp_b], "accuracy": [r["accuracy"] for r in dp_b],
            "auc": [r["mia_local"] for r in dp_b],
            "ref_accuracy": b["rows"][0]["accuracy"], "ref_auc": b["rows"][0]["mia_local"],
        },
        "One organization, 300 records": {
            "eps": [r["eps"] for r in dp_c], "accuracy": [r["test_accuracy"] for r in dp_c],
            "auc": [r["mia_auc"] for r in dp_c],
            "ref_accuracy": c["rows"][0]["test_accuracy"], "ref_auc": c["rows"][0]["mia_auc"],
        },
    }, fig_dir / "dp_epsilon.png")
    print(f"wrote {args.out}/dp_accounting.md, {runs_dir}/dp_accounting.json, "
          f"{fig_dir}/dp_epsilon.png")


if __name__ == "__main__":
    main()
