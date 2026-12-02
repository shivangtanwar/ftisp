"""Run the federation as separate processes over mutual TLS — locally, or across real hosts.

Local (one coordinator process + N organization processes on 127.0.0.1):

    python scripts/run_multihost.py --local 10 --scenario baseline_noniid --rounds 10 --compare
    python scripts/run_multihost.py --local 10 --scenario baseline_noniid --rounds 5 --drop org04@3
    python scripts/run_multihost.py --local 10 --scenario baseline_noniid --rounds 5 --secure-agg \\
        --drop org04@3
    python scripts/run_multihost.py --local 10 --scenario poison_krum --rounds 5 --tamper org02@2

Separate hosts (see docs/multihost.md):

    # once, on a trusted machine: certificates + shards, then copy each org its files
    python scripts/run_multihost.py --role prepare --scenario baseline_noniid --n 10 \\
        --workdir /tmp/fed --san coordinator.example.org,10.0.0.5
    # coordinator host
    python scripts/run_multihost.py --role coordinator --certs /tmp/fed/pki \\
        --shards /tmp/fed/shards --host 0.0.0.0 --port 8443 --rounds 10
    # each organization host
    python scripts/run_multihost.py --role org --certs /tmp/fed/pki --org org03 \\
        --shard /tmp/fed/shards/org03.npz --host coordinator.example.org --port 8443
"""

import argparse
import asyncio
import json
import os
import resource
import socket
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ftisp.config import list_scenarios, load_scenario  # noqa: E402
from ftisp.net.pki import make_pki, org_name  # noqa: E402


def _fault(specs: list[str] | None, org: str) -> int | None:
    for spec in specs or []:
        name, _, round_no = spec.partition("@")
        if name == org:
            return int(round_no)
    return None


def _config(args):
    overrides = {"n_clients": args.n} if args.n else {}
    for key in ("rounds", "seed"):
        if getattr(args, key) is not None:
            overrides[key] = getattr(args, key)
    if args.secure_agg:
        overrides["secure_agg"] = True
    return load_scenario(args.scenario, **overrides)


# ----------------------------------------------------------------------------- roles
def role_prepare(args) -> None:
    """Partition once (same seed and logic as in-process) and issue certificates."""
    from ftisp.data.loaders import load_unsw_nb15
    from ftisp.net.shards import load_manifest, prepare_shards

    cfg = _config(args)
    shards, pki = args.workdir / "shards", args.workdir / "pki"
    cached = (shards / "manifest.json").exists() and load_manifest(shards)[0]["config"] == cfg.to_dict()
    if cached:
        print(f"shards for this configuration already in {shards}")
    else:
        t = time.perf_counter()
        manifest = prepare_shards(cfg, load_unsw_nb15(args.data_dir or cfg.data_dir), shards)
        print(f"wrote {len(manifest['orgs'])} shards to {shards} in {time.perf_counter() - t:.1f}s; "
              f"malicious: {[org_name(c) for c in manifest['malicious']] or 'none'}")
    sans = ["localhost", "127.0.0.1"] + [s for s in (args.san or "").split(",") if s]
    make_pki(pki, [org_name(i) for i in range(cfg.n_clients)], server_names=sans)
    print(f"wrote CA, coordinator and {cfg.n_clients} organization certificates to {pki}")


def role_coordinator(args) -> None:
    from ftisp.net.coordinator import Coordinator, EvalSet
    from ftisp.net.shards import load_manifest

    manifest, cfg = load_manifest(args.shards)
    if args.rounds is not None:
        cfg.rounds = args.rounds
    with np.load(args.shards / "test.npz") as z:
        test = EvalSet(z["X"], z["y"])
    roster_path = args.certs / "roster.json"
    roster = json.loads(roster_path.read_text()) if roster_path.exists() else None
    coordinator = Coordinator(
        cfg, manifest, test, args.certs, host=args.host, port=args.port,
        round_timeout=args.round_timeout, register_timeout=args.register_timeout,
        roster=roster, log=lambda s: print(s, flush=True),
    )
    result = asyncio.run(coordinator.run())
    theta = result.pop("theta")
    result["peak_rss_mb"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    out = args.out_json or (args.workdir / "coordinator.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1))
    np.save(out.with_suffix(".theta.npy"), theta)
    print(f"saved {out}", flush=True)


def role_org(args) -> None:
    from ftisp.net.org import Faults, OrgProcess

    org = args.org
    pki = args.certs
    faults = Faults(
        drop_round=_fault(args.drop, org), stall_round=_fault(args.stall, org),
        stall_seconds=args.stall_seconds, tamper_round=_fault(args.tamper, org),
        replay_round=_fault(args.replay, org),
    )
    process = OrgProcess(
        shard=args.shard, ca=pki / "ca.pem", cert=pki / org / "client.pem",
        key=pki / org / "client.key", signing_key=pki / org / "signing.key",
        host=args.host, port=args.port, server_name=args.server_name, faults=faults,
        log=lambda s: print(s, flush=True),
    )
    summary = asyncio.run(process.run())
    summary["peak_rss_mb"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    if args.summary:
        args.summary.write_text(json.dumps(summary))
    print(f"[{org}] done: {summary['rounds']} rounds trained, "
          f"{sum(a['accepted'] for a in summary['acks'])} updates accepted", flush=True)


# ----------------------------------------------------------------------------- local
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _compare(cfg, net: dict, theta: np.ndarray, data_dir) -> dict:
    from ftisp.data.loaders import load_unsw_nb15
    from ftisp.fl.server import run_federation

    data = load_unsw_nb15(data_dir)
    t = time.perf_counter()
    ref = run_federation(cfg, data=data, capture_arrays=True)
    seconds = time.perf_counter() - t
    ref_theta = ref["arrays"]["theta"]
    acc_net = [h["accuracy"] for h in net["history"]]
    acc_ref = [h["accuracy"] for h in ref["history"]]
    return {
        "inprocess_final_accuracy": acc_ref[-1],
        "multihost_final_accuracy": acc_net[-1],
        "max_abs_theta_diff": float(np.abs(theta.astype(np.float64) - ref_theta).max()),
        "max_round_accuracy_diff": float(np.max(np.abs(np.subtract(acc_net, acc_ref)))),
        "inprocess_seconds_per_round": seconds / cfg.rounds,
        "theta_allclose_f32": bool(np.allclose(theta, ref_theta, rtol=1e-6, atol=1e-6)),
    }


def role_local(args) -> None:
    cfg = _config(args)
    tag = args.tag or (
        f"{cfg.name}_n{cfg.n_clients}_r{cfg.rounds}"
        + ("_secagg" if cfg.secure_agg else "")
        + "".join(f"_{k}-{v.replace('@', 'r')}" for k in ("drop", "stall", "tamper", "replay")
                  for v in (getattr(args, k) or []))
    )
    args.workdir.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"),
           "OMP_NUM_THREADS": os.environ.get("OMP_NUM_THREADS", "1")}
    me = [sys.executable, str(Path(__file__).resolve())]

    common = ["--scenario", args.scenario, "--n", str(cfg.n_clients), "--workdir", str(args.workdir)]
    for key in ("rounds", "seed"):
        if getattr(args, key) is not None:
            common += [f"--{key}", str(getattr(args, key))]
    if args.secure_agg:
        common.append("--secure-agg")
    if args.data_dir:
        common += ["--data-dir", args.data_dir]
    # Partitioning needs the full dataset once; do it in its own process so its ~400 MB is
    # returned to the OS before the federation starts.
    subprocess.run([*me, "--role", "prepare", *common], env=env, check=True)

    port = _free_port()
    logs = args.workdir / "logs" / tag
    logs.mkdir(parents=True, exist_ok=True)
    coord_json = args.workdir / f"{tag}.coordinator.json"
    coord = subprocess.Popen(
        [*me, "--role", "coordinator", "--certs", str(args.workdir / "pki"),
         "--shards", str(args.workdir / "shards"), "--port", str(port),
         "--round-timeout", str(args.round_timeout), "--out-json", str(coord_json),
         *(["--rounds", str(cfg.rounds)])],
        env=env,
    )
    orgs = []
    t0 = time.perf_counter()
    for cid in range(cfg.n_clients):
        org = org_name(cid)
        cmd = [*me, "--role", "org", "--org", org, "--certs", str(args.workdir / "pki"),
               "--shard", str(args.workdir / "shards" / f"{org}.npz"), "--port", str(port),
               "--summary", str(logs / f"{org}.json"), "--stall-seconds", str(args.stall_seconds)]
        for key in ("drop", "stall", "tamper", "replay"):
            for spec in getattr(args, key) or []:
                cmd += [f"--{key}", spec]
        log = open(logs / f"{org}.log", "w")
        orgs.append((org, subprocess.Popen(cmd, env=env, stdout=log, stderr=subprocess.STDOUT), log))
    code = coord.wait()
    for _, p, log in orgs:
        try:
            p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
        log.close()
    wall = time.perf_counter() - t0
    if code != 0:
        sys.exit(f"coordinator exited with {code}; org logs in {logs}")

    result = json.loads(coord_json.read_text())
    theta = np.load(coord_json.with_suffix(".theta.npy"))
    org_summaries = {}
    for org, p, _ in orgs:
        path = logs / f"{org}.json"
        org_summaries[org] = json.loads(path.read_text()) if path.exists() else {"exit": p.returncode}
    hist = result["history"]
    ok = [h for h in hist if h["status"] == "ok"]
    result["multihost"] = {
        "processes": 1 + cfg.n_clients,
        "transport": "TLS 1.3, mutual certificate authentication, 127.0.0.1",
        "faults": {k: getattr(args, k) for k in ("drop", "stall", "tamper", "replay")
                   if getattr(args, k)},
        "wall_seconds": round(wall, 2),
        "mean_round_seconds": float(np.mean([h["seconds"] for h in hist])),
        "mean_round_bytes": float(np.mean([h["bytes_sent"] + h["bytes_received"] for h in hist])),
        "failed_rounds": [h["round"] for h in hist if h["status"] != "ok"],
        "coordinator_peak_rss_mb": result.get("peak_rss_mb"),
        "org_peak_rss_mb": max(
            (s.get("peak_rss_mb", 0) for s in org_summaries.values()), default=None
        ),
        "orgs": org_summaries,
    }
    if args.compare:
        if result["multihost"]["faults"]:
            print("--compare skipped: fault injection makes the runs differ by design")
        else:
            result["equivalence"] = _compare(cfg, result, theta, args.data_dir or cfg.data_dir)
    args.out.mkdir(parents=True, exist_ok=True)
    out = args.out / f"{tag}.json"
    out.write_text(json.dumps(result, indent=1))
    (args.out / f"{tag}.md").write_text(_summary(tag, cfg, result))
    print(_summary(tag, cfg, result))
    print(f"saved {out}")
    if not ok:
        print("no round completed")


def _summary(tag: str, cfg, result: dict) -> str:
    mh = result["multihost"]
    lines = [
        f"# Multi-host run `{tag}`",
        "",
        f"- scenario `{cfg.name}`, {cfg.n_clients} organizations, {cfg.rounds} rounds, "
        f"aggregator `{cfg.aggregator}`, secure aggregation {'on' if cfg.secure_agg else 'off'}",
        f"- {mh['processes']} OS processes, {mh['transport']}",
        f"- faults injected: {mh['faults'] or 'none'}",
        f"- wall time {mh['wall_seconds']:.1f}s; mean round {mh['mean_round_seconds']:.2f}s; "
        f"mean {mh['mean_round_bytes'] / 1e6:.2f} MB on the wire per round (application bytes)",
        f"- peak RSS: coordinator {mh['coordinator_peak_rss_mb']:.0f} MB, "
        f"largest organization {mh['org_peak_rss_mb']:.0f} MB",
        "",
        "| round | status | accuracy | responders | MB | s |",
        "|---:|---|---:|---:|---:|---:|",
    ]
    for h in result["history"]:
        lines.append(
            f"| {h['round']} | {h['status']} | {h['accuracy']:.4f} | "
            f"{len(h['responders'])}/{len(h['participants'])} | "
            f"{(h['bytes_sent'] + h['bytes_received']) / 1e6:.2f} | {h['seconds']:.2f} |"
        )
    errors = [h for h in result["history"] if h["error"]]
    if errors:
        lines += ["", "Failed rounds:"] + [f"- round {h['round']}: {h['error']}" for h in errors]
    if result["rejections"]:
        lines += ["", "Rejections:"] + [
            f"- [{r['stage']}] {r['org']} round {r['round']}: {r['reason']}"
            for r in result["rejections"]
        ]
    lines += ["", "Registry audit (signature checks): " + ", ".join(
        f"{a['name']} {a['accepted']}/{a['rejected']}" for a in result["audit"]
    ) + " (accepted/rejected)"]
    eq = result.get("equivalence")
    if eq:
        lines += [
            "",
            "Equivalence with the in-process run (same seed, same rounds):",
            f"- final accuracy: multi-host {eq['multihost_final_accuracy']:.4f}, "
            f"in-process {eq['inprocess_final_accuracy']:.4f}",
            f"- max |theta difference| {eq['max_abs_theta_diff']:.3g}; "
            f"max per-round accuracy difference {eq['max_round_accuracy_diff']:.3g}",
            f"- in-process mean round {eq['inprocess_seconds_per_round']:.2f}s",
        ]
    return "\n".join(lines) + "\n"


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="\n".join(__doc__.splitlines()[1:]))
    p.add_argument("--role", choices=["local", "prepare", "coordinator", "org"], default="local")
    p.add_argument("--local", type=int, metavar="N", help="run N organizations on this machine")
    p.add_argument("--n", type=int, help="number of organizations (prepare)")
    p.add_argument("--scenario", choices=list_scenarios(), default="baseline_noniid")
    p.add_argument("--rounds", type=int)
    p.add_argument("--seed", type=int)
    p.add_argument("--secure-agg", action="store_true", help="force secure aggregation on")
    p.add_argument("--data-dir")
    p.add_argument("--workdir", type=Path, default=Path("/tmp/ftisp-multihost"))
    p.add_argument("--out", type=Path, default=ROOT / "results" / "multihost")
    p.add_argument("--tag")
    p.add_argument("--compare", action="store_true",
                   help="also run in-process with the same seed and compare (loads the dataset)")
    p.add_argument("--san", help="extra coordinator host names/IPs for its certificate (prepare)")
    p.add_argument("--certs", type=Path)
    p.add_argument("--shards", type=Path)
    p.add_argument("--shard", type=Path)
    p.add_argument("--org")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--server-name", default="localhost",
                   help="name to verify in the coordinator certificate (org role)")
    p.add_argument("--round-timeout", type=float, default=120.0)
    p.add_argument("--register-timeout", type=float, default=120.0)
    p.add_argument("--out-json", type=Path)
    p.add_argument("--summary", type=Path)
    for k, h in (("drop", "crash ORG after training in ROUND"),
                 ("stall", "ORG submits late in ROUND"),
                 ("tamper", "ORG alters its update after signing in ROUND"),
                 ("replay", "ORG resends its previous update and signature in ROUND")):
        p.add_argument(f"--{k}", action="append", metavar="ORG@ROUND", help=h)
    p.add_argument("--stall-seconds", type=float, default=0.0)
    args = p.parse_args()

    if args.local:
        args.role, args.n = "local", args.local
    {"local": role_local, "prepare": role_prepare,
     "coordinator": role_coordinator, "org": role_org}[args.role](args)


if __name__ == "__main__":
    main()
