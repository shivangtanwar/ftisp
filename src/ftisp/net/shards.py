"""Split the dataset into per-organization shards, once, exactly as the in-process run does.

`build_clients` (same seed, same partition, same malicious selection) runs a single time, and
each organization's slice is written to its own `.npz`. Every organization process then loads
only its own shard: that keeps each process small (a few MB instead of ~400 MB for the full
CSVs), and it is the realistic model — an organization never holds anyone else's flows.

The coordinator gets `test.npz` (the evaluation set) and `manifest.json` (the roster and the
experiment configuration). `manifest["malicious"]` is ground truth for *scoring* the experiment
(attack_active, the per-org table); the coordinator never uses it to decide anything.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import numpy as np

from ftisp.config import Config, make_config
from ftisp.net.pki import org_name

if TYPE_CHECKING:  # the loader pulls in pandas, which an organization process does not need
    from ftisp.data.loaders import Dataset


def _kind(client) -> str:
    if not client.malicious:
        return "honest"
    return type(client).__name__  # LabelFlipClient / BackdoorClient


def prepare_shards(cfg: Config, data: Dataset, out: str | Path) -> dict:
    from ftisp.fl.server import build_clients

    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    clients = build_clients(cfg, data)
    orgs = []
    for c in clients:
        name = org_name(c.cid)
        meta = {
            "org": name,
            "cid": c.cid,
            "kind": _kind(c),
            "config": cfg.to_dict(),
            "n_features": data.n_features,
            "n_classes": data.n_classes,
            "features": data.features,
        }
        np.savez(out / f"{name}.npz", X=c.X, y=c.y, meta=np.array(json.dumps(meta)))
        orgs.append({"org": name, "cid": c.cid, "n_samples": c.n_samples, "kind": meta["kind"]})
    np.savez(out / "test.npz", X=data.X_test, y=data.y_test)
    manifest = {
        "config": cfg.to_dict(),
        "orgs": orgs,
        "malicious": [c.cid for c in clients if c.malicious],
        "classes": data.classes,
        "features": data.features,
        "n_features": data.n_features,
        "n_classes": data.n_classes,
        "client_class_counts": [
            np.bincount(c.y, minlength=data.n_classes).tolist() for c in clients
        ],
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1))
    return manifest


def load_manifest(shards: str | Path) -> tuple[dict, Config]:
    manifest = json.loads((Path(shards) / "manifest.json").read_text())
    return manifest, make_config(**manifest["config"])


def load_shard(path: str | Path) -> tuple[dict, Config, np.ndarray, np.ndarray]:
    with np.load(path) as z:
        meta = json.loads(str(z["meta"]))
        X, y = z["X"], z["y"]
    return meta, make_config(**meta["config"]), X, y
