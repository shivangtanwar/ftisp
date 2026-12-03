import asyncio
import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError, model_validator

from ftisp.config import list_scenarios, load_scenario, make_config
from ftisp.data.loaders import load_unsw_nb15
from ftisp.fl.server import run_federation
from ftisp.intel.feed import build_feed

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
MAX_CONCURRENT_RUNS = 2
log = logging.getLogger("ftisp.api")


class RunRequest(BaseModel):
    aggregator: Literal["fedavg", "median", "trimmed_mean", "krum", "multi_krum"] = "fedavg"
    privacy: Literal["none", "dp", "secure", "secure_pairs"] = "none"
    dp_sigma: float = Field(0.2, ge=0, le=2)
    partition: Literal["iid", "dirichlet"] = "dirichlet"
    alpha: float = Field(0.5, ge=0.05, le=100)
    n_clients: int = Field(10, ge=4, le=30)
    rounds: int = Field(30, ge=1, le=100)
    attack: Literal["none", "label_flip", "backdoor"] = "none"
    n_malicious: int = Field(0, ge=0, le=14)
    boost: float = Field(1.0, ge=1, le=50)
    attack_start_round: int = Field(10, ge=1, le=100)
    seed: int = Field(42, ge=0, le=2**31 - 1)
    quarantine_after: int = Field(0, ge=0, le=10, description="kick out after N flagged rounds in a row; 0 = off")
    collusion_filter: bool = False
    pace: float = Field(0.35, ge=0, le=3, description="minimum seconds per round, for live demos")

    @model_validator(mode="after")
    def _check(self):
        if 2 * self.n_malicious >= self.n_clients:
            raise ValueError("malicious organizations must be fewer than half of all organizations")
        if self.attack == "backdoor" and self.privacy == "secure":
            # Fine in principle, but the demo's point is that robust aggregation only partly
            # stops a backdoor; secure aggregation would hide it entirely. Keep the modes apart.
            pass
        if self.privacy == "secure_pairs" and self.aggregator != "fedavg":
            raise ValueError("secure pairs pick out cheaters themselves, so they run with FedAvg")
        if self.privacy == "secure_pairs" and (self.collusion_filter or self.quarantine_after > 0):
            raise ValueError(
                "with secure pairs the server sees no individual update, so the collusion check "
                "and auto-kick cannot run; secure pairs do their own kicking"
            )
        if self.privacy == "secure" and self.aggregator != "fedavg":
            raise ValueError(
                "secure aggregation hides individual updates, so it only works with FedAvg"
            )
        if self.privacy == "secure" and self.collusion_filter:
            raise ValueError(
                "secure aggregation hides individual updates, so the server cannot compare them"
            )
        if self.privacy == "secure" and self.quarantine_after > 0:
            raise ValueError(
                "secure aggregation hides individual updates, so the server cannot kick anyone out"
            )
        return self

    def to_config(self, data_dir: str):
        values = self.model_dump(exclude={"pace", "privacy", "dp_sigma"})
        values["secure_agg"] = self.privacy in ("secure", "secure_pairs")
        values["secure_group_size"] = 2 if self.privacy == "secure_pairs" else 0
        values["clip_norm"] = 0.5
        values["dp_sigma"] = self.dp_sigma if self.privacy == "dp" else 0.0
        return make_config(
            name="dashboard",
            data_dir=data_dir,
            # The server assumes at most 3 attackers, capped by what Krum can tolerate.
            krum_f=min(3, (self.n_clients - 3) // 2),
            **values,
        )


class _Cancelled(Exception):
    pass


def _intel(cfg, result: dict) -> dict:
    """The sharing round after training: published feed (median merge, kicked organizations
    ignored), plus what false alarms a plain average of the same submissions would give."""
    clients = result["arrays"]["clients"]
    kicked = {int(c) for c in result["kicked_in"]}
    feed = build_feed(app.state.data, clients, cfg.seed, kicked=kicked, method="median")
    naive = build_feed(app.state.data, clients, cfg.seed, kicked=kicked, method="mean")
    feed["mean_merge"] = {k: naive[k] for k in ("attacks_caught", "false_alarm")}
    return feed


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Overridable so a deployment can keep the dataset outside the checkout.
    app.state.data_dir = os.environ.get("FTISP_DATA_DIR", "data/unsw-nb15")
    app.state.data = await asyncio.to_thread(load_unsw_nb15, app.state.data_dir)
    app.state.slots = asyncio.Semaphore(MAX_CONCURRENT_RUNS)
    yield


app = FastAPI(title="FTISP dashboard", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/presets")
async def presets() -> dict:
    fields = set(RunRequest.model_fields) - {"pace"}
    out = {}
    for name in list_scenarios():
        cfg = load_scenario(name)
        preset = {k: v for k, v in cfg.to_dict().items() if k in fields}
        # The dashboard's Privacy menu stands for three config fields.
        preset["privacy"] = (
            "secure_pairs" if cfg.secure_agg and cfg.secure_group_size
            else "secure" if cfg.secure_agg
            else "dp" if cfg.dp_sigma > 0
            else "none"
        )
        out[name] = preset
    return out


@app.websocket("/ws/run")
async def run_ws(ws: WebSocket) -> None:
    await ws.accept()
    try:
        req = RunRequest.model_validate(await ws.receive_json())
    except (ValidationError, ValueError) as exc:
        errors = exc.errors() if isinstance(exc, ValidationError) else [{"msg": str(exc)}]
        await ws.send_json({"type": "error", "message": "; ".join(e["msg"] for e in errors)})
        await ws.close()
        return
    except WebSocketDisconnect:
        return

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[dict] = asyncio.Queue()
    cancel = threading.Event()

    def emit(message: dict) -> None:
        loop.call_soon_threadsafe(queue.put_nowait, message)

    def on_round(record: dict) -> None:
        time.sleep(max(0.0, req.pace - record["seconds"]))
        if cancel.is_set():
            raise _Cancelled
        emit({"type": "round", "record": record})

    def work() -> None:
        try:
            cfg = req.to_config(app.state.data_dir)
            result = run_federation(
                cfg,
                app.state.data,
                on_round=on_round,
                on_start=lambda info: emit({"type": "start", **info}),
                capture_arrays=True,
            )
            emit({"type": "intel", **_intel(cfg, result)})
            emit({"type": "done"})
        except _Cancelled:
            pass
        except (ValueError, RuntimeError) as exc:
            emit({"type": "error", "message": str(exc)})
        except Exception:
            log.exception("simulation failed")
            emit({"type": "error", "message": "simulation failed; see server log"})

    async with app.state.slots:
        worker = loop.run_in_executor(None, work)
        listener = asyncio.create_task(ws.receive_text())
        try:
            while True:
                getter = asyncio.create_task(queue.get())
                done, _ = await asyncio.wait({getter, listener}, return_when=asyncio.FIRST_COMPLETED)
                if listener in done:
                    getter.cancel()
                    break
                message = getter.result()
                await ws.send_json(message)
                if message["type"] in ("done", "error"):
                    break
        except WebSocketDisconnect:
            pass
        finally:
            cancel.set()
            listener.cancel()
            await worker
    try:
        await ws.close()
    except RuntimeError:
        pass
