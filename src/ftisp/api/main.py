import asyncio
import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal, get_args

from urllib.parse import parse_qs, quote, urlsplit

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError, model_validator

from ftisp.api.auth import COOKIE, SESSION_HOURS, Auth
from ftisp.config import list_scenarios, load_scenario, make_config
from ftisp.data.loaders import load_unsw_nb15
from ftisp.fl.server import run_federation

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
MAX_CONCURRENT_RUNS = 2
log = logging.getLogger("ftisp.api")


class RunRequest(BaseModel):
    aggregator: Literal[
        "fedavg", "median", "trimmed_mean", "krum", "multi_krum", "feature_clip", "flame", "foolsgold"
    ] = "fedavg"
    privacy: Literal["none", "dp", "secure"] = "none"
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
    pace: float = Field(0.35, ge=0, le=3, description="minimum seconds per round, for live demos")

    @model_validator(mode="after")
    def _check(self):
        if 2 * self.n_malicious >= self.n_clients:
            raise ValueError("malicious organizations must be fewer than half of all organizations")
        if self.attack == "backdoor" and self.privacy == "secure":
            # Fine in principle, but the demo's point is that robust aggregation only partly
            # stops a backdoor; secure aggregation would hide it entirely. Keep the modes apart.
            pass
        if self.privacy == "secure" and self.aggregator != "fedavg":
            raise ValueError(
                "secure aggregation hides individual updates, so it only works with FedAvg"
            )
        return self

    def to_config(self, data_dir: str):
        values = self.model_dump(exclude={"pace", "privacy", "dp_sigma"})
        values["secure_agg"] = self.privacy == "secure"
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


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Overridable so a deployment can keep the dataset outside the checkout.
    app.state.data_dir = os.environ.get("FTISP_DATA_DIR", "data/unsw-nb15")
    app.state.data = await asyncio.to_thread(load_unsw_nb15, app.state.data_dir)
    app.state.slots = asyncio.Semaphore(MAX_CONCURRENT_RUNS)
    yield


app = FastAPI(title="FTISP dashboard", lifespan=lifespan, docs_url=None, redoc_url=None,
              openapi_url=None)
app.state.auth = Auth.from_env()
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Everything is same-origin: no inline scripts or styles, no third-party hosts, no framing.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "form-action 'self'"
)
PUBLIC = ("/login", "/static/", "/healthz")


def _client_address(request: Request) -> str:
    # Behind nginx every connection comes from 127.0.0.1; only then trust its X-Real-IP header.
    host = request.client.host if request.client else "unknown"
    if host in ("127.0.0.1", "::1"):
        return request.headers.get("x-real-ip", host)
    return host


def _is_https(request: Request) -> bool:
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"


def _safe_next(target: str | None) -> str:
    # Only same-site relative paths: never "//evil.example" or "https://evil.example".
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


def _same_origin(request: Request) -> bool:
    source = request.headers.get("origin") or request.headers.get("referer")
    if not source:
        return True  # non-browser clients send neither; they also carry no ambient cookies
    return urlsplit(source).netloc == request.headers.get("host")


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if not path.startswith(PUBLIC) and not request.app.state.auth.valid(request.cookies.get(COOKIE)):
        if path.startswith("/api/"):
            response = JSONResponse({"detail": "Sign in to use the dashboard."}, status_code=401)
        else:
            response = RedirectResponse(f"/login?next={quote(path)}", status_code=303)
    else:
        response = await call_next(request)
    response.headers.setdefault("Content-Security-Policy", CSP)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if path == "/login" or path == "/":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/healthz")
async def healthz() -> dict:
    return {"ok": True}


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/login", response_model=None)
async def login_page(request: Request) -> Response:
    if request.app.state.auth.valid(request.cookies.get(COOKIE)):
        return RedirectResponse(_safe_next(request.query_params.get("next")), status_code=303)
    return FileResponse(STATIC_DIR / "login.html")


@app.post("/login", response_model=None)
async def login(request: Request) -> Response:
    auth: Auth = request.app.state.auth
    if not _same_origin(request):
        return JSONResponse({"detail": "Cross-site sign-in refused."}, status_code=403)
    form = parse_qs((await request.body()).decode(errors="replace"), max_num_fields=4)
    username = form.get("username", [""])[0]
    password = form.get("password", [""])[0]
    target = _safe_next(form.get("next", ["/"])[0])
    address = _client_address(request)
    back = f"/login?next={quote(target)}"

    wait = auth.locked_out(address)
    if wait > 0:
        return RedirectResponse(f"{back}&error=locked&wait={int(wait // 60) + 1}", status_code=303)
    if auth.password_hash is None:
        return RedirectResponse(f"{back}&error=unconfigured", status_code=303)
    # check() runs scrypt off the event loop, so a slow hash never stalls a live run's stream.
    if not await asyncio.to_thread(auth.check, address, username, password):
        log.warning("failed sign-in from %s", address)
        return RedirectResponse(f"{back}&error=invalid", status_code=303)

    response = RedirectResponse(target, status_code=303)
    response.set_cookie(
        COOKIE, auth.issue(), max_age=SESSION_HOURS * 3600, httponly=True,
        secure=_is_https(request), samesite="strict", path="/",
    )
    return response


@app.post("/logout", response_model=None)
async def logout(request: Request) -> Response:
    if not _same_origin(request):
        return JSONResponse({"detail": "Cross-site sign-out refused."}, status_code=403)
    response = RedirectResponse("/login?signed_out=1", status_code=303)
    response.delete_cookie(COOKIE, path="/", secure=_is_https(request), httponly=True,
                           samesite="strict")
    return response


@app.get("/api/session")
async def session(request: Request) -> dict:
    auth: Auth = request.app.state.auth
    return {"user": None if auth.disabled else auth.username, "sign_in": not auth.disabled}


@app.get("/api/presets")
async def presets() -> dict:
    """Every scenario file, with its label, so the dropdown is driven by the configs on disk."""
    fields = set(RunRequest.model_fields) - {"pace"}
    # Report-only baselines (scenario files exist so the experiments can run them) stay out of the
    # dropdown: the API would reject their aggregator.
    allowed = set(get_args(RunRequest.model_fields["aggregator"].annotation))
    out = {}
    for name in list_scenarios():
        scenario = load_scenario(name)
        if scenario.aggregator not in allowed:
            continue
        out[name] = {
            "label": scenario.label or name.replace("_", " ").title(),
            "values": {k: v for k, v in scenario.to_dict().items() if k in fields},
        }
    return out


@app.websocket("/ws/run")
async def run_ws(ws: WebSocket) -> None:
    # HTTP middleware does not see WebSocket handshakes, so check the session here.
    if not ws.app.state.auth.valid(ws.cookies.get(COOKIE)):
        await ws.close(code=4401)
        return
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
            run_federation(
                req.to_config(app.state.data_dir),
                app.state.data,
                on_round=on_round,
                on_start=lambda info: emit({"type": "start", **info}),
            )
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
