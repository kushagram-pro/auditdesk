"""Local dashboard: start a check, watch the money, freeze an agent."""

from __future__ import annotations

import asyncio
import io
import json
import threading
import time
import zipfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .brain import choose
from .chain import ChainError, Refused
from .cli import rogue_attempts
from .config import AGENTS, DATA_DIR, SAMPLE, Keys, Policy
from .engine import Engine
from .offline import OfflineTreasury
from .store import Store
from .treasury import Treasury, connect, setup

PAGE = Path(__file__).parent / "web" / "index.html"
SECONDS_PER_DAY = 86_400


class Order(BaseModel):
    target: str = ""
    offline: bool = False
    rogue: bool = False


class Desk:
    """Holds the treasury connection and runs one engagement at a time."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.store = Store()
        self.store.mark_interrupted()
        self.treasury: Treasury | None = None
        self.notice = ""
        self._busy = threading.Lock()
        self._agents: list[dict[str, Any]] = []
        self._agents_at = 0.0
        self._refreshing = threading.Lock()

    @property
    def busy(self) -> bool:
        return self._busy.locked()

    def connected(self) -> Treasury | None:
        if not self.treasury:
            self.treasury = connect(self.policy, Keys.load_or_create())
        return self.treasury

    def agents(self) -> list[dict[str, Any]]:
        """On-chain budgets, read at most every five seconds."""
        if time.monotonic() - self._agents_at < 5 or not self._refreshing.acquire(blocking=False):
            return self._agents
        try:
            treasury = self.connected()
            if treasury:
                self._agents = [self._agent(treasury, name) for name in AGENTS]
                self._agents_at = time.monotonic()
        except Exception as exc:  # shown on the page; the next poll tries again
            self.notice = f"Could not reach Stellar testnet: {exc}"
        finally:
            self._refreshing.release()
        return self._agents

    @staticmethod
    def _agent(treasury: Treasury, name: str) -> dict[str, Any]:
        a = treasury.agent(name)
        today = a["day"] == int(time.time()) // SECONDS_PER_DAY
        return {
            "name": name,
            "address": treasury.keys.address(name),
            "cap": a["daily_cap"],
            "spent": a["spent"] if today else 0,
            "frozen": a["frozen"],
            "jobs_done": a["jobs_done"],
        }

    def start(self, order: Order) -> None:
        if not self._busy.acquire(blocking=False):
            raise HTTPException(409, "A check is already running. Wait for it to finish.")
        self.notice = ""
        threading.Thread(target=self._work, args=(order,), daemon=True).start()

    def _work(self, order: Order) -> None:
        try:
            online: Treasury | None = None
            if not order.offline:
                online = self.connected()
                if not online:
                    online = setup(self.policy, Keys.load_or_create(), self._say)
                    self.treasury = online
                    self._say("")
            treasury = online or OfflineTreasury()
            engine = Engine(treasury, self.policy, choose("auto"), self.store, DATA_DIR / "work")
            rogue = online if order.rogue else None
            engine.run(
                order.target.strip() or str(SAMPLE),
                (lambda e: rogue_attempts(e, rogue)) if rogue else None,
            )
        except Exception as exc:
            self.notice = str(exc)
        finally:
            self._busy.release()

    def _say(self, text: str) -> None:
        self.notice = text

    def freeze(self, name: str, frozen: bool) -> str:
        treasury = self.connected()
        if not treasury:
            raise HTTPException(409, "There is no treasury yet. Run a check first.")
        try:
            receipt = treasury.set_frozen(name, frozen)
        except (ChainError, Refused) as exc:
            raise HTTPException(502, str(exc)) from exc
        self._agents_at = 0
        return receipt.tx_hash

    def pack_folder(self, run_id: int) -> Path:
        run = self.store.run(run_id)
        if not run or not run["pack"]:
            raise HTTPException(404, "This check has no readiness pack.")
        return Path(run["pack"])


def from_this_page(x_auditdesk: str = Header(default="")) -> None:
    """Other websites cannot send this header, so they cannot spend or freeze anything."""
    if x_auditdesk != "1":
        raise HTTPException(403, "Use the dashboard for this.")


def create_app(policy: Policy) -> FastAPI:
    desk = Desk(policy)
    app = FastAPI(title="AuditDesk", docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    guarded = [Depends(from_this_page)]

    @app.get("/")
    def page() -> FileResponse:
        return FileResponse(PAGE)

    @app.get("/api/state")
    def state() -> dict[str, Any]:
        agents = desk.agents()
        return {
            "agents": agents,
            "treasury": desk.treasury.id if desk.treasury else None,
            "explorer": policy.network["explorer"],
            "busy": desk.busy,
            "notice": desk.notice,
            "runs": desk.store.runs(),
        }

    @app.post("/api/runs", status_code=202, dependencies=guarded)
    def start(order: Order) -> dict[str, bool]:
        desk.start(order)
        return {"started": True}

    @app.get("/api/runs/{run_id}/log")
    async def log(run_id: int) -> StreamingResponse:
        async def stream() -> AsyncIterator[str]:
            last = 0
            while True:
                run = desk.store.run(run_id)
                for entry in desk.store.entries(run_id, last):
                    last = entry["id"]
                    yield f"data: {json.dumps(entry)}\n\n"
                if not run or run["status"] != "running":
                    yield f"event: end\ndata: {json.dumps(run)}\n\n"
                    return
                await asyncio.sleep(0.5)

        return StreamingResponse(stream(), media_type="text/event-stream")

    @app.get("/api/runs/{run_id}/chain")
    def chain(run_id: int) -> list[dict[str, Any]]:
        """The contract's own events for a run, read from the network and not from our log."""
        run = desk.store.run(run_id)
        treasury = desk.treasury
        if not run or not treasury or run["treasury"] != treasury.id or run["eng_id"] is None:
            return []
        try:
            # Public RPC nodes keep about a day of events; a run is far shorter than this.
            since = max(treasury.chain.latest_ledger() - 8_000, 1)
            events, _ = treasury.chain.events(treasury.id, since)
        except Exception as exc:
            raise HTTPException(502, f"Could not read events: {exc}") from exc
        return [
            {"name": e.name, "tx": e.tx_hash, "ledger": e.ledger, "at": e.at}
            for e in events
            if e.name not in ("agent_added", "agent_frozen")
            and e.data["topics"][:1] == [run["eng_id"]]
        ]

    @app.post("/api/agents/{name}/{action}", dependencies=guarded)
    def set_frozen(name: str, action: str) -> dict[str, str]:
        if name not in AGENTS or action not in ("freeze", "unfreeze"):
            raise HTTPException(404)
        return {"tx": desk.freeze(name, action == "freeze")}

    @app.get("/api/runs/{run_id}/pack")
    def pack(run_id: int) -> list[str]:
        return sorted(f.name for f in desk.pack_folder(run_id).iterdir())

    @app.get("/api/runs/{run_id}/pack.zip")
    def pack_zip(run_id: int) -> Response:
        folder = desk.pack_folder(run_id)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in sorted(folder.iterdir()):
                archive.write(file, f"{folder.name}/{file.name}")
        name = f'attachment; filename="auditdesk-{folder.name}.zip"'
        return Response(
            buffer.getvalue(), media_type="application/zip", headers={"Content-Disposition": name}
        )

    @app.get("/api/runs/{run_id}/pack/{name}")
    def pack_file(run_id: int, name: str) -> PlainTextResponse:
        for file in desk.pack_folder(run_id).iterdir():
            if file.name == name:
                return PlainTextResponse(file.read_text(encoding="utf-8"))
        raise HTTPException(404)

    return app
