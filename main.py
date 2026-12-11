"""Entry point of the FastAPI application."""
from __future__ import annotations

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import AsyncIterator

import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse

from api.dependencies import get_store, render_template, require_api_key
from api.routes import agents as agents_routes
from api.routes import missions as missions_routes
from api.routes import reports as reports_routes
from api.websocket import router as websocket_router
from core.config import get_settings

settings = get_settings()
logging.basicConfig(level=settings.log_level)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    if not settings.api_key:
        logging.getLogger(__name__).warning(
            "API_KEY is not set: the API is wide open to anyone reaching this port. "
            "Set it before any exposure beyond the operator's own machine (see CLAUDE.md, section 9)."
        )
    os.makedirs(settings.reports_dir, exist_ok=True)
    os.makedirs(settings.db_dir, exist_ok=True)
    await get_store().init()
    # One client for the whole process instead of one per /health request:
    # an open dashboard tab polls health every few seconds, and building
    # and tearing down an HTTPX client (and its connection pool) each time
    # is pure overhead (audit perf 7).
    app.state.http_client = httpx.AsyncClient(timeout=5)
    try:
        yield
    finally:
        await app.state.http_client.aclose()


# Short-lived single-flight cache for the Ollama reachability probe: with
# several tabs open, concurrent /health calls collapse into one upstream
# request, and the result is reused for a couple of seconds (audit perf 7).
_HEALTH_TTL_SECONDS = 2.0
_health_lock = asyncio.Lock()
_health_cache = {"ts": 0.0, "ollama": False}


async def _probe_ollama(client: httpx.AsyncClient) -> bool:
    now = time.monotonic()
    if now - _health_cache["ts"] < _HEALTH_TTL_SECONDS:
        return _health_cache["ollama"]
    async with _health_lock:
        if time.monotonic() - _health_cache["ts"] < _HEALTH_TTL_SECONDS:
            return _health_cache["ollama"]
        ok = False
        try:
            response = await client.get(f"{settings.ollama_base_url}/api/tags")
            ok = response.status_code == 200
        except Exception:  # noqa: BLE001 - an unreachable Ollama isn't a server error
            ok = False
        _health_cache["ts"] = time.monotonic()
        _health_cache["ollama"] = ok
        return ok


app = FastAPI(title="RedTeam AI Framework", version="2.0.0", lifespan=lifespan)

_api_auth = [Depends(require_api_key)]
app.include_router(missions_routes.router, prefix="/api/missions", tags=["missions"], dependencies=_api_auth)
app.include_router(reports_routes.router, prefix="/api/reports", tags=["reports"], dependencies=_api_auth)
app.include_router(agents_routes.router, prefix="/api/agents", tags=["agents"], dependencies=_api_auth)
app.include_router(websocket_router)


@app.get("/health")
async def health(request: Request) -> dict:
    # The LLM is consultative, but when Ollama is unreachable, every
    # ask_llm silently degrades to {} - otherwise an operator has no
    # visible signal of a backend that's down. See docs/HISTORY.md.
    ollama_ok = await _probe_ollama(request.app.state.http_client)
    return {"status": "ok" if ollama_ok else "degraded", "ollama": ollama_ok, "model": settings.ollama_model_main}


@app.get("/")
async def index() -> HTMLResponse:
    return HTMLResponse(render_template("dashboard.html", {}))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)
