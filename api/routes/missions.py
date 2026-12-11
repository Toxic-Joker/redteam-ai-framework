"""REST mission routes.

REQUIRE_AUTHORIZATION blocks any mission without authorization_ref
(MissionState contract, CLAUDE.md section 6). The actual execution runs in
an asyncio.Task tracked in _running_tasks (not BackgroundTasks, which gives
no way to cancel a running mission - see docs/HISTORY.md section 6). The
exposed status/risk always come from the deterministic core, never from an
LLM rewording.
"""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from api.dependencies import get_store
from api.websocket import broadcast
from core.config import get_settings
from core.orchestrator import run_mission
from core.state import (
    MissionState,
    Target,
    _redact_blob,
    compute_overall_risk,
    is_safe_target_argument,
    is_target_in_allowed_ranges,
    is_valid_target_host,
)

router = APIRouter()

# A running mission must be cancellable from the API (POST .../abort).
# BackgroundTasks gives no handle on the task once launched; so the
# asyncio.Task handle is kept here, purged as soon as a mission finishes.
_running_tasks: dict[str, asyncio.Task] = {}


def _remove_report_files(mission_id: str) -> None:
    reports_dir = get_settings().reports_dir
    for ext in (".html", ".pdf"):
        path = os.path.join(reports_dir, f"{mission_id}{ext}")
        if os.path.exists(path):
            os.remove(path)


class MissionCreateRequest(BaseModel):
    mission_name: str
    operator: str
    target_host: str = Field(..., description="Cible externe, jamais embarquee dans le deploiement")
    authorization_ref: str | None = None
    session_cookie: str | None = Field(
        default=None,
        description=(
            "Cookie de session obtenu manuellement (ex. via un navigateur) pour atteindre les "
            "pages protegees par authentification. Jamais automatise ni devine par le framework."
        ),
    )

    @field_validator("target_host")
    @classmethod
    def _validate_target_host(cls, value: str) -> str:
        # Full host grammar + argument-injection guard, checked once here so
        # every tool downstream (nmap, dalfox, ...) is covered. A value
        # accepted here is a single bare host for both nmap and the web
        # agents (core/state.py, audit findings 20 and 27).
        if not is_valid_target_host(value) or not is_safe_target_argument(value):
            raise ValueError(
                "target_host doit etre un hote unique (nom de domaine ou adresse IP), sans "
                "schema d'URL, chemin, espace ni caractere de controle, et ne doit pas "
                "commencer par '-'."
            )
        return value


@router.post("")
async def create_mission(payload: MissionCreateRequest):
    settings = get_settings()
    if settings.require_authorization and not payload.authorization_ref:
        raise HTTPException(status_code=400, detail="authorization_ref est obligatoire (REQUIRE_AUTHORIZATION=true)")

    allowed_ranges = settings.allowed_target_ranges_list()
    if allowed_ranges:
        # The scope check resolves a hostname via a synchronous DNS call;
        # run it off the event loop so a slow resolver can't stall every
        # other API request/WebSocket for its duration (audit perf 4).
        in_range = await asyncio.to_thread(is_target_in_allowed_ranges, payload.target_host, allowed_ranges)
        if not in_range:
            raise HTTPException(
                status_code=400,
                detail=f"Cible hors des plages autorisees par ALLOWED_TARGET_RANGES ({', '.join(allowed_ranges)})",
            )

    # Global admission bound: cap concurrent running missions so overlapping
    # missions' subprocess peaks can't exhaust host RAM (audit perf 1). The
    # check and the registration below are both synchronous with no await
    # between them, so two concurrent POSTs can't both slip past the cap.
    if len(_running_tasks) >= settings.max_concurrent_missions:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Nombre maximal de missions simultanees atteint ({settings.max_concurrent_missions}). "
                "Reessayez quand une mission en cours se termine."
            ),
        )

    mission = MissionState(
        mission_id=str(uuid.uuid4()),
        mission_name=payload.mission_name,
        operator=payload.operator,
        authorization_ref=payload.authorization_ref,
        target=Target(host=payload.target_host, session_cookie=payload.session_cookie),
    )
    mission.status = "running"

    # The task keeps the live MissionState object (with the in-memory
    # session cookie) rather than reloading it from the DB, so the cookie
    # never has to be persisted (audit finding 4). Registration is
    # synchronous right after create_task; a done-callback guarantees the
    # registry entry is removed even if the coroutine is cancelled before
    # its own finally block runs (audit finding 8).
    task = asyncio.create_task(_execute_mission(mission))
    _running_tasks[mission.mission_id] = task
    task.add_done_callback(lambda t, mid=mission.mission_id: _running_tasks.pop(mid, None))
    return {"mission_id": mission.mission_id, "status": mission.status}


async def _execute_mission(mission: MissionState) -> None:
    store = get_store()
    mission_id = mission.mission_id
    # Persist the initial "running" state so a GET right after POST sees it.
    await store.save(mission)

    async def on_progress(current: MissionState) -> None:
        current.updated_at = datetime.now(timezone.utc).isoformat()
        await store.save(current)
        await broadcast(
            {"mission_id": current.mission_id, "status": current.status, "current_agent": current.current_agent}
        )

    try:
        mission = await run_mission(mission, on_progress=on_progress)
    except asyncio.CancelledError:
        mission.status = "aborted"
        mission.errors.append({"agent": "orchestrator", "message": "Mission interrompue par l'operateur"})
    except Exception as exc:  # noqa: BLE001 - a mission must never crash the API silently
        mission.errors.append({"agent": "orchestrator", "message": str(exc)})
        mission.status = "failed"
    finally:
        mission.updated_at = datetime.now(timezone.utc).isoformat()
        await store.save(mission)
        await broadcast(
            {"mission_id": mission.mission_id, "status": mission.status, "current_agent": mission.current_agent}
        )
        _running_tasks.pop(mission_id, None)


@router.post("/{mission_id}/abort")
async def abort_mission(mission_id: str):
    task = _running_tasks.get(mission_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Aucune mission en cours avec cet identifiant")
    task.cancel()
    return {"mission_id": mission_id, "status": "aborting"}


@router.delete("/{mission_id}")
async def delete_mission(mission_id: str):
    if mission_id in _running_tasks:
        raise HTTPException(status_code=409, detail="Mission en cours : l'interrompre d'abord avec /abort")

    store = get_store()
    mission = await store.get(mission_id)
    if mission is None:
        raise HTTPException(status_code=404, detail="Mission introuvable")

    # Filesystem unlink off the event loop (audit perf 4).
    await asyncio.to_thread(_remove_report_files, mission_id)

    await store.delete(mission_id)
    return {"mission_id": mission_id, "deleted": True}


@router.get("")
async def list_missions():
    store = get_store()
    missions = await store.list_all()
    return [
        {
            "mission_id": m.mission_id,
            "mission_name": m.mission_name,
            "status": m.status,
            "current_agent": m.current_agent,
            "target": m.target.host,
        }
        for m in missions
    ]


@router.get("/{mission_id}")
async def get_mission(mission_id: str):
    store = get_store()
    mission = await store.get(mission_id)
    if mission is None:
        raise HTTPException(status_code=404, detail="Mission introuvable")
    return _mission_summary(mission)


def _mission_summary(mission: MissionState) -> dict:
    # Catch-all redaction at the API boundary, mirroring the storage
    # boundary in core/memory.py: findings/leads are already redacted at
    # add time, this covers the append-only logs (errors, attack_chain) a
    # tool could echo a cookie into (audit finding 7). No-op once the
    # cookie is absent (e.g. a historical mission reloaded from the DB).
    return _redact_blob(_build_mission_summary(mission), mission.target.session_cookie)


def _build_mission_summary(mission: MissionState) -> dict:
    return {
        "mission_id": mission.mission_id,
        "mission_name": mission.mission_name,
        "operator": mission.operator,
        "authorization_ref": mission.authorization_ref,
        "status": mission.status,
        "current_agent": mission.current_agent,
        "completed_phases": mission.completed_phases,
        "orchestration_cycles": mission.orchestration_cycles,
        "target": {
            "host": mission.target.host,
            "ports": mission.target.ports,
            "services": mission.target.services,
            "os_guess": mission.target.os_guess,
            "os_confidence": mission.target.os_confidence,
            # Never the raw cookie in an API response/report: only whether
            # an authenticated session was supplied for this mission. The
            # live cookie implies it; the persisted flag carries it across
            # a reload (the cookie itself is never stored).
            "authenticated": bool(mission.target.session_cookie) or mission.target.authenticated,
        },
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity.name,
                "description": f.description,
                "affected_component": f.affected_component,
                "evidence": f.evidence,
                "discovered_by": f.discovered_by,
                "exploited": f.exploited,
                "tags": f.tags,
            }
            for f in mission.findings
        ],
        "leads": [
            {"id": l.id, "title": l.title, "rationale": l.rationale, "confidence": l.confidence, "source": l.source}
            for l in mission.leads
        ],
        "attack_chain": mission.attack_chain,
        "overall_risk": compute_overall_risk(mission.findings).name,
        "report_path": mission.report_path,
        "created_at": mission.created_at,
        "updated_at": mission.updated_at,
        "errors": mission.errors,
    }
