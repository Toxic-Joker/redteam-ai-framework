from __future__ import annotations

import os

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from api.dependencies import get_store
from core.config import get_settings

router = APIRouter()


def _is_within(directory: str, path: str) -> bool:
    """True only if `path` resolves inside `directory` (symlinks followed)."""
    try:
        return os.path.commonpath([directory, path]) == directory
    except ValueError:
        # Different drives on Windows, or a mix of absolute/relative.
        return False


@router.get("/{mission_id}/download")
async def download_report(mission_id: str):
    store = get_store()
    mission = await store.get(mission_id)
    if mission is None or not mission.report_path:
        raise HTTPException(status_code=404, detail="Rapport introuvable")
    # Containment: the served file must resolve inside reports_dir, even
    # through a symlink. A report_path pointing elsewhere (a tampered DB
    # row, or the report filename swapped for a symlink) must never let the
    # download read another local file the service can read (audit
    # finding 19).
    reports_dir = os.path.realpath(get_settings().reports_dir)
    resolved = os.path.realpath(mission.report_path)
    if not _is_within(reports_dir, resolved):
        raise HTTPException(status_code=404, detail="Rapport introuvable")
    if not os.path.exists(resolved):
        raise HTTPException(status_code=404, detail="Fichier de rapport introuvable sur le disque")
    return FileResponse(resolved, filename=os.path.basename(resolved))
