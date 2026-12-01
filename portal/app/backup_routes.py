"""Backup & restore pages (core) - see backup.py for the format."""
from __future__ import annotations

import os
import re

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from . import backup as bk
from .config import config
from .core import audit, get_setting
from .db import get_db
from .models import User, utcnow
from .web import PermissionDenied, client_ip, flash, form_data, form_with_files, render, require

router = APIRouter()
SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+\.json(\.gz)?$")


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, 303)


def _sections(data: dict) -> list[str]:
    v = data.get("sections[]", [])
    v = [v] if isinstance(v, str) else v
    return [s for s in bk.SECTIONS if s in v]


@router.get("/admin/backup")
def backup_page(request: Request, user: User = Depends(require("backup.manage")),
                db: Session = Depends(get_db)):
    return render(request, "backup.html", {
        "sections": bk.SECTIONS, "labels": bk.SECTION_LABELS, "default": bk.DEFAULT_SECTIONS,
        "files": bk.list_dir(), "backup_dir": bk.BACKUP_DIR,
        "dir_ok": os.access(bk.BACKUP_DIR, os.W_OK),
        "auto_hours": get_setting(db, "auto_backup_hours"), "auto_keep": get_setting(db, "auto_backup_keep"),
        "auto_last": get_setting(db, "auto_backup_last"),
        "report": request.session.pop("restore_report", None),
    })


@router.post("/admin/backup/download")
async def backup_download(request: Request, user: User = Depends(require("backup.manage")),
                          db: Session = Depends(get_db)):
    data = await form_data(request)
    sections = _sections(data) or bk.DEFAULT_SECTIONS
    days = int(data["event_days"]) if str(data.get("event_days", "")).isdigit() else 0
    payload = bk.export(db, sections, secrets=data.get("secrets") == "on", actor=user.email, event_days=days)
    audit(db, user.email, "backup.download", ",".join(sections), f"secrets={payload['secrets']}", ip=client_ip(request))
    db.commit()
    gz = data.get("format", "gz") != "json"
    name = f"baaksal-backup-{utcnow():%Y%m%d-%H%M%S}.json" + (".gz" if gz else "")
    return Response(bk.dumps(payload, compress=gz), media_type="application/gzip" if gz else "application/json",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.post("/admin/backup/save")
async def backup_save(request: Request, user: User = Depends(require("backup.manage")),
                      db: Session = Depends(get_db)):
    data = await form_data(request)
    sections = _sections(data) or bk.DEFAULT_SECTIONS
    payload = bk.export(db, sections, secrets=data.get("secrets") == "on", actor=user.email)
    name = bk.write_to_dir(payload, "baaksal-manual")
    if name:
        audit(db, user.email, "backup.save", name, ",".join(sections), ip=client_ip(request))
        db.commit()
        flash(request, f"Backup saved on the server: {bk.BACKUP_DIR}/{name} (/opt/baaknet/backups on the host).")
    else:
        flash(request, f"Cannot write to {bk.BACKUP_DIR}. Check that /opt/baaknet/backups exists and belongs to uid 10001.", "danger")
    return back("/admin/backup")


@router.get("/admin/backup/files/{name}")
def backup_file(name: str, user: User = Depends(require("backup.manage"))):
    if not SAFE_NAME.match(name) or not os.path.isfile(os.path.join(bk.BACKUP_DIR, name)):
        raise PermissionDenied("Backup file not found.")
    return FileResponse(os.path.join(bk.BACKUP_DIR, name), filename=name)


@router.post("/admin/backup/files/{name}/delete")
async def backup_file_delete(name: str, request: Request, user: User = Depends(require("backup.manage")),
                             db: Session = Depends(get_db)):
    await form_data(request)
    if SAFE_NAME.match(name):
        try:
            os.remove(os.path.join(bk.BACKUP_DIR, name))
            audit(db, user.email, "backup.delete", name, ip=client_ip(request))
            db.commit()
            flash(request, f"Deleted {name}.")
        except OSError as exc:
            flash(request, f"Could not delete {name}: {exc}", "danger")
    return back("/admin/backup")


@router.post("/admin/backup/restore")
async def backup_restore(request: Request, user: User = Depends(require("backup.manage")),
                         db: Session = Depends(get_db)):
    data, files = await form_with_files(request)
    try:
        if "file" in files:
            src, blob = files["file"]
        elif SAFE_NAME.match(str(data.get("server_file", ""))):
            src = data["server_file"]
            with open(os.path.join(bk.BACKUP_DIR, src), "rb") as fh:
                blob = fh.read()
        else:
            raise ValueError("Choose a backup file to upload or one stored on the server.")
        payload = bk.loads(blob)
    except (ValueError, OSError) as exc:
        flash(request, f"Restore failed: {exc}", "danger")
        return back("/admin/backup")
    sections = _sections(data) or list(payload.get("sections") or [])
    mode = "replace" if data.get("mode") == "replace" else "merge"
    dry = data.get("dry_run") == "on"
    safety = None
    if not dry:  # automatic safety copy of the current state first
        safety = bk.write_to_dir(bk.export(db, bk.SECTIONS, secrets=True, actor=user.email), "baaksal-pre-restore")
    try:
        rep = bk.restore(db, payload, sections, mode, user)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        flash(request, f"Restore failed and nothing was changed: {exc}", "danger")
        return back("/admin/backup")
    if dry:
        db.rollback()
    else:
        audit(db, user.email, "backup.restore", src, f"mode={mode} sections={','.join(sections)}",
              ip=client_ip(request))
        db.commit()
    request.session["restore_report"] = {
        "title": ("Dry run (nothing saved)" if dry else "Restored") + f" from {src} - mode {mode}",
        "lines": rep.lines, "warnings": rep.warnings,
        "safety": safety, "backup_info": f"backup of {payload.get('app')} {payload.get('app_version')} "
                                         f"made {payload.get('created_at')} by {payload.get('created_by')}",
    }
    return back("/admin/backup")
