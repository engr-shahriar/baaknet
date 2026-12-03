"""Baak Boraddo: API sources page (/boraddo/api), permission boraddo.settings. Logic in apisync.py."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from ...core import audit
from ...db import get_db
from ...models import User
from ...web import client_ip, flash, form_data, render, require
from . import apisync
from .pool import FIELD_LABELS, FIELDS, STATUS_BADGES, STATUS_LABELS

router = APIRouter(prefix="/boraddo/api")
_perm = require("boraddo.settings")


def _page(request, db, edit: dict | None = None, preview: dict | None = None, error: str = ""):
    items = apisync.sources(db)
    return render(request, "boraddo/api.html", {
        "sources": items, "edit": edit, "preview": preview, "error": error, "fields": FIELDS, "field_labels": FIELD_LABELS,
        "status_labels": STATUS_LABELS, "status_badges": STATUS_BADGES,
    })


def _from_form(data: dict, old: dict | None) -> dict:
    src = dict(old or {"id": apisync.new_id()})
    src.update(
        name=str(data.get("name", "")).strip()[:64] or "API source",
        enabled=data.get("enabled") == "on",
        url=str(data.get("url", "")).strip()[:2000],
        method="POST" if data.get("method") == "POST" else "GET",
        body=str(data.get("body", ""))[:20000],
        format="csv" if data.get("format") == "csv" else "json",
        records=str(data.get("records", "")).strip()[:200],
        number=str(data.get("number", "")).strip()[:200] or "number",
        map={f: str(data.get(f"map_{f}", "")).strip()[:200] for f in FIELDS if str(data.get(f"map_{f}", "")).strip()},
        interval=max(1, min(10080, int(data.get("interval") or 60) if str(data.get("interval", "")).isdigit() else 60)),
        mode="approval" if data.get("mode") == "approval" else "direct",
        skip_empty=data.get("skip_empty") == "on",
        verify_tls=data.get("verify_tls") == "on",
    )
    headers = str(data.get("headers", "")).replace("\r", "")
    if headers.strip() or data.get("clear_headers") == "on" or not old:
        src["headers"] = headers.strip()[:5000]   # empty box on edit = keep the saved headers (they may hold a token)
    return src


@router.get("")
def api_page(request: Request, user: User = Depends(_perm), db: Session = Depends(get_db)):
    sid = request.query_params.get("edit", "")
    edit = next((s for s in apisync.sources(db) if s["id"] == sid), None) if sid else None
    if request.query_params.get("new") == "1":
        edit = {"id": "", "enabled": True, "method": "GET", "format": "json", "interval": 60, "mode": "direct",
                "skip_empty": True, "verify_tls": True, "map": {}, "number": "number"}
    return _page(request, db, edit)


@router.post("")
async def api_save(request: Request, user: User = Depends(_perm), db: Session = Depends(get_db)):
    data = await form_data(request)
    action = data.get("action", "save")
    items = apisync.sources(db)
    sid = str(data.get("id", ""))
    old = next((s for s in items if s["id"] == sid), None)
    if action == "delete" and old:
        items = [s for s in items if s["id"] != sid]
        apisync.save_sources(db, items)
        audit(db, user.email, "boraddo.api.delete", old.get("name", ""), old.get("url", ""), module="boraddo",
              ip=client_ip(request))
        db.commit()
        flash(request, f"API source {old.get('name')} removed.")
        return RedirectResponse("/boraddo/api", 303)
    if action == "run" and old:
        rep = apisync.run_and_record(db, old)
        audit(db, user.email, "boraddo.api.run", old.get("name", ""), "", module="boraddo", ip=client_ip(request))
        db.commit()
        src = next((s for s in apisync.sources(db) if s["id"] == sid), old)
        flash(request, f"{src.get('name')}: {src.get('last_msg')}", "success" if rep is not None else "danger")
        return RedirectResponse("/boraddo/api", 303)
    src = _from_form(data, old)
    if not src["url"].lower().startswith(("http://", "https://")):
        return _page(request, db, src, error="The URL must start with http:// or https://.")
    if action == "test":   # fetch and show what would change, write nothing
        try:
            rep = apisync.run(db, src, dry=True)
        except Exception as e:  # noqa: BLE001
            return _page(request, db, src, error=f"Test failed: {type(e).__name__}: {e}")
        return _page(request, db, src, preview=rep)
    if old:
        items = [src if s["id"] == sid else s for s in items]
    else:
        items.append(src)
    apisync.save_sources(db, items)
    audit(db, user.email, "boraddo.api.save", src["name"],
          json.dumps({k: v for k, v in src.items() if k not in ("headers", "body", "last_msg")})[:2000],
          module="boraddo", ip=client_ip(request))
    db.commit()
    flash(request, f"API source {src['name']} saved." + (" It runs every %d minutes." % src["interval"] if src["enabled"] else " (switched off)"))
    return RedirectResponse("/boraddo/api", 303)
