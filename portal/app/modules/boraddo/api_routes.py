"""IlmAIS TelcoCore: API sources page (/boraddo/api), permission boraddo.settings. Logic in apisync.py."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from ... import apiclient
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
        "sources": items, "jobs": apisync.jobs(db), "test_pages": apisync.TEST_PAGES, "edit": _view(edit) if edit else None, "preview": preview, "error": error, "fields": FIELDS, "field_labels": FIELD_LABELS,
        "status_labels": STATUS_LABELS, "status_badges": STATUS_BADGES,
    })


# IPTSP numbers API (IPTSP API Integration Guide): record field -> number field
IPTSP_MAP = {"status": "status", "channel": "channel", "cdr_name": "cdr_name", "rate": "rate", "rec_date": "activation_date",
             "address": "address", "credit_limit": "credit_limit", "remarks": "remarks"}
IPTSP_STATUS = "active=allotted\ninactive=discontinued"


def iptsp(src: dict) -> dict:
    """Fill the IPTSP connection and mapping into a source (name, credentials, filters, mode and schedule stay)."""
    src = dict(src)
    src.update(apiclient.IPTSP_PRESET, number="number", map=dict(IPTSP_MAP), status_map=IPTSP_STATUS, skip_empty=True)
    if not src.get("name") or src.get("name") == "API source":
        src["name"] = "IPTSP numbers"
    return src


def _view(src: dict) -> dict:
    """The source as the form shows it: never the sealed secret, only whether one is saved."""
    v = {k: x for k, x in src.items() if k != "secret"}
    v["sealed"] = src.get("secret", "")   # encrypted; lets Test / Check keep typed credentials until Save
    v["has_pass"], v["has_key"] = apiclient.has_secret(src, "password"), apiclient.has_secret(src, "api_key")
    return v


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
        status_map=str(data.get("status_map", "")).replace("\r", "").strip()[:1000],
    )
    apiclient.conn_from_form(data, src, old)
    apiclient.sched_from_form(data, src, old)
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
                "skip_empty": True, "verify_tls": True, "map": {}, "number": "number", "retries": 3, "per_page": 200,
                "key_header": "X-API-Key"}
        if request.query_params.get("preset") == "iptsp":
            edit = iptsp(edit)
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
        from ...models import Setting
        row = db.get(Setting, apisync._job_key(sid))
        if row is not None:
            db.delete(row)
        audit(db, user.email, "boraddo.api.delete", old.get("name", ""), old.get("url", ""), module="boraddo",
              ip=client_ip(request))
        db.commit()
        flash(request, f"API source {old.get('name')} removed.")
        return RedirectResponse("/boraddo/api", 303)
    if action in ("run", "resume") and old:
        j = apisync.start(db, old, user.email, resume=action == "resume")
        audit(db, user.email, "boraddo.api.run", old.get("name", ""), action, module="boraddo", ip=client_ip(request))
        db.commit()
        flash(request, f"{old.get('name')}: " + ("continues from page %d" % j.get("page", 1) if action == "resume" and j.get("page", 1) > 1
                                                 else "started") + ". The worker reads it page by page in the background "
              "(first page within 20 seconds); this page shows the progress, and Stop ends it after the current page.")
        return RedirectResponse("/boraddo/api", 303)
    if action == "stop" and old:
        apisync.stop(db, sid)
        audit(db, user.email, "boraddo.api.stop", old.get("name", ""), "", module="boraddo", ip=client_ip(request))
        db.commit()
        flash(request, f"{old.get('name')}: stopping after the current page. Continue later with Continue.", "warning")
        return RedirectResponse("/boraddo/api", 303)
    src = _from_form(data, old)
    if action == "preset":
        return _page(request, db, dict(iptsp(src), id=sid if old else ""))
    try:
        apiclient.check_url(src["url"])
    except apiclient.ApiError as e:
        return _page(request, db, dict(src, id=sid if old else ""), error=f"URL: {e}.")
    if action == "health":
        try:
            msg = await run_in_threadpool(apiclient.health, src)
        except Exception as e:  # noqa: BLE001
            return _page(request, db, dict(src, id=sid if old else ""), error=f"Connection check failed: {e}")
        flash(request, f"Connection OK: {msg}")
        return _page(request, db, dict(src, id=sid if old else ""))
    if action == "test":   # fetch and show what would change, write nothing
        try:
            rep = await run_in_threadpool(apisync.run, db, src)   # first pages only; never blocks the portal
        except Exception as e:  # noqa: BLE001
            return _page(request, db, dict(src, id=sid if old else ""), error=f"Test failed: {e}")
        return _page(request, db, dict(src, id=sid if old else ""), preview=rep)
    if old:
        items = [src if s["id"] == sid else s for s in items]
    else:
        items.append(src)
    apisync.save_sources(db, items)
    audit(db, user.email, "boraddo.api.save", src["name"],
          json.dumps({k: v for k, v in src.items() if k not in ("headers", "body", "last_msg", "secret")})[:2000],
          module="boraddo", ip=client_ip(request))
    db.commit()
    flash(request, f"API source {src['name']} saved." + (" It runs every %d minutes." % src["interval"] if src["enabled"] else " (switched off)"))
    return RedirectResponse("/boraddo/api", 303)
