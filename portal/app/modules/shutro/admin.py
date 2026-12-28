"""IlmAIS TeamFlow: Stakeholder Management (own list, CSV, API / curl sources) and settings (emails, scheduled lists)."""
from __future__ import annotations

import csv
import io
import json
import logging
import secrets
import shlex
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ... import apiclient
from ...core import get_setting, queue_email, set_setting
from ...config import config
from ...db import get_db
from ...models import ShDigest, ShStakeholder, ShTask, User, utcnow
from ...web import PermissionDenied, form_data, form_with_files, flash, render
from . import attach, mail
from .common import MATRIX, STATUSES, local_now, perms_of, sort_key, users
from .routes import _any, back, log

router = APIRouter(prefix="/shutro")
logx = logging.getLogger("baaknet.shutro")
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def _need(user: User, perm: str) -> None:
    if perm not in perms_of(user):
        raise PermissionDenied(f"Missing permission: {perm}")


# ================================================================== sources (API / curl)
def sources(db: Session) -> list[dict]:
    try:
        return [s for s in json.loads(get_setting(db, "shutro_sources") or "[]") if isinstance(s, dict) and s.get("id")]
    except ValueError:
        return []


def save_sources(db: Session, items: list[dict]) -> None:
    set_setting(db, "shutro_sources", json.dumps(items))


def parse_curl(cmd: str) -> dict:
    """A pasted curl command -> url, method, headers (one per line), body, verify_tls. Raises ValueError."""
    try:
        parts = shlex.split(cmd.replace("\\\n", " ").replace("\\\r\n", " "))
    except ValueError as e:
        raise ValueError(f"cannot read the curl command: {e}") from None
    if not parts or parts[0] != "curl":
        raise ValueError("the command must start with curl")
    out = {"url": "", "method": "GET", "headers": [], "body": "", "verify_tls": True}
    i = 1
    while i < len(parts):
        p = parts[i]
        nxt = parts[i + 1] if i + 1 < len(parts) else ""
        if p in ("-X", "--request"):
            out["method"], i = nxt.upper(), i + 2
        elif p in ("-H", "--header"):
            out["headers"].append(nxt)
            i += 2
        elif p in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--json"):
            out["body"], i = nxt, i + 2
            if out["method"] == "GET":
                out["method"] = "POST"
            if p == "--json":
                out["headers"].append("Content-Type: application/json")
        elif p in ("-u", "--user"):
            import base64
            out["headers"].append("Authorization: Basic " + base64.b64encode(nxt.encode()).decode())
            i += 2
        elif p in ("-k", "--insecure"):
            out["verify_tls"], i = False, i + 1
        elif p in ("--url",):
            out["url"], i = nxt, i + 2
        elif p.startswith("-"):
            i += 2 if p in ("-o", "--output", "-m", "--max-time", "--connect-timeout", "-A", "--user-agent", "-e") else 1
        else:
            out["url"], i = out["url"] or p, i + 1
    if not out["url"]:
        raise ValueError("no URL in the curl command")
    out["headers"] = "\n".join(out["headers"])
    return out


# IPTSP numbers API as a stakeholder source: the client of each number (cdr_name), address as description
IPTSP_STAKE = {"name_field": "cdr_name", "desc_field": "address", "params": "status=active", "curl": ""}


def iptsp(src: dict) -> dict:
    src = dict(src)
    src.update(apiclient.IPTSP_PRESET, **IPTSP_STAKE)
    if not src.get("name") or src.get("name") == "API source":
        src["name"] = "IPTSP clients"
    return src


def view(src: dict | None) -> dict | None:
    """A source as the form shows it: the sealed secret only as an opaque blob, plus whether one is saved."""
    if src is None:
        return None
    v = dict(src)
    v["sealed"] = v.pop("secret", "")
    v["has_pass"], v["has_key"] = apiclient.has_secret(src, "password"), apiclient.has_secret(src, "api_key")
    return v


TEST_PAGES = 5          # "Test" reads at most this many pages
TICK_SECONDS = 20       # worker time per tick for stakeholder pulls


def _req(src: dict) -> dict:
    req = dict(src)
    if (src.get("curl") or "").strip():
        req.update(parse_curl(src["curl"]))
    return req


def names_of(src: dict, rows: list[dict], seen: set | None = None) -> list[tuple[str, str, str, str, str]]:
    """(name, description, description2, description3, description4) of records, each name once (case-insensitive)."""
    from ..boraddo.apisync import _dig
    out, seen = [], set() if seen is None else seen
    for r in rows:
        name = _dig(r, src.get("name_field") or "name")
        if name is None or isinstance(name, (dict, list)):
            continue
        name = str(name).strip()[:128]
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        descs = []
        for key in ("desc_field", "desc_field2", "desc_field3", "desc_field4"):
            d = _dig(r, src[key]) if src.get(key) else ""
            descs.append("" if d is None or isinstance(d, (dict, list)) else str(d).strip()[:255])
        out.append((name, *descs))
    return out


def fetch_names(src: dict, max_pages: int = TEST_PAGES) -> list[tuple[str, str]]:
    """(name, description) records of the first `max_pages` pages of a source (Test). Raises ValueError / OSError."""
    from ..boraddo.apisync import fetch
    return names_of(src, fetch(_req(src), timeout=60, max_pages=max_pages))


def merge(db: Session, items: list[tuple], source: str, update: bool, sync: bool = False) -> tuple[int, int, int]:
    """Add / update stakeholders from (name, description[, description2 ... description4]) tuples; sync=True also
    deactivates this source's stakeholders that are gone. An empty description keeps the stored one. (added, updated, off)."""
    have = {s.name.lower(): s for s in db.scalars(select(ShStakeholder))}
    a = u = off = 0
    names = set()
    for item in items:
        name, descs = item[0], (list(item[1:]) + [""] * 4)[:4]
        names.add(name.lower())
        s = have.get(name.lower())
        if s is None:
            s = ShStakeholder(name=name, description=descs[0], description2=descs[1], description3=descs[2],
                              description4=descs[3], source=source)
            db.add(s)
            have[name.lower()] = s
            a += 1
        elif update:
            old = [s.description, s.description2 or "", s.description3 or "", s.description4 or ""]
            new = [d or o for d, o in zip(descs, old)]
            if new != old or not s.active:
                s.description, s.description2, s.description3, s.description4 = new
                s.active, s.updated_at = True, utcnow()
                u += 1
    if sync:
        for s in have.values():
            if s.source == source and s.active and s.name.lower() not in names:
                s.active, s.updated_at = False, utcnow()
                off += 1
    db.flush()
    return a, u, off


def _job_key(sid: str) -> str:
    return f"shutro_src_job:{sid}"


def job(db: Session, sid: str) -> dict:
    try:
        j = json.loads(get_setting(db, _job_key(sid)) or "{}")
        return j if isinstance(j, dict) else {}
    except ValueError:
        return {}


def save_job(db: Session, sid: str, j: dict) -> None:
    set_setting(db, _job_key(sid), json.dumps(j))


def start_pull(db: Session, src: dict) -> dict:
    """Queue a pull for the worker (page by page, 3.27.1)."""
    j = job(db, src["id"])
    if j.get("state") in ("queued", "running"):
        return j
    j = {"state": "queued", "page": 1, "names": [], "added": 0, "updated": 0, "records": 0}
    save_job(db, src["id"], j)
    db.commit()
    return j


def _finish(db: Session, sid: str, status: str) -> None:
    items = sources(db)
    for s in items:
        if s["id"] == sid:
            s["last_status"], s["last_run"] = status[:500], time.time()
    save_sources(db, items)
    db.commit()


def step_pull(db: Session, src: dict, deadline: float) -> dict:
    """Worker: continue a pull page by page until it ends or `deadline` (time.monotonic) passes."""
    from ..boraddo.apisync import _paged, fetch, records_of
    sid, req = src["id"], _req(src)
    j = job(db, sid)
    while j.get("state") in ("queued", "running") and time.monotonic() < deadline:
        page = int(j.get("page") or 1)
        j["state"] = "running"
        try:
            if _paged(req):
                rows, last, info = apiclient.fetch_page(req, page, lambda d: records_of(req, d))
            else:
                rows, last, info = fetch(req, timeout=60), True, {"total_pages": 1}
        except Exception as e:  # noqa: BLE001
            db.rollback()
            j.update(state="failed", error=str(e)[:300])
            save_job(db, sid, j)
            _finish(db, sid, f"failed at page {page}: {e}")
            return j
        seen = set(j.get("names") or [])
        items = names_of(src, rows, seen)
        a, u, _ = merge(db, items, f"api:{sid}", True, False)
        j.update(page=page + 1, total_pages=info.get("total_pages"), names=sorted(seen),
                 added=j.get("added", 0) + a, updated=j.get("updated", 0) + u, records=j.get("records", 0) + len(rows))
        if last:
            off = 0
            if src.get("mode") == "sync":
                for st in db.scalars(select(ShStakeholder).where(ShStakeholder.source == f"api:{sid}", ShStakeholder.active.is_(True))):
                    if st.name.lower() not in seen:
                        st.active, st.updated_at = False, utcnow()
                        off += 1
            j["state"] = "done"
            save_job(db, sid, j)
            _finish(db, sid, f"ok: {len(seen)} name(s) from {j['records']:,} record(s), {page} page(s), {j['added']} added, "
                             f"{j['updated']} updated" + (f", {off} switched off" if off else ""))
            logx.info("stakeholder source %s: done", src.get("name"))
            return j
        save_job(db, sid, j)
        db.commit()
    return j


def run_due_sources(db: Session, budget: float = TICK_SECONDS) -> None:
    """Worker: continue running pulls and queue the sources whose interval has passed."""
    deadline = time.monotonic() + budget
    for s in sources(db):
        j = job(db, s["id"])
        if j.get("state") not in ("queued", "running"):
            if not s.get("enabled", True):
                continue
            if s.get("sched") == "days":   # every X days at HH:MM (portal time zone)
                local = apiclient.now_local()
                if not apiclient.days_due(s, local):
                    continue
                items = sources(db)
                for x in items:
                    if x["id"] == s["id"]:
                        x["last_sched"] = local.date().isoformat()
                save_sources(db, items)
            else:
                every = int(s.get("every") or 0)
                if every <= 0 or time.time() - float(s.get("last_run") or 0) < every * 60:
                    continue
            start_pull(db, s)
        if time.monotonic() > deadline:
            break
        step_pull(db, s, deadline)


# ================================================================== stakeholder pages
@router.get("/stakeholders")
def stakeholders_page(request: Request, edit_src: str = "", preset: str = "", user: User = Depends(_any), db: Session = Depends(get_db)):
    srcs = sources(db)
    if preset == "iptsp":
        return _stake_page(request, user, db, iptsp({"id": "", "enabled": True, "mode": "add", "every": 1440}))
    return _stake_page(request, user, db, next((s for s in srcs if s["id"] == edit_src), None) if edit_src else None)


def _stake_page(request: Request, user: User, db: Session, edit_src: dict | None):
    """The stakeholders page; edit_src fills the source form (also used to keep typed values after a test/error)."""
    rows = db.scalars(select(ShStakeholder).order_by(ShStakeholder.name)).all()
    counts = dict(db.execute(select(ShTask.stakeholder, func.count()).group_by(ShTask.stakeholder)).all())
    srcs = sources(db)
    return render(request, "shutro/stakeholders.html", {
        "rows": rows, "counts": counts, "sources": srcs, "jobs": {x["id"]: job(db, x["id"]) for x in srcs}, "src_names": {f"api:{s['id']}": s.get("name", "") for s in srcs},
        "can_manage": "shutro.stakeholders" in perms_of(user), "edit_src": view(edit_src)})


@router.post("/stakeholders")
async def stakeholders_save(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    _need(user, "shutro.stakeholders")
    data = await form_data(request)
    act = data.get("action", "save")
    sid = int(data.get("id") or 0)
    s = db.get(ShStakeholder, sid) if sid else None
    if act in ("bulk_on", "bulk_off"):
        ids = [int(x) for x in str(data.get("ids", "")).split(",") if x.strip().isdigit()][:100000]
        n = 0
        for st in db.scalars(select(ShStakeholder).where(ShStakeholder.id.in_(ids))) if ids else []:
            if st.active != (act == "bulk_on"):
                st.active, st.updated_at = act == "bulk_on", utcnow()
                n += 1
        log(db, request, user, "shutro.stakeholder_bulk_toggle", f"{n} switched {'on' if act == 'bulk_on' else 'off'}")
        db.commit()
        flash(request, f"{n} stakeholder(s) switched {'on' if act == 'bulk_on' else 'off'}.")
        return back("/shutro/stakeholders")
    if act == "bulk_delete":
        ids = [int(x) for x in str(data.get("ids", "")).split(",") if x.strip().isdigit()][:100000]
        gone = off = 0
        for st in db.scalars(select(ShStakeholder).where(ShStakeholder.id.in_(ids))) if ids else []:
            if db.scalar(select(func.count()).select_from(ShTask).where(ShTask.stakeholder == st.name)):
                if st.active:
                    st.active, st.updated_at = False, utcnow()
                off += 1
            else:
                db.delete(st)
                gone += 1
        log(db, request, user, "shutro.stakeholder_bulk_delete", f"{gone} deleted, {off} switched off")
        db.commit()
        flash(request, f"Deleted {gone} stakeholder(s)." + (f" {off} used by tasks: switched off instead." if off else ""), "warning" if off else "success")
        return back("/shutro/stakeholders")
    if act == "delete" and s:
        used = db.scalar(select(func.count()).select_from(ShTask).where(ShTask.stakeholder == s.name)) or 0
        if used:
            s.active = False
            flash(request, f"'{s.name}' is used by {used} task(s): switched off instead of deleted.", "warning")
        else:
            db.delete(s)
            flash(request, f"Deleted '{s.name}'.")
        log(db, request, user, "shutro.stakeholder_delete", s.name)
        db.commit()
        return back("/shutro/stakeholders")
    if act == "toggle" and s:
        s.active, s.updated_at = not s.active, utcnow()
        db.commit()
        return back("/shutro/stakeholders")
    name = str(data.get("name", "")).strip()[:128]
    if not name:
        flash(request, "Name is required.", "danger")
        return back("/shutro/stakeholders")
    clash = db.scalar(select(ShStakeholder).where(func.lower(ShStakeholder.name) == name.lower()))
    if clash is not None and clash is not s:
        flash(request, f"'{name}' exists already.", "danger")
        return back("/shutro/stakeholders")
    if s is None:
        s = ShStakeholder(name=name, source="manual")
        db.add(s)
    elif s.name != name:   # rename: the tasks follow
        for t in db.scalars(select(ShTask).where(ShTask.stakeholder == s.name)):
            t.stakeholder = name
        s.name = name
    s.description = str(data.get("description", "")).strip()[:255]
    s.description2 = str(data.get("description2", "")).strip()[:255]
    s.description3 = str(data.get("description3", "")).strip()[:255]
    if "description4" in data:   # 3.58.0; a page opened before the upgrade does not post it
        s.description4 = str(data["description4"]).strip()[:255]
    s.updated_at = utcnow()
    log(db, request, user, "shutro.stakeholder_save", name)
    db.commit()
    flash(request, f"Saved '{name}'.")
    return back("/shutro/stakeholders")


@router.get("/stakeholders.csv")
def stakeholders_csv(user: User = Depends(_any), db: Session = Depends(get_db)):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["name", "description", "description2", "description3", "description4", "active", "source"])
    for s in db.scalars(select(ShStakeholder).order_by(ShStakeholder.name)):
        w.writerow([s.name, s.description, s.description2 or "", s.description3 or "", s.description4 or "",
                    "yes" if s.active else "no", s.source])
    return Response("﻿" + buf.getvalue(), media_type="text/csv", headers={
        "Content-Disposition": f'attachment; filename="shutro-stakeholders-{utcnow():%Y%m%d-%H%M}.csv"'})


@router.post("/stakeholders/import")
async def stakeholders_import(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    _need(user, "shutro.stakeholders")
    data, files = await form_with_files(request)
    if "file" not in files:
        flash(request, "Choose a CSV file.", "warning")
        return back("/shutro/stakeholders")
    raw = files["file"][1]
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    if rows and rows[0] and rows[0][0].strip().lower() in ("name", "stakeholder"):
        head = [c.strip().lower() for c in rows[0]]
        rows = rows[1:]
    else:
        head = ["name", "description"]
    ni = head.index("name") if "name" in head else 0
    di = head.index("description") if "description" in head else (
        1 if len(head) > 1 and head[1] not in ("description2", "description3", "description4", "active", "source") else None)
    d2 = head.index("description2") if "description2" in head else None
    d3 = head.index("description3") if "description3" in head else None
    d4 = head.index("description4") if "description4" in head else None

    def cell(r, i):
        return r[i].strip()[:255] if i is not None and len(r) > i else ""
    items = [(r[ni].strip()[:128], cell(r, di), cell(r, d2), cell(r, d3), cell(r, d4)) for r in rows if len(r) > ni and r[ni].strip()]
    a, u, _ = merge(db, items, "csv", data.get("mode") == "update")
    log(db, request, user, "shutro.stakeholder_import", files["file"][0], f"{a} added, {u} updated")
    db.commit()
    flash(request, f"Imported {files['file'][0]}: {len(items)} row(s), {a} added, {u} updated.")
    return back("/shutro/stakeholders")


@router.post("/sources")
async def source_save(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    _need(user, "shutro.stakeholders")
    data = await form_data(request)
    items = sources(db)
    sid = str(data.get("id", ""))
    src = next((s for s in items if s["id"] == sid), None)
    act = data.get("action", "save")
    if act == "delete" and src:
        items.remove(src)
        save_sources(db, items)
        db.commit()
        flash(request, f"Source '{src.get('name')}' removed (its stakeholders stay).")
        return back("/shutro/stakeholders")
    if act == "run" and src:
        start_pull(db, src)
        flash(request, f"{src.get('name')}: pulling in the background, page by page (first page within 20 seconds). "
                       "The list below shows the progress.")
        return back("/shutro/stakeholders")
    new = {"id": src["id"] if src else secrets.token_hex(4), "name": str(data.get("name", "")).strip()[:64] or "API source",
           "curl": str(data.get("curl", "")).strip(), "url": str(data.get("url", "")).strip(),
           "method": "POST" if data.get("method") == "POST" else "GET", "headers": str(data.get("headers", "")),
           "body": str(data.get("body", "")), "format": data.get("format") if data.get("format") in ("json", "csv") else "",
           "records": str(data.get("records", "")).strip(), "name_field": str(data.get("name_field", "")).strip() or "name",
           "desc_field": str(data.get("desc_field", "")).strip(),
           "desc_field2": str(data.get("desc_field2", "")).strip(), "desc_field3": str(data.get("desc_field3", "")).strip(),
           "desc_field4": str(data.get("desc_field4", "")).strip(), "mode": "sync" if data.get("mode") == "sync" else "add",
           "every": max(0, int(data.get("every") or 0)) if str(data.get("every", "0")).isdigit() else 0,
           "verify_tls": data.get("verify_tls") == "on", "enabled": data.get("enabled") == "on",
           "last_run": src.get("last_run", 0) if src else 0, "last_status": src.get("last_status", "") if src else ""}
    apiclient.conn_from_form(data, new, src)
    if src and src.get("last_sched"):
        new["last_sched"] = src["last_sched"]
    apiclient.sched_from_form(data, new, src)
    form_src = dict(new, id=src["id"] if src else "")  # what the person typed, shown again after a test or an error
    if act == "preset":
        return _stake_page(request, user, db, iptsp(form_src))
    if new["curl"]:
        try:
            parse_curl(new["curl"])
        except ValueError as e:
            flash(request, str(e), "danger")
            return _stake_page(request, user, db, form_src)
    else:
        try:
            apiclient.check_url(new["url"])
        except apiclient.ApiError as e:
            flash(request, f"Give a URL (http:// or https://) or paste a curl command: {e}.", "danger")
            return _stake_page(request, user, db, form_src)
    if act == "health":
        try:
            flash(request, f"Connection OK: {await run_in_threadpool(apiclient.health, new)}")
        except Exception as e:  # noqa: BLE001
            flash(request, f"Connection check failed: {e}", "danger")
        return _stake_page(request, user, db, form_src)
    if act == "test":
        try:
            got = await run_in_threadpool(fetch_names, new)
            flash(request, f"Test OK (first {TEST_PAGES} pages at most): {len(got)} name(s): " + ", ".join(n for n, _ in got[:15]) + (" ..." if len(got) > 15 else ""))
        except Exception as e:  # noqa: BLE001
            flash(request, f"Test failed: {e}", "danger")
        return _stake_page(request, user, db, form_src)
    if src:
        items[items.index(src)] = new
    else:
        items.append(new)
    save_sources(db, items)
    log(db, request, user, "shutro.source_save", new["name"])
    db.commit()
    flash(request, f"Source '{new['name']}' saved.")
    return back("/shutro/stakeholders")


# ================================================================== settings: emails + scheduled lists
def push_choices(db: Session) -> list[tuple[str, str]]:
    """Roles, user groups and users that can be chosen per event for the bell / phone app (3.24.4)."""
    from ...models import Role, UserGroup
    out = [(f"role:{r.name}", f"Role: {r.name}") for r in db.scalars(select(Role).order_by(Role.name))]
    out += [(f"group:{g.name}", f"Group: {g.name}") for g in db.scalars(select(UserGroup).order_by(UserGroup.name))]
    out += [(f"email:{u.email.lower()}", f"User: {u.email}") for u in users(db) if not u.email.endswith("@local")]
    return out


@router.get("/settings")
def settings_page(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    _need(user, "shutro.settings")
    return render(request, "shutro/settings.html", {
        "events": mail.EVENTS, "mail": mail.settings(db), "digests": db.scalars(select(ShDigest).order_by(ShDigest.name)).all(),
        "statuses": STATUSES, "matrix": MATRIX, "users": users(db), "days": DAYS,
        "push_choices": push_choices(db),
        "mail_from": get_setting(db, "mail_from_shutro"), "mail_prefix": get_setting(db, "mail_prefix_shutro"),
        "smtp_from": get_setting(db, "smtp_from"),
        "att_mb": attach.limits(db)[0], "att_files": attach.limits(db)[1], "att_mail": get_setting(db, "shutro_att_mail_mb") or "5", "att_usage": attach.usage(db)})


@router.post("/settings/attachments")
async def settings_attachments(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    """3.50.0: limits for files attached to task updates."""
    _need(user, "shutro.settings")
    data = await form_data(request)
    def num(k, lo, hi, dflt):
        try:
            return max(lo, min(hi, int(str(data.get(k, "")).strip())))
        except ValueError:
            return dflt
    mb, most = num("att_mb", 1, 90, attach.DEFAULT_MB), num("att_files", 1, 50, attach.DEFAULT_FILES)
    set_setting(db, "shutro_att_mb", str(mb))
    set_setting(db, "shutro_att_files", str(most))
    set_setting(db, "shutro_att_mail_mb", str(num("att_mail", 0, 30, attach.DEFAULT_MAIL_MB)))
    log(db, request, user, "shutro.settings", f"attachments {mb} MB, {most} files")
    db.commit()
    flash(request, f"Attachment limits saved: {mb} MB per file, {most} files per save.")
    return back("/shutro/settings#attachments")


@router.post("/settings")
async def settings_save(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    _need(user, "shutro.settings")
    data = await form_data(request)
    out = {}
    for k in mail.EVENTS:
        out[k] = {"on": data.get(f"{k}_on") == "on", "cc": ", ".join(mail.addr_list(str(data.get(f"{k}_cc", "")))),
                  "bcc": ", ".join(mail.addr_list(str(data.get(f"{k}_bcc", "")))),
                  "subject": str(data.get(f"{k}_subject", "")).strip()[:200],
                  "intro": str(data.get(f"{k}_intro", "")).replace("\r\n", "\n").strip()[:2000],   # 3.28.0
                  "push": data.get(f"{k}_push") == "on",   # 3.24.4: bell + phone app
                  "push_to": [x for x in _csv_list(data.get(f"{k}_push_to")) if x.split(":", 1)[0] in ("role", "group", "email")]}
    mail.save_settings(db, out)
    # 3.24.3: this module's From address and subject prefix (also in Settings -> Email per module)
    if "mail_from" in data:
        sender = str(data.get("mail_from", "")).strip()[:200]
        from email.utils import parseaddr
        if sender and "@" not in parseaddr(sender)[1]:
            flash(request, f"'{sender}' is not an email address; kept the previous From.", "warning")
        else:
            set_setting(db, "mail_from_shutro", sender)
        set_setting(db, "mail_prefix_shutro", " ".join(str(data.get("mail_prefix", "")).split())[:80])
    log(db, request, user, "shutro.settings", "emails")
    db.commit()
    flash(request, "Email settings saved.")
    return back("/shutro/settings")


def _csv_list(v) -> list[str]:
    return [str(x) for x in (v if isinstance(v, list) else [v] if v else [])]


@router.post("/digests")
async def digest_save(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    _need(user, "shutro.settings")
    data = await form_data(request)
    did = int(data.get("id") or 0)
    d = db.get(ShDigest, did) if did else None
    act = data.get("action", "save")
    if act == "delete" and d:
        db.delete(d)
        db.commit()
        flash(request, "Scheduled email removed.")
        return back("/shutro/settings#digests")
    if d is None:
        d = ShDigest(created_by=user.email)
        db.add(d)
    d.name = str(data.get("name", "")).strip()[:64] or "Task list"
    d.enabled = data.get("enabled") == "on"
    d.to_addrs = ", ".join(mail.addr_list(str(data.get("to", ""))))
    d.cc_addrs = ", ".join(mail.addr_list(str(data.get("cc", ""))))
    d.bcc_addrs = ", ".join(mail.addr_list(str(data.get("bcc", ""))))
    d.statuses = ",".join(s for s in _csv_list(data.get("statuses[]")) if s in STATUSES) or "pending,progress,hold"
    d.matrices = ",".join(m for m in _csv_list(data.get("matrices[]")) if m.isdigit() and int(m) in MATRIX) or "1,2,3,4"
    d.lead_ids = ",".join(x for x in _csv_list(data.get("leads[]")) if x.isdigit())
    d.stakeholders = ";".join(x.strip() for x in str(data.get("stakeholders", "")).split(";") if x.strip())[:4000]
    d.days = ",".join(x for x in _csv_list(data.get("days[]")) if x.isdigit() and int(x) < 7) or "0,1,2,3,4"
    at = str(data.get("at_time", "09:00")).strip()
    d.at_time = at if len(at) == 5 and at[2] == ":" and at[:2].isdigit() and at[3:].isdigit() else "09:00"
    if not (d.to_addrs or d.cc_addrs or d.bcc_addrs):
        db.rollback()
        flash(request, "Give at least one email address.", "danger")
        return back("/shutro/settings#digests")
    db.flush()
    if act == "send":
        n = send_digest(db, d)
        flash(request, f"'{d.name}' queued now with {n} task(s).")
    else:
        flash(request, f"Scheduled email '{d.name}' saved.")
    db.commit()
    return back("/shutro/settings#digests")


def digest_tasks(db: Session, d: ShDigest) -> list[ShTask]:
    st = set(d.statuses.split(","))
    mx = {int(x) for x in d.matrices.split(",") if x.isdigit()}
    leads = {int(x) for x in d.lead_ids.split(",") if x.isdigit()}
    stakes = {x.strip().lower() for x in d.stakeholders.split(";") if x.strip()}
    out = [t for t in db.scalars(select(ShTask)) if t.status in st and t.matrix in mx
           and (not leads or t.lead_id in leads) and (not stakes or t.stakeholder.lower() in stakes)]
    # 3.57.0: a personal task (emails only to the Lead) is listed only when the list goes to its Lead and nobody else
    rcpt = {a.lower() for x in (d.to_addrs, d.cc_addrs, d.bcc_addrs) for a in mail.addr_list(x)}
    out = [t for t in out if not t.lead_only or (t.lead and rcpt == {t.lead.email.lower()})]
    out.sort(key=sort_key("priority"))
    return out


def send_digest(db: Session, d: ShDigest) -> int:
    tasks = digest_tasks(db, d)
    title = f"{d.name} · {local_now():%d-%b-%y %H:%M}"
    text, html = mail.digest_html(title, tasks, f"{config.public_url}/shutro")
    queue_email(db, f"IlmAIS TeamFlow: {d.name} ({len(tasks)} task(s))", text, to=mail.addr_list(d.to_addrs), html=html,
                cc=mail.addr_list(d.cc_addrs), bcc=mail.addr_list(d.bcc_addrs), module="shutro")
    d.last_sent = utcnow()
    return len(tasks)


def run_due_digests(db: Session) -> None:
    """Worker: send the scheduled task lists whose time (portal time zone) has come today."""
    from .common import local
    now = local_now()
    for d in db.scalars(select(ShDigest).where(ShDigest.enabled.is_(True))).all():
        if str(now.weekday()) not in d.days.split(",") or now.strftime("%H:%M") < d.at_time:
            continue
        hh, mm = (int(x) for x in (d.at_time or "09:00").split(":")[:2])
        if (now.hour * 60 + now.minute) - (hh * 60 + mm) > 120:
            continue   # more than 2 h late (portal was down, or the schedule was just made): wait for the next day
        last = local(d.last_sent)
        if last and last.date() == now.date() and last.strftime("%H:%M") >= d.at_time:
            continue
        n = send_digest(db, d)
        logx.info("scheduled task list %s sent (%d tasks)", d.name, n)
    db.commit()
