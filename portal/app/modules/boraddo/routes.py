"""Baak Boraddo pages: search & book, change requests (approve / reject), number history, import / export,
settings."""
from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...core import audit, get_bool, get_int, get_setting, set_setting
from ...db import get_db
from ...models import BoraddoNumber, BoraddoRequest, BoraddoRequestItem, User, utcnow
from ...rbac import user_permissions
from ...web import PermissionDenied, client_ip, current_user, flash, form_data, form_with_files, render, require
from . import changes, csvio
from .pool import (BADGE_CHOICES, EXTRA, save_statuses, status_items, FIELD_LABELS, FIELDS, FILTER_KEYS, PER_PAGE, STATUS_BADGES, STATUS_LABELS, STATUSES, PoolError,
                   Search, check_prefix, clean_number, clean_value, fix_number, locked, pool_counts, prefix_of,
                   prefixes, rows_for, save_prefixes, set_generated, stored_count, today, values_of, is_generated)

router = APIRouter(prefix="/boraddo")
EXPORT_MAX = 1_000_000


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, 303)


def _view(user: User = Depends(current_user)) -> User:
    p = user_permissions(user)
    if not p & {"boraddo.view", "boraddo.approve", "boraddo.settings"}:
        raise PermissionDenied("Missing permission: boraddo.view")
    return user


UNLIMITED = 10 ** 9   # 3.44.0: a superadmin is not bound by "Most numbers in one request"


def _max_req(db: Session, user: User) -> int:
    return UNLIMITED if getattr(user, "is_superadmin", False) else get_int(db, "boraddo_max_request", 10000)


def _ctx(extra: dict) -> dict:
    return {"status_labels": STATUS_LABELS, "status_badges": STATUS_BADGES, "statuses": STATUSES,
            "field_labels": FIELD_LABELS, "fields": FIELDS, "extra": EXTRA, **extra}


def _search_from(params, pfx) -> tuple[Search | None, str]:
    """Build the search from query / form parameters. Returns (search, error)."""
    if not pfx:
        return None, ""
    want = str(params.get("p", "") or "")
    p = next((x for x in pfx if f"{x.prefix}/{x.length}" == want or x.prefix == want), pfx[0])
    filters = {k: params.get(k, "") for k in FILTER_KEYS}
    shared = sum(x.prefix == p.prefix for x in pfx) > 1
    try:
        return Search(p, str(params.get("f1", "") or ""), str(params.get("f2", "") or ""), filters, shared,
                      str(params.get("sort", "") or "number"), params.get("dir") == "desc"), ""
    except PoolError as e:
        return Search(p, "", "", {}, shared), str(e)


def _query_string(s: Search, **over) -> str:
    from urllib.parse import urlencode
    q = {"p": f"{s.prefix.prefix}/{s.prefix.length}", "f1": s.f1, "f2": s.f2, **s.filters,
         "sort": "" if s.sort == "number" else s.sort, "dir": "desc" if s.desc else "", **over}
    return urlencode({k: v for k, v in q.items() if v not in ("", None)})


def read_fields(data: dict) -> dict:
    """Bulk-change form: the ticked fields only ('set_<field>' = on). Raises PoolError."""
    out = {}
    for f in FIELDS:
        if data.get(f"set_{f}") == "on":
            try:
                out[f] = clean_value(f, data.get(f, ""))
            except PoolError as e:
                raise PoolError(f"{FIELD_LABELS[f]}: {e}") from None
    return out


# ================================================================== search & book
COLUMNS = ("number",) + FIELDS   # the selection checkbox stays first; everything else can move (3.9.0)


def user_columns(user: User) -> tuple[list[str], set[str]]:
    """This user's column order and hidden columns on Search & book (users.prefs_json "boraddo_cols")."""
    from ...prefs import get_pref
    pref = get_pref(user, "boraddo_cols", {}) or {}
    order = [c for c in pref.get("order", []) if c in COLUMNS] if isinstance(pref, dict) else []
    order = list(dict.fromkeys(order))
    for i, c in enumerate(COLUMNS):     # columns added by a later version go right after the column that precedes them (3.41.0)
        if c not in order:
            order.insert(order.index(COLUMNS[i - 1]) + 1 if i and COLUMNS[i - 1] in order else len(order), c)
    hidden = {c for c in (pref.get("hidden", []) if isinstance(pref, dict) else []) if c in COLUMNS and c != "number"}
    return order, hidden


@router.post("/columns")
async def columns_save(request: Request, user: User = Depends(_view), db: Session = Depends(get_db)):
    from ...prefs import set_pref
    data = await form_data(request)
    if data.get("reset"):
        set_pref(user, "boraddo_cols", None)
    else:
        order = [c for c in str(data.get("order", "")).split(",") if c in COLUMNS]
        hidden = [c for c in str(data.get("hidden", "")).split(",") if c in COLUMNS and c != "number"]
        set_pref(user, "boraddo_cols", {"order": list(dict.fromkeys(order)), "hidden": sorted(set(hidden))})
    db.commit()
    qs = str(data.get("return_qs", ""))
    return RedirectResponse("/boraddo" + ("?" + qs if qs else ""), 303)


@router.get("")
def search_page(request: Request, user: User = Depends(_view), db: Session = Depends(get_db)):
    pfx = prefixes(db)
    s, err = _search_from(request.query_params, pfx)
    res = None
    if s is not None:
        try:
            per = int(request.query_params.get("per", "100"))
        except ValueError:
            per = 100
        per = per if per in PER_PAGE else 100
        try:
            page = int(request.query_params.get("page", "1"))
        except ValueError:
            page = 1
        res = s.page(db, page, per)
    perms = user_permissions(user)
    return render(request, "boraddo/search.html", _ctx({
        "prefixes": pfx, "s": s, "res": res, "error": err, "per_page": PER_PAGE,
        "qs": (lambda **o: _query_string(s, **o)) if s else None, "clear_filters": {k: "" for k in FILTER_KEYS},
        "gen": (stored_count(db, s.prefix), s.prefix.size) if s and not is_generated(db, s.prefix) else None,
        "can_request": "boraddo.request" in perms, "max_request": _max_req(db, user),
        "today": today().isoformat(), "columns": user_columns(user), "my_statuses": changes.allowed_statuses(user),
    }))


@router.post("/requests")
async def request_create(request: Request, user: User = Depends(require("boraddo.request")),
                         db: Session = Depends(get_db)):
    data = await form_data(request)
    pfx = prefixes(db)
    ret = "/boraddo?" + str(data.get("return_qs", ""))
    try:
        fields = read_fields(data)
        if data.get("all") == "1":
            s, err = _search_from(data, pfx)
            if s is None or err:
                raise PoolError(err or "No prefix configured.")
            limit = _max_req(db, user)
            numbers, total = s.numbers(db, limit + 1)
            if total > limit:
                raise PoolError(f"The search has {total:,} numbers: at most {limit:,} per request. Narrow the search.")
        else:
            nums = data.get("numbers", [])
            numbers = [clean_number(n) for n in (nums if isinstance(nums, list) else [nums]) if n]
        req = changes.create(db, user, numbers, fields, str(data.get("note", "")))
    except (PoolError, changes.RequestError) as e:
        db.rollback()
        flash(request, str(e), "danger")
        return back(ret)
    db.commit()
    flash(request, f"Request #{req.id} sent for approval ({req.count} number(s)). The approvers got an email and a "
                   "notification.")
    return back(f"/boraddo/requests/{req.id}")


# ================================================================== requests
@router.get("/requests")
def requests_page(request: Request, user: User = Depends(_view), db: Session = Depends(get_db)):
    tab = request.query_params.get("tab", "")
    approver = changes.is_approver(db, user)
    if tab not in ("pending", "mine", "all"):
        tab = "pending"
    if not approver:   # 3.37.0: the request lists are for approvers; others see only their own requests
        tab = "mine"
    q = select(BoraddoRequest).order_by(BoraddoRequest.id.desc())
    if tab == "pending":
        q = q.where(BoraddoRequest.status == "pending")
    elif tab == "mine":
        q = q.where(BoraddoRequest.requested_by == user.email)
    reqs = db.scalars(q.limit(300)).all()
    pending = db.scalar(select(func.count()).select_from(BoraddoRequest).where(BoraddoRequest.status == "pending")) or 0
    return render(request, "boraddo/requests.html", _ctx({
        "reqs": reqs, "tab": tab, "approver": approver, "pending": pending, "summary": changes.summary,
        "fields_text": changes.fields_text,
        "can_decide": lambda r: changes.can_decide(db, user, r),
    }))


def _req(db: Session, rid: int) -> BoraddoRequest:
    req = db.get(BoraddoRequest, rid)
    if req is None:
        raise PermissionDenied("Request not found.")
    return req


@router.get("/requests/{rid}")
def request_page(rid: int, request: Request, user: User = Depends(_view), db: Session = Depends(get_db)):
    req = _req(db, rid)
    if not changes.is_approver(db, user) and req.requested_by.lower() != user.email.lower():
        raise PermissionDenied("Only approvers and the requester can open this request.")
    rows = changes.preview(db, req, 1000)
    import_vals = req.source == "import"
    return render(request, "boraddo/request.html", _ctx({
        "req": req, "rows": rows, "summary": changes.summary(req), "can_decide": changes.can_decide(db, user, req),
        "is_approver": changes.is_approver(db, user), "self_approve": get_bool(db, "boraddo_self_approve"),
        "approvers": changes.approver_emails(db, req) if req.status == "pending" else [],
        "fields_text": changes.fields_text, "import_vals": import_vals,
        "edited": req.fields != req.requested_fields,
        "messages": changes.messages(db, req), "is_requester": changes.is_requester(user, req),
        "can_query": req.status == "pending" and changes.is_approver(db, user) and not changes.is_requester(user, req),
        "my_statuses": changes.allowed_statuses(user),
    }))


@router.get("/requests/{rid}/items.csv")
def request_csv(rid: int, user: User = Depends(_view), db: Session = Depends(get_db)):
    import csv
    import io
    req = _req(db, rid)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["number"] + [f"before_{f}" for f in FIELDS] + [f"after_{f}" for f in FIELDS])
    for num, b, a, _ in changes.preview(db, req, 10 ** 7):
        w.writerow([num] + [b.get(f, "") for f in FIELDS] + [a.get(f, "") for f in FIELDS])
    return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="baakshoili-boraddo-request-{req.id}.csv"'})


@router.post("/requests/{rid}/decide")
async def request_decide(rid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    req = _req(db, rid)
    action = data.get("action", "")
    try:
        if action in ("ask", "reply", "edit"):   # 3.31.0: conversation and requester edit before the decision
            if action == "ask":
                if not changes.is_approver(db, user) or changes.is_requester(user, req):
                    raise PermissionDenied("Only an approver (not the requester) can ask about a request.")
                changes.ask(db, req, user, str(data.get("message", "")))
                msg = f"Question sent to {req.requested_by}. The request waits for the reply."
            elif action == "reply":
                if not changes.is_requester(user, req) and not changes.is_approver(db, user):
                    raise PermissionDenied("Only the requester can reply.")
                changes.reply(db, req, user, str(data.get("message", "")))
                msg = "Reply sent to the approvers."
            else:
                remove = data.get("remove", [])
                remove = remove if isinstance(remove, list) else [remove]
                fields = read_fields(data) if data.get("edit_fields") == "1" else None
                changes.edit(db, req, user, fields, str(data.get("note", "")), [str(x) for x in remove])
                msg = f"Request #{req.id} changed. The approvers were notified."
        elif action == "cancel":
            if req.requested_by.lower() != user.email.lower() and not changes.is_approver(db, user):
                raise PermissionDenied("Only the requester (or an approver) can cancel a request.")
            changes.reject(db, req, user, str(data.get("note", "")), status="cancelled")
            msg = f"Request #{req.id} cancelled."
        else:
            if not changes.can_decide(db, user, req):
                raise PermissionDenied("You cannot decide this request (not an approver, already decided, or your own "
                                       "request while self-approval is off).")
            if action == "approve":
                fields = read_fields(data) if data.get("edit") == "1" else None
                n = changes.approve(db, req, user, fields, str(data.get("note", "")))
                msg = f"Request #{req.id} approved: {n} number(s) changed. The requester was notified."
            elif action == "reject":
                changes.reject(db, req, user, str(data.get("note", "")))
                msg = f"Request #{req.id} rejected. The requester was notified."
            else:
                raise PermissionDenied("Unknown action.")
    except (PoolError, changes.RequestError) as e:
        db.rollback()
        flash(request, str(e), "danger")
        return back(f"/boraddo/requests/{rid}")
    db.commit()
    flash(request, msg)
    return back(f"/boraddo/requests/{rid}")


# ================================================================== one number
@router.get("/numbers/{number}")
def number_page(number: str, request: Request, user: User = Depends(_view), db: Session = Depends(get_db)):
    number = fix_number(prefixes(db), number)
    p = prefix_of(prefixes(db), number)
    row = db.scalar(select(BoraddoNumber).where(BoraddoNumber.number == number))
    if p is None and row is None:
        raise PermissionDenied("Not a number of an allowed prefix.")
    hist = db.execute(select(BoraddoRequestItem, BoraddoRequest)
                      .join(BoraddoRequest, BoraddoRequest.id == BoraddoRequestItem.request_id)
                      .where(BoraddoRequestItem.number == number)
                      .order_by(BoraddoRequest.id.desc()).limit(200)).all()
    history = []
    for it, req in hist:
        b = json.loads(it.before_json or "{}")
        a = json.loads(it.after_json or "{}") if req.status == "approved" else \
            changes.compute_after(b, changes.item_values(req, it), req.requested_by, "(approval date)")
        history.append((req, b, a))
    return render(request, "boraddo/number.html", _ctx({
        "number": number, "prefix": p, "row": row, "v": values_of(row), "history": history,
        "lock": locked(db, [number]).get(number), "can_request": "boraddo.request" in user_permissions(user),
    }))


# ================================================================== import / export
@router.get("/export.csv")
def export_csv(request: Request, user: User = Depends(_view), db: Session = Depends(get_db)):
    pfx = prefixes(db)
    scope = request.query_params.get("scope", "")
    if scope == "booked":   # every stored number that is not Free, all prefixes
        rows = db.scalars(select(BoraddoNumber).where(BoraddoNumber.status != "free").order_by(BoraddoNumber.number))
        body = csvio.export_rows((r.number, r) for r in rows)
        name = "booked"
    else:
        s, err = _search_from(request.query_params, pfx)
        if s is None or err:
            raise PermissionDenied(err or "No prefix configured yet.")
        body = csvio.export_rows(s.iter_rows(db, EXPORT_MAX))
        name = s.prefix.prefix
    audit(db, user.email, "boraddo.export", name, module="boraddo", ip=client_ip(request))
    db.commit()
    return Response(body, media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="baakshoili-boraddo-{name}-{utcnow():%Y%m%d-%H%M}.csv"'})


@router.get("/template.csv")
def template_csv(user: User = Depends(_view)):
    return Response(csvio.template(), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": 'attachment; filename="baakshoili-boraddo-import-template.csv"'})


@router.get("/transfer")
def transfer_page(request: Request, user: User = Depends(_view), db: Session = Depends(get_db)):
    return render(request, "boraddo/transfer.html", _ctx({
        "prefixes": prefixes(db), "report": None, "can_import": "boraddo.import" in user_permissions(user),
        "max_request": _max_req(db, user),
        "booked": db.scalar(select(func.count()).select_from(BoraddoNumber).where(BoraddoNumber.status != "free")) or 0,
    }))


IMPORT_DIR = os.path.join(tempfile.gettempdir(), "baaksal-boraddo-import")


def _import_preview(db: Session, rep: dict, requester: str) -> dict:
    """Current vs new values per number; 'override' = the number already holds information that would change."""
    nums = list(rep["per_number"])
    rows = rows_for(db, nums)
    on = today().isoformat()
    overrides, fresh = [], []
    for n in nums:
        before = values_of(rows.get(n))
        after = changes.compute_after(before, rep["per_number"][n], requester, on)
        changed = {k for k in FIELDS if before.get(k) != after.get(k)}
        holds = before["status"] != "free" or any(before.get(k) for k in FIELDS if k != "status")
        (overrides if holds else fresh).append((n, before, after, changed))
    return {"overrides": overrides, "fresh": fresh}


@router.post("/import")
async def import_csv(request: Request, user: User = Depends(require("boraddo.import")), db: Session = Depends(get_db)):
    """Step 1: upload and check. Shows every number whose current information would be overridden (current → new)
    and keeps the file until the user confirms (step 2)."""
    data, files = await form_with_files(request)
    if "file" not in files:
        flash(request, "Choose a CSV file.", "warning")
        return back("/boraddo/transfer")
    fname, raw = files["file"]
    rep = csvio.parse_import(db, raw, unlimited=user.is_superadmin)
    token = ""
    if rep["per_number"] and not rep["locked"]:
        os.makedirs(IMPORT_DIR, mode=0o700, exist_ok=True)
        for old in os.listdir(IMPORT_DIR):  # forget unconfirmed uploads after a day
            path = os.path.join(IMPORT_DIR, old)
            if time.time() - os.path.getmtime(path) > 86400:
                os.unlink(path)
        token = secrets.token_hex(16)
        with open(os.path.join(IMPORT_DIR, token), "wb") as fh:
            fh.write(raw)
        request.session["bor_import"] = {"token": token, "fname": fname[:120], "note": str(data.get("note", ""))[:2000]}
    pv = _import_preview(db, rep, user.email)
    return render(request, "boraddo/transfer.html", _ctx({
        "prefixes": prefixes(db), "can_import": True, "report": rep, "fname": fname, "token": token, "pv": pv,
        "note": data.get("note", ""), "max_request": _max_req(db, user), "booked": None,
        "blocked": bool(rep["locked"]), "show": 500,
    }))


@router.post("/import/confirm")
async def import_confirm(request: Request, user: User = Depends(require("boraddo.import")),
                         db: Session = Depends(get_db)):
    """Step 2: the user confirmed (and, when numbers already hold information, ticked the override box)."""
    data = await form_data(request)
    st = request.session.get("bor_import") or {}
    token = str(data.get("token", ""))
    path = os.path.join(IMPORT_DIR, token)
    if data.get("action") == "cancel" or not token or token != st.get("token") or not os.path.isfile(path):
        if os.path.isfile(path) and token == st.get("token"):
            os.unlink(path)
        request.session.pop("bor_import", None)
        flash(request, "Import cancelled." if data.get("action") == "cancel" else
              "This import is no longer pending: upload the file again.", "warning")
        return back("/boraddo/transfer")
    with open(path, "rb") as fh:
        raw = fh.read()
    rep = csvio.parse_import(db, raw, unlimited=user.is_superadmin)   # again: numbers may have changed meanwhile
    pv = _import_preview(db, rep, user.email)
    if pv["overrides"] and data.get("confirm_override") != "on":
        flash(request, f"{len(pv['overrides'])} number(s) already hold information: tick the box to confirm overriding "
                       "it, or cancel.", "danger")
        return render(request, "boraddo/transfer.html", _ctx({
            "prefixes": prefixes(db), "can_import": True, "report": rep, "fname": st.get("fname", ""), "token": token,
            "pv": pv, "note": st.get("note", ""), "max_request": _max_req(db, user),
            "booked": None, "blocked": bool(rep["locked"]), "show": 500}))
    try:
        req = changes.create(db, user, list(rep["per_number"]), {},
                             st.get("note") or f"CSV import {st.get('fname', '')}", source="import",
                             per_number=rep["per_number"])
    except changes.RequestError as e:
        db.rollback()
        flash(request, str(e), "danger")
        return back("/boraddo/transfer")
    if pv["overrides"]:
        audit(db, user.email, "boraddo.import.override", f"#{req.id}",
              f"confirmed overriding {len(pv['overrides'])} number(s) that held information", module="boraddo",
              ip=client_ip(request))
    db.commit()
    os.unlink(path)
    request.session.pop("bor_import", None)
    flash(request, f"Import sent for approval as request #{req.id} ({req.count} number(s), {len(pv['overrides'])} "
                   f"override(s) confirmed, {rep['unchanged']} unchanged skipped"
                   + (f", {len(rep['errors'])} line problem(s) skipped" if rep['errors'] else "") + ").")
    return back(f"/boraddo/requests/{req.id}")


# ================================================================== settings
@router.get("/settings")
def settings_page(request: Request, user: User = Depends(require("boraddo.settings")), db: Session = Depends(get_db)):
    pfx = prefixes(db)
    return render(request, "boraddo/settings.html", _ctx({
        "prefixes": pfx, "counts": {f"{p.prefix}/{p.length}": pool_counts(db, p) for p in pfx},
        "progress": {f"{p.prefix}/{p.length}": stored_count(db, p) for p in pfx},
        "approvers": get_setting(db, "boraddo_approvers"), "self_approve": get_bool(db, "boraddo_self_approve"),
        "max_request": get_int(db, "boraddo_max_request", 10000),
        "status_rows": _status_rows(db), "badge_choices": BADGE_CHOICES, "is_super": user.is_superadmin,
    }))


def _status_rows(db: Session) -> list[tuple]:
    used = dict(db.execute(select(BoraddoNumber.status, func.count()).group_by(BoraddoNumber.status)).all())
    return [(k, lbl, c, used.get(k, 0)) for k, lbl, c in status_items(db)]


@router.post("/settings/statuses")
async def settings_statuses(request: Request, user: User = Depends(require("boraddo.settings")),
                            db: Session = Depends(get_db)):
    """3.44.0: the list of number statuses (add, rename, colour, remove). Superadmins only."""
    data = await form_data(request)
    if not user.is_superadmin:
        flash(request, "Only a superadmin can change the status list.", "danger")
        return back("/boraddo/settings#statuses")
    items = status_items(db)
    msgs: list[str] = []
    drop = str(data.get("remove", ""))
    if drop:
        used = dict(db.execute(select(BoraddoNumber.status, func.count()).group_by(BoraddoNumber.status)).all())
        if drop == "free":
            flash(request, "Free is built in (every untouched number is Free) and cannot be removed.", "danger")
            return back("/boraddo/settings#statuses")
        if used.get(drop):
            flash(request, f"{used[drop]:,} number(s) still have this status: change them first, then remove it.", "danger")
            return back("/boraddo/settings#statuses")
        items = [i for i in items if i[0] != drop]
        msgs.append(f"removed {drop}")
    else:
        new = []
        for k, lbl, c in items:
            lbl2 = re.sub(r"\s+", " ", str(data.get(f"label_{k}", lbl))).strip()[:32] or lbl
            c2 = data.get(f"color_{k}") if data.get(f"color_{k}") in BADGE_CHOICES else c
            if (lbl2, c2) != (lbl, c):
                msgs.append(f"{k}: {lbl} -> {lbl2} ({c2})")
            new.append((k, lbl2, c2))
        items = new
        nl = re.sub(r"\s+", " ", str(data.get("new_label", ""))).strip()[:32]
        if nl:
            key = re.sub(r"[^a-z0-9_]+", "_", nl.lower()).strip("_")[:16]
            if not key:
                flash(request, "Use letters or digits in the new status name.", "danger")
                return back("/boraddo/settings#statuses")
            if key in {i[0] for i in items} or nl.lower() in {i[1].lower() for i in items}:
                flash(request, f"The status '{nl}' exists already.", "danger")
                return back("/boraddo/settings#statuses")
            col = data.get("new_color") if data.get("new_color") in BADGE_CHOICES else "secondary"
            items.append((key, nl, col))
            msgs.append(f"added {nl}")
    save_statuses(db, items)
    audit(db, user.email, "boraddo.statuses", "", "; ".join(msgs) or "saved", module="boraddo", ip=client_ip(request))
    db.commit()
    flash(request, "Status list saved." + ("" if msgs else " Nothing changed."))
    return back("/boraddo/settings#statuses")


@router.post("/settings/prefix")
async def settings_prefix(request: Request, user: User = Depends(require("boraddo.settings")),
                          db: Session = Depends(get_db)):
    data = await form_data(request)
    pfx = prefixes(db)
    if data.get("action") == "delete":
        key = str(data.get("key", ""))
        p = next((x for x in pfx if f"{x.prefix}/{x.length}" == key), None)
        if p is not None:
            N = BoraddoNumber
            mine = [N.prefix == p.prefix, func.length(N.number) == p.length]
            plain = [N.status == "free", N.client == "", N.remarks == "", N.channel == "", N.shortcode == "",
                     N.status_by == "", N.status_on.is_(None), N.cdr_name == "", N.rate == "", N.rec_date.is_(None),
                     N.address == "", N.credit_limit == "", (N.history == "") | N.history.is_(None),
                     N.category.in_(("", "Generic", "Special", "Prime"))]
            total = db.scalar(select(func.count()).select_from(N).where(*mine)) or 0
            empty = db.scalar(select(func.count()).select_from(N).where(*mine, *plain)) or 0
            used = total - empty
            if used and data.get("confirm") != p.prefix:
                flash(request, f"{p.prefix} has {used} number(s) with information. Type the prefix to confirm removal "
                               "(those numbers stay in the database and come back if you add the prefix again).",
                      "warning")
                return back("/boraddo/settings")
            from sqlalchemy import delete as _delete
            db.execute(_delete(N).where(*mine, *plain))   # plain Free rows: generated again if the prefix returns
            set_generated(db, p, False)
            save_prefixes(db, [x for x in pfx if x != p])
            audit(db, user.email, "boraddo.prefix.delete", p.prefix, f"length {p.length}", module="boraddo",
                  ip=client_ip(request))
            db.commit()
            flash(request, f"Prefix {p.prefix} removed.")
        return back("/boraddo/settings")
    try:
        p = check_prefix(data.get("prefix", ""), data.get("length", ""), pfx)
    except PoolError as e:
        flash(request, str(e), "danger")
        return back("/boraddo/settings")
    from .pool import Prefix
    p = Prefix(p.prefix, p.length, str(data.get("name", "")).strip()[:64])
    save_prefixes(db, pfx + [p])
    set_generated(db, p, False)
    audit(db, user.email, "boraddo.prefix.add", p.prefix, f"length {p.length}, {p.size:,} numbers", module="boraddo",
          ip=client_ip(request))
    db.commit()
    from .pool import generate_in_background
    generate_in_background()
    flash(request, f"Prefix {p.prefix} added: {p.first} – {p.last} ({p.size:,} numbers). All numbers are being "
                   "generated as Free now (about a minute per million; progress below).")
    return back("/boraddo/settings")


@router.post("/settings")
async def settings_save(request: Request, user: User = Depends(require("boraddo.settings")),
                        db: Session = Depends(get_db)):
    data = await form_data(request)
    lines, bad = [], []
    for line in str(data.get("approvers", "")).replace("\r", "").split("\n"):
        line = line.strip()
        if not line:
            continue
        kind, _, value = line.partition(":")
        if kind.strip().lower() in ("role", "group", "email", "domain") and value.strip():
            lines.append(f"{kind.strip().lower()}:{value.strip()}")
        else:
            bad.append(line)
    set_setting(db, "boraddo_approvers", "\n".join(dict.fromkeys(lines)))
    set_setting(db, "boraddo_self_approve", "true" if data.get("self_approve") == "on" else "false")
    mr = str(data.get("max_request", "")).strip()
    if mr.isdigit() and 1 <= int(mr) <= 1_000_000:
        set_setting(db, "boraddo_max_request", mr)
    audit(db, user.email, "boraddo.settings", "", "; ".join(lines), module="boraddo", ip=client_ip(request))
    db.commit()
    if bad:
        flash(request, "Ignored line(s) that are not role:/group:/email:/domain:: " + ", ".join(bad), "warning")
    flash(request, "Baak Boraddo settings saved.")
    return back("/boraddo/settings")


# ================================================================== dashboard card
def dashboard_summary(user: User, db: Session) -> dict | None:
    perms = user_permissions(user)
    if not perms & {"boraddo.view", "boraddo.approve", "boraddo.settings"}:
        return None
    pfx = prefixes(db)
    pools = [(p, pool_counts(db, p)) for p in pfx]
    pending = db.scalar(select(func.count()).select_from(BoraddoRequest).where(BoraddoRequest.status == "pending")) or 0
    mine = db.scalar(select(func.count()).select_from(BoraddoRequest).where(
        BoraddoRequest.status == "pending", BoraddoRequest.requested_by == user.email)) or 0
    icons = {"free": "circle", "prebooked": "bookmark", "reserved": "bookmark-star", "allotted": "person-check",
             "discontinued": "slash-circle"}
    return {"pools": pools, "pending": pending, "mine": mine, "approver": changes.is_approver(db, user),
            "statuses": [(k, lbl, c, icons.get(k, "tag")) for k, lbl, c in status_items(db)]}
