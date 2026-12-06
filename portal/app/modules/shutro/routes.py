"""Baak Shutro pages (3.23.0): dashboard with boards, tasks, updates, Eisenhower matrix, reminders."""
from __future__ import annotations

import datetime as dt
import json
import logging

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...core import audit, notify
from ...db import get_db
from ...models import ShChange, ShStakeholder, ShTask, ShUpdate, ShWidget, User, utcnow
from ...web import PermissionDenied, client_ip, current_user, flash, form_data, render
from . import mail
from .common import (EDIT_FIELDS, FIELD_LABELS, GROUPS, MATRIX, MATRIX_BADGES, MATRIX_SHORT, SNOOZE_MINUTES, SORTS,
                     STATUS_BADGES, STATUSES, WEIGHTS, can_delete, can_edit, can_see, can_update, default_start, fmt_d,
                     fmt_dt, iso_local, log_change, parse_local, perms_of, short_user, snapshot, sort_key, user_label,
                     users, visible_query)

logx = logging.getLogger("baaknet.shutro")

router = APIRouter(prefix="/shutro")


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, 303)


def log(db, request, user, action, target, details=""):
    audit(db, user.email, action, target, details, module="shutro", ip=client_ip(request))


def _any(user: User = Depends(current_user)) -> User:
    if not perms_of(user):
        raise PermissionDenied("Missing permission: shutro.view (Baak Shutro)")
    return user


def _need(user: User, perm: str) -> None:
    if perm not in perms_of(user):
        raise PermissionDenied(f"Missing permission: {perm}")


def _task(db: Session, tid: int, user: User) -> ShTask:
    t = db.get(ShTask, tid)
    if t is None or not can_see(user, t):
        raise PermissionDenied("No such task, or you may not see it.")
    return t


def _ctx(**extra) -> dict:
    return {"statuses": STATUSES, "status_badges": STATUS_BADGES, "matrix": MATRIX, "matrix_short": MATRIX_SHORT,
            "matrix_badges": MATRIX_BADGES, "weights": WEIGHTS, "fmt_d": fmt_d, "fmt_dt": fmt_dt,
            "iso_local": iso_local, "short_user": short_user, "user_label": user_label, "field_labels": FIELD_LABELS,
            "sorts": SORTS, "groups": GROUPS, "snooze": SNOOZE_MINUTES, **extra}


def stakeholder_names(db: Session, keep: str = "") -> list[str]:
    names = list(db.scalars(select(ShStakeholder.name).where(ShStakeholder.active.is_(True)).order_by(ShStakeholder.name)))
    if keep and keep not in names:
        names.insert(0, keep)
    return names


# ================================================================== saving a task
def apply_form(db: Session, task: ShTask, data: dict, new: bool) -> list[tuple[str, str, str]]:
    """Validate the form into the task. Returns [(field, previous, current)] (empty for a new task). Raises ValueError."""
    before = {} if new else snapshot(task)
    old_lead = task.lead_id
    stake = str(data.get("stakeholder", "")).strip()
    if stake == "__other__":   # 3.23.1: "Else Other" = a stakeholder typed in, not in the list
        stake = " ".join(str(data.get("stakeholder_other", "")).split())[:128]
        if not stake:
            raise ValueError("Type the stakeholder for 'Else Other'.")
    elif not stake:
        raise ValueError("Stakeholder is required.")
    elif stake != task.stakeholder and db.scalar(select(ShStakeholder).where(ShStakeholder.name == stake)) is None:
        raise ValueError(f"Stakeholder '{stake}' is not in Stakeholder Management.")
    agenda = str(data.get("agenda", "")).strip()
    if not agenda:
        raise ValueError("Agenda is required.")
    status = str(data.get("status", "pending"))
    if status not in STATUSES:
        raise ValueError("Unknown status.")
    try:
        matrix = int(data.get("matrix") or 1)
        weight = int(data.get("weight")) if str(data.get("weight", "")).strip() else None
    except ValueError:
        raise ValueError("Priority must be a number.") from None
    if matrix not in MATRIX or (weight is not None and weight not in WEIGHTS):
        raise ValueError("Priority matrix 1-4, weight 1-5.")
    try:
        lead_id = int(data.get("lead_id") or 0) or None
    except ValueError:
        lead_id = None
    lead = db.get(User, lead_id) if lead_id else None
    if lead is None or (not lead.is_active and lead_id != old_lead):
        raise ValueError("Lead is required (an active user).")
    try:
        start = parse_local(str(data.get("start_at", "")))
        deadline = parse_local(str(data.get("deadline", "")), end_of_day=True)
        reminder = parse_local(str(data.get("reminder_at", "")))
    except ValueError as e:
        raise ValueError(str(e)) from None
    if start and deadline and deadline < start:
        raise ValueError("The deadline is before the start time.")
    task.stakeholder, task.agenda, task.status, task.matrix, task.weight = stake, agenda[:255], status, matrix, weight
    task.lead_id, task.lead = lead.id, lead
    task.details = str(data.get("details", "")).replace("\r\n", "\n")[:200000]
    task.reference = str(data.get("reference", "")).strip()[:255]
    if reminder != task.reminder_at:
        task.reminder_state = "done" if reminder is None or reminder <= utcnow() else ""
    task.start_at, task.deadline, task.reminder_at = start, deadline, reminder
    if status == "completed" and not task.completed_at:
        task.completed_at = utcnow()
    elif status != "completed":
        task.completed_at = None
    if new:
        return []
    after = snapshot(task)
    return [(f, before[f], after[f]) for f in EDIT_FIELDS if before[f] != after[f]]


def after_save(db: Session, task: ShTask, by: str, diff, new: bool, old_lead: int | None) -> None:
    """Change log, emails and the bell after a task was created / changed."""
    if new:
        log_change(db, task, by, "created")
        mail.new_task(db, task, by)
        if task.lead and task.lead.email != by:
            notify(db, [task.lead.email], "info", f"New task {task.taskid}: {task.agenda}", f"From {by}",
                   f"/shutro/tasks/{task.id}", module="shutro")
        return
    for f, o, n in diff:
        log_change(db, task, by, "field", f, o, n)
    rest = list(diff)
    if any(f == "status" for f, _, _ in diff) and task.status == "completed":
        mail.completed(db, task, by)
        rest = [d for d in rest if d[0] != "status"]
    if task.lead_id != old_lead:
        mail.new_task(db, task, by, reassigned=True)
        if task.lead and task.lead.email != by:
            notify(db, [task.lead.email], "info", f"Task {task.taskid} assigned to you: {task.agenda}", f"By {by}",
                   f"/shutro/tasks/{task.id}", module="shutro")
    if rest:
        mail.changes(db, task, by, rest)


# ================================================================== dashboard
def _visible(db: Session, user: User) -> list[ShTask]:
    return db.scalars(visible_query(user)).all()


def board_columns(db: Session, w: ShWidget, tasks: list[ShTask], user: User) -> list[dict]:
    ts = [t for t in tasks if (w.show_done or t.status != "completed") and (w.scope != "mine" or t.lead_id == user.id)]
    ts.sort(key=sort_key(w.sort or "priority"))
    if w.group_by == "status":
        keys = [(k, v) for k, v in STATUSES.items() if w.show_done or k != "completed"]
        return [{"value": k, "label": v, "badge": STATUS_BADGES[k], "tasks": [t for t in ts if t.status == k]} for k, v in keys]
    if w.group_by == "lead":
        leads = {}
        for t in ts:
            if t.lead:
                leads[t.lead.id] = t.lead
        if w.scope != "mine" or not leads:
            leads.setdefault(user.id, user)   # my own column is always there to drop tasks on
        cols = [{"value": str(u.id), "label": short_user(u), "badge": "info",
                 "tasks": [t for t in ts if t.lead_id == u.id]}
                for u in sorted(leads.values(), key=lambda u: (u.id != user.id, short_user(u).lower()))]
        return cols
    if w.group_by == "stakeholder":
        names = sorted({t.stakeholder for t in ts}, key=str.lower)
        return [{"value": n, "label": n, "badge": "dark", "tasks": [t for t in ts if t.stakeholder == n]} for n in names]
    return [{"value": str(k), "label": v, "badge": MATRIX_BADGES[k], "tasks": [t for t in ts if t.matrix == k]}
            for k, v in MATRIX.items()]


@router.get("")
def dashboard(request: Request, show: str = "open", user: User = Depends(_any), db: Session = Depends(get_db)):
    tasks = _visible(db, user)
    listed = [t for t in tasks if show == "all" or (show == "done") == (t.status == "completed")]
    listed.sort(key=lambda t: (t.lead_id != user.id, t.status == "completed") + sort_key("priority")(t))
    widgets = db.scalars(select(ShWidget).where(ShWidget.user_id == user.id).order_by(ShWidget.position, ShWidget.id)).all()
    boards = [(w, board_columns(db, w, tasks, user)) for w in widgets]
    mine_open = sum(1 for t in tasks if t.lead_id == user.id and t.status != "completed")
    overdue = sum(1 for t in tasks if t.lead_id == user.id and t.status != "completed" and t.deadline and t.deadline < utcnow())
    return render(request, "shutro/dashboard.html", _ctx(
        tasks=listed, show=show, boards=boards, mine_open=mine_open, overdue=overdue, now=utcnow(),
        can_create="shutro.create" in perms_of(user), can_move=lambda t: can_edit(user, t)))


@router.get("/matrix")
def matrix_page(request: Request, scope: str = "all", done: int = 0, user: User = Depends(_any),
                db: Session = Depends(get_db)):
    tasks = [t for t in _visible(db, user) if (done or t.status != "completed") and (scope != "mine" or t.lead_id == user.id)]
    tasks.sort(key=sort_key("priority"))
    quads = {k: [t for t in tasks if t.matrix == k] for k in MATRIX}
    return render(request, "shutro/matrix.html", _ctx(quads=quads, scope=scope, done=done, now=utcnow(),
                                                      can_move=lambda t: can_edit(user, t)))


# ================================================================== tasks
@router.get("/tasks/new")
def task_new(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    _need(user, "shutro.create")
    start = default_start()
    t = ShTask(status="pending", matrix=1, lead_id=user.id, start_at=start,
               deadline=parse_local(fmt_d(start), end_of_day=True), reminder_at=start - dt.timedelta(minutes=15))
    t.lead = user
    return render(request, "shutro/task.html", _ctx(t=t, new=True, users=users(db), stakeholders=stakeholder_names(db),
                                                    editable=True, updates=[], history=[]))


@router.post("/tasks")
async def task_create(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    _need(user, "shutro.create")
    data = await form_data(request)
    t = ShTask(created_by=user.email, updated_by=user.email)
    try:
        apply_form(db, t, data, new=True)
    except ValueError as e:
        flash(request, str(e), "danger")
        return render(request, "shutro/task.html", _ctx(t=t, new=True, users=users(db), editable=True, updates=[],
                                                        history=[], stakeholders=stakeholder_names(db, t.stakeholder)))
    mx = db.scalar(select(func.min(ShTask.position))) or 0
    t.position = mx - 1
    db.add(t)
    db.flush()
    after_save(db, t, user.email, [], True, None)
    log(db, request, user, "shutro.task_create", t.taskid, t.agenda)
    db.commit()
    flash(request, f"Task {t.taskid} added.")
    return back(f"/shutro/tasks/{t.id}")


@router.get("/tasks/{tid}")
def task_page(tid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    t = _task(db, tid, user)
    ups = db.scalars(select(ShUpdate).where(ShUpdate.task_id == t.id).order_by(ShUpdate.created_at.desc())).all()
    hist = db.scalars(select(ShChange).where(ShChange.task_id == t.id).order_by(ShChange.at.desc(), ShChange.id.desc())).all()
    return render(request, "shutro/task.html", _ctx(
        t=t, new=False, users=users(db), stakeholders=stakeholder_names(db, t.stakeholder), editable=can_edit(user, t),
        deletable=can_delete(user, t), can_update=can_update(user, t), updates=ups, history=hist))


@router.post("/tasks/{tid}")
async def task_save(tid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    t = _task(db, tid, user)
    if not can_edit(user, t):
        raise PermissionDenied("You may not edit this task (shutro.edit, or be its lead / creator).")
    data = await form_data(request)
    old_lead = t.lead_id
    try:
        diff = apply_form(db, t, data, new=False)
    except ValueError as e:
        db.rollback()
        flash(request, str(e), "danger")
        return back(f"/shutro/tasks/{tid}")
    if not diff:
        flash(request, "Nothing changed.", "info")
        return back(f"/shutro/tasks/{tid}")
    t.updated_at, t.updated_by = utcnow(), user.email
    after_save(db, t, user.email, diff, False, old_lead)
    log(db, request, user, "shutro.task_edit", t.taskid, "; ".join(f"{f}: {o} -> {n}" for f, o, n in diff)[:2000])
    db.commit()
    flash(request, f"Saved {t.taskid}: {len(diff)} field(s) changed.")
    return back(f"/shutro/tasks/{tid}")


@router.post("/tasks/{tid}/delete")
async def task_delete(tid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    t = _task(db, tid, user)
    await form_data(request)
    if not can_delete(user, t):
        raise PermissionDenied("You may not delete this task (shutro.delete, or shutro.create and be its creator).")
    log(db, request, user, "shutro.task_delete", t.taskid, t.agenda)
    db.delete(t)
    db.commit()
    flash(request, f"Task {t.taskid} deleted.")
    return back("/shutro")


# ---- updates
@router.post("/tasks/{tid}/updates")
async def update_add(tid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    t = _task(db, tid, user)
    if not can_update(user, t):
        raise PermissionDenied("Missing permission: shutro.update")
    data = await form_data(request)
    body = str(data.get("body", "")).replace("\r\n", "\n").strip()
    if not body:
        flash(request, "The update is empty.", "warning")
        return back(f"/shutro/tasks/{tid}")
    u = ShUpdate(task_id=t.id, body=body[:200000], created_by=user.email)
    db.add(u)
    db.flush()
    log_change(db, t, user.email, "update_add", "", "", body[:500])
    t.updated_at, t.updated_by = utcnow(), user.email
    mail.update(db, t, u, "added", user.email)
    db.commit()
    flash(request, "Update added.")
    return back(f"/shutro/tasks/{tid}#updates")


def _upd(db: Session, uid: int, user: User) -> tuple[ShUpdate, ShTask]:
    u = db.get(ShUpdate, uid)
    if u is None:
        raise PermissionDenied("No such update.")
    t = _task(db, u.task_id, user)
    if not can_update(user, t):
        raise PermissionDenied("Missing permission: shutro.update")
    return u, t


@router.post("/updates/{uid}")
async def update_edit(uid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    u, t = _upd(db, uid, user)
    data = await form_data(request)
    body = str(data.get("body", "")).replace("\r\n", "\n").strip()
    if not body or body == u.body:
        flash(request, "Nothing changed." if body else "The update is empty.", "info")
        return back(f"/shutro/tasks/{t.id}#updates")
    old = u.body
    u.body, u.edited_at, u.edited_by = body[:200000], utcnow(), user.email
    log_change(db, t, user.email, "update_edit", "", old[:500], body[:500])
    mail.update(db, t, u, "edited", user.email, old_body=old)
    db.commit()
    flash(request, "Update saved.")
    return back(f"/shutro/tasks/{t.id}#updates")


@router.post("/updates/{uid}/delete")
async def update_delete(uid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    u, t = _upd(db, uid, user)
    await form_data(request)
    log_change(db, t, user.email, "update_del", "", u.body[:500], "")
    mail.update(db, t, u, "deleted", user.email)
    db.delete(u)
    db.commit()
    flash(request, "Update deleted.")
    return back(f"/shutro/tasks/{t.id}#updates")


# ================================================================== boards: widgets + drag and drop
@router.post("/widgets")
async def widget_save(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    data = await form_data(request)
    wid = int(data.get("id") or 0)
    w = db.get(ShWidget, wid) if wid else None
    if wid and (w is None or w.user_id != user.id):
        raise PermissionDenied("No such widget.")
    if data.get("action") == "delete" and w:
        db.delete(w)
        db.commit()
        return back("/shutro#boards")
    if w is None:
        n = db.scalar(select(func.count()).select_from(ShWidget).where(ShWidget.user_id == user.id)) or 0
        w = ShWidget(user_id=user.id, position=n, width=0, height=420)
        db.add(w)
    w.group_by = data.get("group_by") if data.get("group_by") in GROUPS else "matrix"
    w.title = (str(data.get("title", "")).strip() or GROUPS[w.group_by])[:64]
    w.scope = "mine" if data.get("scope") == "mine" else "all"
    w.show_done = data.get("show_done") == "on"
    w.sort = data.get("sort") if data.get("sort") in SORTS else "priority"
    db.commit()
    return back("/shutro#boards")


@router.post("/api/widgets/{wid}/size")
async def widget_size(wid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    data = await form_data(request)
    w = db.get(ShWidget, wid)
    if w is None or w.user_id != user.id:
        return JSONResponse({"ok": False}, 404)
    try:
        w.width = max(0, min(4000, int(float(data.get("width") or 0))))
        w.height = max(160, min(3000, int(float(data.get("height") or 420))))
    except ValueError:
        return JSONResponse({"ok": False}, 400)
    db.commit()
    return {"ok": True}


@router.post("/api/widgets/{wid}/sort")
async def widget_sort(wid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    data = await form_data(request)
    w = db.get(ShWidget, wid)
    if w is None or w.user_id != user.id or data.get("sort") not in SORTS:
        return JSONResponse({"ok": False}, 400)
    w.sort = data["sort"]
    db.commit()
    return {"ok": True}


@router.post("/api/move")
async def move(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    """Drag and drop: the task goes to the column (field = value); 'order' = task ids of that column, top first."""
    data = await form_data(request)
    try:
        t = _task(db, int(data.get("task") or 0), user)
    except (PermissionDenied, ValueError):
        return JSONResponse({"ok": False, "error": "no such task"}, 404)
    field, value = str(data.get("field", "")), str(data.get("value", ""))
    if field not in ("matrix", "status", "lead", "stakeholder"):
        return JSONResponse({"ok": False, "error": "bad field"}, 400)
    before = snapshot(t)
    old_lead = t.lead_id
    changed = False
    if field == "matrix" and value.isdigit() and int(value) in MATRIX and int(value) != t.matrix:
        changed, t.matrix = True, int(value)
    elif field == "status" and value in STATUSES and value != t.status:
        changed, t.status = True, value
        t.completed_at = utcnow() if value == "completed" else None
    elif field == "lead" and value.isdigit() and int(value) != t.lead_id:
        u = db.get(User, int(value))
        if u is None or not u.is_active:
            return JSONResponse({"ok": False, "error": "no such user"}, 400)
        changed, t.lead_id, t.lead = True, u.id, u
    elif field == "stakeholder" and value and value != t.stakeholder:
        changed, t.stakeholder = True, value[:128]
    if changed and not can_edit(user, t):
        db.rollback()
        return JSONResponse({"ok": False, "error": "You may not change this task (shutro.edit, or be its lead / creator)."}, 403)
    ids = [int(x) for x in str(data.get("order", "")).split(",") if x.strip().isdigit()]
    if ids:
        for i, tid in enumerate(ids):
            o = db.get(ShTask, tid)
            if o is not None and can_see(user, o):
                o.position = float(i)
    if changed:
        after = snapshot(t)
        diff = [(f, before[f], after[f]) for f in EDIT_FIELDS if before[f] != after[f]]
        t.updated_at, t.updated_by = utcnow(), user.email
        after_save(db, t, user.email, diff, False, old_lead)
        log(db, request, user, "shutro.task_move", t.taskid, "; ".join(f"{f}: {o} -> {n}" for f, o, n in diff))
    db.commit()
    return {"ok": True, "changed": changed}


# ================================================================== reminders (web + phone app)
@router.get("/api/reminders")
def reminders(user: User = Depends(_any), db: Session = Depends(get_db)):
    rows = db.scalars(select(ShTask).where(ShTask.lead_id == user.id, ShTask.reminder_state == "open")
                      .order_by(ShTask.reminder_at)).all()
    return {"items": [{"id": t.id, "taskid": t.taskid, "agenda": t.agenda, "stakeholder": t.stakeholder,
                       "at": fmt_dt(t.reminder_at), "start": fmt_dt(t.start_at), "deadline": fmt_d(t.deadline),
                       "status": STATUSES.get(t.status, t.status)} for t in rows], "snooze": list(SNOOZE_MINUTES)}


@router.post("/api/reminders/{tid}")
async def reminder_act(tid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    data = await form_data(request)
    t = db.get(ShTask, tid)
    if t is None or t.lead_id != user.id:
        return JSONResponse({"ok": False}, 404)
    act = data.get("action")
    if act == "complete":
        before, old_lead = snapshot(t), t.lead_id
        t.status, t.completed_at, t.reminder_state = "completed", utcnow(), "done"
        t.updated_at, t.updated_by = utcnow(), user.email
        after = snapshot(t)
        after_save(db, t, user.email, [(f, before[f], after[f]) for f in EDIT_FIELDS if before[f] != after[f]], False, old_lead)
    elif act == "snooze":
        try:
            mins = int(data.get("minutes") or 15)
        except ValueError:
            mins = 15
        mins = mins if mins in SNOOZE_MINUTES else 15
        t.reminder_at, t.reminder_state = utcnow() + dt.timedelta(minutes=mins), ""
        log_change(db, t, user.email, "field", "reminder_at", "", f"postponed {mins} min to {fmt_dt(t.reminder_at)}")
    else:
        t.reminder_state = "done"
    db.commit()
    return {"ok": True}


def fire_reminders(db: Session) -> int:
    """Worker: reminder time reached -> open the reminder box for the lead, bell (phone app push) and email."""
    n = 0
    for t in db.scalars(select(ShTask).where(ShTask.reminder_state == "", ShTask.reminder_at.is_not(None),
                                             ShTask.reminder_at <= utcnow())).all():
        if t.status == "completed" or not t.lead:
            t.reminder_state = "done"
            continue
        t.reminder_state = "open"
        notify(db, [t.lead.email], "warning", f"Reminder {t.taskid}: {t.agenda}",
               f"Stakeholder: {t.stakeholder}\nStart: {fmt_dt(t.start_at)} · Deadline: {fmt_d(t.deadline)}",
               f"/shutro/tasks/{t.id}", module="shutro")
        mail.reminder(db, t)
        logx.info("reminder %s sent to %s", t.taskid, t.lead.email)
        n += 1
    if n:
        db.commit()
    return n


def dashboard_summary(user: User, db: Session) -> dict | None:
    """Card on the portal dashboard."""
    if not perms_of(user):
        return None
    ts = db.scalars(visible_query(user).where(ShTask.status != "completed")).all()
    mine = [t for t in ts if t.lead_id == user.id]
    mine.sort(key=sort_key("priority"))
    return {"open": len(ts), "mine": len(mine), "top": mine[:6],
            "overdue": sum(1 for t in mine if t.deadline and t.deadline < utcnow()),
            "by_matrix": {k: sum(1 for t in mine if t.matrix == k) for k in MATRIX}, "fmt_d": fmt_d,
            "matrix": MATRIX, "matrix_badges": MATRIX_BADGES, "statuses": STATUSES, "status_badges": STATUS_BADGES}
