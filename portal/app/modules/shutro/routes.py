"""IlmAIS TeamFlow pages (3.23.0): dashboard with boards, tasks, updates, Eisenhower matrix, reminders."""
from __future__ import annotations

import datetime as dt
import json
import logging

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...core import audit
from ...db import get_db
from ...models import ShAttachment, ShChange, ShStakeholder, ShTask, ShUpdate, ShWidget, User, utcnow
from ...web import PermissionDenied, client_ip, current_user, flash, form_data, form_with_files, render
from . import attach, mail
from .common import (EDIT_FIELDS, FIELD_LABELS, GROUPS, MATRIX, MATRIX_BADGES, MATRIX_SHORT, SNOOZE_MINUTES, SORTS, snooze_label,
                     STATUS_BADGES, STATUSES, WEIGHTS, can_delete, can_edit, can_see, can_update, auto_reminder, default_start, fmt_d, leads_task,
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
        raise PermissionDenied("Missing permission: shutro.view (IlmAIS TeamFlow)")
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
            "now_local": iso_local(utcnow()), "sorts": SORTS, "groups": GROUPS, "snooze": SNOOZE_MINUTES, **extra}


def stakeholder_names(db: Session, keep: str = "") -> list[str]:
    names = list(db.scalars(select(ShStakeholder.name).where(ShStakeholder.active.is_(True)).order_by(ShStakeholder.name)))
    if keep and keep not in names:
        names.insert(0, keep)
    return names


def stakeholder_info(db: Session) -> dict[str, str]:
    """Stakeholder name -> its descriptions 1-4 joined by line breaks (fills "Additional Information", 3.28.0)."""
    return {s.name: "\n".join(x.strip() for x in (s.description, s.description2, s.description3, s.description4) if (x or "").strip())
            for s in db.scalars(select(ShStakeholder))}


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
        # 3.57.0: a new deadline moves the reminder to 9 AM of its day. The page does it (reminder_js) so the user sees
        # and can change it; without its script it is done here, unless the reminder was changed too.
        if data.get("deadline_was") is not None and not data.get("reminder_js") and deadline \
                and deadline != parse_local(str(data["deadline_was"]), end_of_day=True) \
                and reminder == parse_local(str(data.get("reminder_was", ""))):
            reminder = auto_reminder(start, deadline)
    except ValueError as e:
        raise ValueError(str(e)) from None
    if start and deadline and deadline < start:
        raise ValueError("The deadline is before the start time.")
    task.stakeholder, task.agenda, task.status, task.matrix, task.weight = stake, agenda[:255], status, matrix, weight
    task.lead_id, task.lead = lead.id, lead
    cids = data.get("colead_ids[]", [])   # 3.38.0: Co-Leads (optional, several; never the Lead)
    cids = {int(x) for x in ([cids] if isinstance(cids, str) else cids) if str(x).isdigit()} - {lead.id}
    keep = {u.id for u in task.coleads}
    task.coleads = [u for u in db.scalars(select(User).where(User.id.in_(cids))) if u.is_active or u.id in keep] if cids else []
    task.details = str(data.get("details", "")).replace("\r\n", "\n")[:200000]
    task.additional_info = str(data.get("additional_info", "")).replace("\r\n", "\n")[:20000]
    task.reference = str(data.get("reference", "")).strip()[:255]
    if reminder != task.reminder_at:
        task.reminder_state = "done" if reminder is None or reminder <= utcnow() else ""
    task.start_at, task.deadline, task.reminder_at = start, deadline, reminder
    if status == "completed" and not task.completed_at:
        task.completed_at = utcnow()
    elif status != "completed":
        task.completed_at = None
    if data.get("has_lead_only"):   # 3.57.0; a page opened before the upgrade does not post it
        was, task.lead_only = bool(task.lead_only), data.get("lead_only") == "1"
        if task.lead_only and not was and data.get("lead_only_ok") != "1":
            raise ValueError("Not saved: 'Emails only to the Lead' needs your confirmation. Tick it again and confirm the caution.")
    if new:
        return []
    after = snapshot(task)
    return [(f, before[f], after[f]) for f in EDIT_FIELDS if before[f] != after[f]]


def after_save(db: Session, task: ShTask, by: str, diff, new: bool, old_lead: int | None,
               old_coleads: set[int] | None = None) -> None:
    """Change log, emails and the bell after a task was created / changed."""
    if new:
        log_change(db, task, by, "created")
        mail.new_task(db, task, by)   # email + bell (3.24.4: bell also to the roles chosen per event)
        return
    for f, o, n in diff:
        log_change(db, task, by, "field", f, o, n)
    rest = list(diff)
    if any(f == "status" for f, _, _ in diff) and task.status == "completed":
        mail.completed(db, task, by)
        rest = [d for d in rest if d[0] != "status"]
    if task.lead_id != old_lead:
        mail.new_task(db, task, by, reassigned=True)
    elif old_coleads is not None:   # 3.38.0: Co-Leads added now get the "assigned" email like a new Lead
        added = [u.email for u in task.coleads if u.id not in old_coleads]
        if added:
            mail.new_task(db, task, by, reassigned=True, only=added)
    if rest:
        mail.changes(db, task, by, rest)


# ================================================================== dashboard
def _visible(db: Session, user: User) -> list[ShTask]:
    return db.scalars(visible_query(user)).all()


def board_columns(db: Session, w: ShWidget, tasks: list[ShTask], user: User) -> list[dict]:
    ts = [t for t in tasks if (w.show_done or t.status != "completed") and (w.scope != "mine" or leads_task(user, t))]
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
    dp = dash_prefs(user)
    return render(request, "shutro/dashboard.html", _ctx(
        tasks=listed, show=show, boards=boards, now=utcnow(), dp=dp, counters=counters(tasks, user, dp["counters"]),
        counter_defs=COUNTERS, can_create="shutro.create" in perms_of(user), can_move=lambda t: can_edit(user, t)))


# 3.38.0: the counters on top of My dashboard are chosen per user (prefs "shutro_dash")
COUNTERS = {   # key: (label, test(task, user, now), red when > 0)
    "mine_open": ("Open, led by me", lambda t, u, n: t.lead_id == u.id and t.status != "completed", False),
    "mine_overdue": ("Mine overdue", lambda t, u, n: t.lead_id == u.id and t.status != "completed" and t.deadline and t.deadline < n, True),
    "colead_open": ("Open, co-led by me", lambda t, u, n: any(x.id == u.id for x in t.coleads) and t.status != "completed", False),
    "colead_overdue": ("Co-led by me, overdue", lambda t, u, n: any(x.id == u.id for x in t.coleads) and t.status != "completed"
                       and t.deadline and t.deadline < n, True),
    "mine_today": ("Mine due today", lambda t, u, n: leads_task(u, t) and t.status != "completed" and t.deadline
                   and _local_day(t.deadline) == _local_day(n), False),
    "mine_week": ("Mine due in 7 days", lambda t, u, n: leads_task(u, t) and t.status != "completed" and t.deadline
                  and n <= t.deadline <= n + dt.timedelta(days=7), False),
    "created_open": ("Open, created by me", lambda t, u, n: t.created_by == u.email and t.status != "completed", False),
    "mine_do_now": ("Mine: Urgent & Important", lambda t, u, n: leads_task(u, t) and t.status != "completed" and t.matrix == 1, True),
    "all_open": ("All open tasks", lambda t, u, n: t.status != "completed", False),
    "all_overdue": ("All overdue", lambda t, u, n: t.status != "completed" and t.deadline and t.deadline < n, True),
    "pending": ("Pending", lambda t, u, n: t.status == "pending", False),
    "progress": ("In Progress", lambda t, u, n: t.status == "progress", False),
    "hold": ("On Hold", lambda t, u, n: t.status == "hold", False),
    "done_week": ("Completed in the last 7 days", lambda t, u, n: t.status == "completed" and t.completed_at
                  and t.completed_at >= n - dt.timedelta(days=7), False),
}
DEFAULT_DASH = {"counters": ["mine_open", "mine_overdue"], "order": "widgets"}


def _local_day(v):
    from .common import local
    return local(v).date()


def dash_prefs(user: User) -> dict:
    from ...prefs import get_pref
    p = get_pref(user, "shutro_dash") or {}
    cs = [c for c in (p.get("counters") if isinstance(p.get("counters"), list) else DEFAULT_DASH["counters"]) if c in COUNTERS]
    return {"counters": cs, "order": p.get("order") if p.get("order") in ("widgets", "tasks") else "widgets"}


def counters(tasks: list[ShTask], user: User, keys: list[str]) -> list[dict]:
    """[{key, label, n, red}] for the chosen counters; link = the task list filtered by it."""
    now = utcnow()
    out = []
    for k in keys:
        label, test, red = COUNTERS[k]
        out.append({"key": k, "label": label, "n": sum(1 for t in tasks if test(t, user, now)), "red": red})
    return out


@router.get("/counter/{key}")
def counter_tasks(key: str, user: User = Depends(_any), db: Session = Depends(get_db)):
    """Task ids behind one counter (the dashboard highlights them in the task list)."""
    if key not in COUNTERS:
        return JSONResponse({"ids": []})
    now, test = utcnow(), COUNTERS[key][1]
    return {"ids": [t.id for t in _visible(db, user) if test(t, user, now)]}


@router.post("/dashboard/prefs")
async def dashboard_prefs(request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    """3.38.0: which counters (in the ticked order) and whether Widgets or Tasks come first."""
    from ...prefs import set_pref
    data = await form_data(request)
    if data.get("action") == "reset":
        set_pref(user, "shutro_dash", None)
    else:
        cs = data.get("counters[]", [])
        cs = [c for c in ([cs] if isinstance(cs, str) else cs) if c in COUNTERS]
        set_pref(user, "shutro_dash", {"counters": list(dict.fromkeys(cs)),
                                       "order": "tasks" if data.get("order") == "tasks" else "widgets"})
    db.commit()
    flash(request, "Dashboard layout saved.")
    return back("/shutro")


@router.get("/matrix")
def matrix_page(request: Request, scope: str = "all", done: int = 0, user: User = Depends(_any),
                db: Session = Depends(get_db)):
    tasks = [t for t in _visible(db, user) if (done or t.status != "completed") and (scope != "mine" or leads_task(user, t))]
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
               deadline=parse_local(fmt_d(start), end_of_day=True), lead_only=False)
    t.reminder_at = auto_reminder(t.start_at, t.deadline)
    t.lead = user
    return render(request, "shutro/task.html", _ctx(t=t, new=True, users=users(db), stake_info=stakeholder_info(db), stakeholders=stakeholder_names(db),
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
                                                        history=[], stake_info=stakeholder_info(db), stakeholders=stakeholder_names(db, t.stakeholder)))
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
        t=t, new=False, users=users(db), stake_info=stakeholder_info(db), stakeholders=stakeholder_names(db, t.stakeholder), editable=can_edit(user, t),
        deletable=can_delete(user, t), can_update=can_update(user, t), updates=ups, history=hist,
        files=(fl := attach.by_update(db, t.id)),
        files_json={k: json.dumps([{"id": a.id, "name": a.filename} for a in v]) for k, v in fl.items()}, att_mb=attach.limits(db)[0], att_most=attach.limits(db)[1],
        att_types=", ".join(sorted(attach.TYPES)), att_image=attach.is_image))


@router.post("/tasks/{tid}")
async def task_save(tid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    t = _task(db, tid, user)
    if not can_edit(user, t):
        raise PermissionDenied("You may not edit this task (shutro.edit, or be its lead / creator).")
    data = await form_data(request)
    old_lead, old_coleads = t.lead_id, {u.id for u in t.coleads}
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
    after_save(db, t, user.email, diff, False, old_lead, old_coleads)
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
    attach.drop_for_task(db, t.id)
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
    data, fl = await form_with_files(request, multi=True)
    body = str(data.get("body", "")).replace("\r\n", "\n").strip()
    got = fl.get("files") or []
    if not body and not got:
        flash(request, "The update is empty.", "warning")
        return back(f"/shutro/tasks/{tid}")
    u = ShUpdate(task_id=t.id, body=body[:200000], created_by=user.email)
    db.add(u)
    db.flush()
    saved, bad = attach.save_files(db, t, u, got, user.email)
    log_change(db, t, user.email, "update_add", "", "", (body[:450] + (f"\n[files: {', '.join(a.filename for a in saved)}]" if saved else "")).strip())
    t.updated_at, t.updated_by = utcnow(), user.email
    mail.update(db, t, u, "added", user.email, new_files=saved)
    db.commit()
    flash(request, "Update added." + (f" {len(saved)} file(s) attached." if saved else ""))
    for b in bad:
        flash(request, b, "warning")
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
    data, fl = await form_with_files(request, multi=True)
    body = str(data.get("body", "")).replace("\r\n", "\n").strip()
    got = fl.get("files") or []
    drop = [int(x) for x in (data.get("drop") if isinstance(data.get("drop"), list) else [data.get("drop")]) if str(x or "").isdigit()]
    if not body and not got and not u.body:
        flash(request, "The update is empty.", "info")
        return back(f"/shutro/tasks/{t.id}#updates")
    removed = []
    for a in db.scalars(select(ShAttachment).where(ShAttachment.update_id == u.id, ShAttachment.id.in_(drop))) if drop else []:
        removed.append(a.filename)
        db.delete(a)
    saved, bad = attach.save_files(db, t, u, got, user.email)
    if body == u.body and not saved and not removed:
        flash(request, "Nothing changed." if body else "The update is empty.", "info")
        return back(f"/shutro/tasks/{t.id}#updates")
    old = u.body
    u.body, u.edited_at, u.edited_by = body[:200000], utcnow(), user.email
    extra = ""
    if saved:
        extra += f"\n[added: {', '.join(a.filename for a in saved)}]"
    if removed:
        extra += f"\n[removed: {', '.join(removed)}]"
    log_change(db, t, user.email, "update_edit", "", old[:500], (body[:450] + extra).strip())
    mail.update(db, t, u, "edited", user.email, old_body=old, new_files=saved)
    db.commit()
    flash(request, "Update saved.")
    for b in bad:
        flash(request, b, "warning")
    return back(f"/shutro/tasks/{t.id}#updates")


@router.post("/updates/{uid}/delete")
async def update_delete(uid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    u, t = _upd(db, uid, user)
    await form_data(request)
    log_change(db, t, user.email, "update_del", "", u.body[:500], "")
    mail.update(db, t, u, "deleted", user.email)
    attach.drop_for_update(db, u.id)
    db.delete(u)
    db.commit()
    flash(request, "Update deleted.")
    return back(f"/shutro/tasks/{t.id}#updates")


@router.get("/attachments/{aid}")
def attachment_get(aid: int, request: Request, dl: int = 0, user: User = Depends(_any), db: Session = Depends(get_db)):
    """Whoever may see the task may open its files. Images show inline, everything else downloads (never run in the page)."""
    a = db.get(ShAttachment, aid)
    if a is None:
        raise PermissionDenied("No such file.")
    _task(db, a.task_id, user)
    inline = attach.is_image(a) and not dl
    safe = a.filename.replace('"', "'").encode("ascii", "replace").decode()
    return Response(a.data, media_type=a.mime or "application/octet-stream", headers={
        "Content-Disposition": f"{'inline' if inline else 'attachment'}; filename=\"{safe}\"; filename*=UTF-8''" + __import__("urllib.parse").parse.quote(a.filename),
        "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'",
        "Cache-Control": "private, max-age=3600"})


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
    from ...models import sh_task_coleads
    co = select(sh_task_coleads.c.task_id).where(sh_task_coleads.c.user_id == user.id)   # 3.38.0: Co-Leads too
    rows = db.scalars(select(ShTask).where((ShTask.lead_id == user.id) | (ShTask.id.in_(co) & ShTask.lead_only.is_(False)), ShTask.reminder_state == "open")
                      .order_by(ShTask.reminder_at)).all()
    return {"items": [{"id": t.id, "taskid": t.taskid, "agenda": t.agenda, "stakeholder": t.stakeholder,
                       "at": fmt_dt(t.reminder_at), "start": fmt_dt(t.start_at), "deadline": fmt_d(t.deadline),
                       "status": STATUSES.get(t.status, t.status)} for t in rows], "snooze": list(SNOOZE_MINUTES)}


@router.post("/api/reminders/{tid}")
async def reminder_act(tid: int, request: Request, user: User = Depends(_any), db: Session = Depends(get_db)):
    data = await form_data(request)
    t = db.get(ShTask, tid)
    if t is None or not leads_task(user, t):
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
        log_change(db, t, user.email, "field", "reminder_at", "", f"postponed {snooze_label(mins)} to {fmt_dt(t.reminder_at)}")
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
        mail.reminder(db, t)   # email + bell (phone app) for the lead and the roles chosen for "reminder"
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
