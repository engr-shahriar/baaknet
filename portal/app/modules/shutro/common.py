"""IlmAIS TeamFlow: constants, time helpers, permissions, task values and the change log."""
from __future__ import annotations

import datetime as dt

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core import display_tz, fmt_ts
from ...models import ShChange, ShTask, User, utcnow
from ...rbac import user_permissions

STATUSES = {"pending": "Pending", "progress": "In Progress", "hold": "On Hold", "completed": "Completed"}
STATUS_BADGES = {"pending": "secondary", "progress": "primary", "hold": "warning", "completed": "success"}
# Eisenhower matrix, in the order tasks are sorted (the user's order)
MATRIX = {1: "Urgent & Important", 2: "Urgent & Less Important", 3: "Important & Less Urgent",
          4: "Less Important & Less Urgent"}
MATRIX_SHORT = {1: "Do now", 2: "Delegate", 3: "Schedule", 4: "Eliminate"}
MATRIX_BADGES = {1: "danger", 2: "warning", 3: "primary", 4: "secondary"}
WEIGHTS = (1, 2, 3, 4, 5)
SNOOZE_MINUTES = (5, 10, 15, 30, 60, 180, 1440, 2880, 4320, 7200, 10080, 20160)   # 3.58.0: also 1, 2, 3, 5, 7, 14 days


def snooze_label(mins: int) -> str:
    """15 -> "15 min", 180 -> "3 hr", 1440 -> "1 day"."""
    if mins >= 1440:
        return f"{mins // 1440} day{'s' if mins >= 2880 else ''}"
    return f"{mins // 60} hr" if mins >= 60 else f"{mins} min"


FIELD_LABELS = {"taskid": "Taskid", "stakeholder": "Stakeholder", "agenda": "Agenda", "status": "Status",
                "matrix": "Priority Matrix", "weight": "Priority Weight", "lead": "Lead", "colead": "Co-Lead", "details": "Details",
                "additional_info": "Additional Information",
                "reference": "Reference", "start_at": "Start Time", "deadline": "Deadline", "reminder_at": "Reminder", "lead_only": "Emails only to the Lead",
                "created_at": "Created time", "created_by": "Created by"}
EDIT_FIELDS = ("stakeholder", "agenda", "status", "matrix", "weight", "lead", "colead", "details", "additional_info", "reference", "start_at",
               "deadline", "reminder_at", "lead_only")
SORTS = {"deadline": "Deadline", "start_at": "Start time", "priority": "Priority (matrix, then weight)",
         "weight": "Priority weight", "status": "Status", "agenda": "Agenda", "stakeholder": "Stakeholder",
         "lead": "Lead", "created_at": "Created", "position": "Manual (drag and drop order)"}
GROUPS = {"matrix": "Priority matrix", "lead": "Lead", "status": "Status", "stakeholder": "Stakeholder"}


# ------------------------------------------------------------------ time
def _zone():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(display_tz())
    except Exception:  # noqa: BLE001
        return dt.timezone.utc


def local(value: dt.datetime | None) -> dt.datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=dt.timezone.utc).astimezone(_zone()).replace(tzinfo=None)


def to_utc(value: dt.datetime) -> dt.datetime:
    return value.replace(tzinfo=_zone()).astimezone(dt.timezone.utc).replace(tzinfo=None)


def local_now() -> dt.datetime:
    return local(utcnow())


def fmt_d(value) -> str:
    """UTC datetime -> local DD-MMM-YY (e.g. 06-Dec-26)."""
    v = local(value)
    return v.strftime("%d-%b-%y") if v else ""


def fmt_dt(value) -> str:
    v = local(value)
    return v.strftime("%d-%b-%y %H:%M") if v else ""


def parse_local(text: str, end_of_day: bool = False) -> dt.datetime | None:
    """'2026-12-06', '2026-12-06 14:30' or '06-Dec-26 [14:30]' in the portal time zone -> UTC. Raises ValueError."""
    t = (text or "").strip().replace("T", " ")
    if not t:
        return None
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%d-%b-%y %H:%M", "%d-%b-%Y %H:%M"):
        try:
            return to_utc(dt.datetime.strptime(t, fmt))
        except ValueError:
            pass
    for fmt in ("%Y-%m-%d", "%d-%b-%y", "%d-%b-%Y"):
        try:
            d = dt.datetime.strptime(t, fmt)
            return to_utc(d.replace(hour=23, minute=59) if end_of_day else d)
        except ValueError:
            pass
    raise ValueError(f"'{text}' is not a date / time")


def iso_local(value, with_time: bool = True) -> str:
    """Value for the date pickers (local time)."""
    v = local(value)
    if not v:
        return ""
    return v.strftime("%Y-%m-%d %H:%M" if with_time else "%Y-%m-%d")


def default_start() -> dt.datetime:
    """Now (local) rounded up to the next quarter hour plus 15 min, in UTC: the reminder (15 min earlier) is ahead."""
    n = local_now().replace(second=0, microsecond=0)
    n += dt.timedelta(minutes=(15 - n.minute % 15) % 15 + 15)
    return to_utc(n)


REMINDER_HOUR = 9   # 3.57.0: the reminder is set to this hour on the day of the deadline


def auto_reminder(start: dt.datetime | None, deadline: dt.datetime | None) -> dt.datetime | None:
    """Reminder for a deadline (all UTC): 9 AM of its day. When that has passed already (e.g. due today) it would never
    come, so 15 min before the start time, or the start time itself, if still ahead. static/shutro.js does the same."""
    now = utcnow()
    nine = to_utc(local(deadline).replace(hour=REMINDER_HOUR, minute=0, second=0, microsecond=0)) if deadline else None
    if nine and nine > now:
        return nine
    for v in (start - dt.timedelta(minutes=15), start) if start else ():
        if v > now:
            return v
    return nine


# ------------------------------------------------------------------ permissions
def perms_of(user) -> set[str]:
    return {p for p in user_permissions(user) if p.startswith("shutro.")}


def is_colead(user, task: ShTask) -> bool:
    return any(u.id == user.id for u in task.coleads)


def leads_task(user, task: ShTask) -> bool:
    """Lead or (3.38.0) Co-Lead: a Co-Lead has the Lead's rights on the task."""
    return task.lead_id == user.id or is_colead(user, task)


def can_see(user, task: ShTask) -> bool:
    p = perms_of(user)
    return "shutro.view" in p or "shutro.edit" in p or leads_task(user, task) or task.created_by == user.email


def can_edit(user, task: ShTask) -> bool:
    p = perms_of(user)
    return "shutro.edit" in p or (bool(p) and (leads_task(user, task) or task.created_by == user.email))


def can_delete(user, task: ShTask) -> bool:
    p = perms_of(user)
    return "shutro.delete" in p or ("shutro.create" in p and task.created_by == user.email)


def can_update(user, task: ShTask) -> bool:
    return "shutro.update" in perms_of(user) or leads_task(user, task)


def visible_query(user):
    q = select(ShTask)
    p = perms_of(user)
    if "shutro.view" not in p and "shutro.edit" not in p:
        from ...models import sh_task_coleads
        co = select(sh_task_coleads.c.task_id).where(sh_task_coleads.c.user_id == user.id)
        q = q.where((ShTask.lead_id == user.id) | (ShTask.created_by == user.email) | ShTask.id.in_(co))
    return q


def users(db: Session) -> list[User]:
    return db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.name, User.email)).all()


def user_label(u: User | None) -> str:
    if u is None:
        return ""
    if u.name and u.name.strip().lower() != (u.email or "").lower():
        return f"{u.name} <{u.email}>"
    return u.email


def short_user(u: User | None) -> str:
    return (u.name or u.email.split("@")[0]) if u else ""


# ------------------------------------------------------------------ values
def value_text(task: ShTask, field: str) -> str:
    """A field as people read it (emails, history)."""
    if field == "taskid":
        return task.taskid
    if field == "status":
        return STATUSES.get(task.status, task.status)
    if field == "matrix":
        return MATRIX.get(task.matrix, str(task.matrix))
    if field == "weight":
        return str(task.weight) if task.weight else ""
    if field == "lead":
        return user_label(task.lead)
    if field == "colead":
        return ", ".join(user_label(u) for u in task.coleads)
    if field in ("start_at", "reminder_at"):
        return fmt_dt(getattr(task, field))
    if field == "deadline":
        return fmt_d(task.deadline)
    if field == "lead_only":
        return "Yes" if task.lead_only else "No"
    if field == "created_at":
        return fmt_ts(task.created_at, short=True)
    return str(getattr(task, field, "") or "")


def snapshot(task: ShTask) -> dict[str, str]:
    return {f: value_text(task, f) for f in EDIT_FIELDS}


def log_change(db: Session, task: ShTask, by: str, kind: str, field: str = "", old: str = "", new: str = "") -> None:
    db.add(ShChange(task_id=task.id, by=by, kind=kind, field=field, old=old[:20000], new=new[:20000]))


def sort_key(sort: str):
    def key(t: ShTask):
        far = dt.datetime.max
        if sort == "deadline":
            return (t.deadline or far, t.matrix, -(t.weight or 0))
        if sort == "start_at":
            return (t.start_at or far, t.matrix)
        if sort == "weight":
            return (-(t.weight or 0), t.matrix, t.deadline or far)
        if sort == "status":
            return (list(STATUSES).index(t.status) if t.status in STATUSES else 9, t.matrix)
        if sort == "agenda":
            return ((t.agenda or "").lower(),)
        if sort == "stakeholder":
            return ((t.stakeholder or "").lower(), t.matrix)
        if sort == "lead":
            return (short_user(t.lead).lower(), t.matrix)
        if sort == "created_at":
            return (t.created_at,)
        if sort == "position":
            return (t.position, t.id)
        return (t.matrix, -(t.weight or 0), t.deadline or far)   # priority
    return key
