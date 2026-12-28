"""IlmAIS TeamFlow emails (3.23.0): per event on / off, cc, bcc and subject in Settings (setting shutro_mail, JSON).
Every email has a text part and a clean HTML table.
3.24.4: every event also rings the bell (and so the phone app) of the event's people ("push") and of the roles /
user groups / users chosen per event ("push_to", e.g. ["role:Task Manager"]); whoever made the change is skipped."""
from __future__ import annotations

import html as _h
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import config
from ...core import fmt_ts, get_setting, notify, queue_email, set_setting, subject_matches_user
from ...models import ShTask, ShUpdate, User, utcnow
from . import attach
from .common import FIELD_LABELS, MATRIX, STATUSES, fmt_d, fmt_dt, value_text

EVENTS = {
    "new_task": ("New task / new lead", "the Lead and Co-Leads", "[{taskid}] New task: {agenda} ({stakeholder})"),
    "update": ("Update added / edited / deleted", "the Lead, Co-Leads and the creator", "[{taskid}] Update {action}: {agenda}"),
    "change": ("A field changed (previous → current)", "the Lead, Co-Leads and the creator", "[{taskid}] Changed: {agenda}"),
    "completed": ("Task completed (every field)", "the Lead, Co-Leads and the creator", "[{taskid}] Completed: {agenda}"),
    "reminder": ("Reminder time reached", "the Lead and Co-Leads", "[{taskid}] Reminder: {agenda}"),
}
SEVERITY = {"new_task": "info", "update": "info", "change": "info", "completed": "success", "reminder": "warning"}


def settings(db: Session) -> dict[str, dict]:
    try:
        raw = json.loads(get_setting(db, "shutro_mail") or "{}")
    except ValueError:
        raw = {}
    out = {}
    for k, (_, _, subj) in EVENTS.items():
        v = raw.get(k) if isinstance(raw.get(k), dict) else {}
        push_to = v.get("push_to") if isinstance(v.get("push_to"), list) else []
        out[k] = {"on": v.get("on", True), "cc": v.get("cc", ""), "bcc": v.get("bcc", ""),
                  "subject": v.get("subject") or subj, "intro": v.get("intro", ""), "push": v.get("push", True),
                  "push_to": [str(x) for x in push_to if ":" in str(x)]}
    return out


def save_settings(db: Session, data: dict) -> None:
    set_setting(db, "shutro_mail", json.dumps(data))


def addr_list(text: str) -> list[str]:
    out = []
    for a in (text or "").replace(";", ",").replace("\n", ",").split(","):
        a = a.strip()
        if "@" in a and not a.endswith("@local") and a.lower() not in {x.lower() for x in out}:
            out.append(a)
    return out


def _mailable(*emails) -> list[str]:
    return addr_list(",".join(e for e in emails if e))


PLACEHOLDERS = ("taskid", "agenda", "stakeholder", "status", "lead", "lead_email", "colead", "creator", "by", "deadline", "action")


class _Keep(dict):
    def __missing__(self, key):   # an unknown {placeholder} stays as typed instead of breaking the email
        return "{" + key + "}"


def person_name(u: User | None) -> str:
    """A user's name for subjects and greetings (3.28.0): the name only, else the part of the email before @."""
    if u is None:
        return ""
    return (u.name or "").strip() or (u.email or "").split("@")[0]


def _vals(task: ShTask, **extra) -> dict:
    return _Keep({"taskid": task.taskid, "agenda": task.agenda, "stakeholder": task.stakeholder,
                  "status": STATUSES.get(task.status, task.status), "lead": person_name(task.lead),
                  "lead_name": person_name(task.lead), "lead_email": task.lead.email if task.lead else "",
                  "colead": ", ".join(person_name(u) for u in task.coleads),
                  "creator": task.created_by, "deadline": fmt_d(task.deadline), "by": "", "action": "", **extra})


def fill(tpl: str, task: ShTask, **extra) -> str:
    try:
        return tpl.format_map(_vals(task, **extra))
    except (IndexError, ValueError, AttributeError):
        return tpl


def _subject(tpl: str, task: ShTask, **extra) -> str:
    out = fill(tpl, task, **extra)
    return out if out.strip() else f"[{task.taskid}] {task.agenda}"


def link(task: ShTask) -> str:
    return f"{config.public_url}/shutro/tasks/{task.id}"


# ------------------------------------------------------------------ html / text
CSS_TABLE = "border-collapse:collapse;width:100%;max-width:820px;font:14px Arial,Helvetica,sans-serif"
CSS_TH = "background:#0f172a;color:#fff;text-align:left;padding:8px 10px;border:1px solid #0f172a"
CSS_TD = "padding:7px 10px;border:1px solid #d0d7de;vertical-align:top"
CSS_TDK = CSS_TD + ";background:#f6f8fa;font-weight:bold;white-space:nowrap;width:28%"


def _cell(v: str) -> str:
    return _h.escape(v or "").replace("\n", "<br>")


def html_page(title: str, intro: str, tables: list[tuple[tuple[str, str], list[tuple[str, str]]]], url: str) -> str:
    parts = [f'<div style="font:14px Arial,Helvetica,sans-serif;color:#1f2328">',
             f'<h2 style="font-size:18px;margin:0 0 6px">{_h.escape(title)}</h2>']
    if intro:
        parts.append(f'<p style="margin:0 0 12px;color:#57606a">{_cell(intro)}</p>')
    for (h1, h2), rows in tables:
        parts.append(f'<table style="{CSS_TABLE};margin-bottom:14px"><tr><th style="{CSS_TH}">{_h.escape(h1)}</th>'
                     f'<th style="{CSS_TH}">{_h.escape(h2)}</th></tr>')
        for k, v in rows:
            parts.append(f'<tr><td style="{CSS_TDK}">{k}</td><td style="{CSS_TD}">{v}</td></tr>')
        parts.append("</table>")
    parts.append(f'<p><a href="{_h.escape(url)}" style="background:#4f46e5;color:#fff;padding:8px 14px;border-radius:6px;'
                 f'text-decoration:none">Open the task</a></p>'
                 f'<p style="color:#8c959f;font-size:12px">{_h.escape(config.app_name)} · IlmAIS TeamFlow · automatic message</p></div>')
    return "".join(parts)


def text_page(title: str, intro: str, tables, url: str) -> str:
    out = [title, "=" * min(len(title), 70)]
    if intro:
        out += [intro]
    for (h1, h2), rows in tables:
        out += ["", f"{h1} | {h2}", "-" * 40]
        for k, v in rows:
            out.append(f"{k} | {v}")
    out += ["", f"Open: {url}"]
    return "\n".join(out)


def field_rows(task: ShTask, html: bool) -> list[tuple[str, str]]:
    rows = []
    for f in ("taskid", "stakeholder", "agenda", "status", "matrix", "weight", "lead", "colead", "details", "additional_info", "reference",
              "start_at", "deadline", "reminder_at", "created_at", "created_by"):
        v = value_text(task, f)
        if v:
            rows.append((FIELD_LABELS[f], _cell(v) if html else v))
    extra = []   # 3.31.0: also when it was last changed / completed
    if task.updated_by:
        extra.append(("Last changed", f"{fmt_ts(task.updated_at, short=True)} by {task.updated_by}"))
    if task.completed_at:
        extra.append(("Completed", fmt_ts(task.completed_at, short=True)))
    rows += [(k, _cell(v) if html else v) for k, v in extra]
    return rows


def push_targets(db: Session, people: list[str], s: dict, by: str = "") -> list[str]:
    """Emails that get the bell for an event: its people (when "push" is on) plus every active user matching
    one of the chosen roles / user groups / users; never the person who made the change."""
    want = {e.lower() for e in people if e} if s.get("push", True) else set()
    subjects = [x.split(":", 1) for x in s.get("push_to") or []]
    if subjects:
        for u in db.scalars(select(User).where(User.is_active.is_(True))):
            if any(subject_matches_user(k, v, u) for k, v in subjects):
                want.add(u.email.lower())
    want.discard((by or "").lower())
    return sorted(want)


def _send(db: Session, event: str, task: ShTask, to: list[str], title: str, intro: str, tables_t, tables_h,
          by: str = "", bell_people: list[str] | None = None, files: list | None = None, **subject_extra) -> None:
    s = settings(db)[event]
    if task.lead_only:   # 3.57.0 personal task: only the Lead; no Co-Leads, creator, Cc / Bcc or chosen roles
        lead = [task.lead.email] if task.lead else []
        to, bell_people = _mailable(*lead), lead
        s = {**s, "cc": "", "bcc": "", "push_to": []}
    bell = push_targets(db, to if bell_people is None else bell_people, s, by)
    if bell:
        notify(db, bell, SEVERITY.get(event, "info"), _subject(s["subject"], task, by=by, **subject_extra),
               "\n".join(x for x in (title, intro, f"Stakeholder: {task.stakeholder}") if x),
               f"/shutro/tasks/{task.id}", module="shutro")
    if not s["on"]:
        return
    cc, bcc = addr_list(s["cc"]), addr_list(s["bcc"])
    if not to and not cc and not bcc:
        return
    url = link(task)
    if (s.get("intro") or "").strip():   # 3.28.0: the event's own opening text ("Dear {lead}, ...") above the automatic line
        own = fill(s["intro"].replace("\r\n", "\n").strip(), task, by=by, **subject_extra)
        intro = own + ("\n\n" + intro if intro else "")
    queue_email(db, _subject(s["subject"], task, by=by, **subject_extra), text_page(title, intro, tables_t, url),
                to=to, html=html_page(title, intro, tables_h, url), cc=cc, bcc=bcc, module="shutro", files=files or None)


def _leads(task: ShTask) -> list[str]:
    """Lead + Co-Leads (3.38.0: Co-Leads get every email the Lead gets)."""
    return [u.email for u in ([task.lead] if task.lead else []) + list(task.coleads)]


def _people(task: ShTask) -> list[str]:
    return _mailable(*_leads(task), task.created_by)


# ------------------------------------------------------------------ events
def update_tables(db: Session, task: ShTask) -> tuple[list, list]:
    """Every update of the task so far, oldest first, as (text tables, html tables); empty when there is none."""
    ups = db.scalars(select(ShUpdate).where(ShUpdate.task_id == task.id).order_by(ShUpdate.created_at)).all()
    if not ups:
        return [], []
    def when(u):
        w = f"At {fmt_ts(u.created_at, short=True)}\nby {u.created_by}"
        return w + (f"\n(edited {fmt_ts(u.edited_at, short=True)} by {u.edited_by})" if u.edited_at else "")
    def full(u):
        fl = attach.names(db, u.id)
        return u.body + (f"\nAttached: {', '.join(fl)}" if fl else "")
    up_t = [(when(u), full(u)) for u in ups]
    up_h = [(_cell(when(u)), _cell(full(u))) for u in ups]
    return [((f"Updates ({len(ups)})", "Value"), up_t)], [((f"Updates ({len(ups)})", "Value"), up_h)]


def new_task(db: Session, task: ShTask, by: str, reassigned: bool = False, only: list[str] | None = None) -> None:
    """New task or a new Lead: every field that has a value plus every update so far (3.31.0).
    Goes to the Lead and the Co-Leads; only = just these addresses (e.g. Co-Leads added later)."""
    if only is not None and task.lead_only:
        return   # 3.57.0: added Co-Leads of a personal task are not told, and the Lead has nothing new
    people = only if only is not None else _leads(task)
    to = _mailable(*people)
    title = f"{task.taskid}: {'task assigned to you' if reassigned else 'new task'}"
    intro = f"{'Assigned' if reassigned else 'Added'} by {by}."
    ut, uh = update_tables(db, task)
    _send(db, "new_task", task, to, title, intro,
          [(("Field", "Value"), field_rows(task, False))] + ut, [(("Field", "Value"), field_rows(task, True))] + uh,
          by=by, bell_people=list(people))


def update(db: Session, task: ShTask, upd: ShUpdate, action: str, by: str, old_body: str = "", new_files: list | None = None) -> None:
    """action: added | edited | deleted."""
    when = fmt_ts(upd.edited_at or upd.created_at, short=True) if action == "edited" else fmt_ts(
        upd.created_at, short=True)
    who = upd.edited_by if action == "edited" else upd.created_by
    if action == "deleted":
        when, who = fmt_ts(utcnow(), short=True), by
    key_t = f"At {when}\nby {who}"
    key_h = f"At {_h.escape(when)}<br>by {_h.escape(who)}"
    if action == "edited":
        val_t = f'"{old_body}" -> "{upd.body}"'
        val_h = (f'<span style="color:#cf222e;text-decoration:line-through">{_cell(old_body)}</span><br>&rarr; '
                 f'<span style="color:#1a7f37">{_cell(upd.body)}</span>')
    elif action == "deleted":
        val_t = f"(deleted) {upd.body}"
        val_h = f'<span style="color:#cf222e">(deleted)</span> <span style="text-decoration:line-through">{_cell(upd.body)}</span>'
    else:
        val_t, val_h = upd.body, _cell(upd.body)
    fl = attach.names(db, upd.id) if action != "deleted" else []
    send_files, linked = attach.for_email(db, upd, new_files or []) if action != "deleted" else ([], [])
    if fl:   # 3.50.0 names; 3.52.0: files added by this save are attached to the email, big ones only linked
        val_t += f"\nFiles: {', '.join(fl)}" + (f"\nAttached to this email: {', '.join(n for n, _, _ in send_files)}" if send_files else "") + (f"\nToo large to attach, open the task: {', '.join(linked)}" if linked else "")
        val_h += f"<br><b>Files:</b> {_cell(', '.join(fl))}" + (f"<br><b>Attached to this email:</b> {_cell(', '.join(n for n, _, _ in send_files))}" if send_files else "") + (f"<br><b>Too large to attach, open the task:</b> {_cell(', '.join(linked))}" if linked else "")
    head = [("Taskid", task.taskid), ("Stakeholder", task.stakeholder), ("Agenda", task.agenda),
            ("Status", STATUSES.get(task.status, task.status))]
    _send(db, "update", task, _people(task), f"{task.taskid}: update {action}", f"Update {action} by {by}.",
          [(("Update", "Value"), [(key_t, val_t)]), (("Task", ""), head)],
          [(("Update", "Value"), [(key_h, val_h)]), (("Task", ""), [(k, _cell(v)) for k, v in head])],
          by=by, action=action, files=send_files)


def changes(db: Session, task: ShTask, by: str, diff: list[tuple[str, str, str]]) -> None:
    """diff: (field, previous, current)."""
    if not diff:
        return
    rows_t = [(FIELD_LABELS.get(f, f), f'"{o}" -> "{n}"') for f, o, n in diff]
    rows_h = [(FIELD_LABELS.get(f, f), f'<span style="color:#cf222e">&quot;{_cell(o)}&quot;</span> &rarr; '
                                       f'<span style="color:#1a7f37">&quot;{_cell(n)}&quot;</span>') for f, o, n in diff]
    head = [("Taskid", task.taskid), ("Stakeholder", task.stakeholder), ("Agenda", task.agenda)]
    _send(db, "change", task, _people(task), f"{task.taskid}: changed by {by}", "",
          [(("Field", "Value"), rows_t), (("Task", ""), head)],
          [(("Field", "Value"), rows_h), (("Task", ""), [(k, _cell(v)) for k, v in head])], by=by)


def completed(db: Session, task: ShTask, by: str) -> None:
    ut, uh = update_tables(db, task)
    tt = [(("Field", "Value"), field_rows(task, False))] + ut
    th = [(("Field", "Value"), field_rows(task, True))] + uh
    _send(db, "completed", task, _people(task), f"{task.taskid}: completed", f"Marked completed by {by}.", tt, th, by=by)


def reminder(db: Session, task: ShTask) -> None:
    rows = [("Taskid", task.taskid), ("Agenda", task.agenda), ("Stakeholder", task.stakeholder),
            ("Start Time", fmt_dt(task.start_at)), ("Deadline", fmt_d(task.deadline)),
            ("Priority Matrix", MATRIX.get(task.matrix, ""))]
    _send(db, "reminder", task, _mailable(*_leads(task)), f"Reminder: {task.taskid}", "",
          [(("Reminder", ""), rows)], [(("Reminder", ""), [(k, _cell(v)) for k, v in rows])],
          bell_people=_leads(task))


def digest_html(title: str, tasks: list[ShTask], url: str) -> tuple[str, str]:
    cols = ("Taskid", "Stakeholder", "Agenda", "Status", "Priority", "Lead", "Start", "Deadline")
    th = "".join(f'<th style="{CSS_TH}">{c}</th>' for c in cols)
    rows_h, rows_t = [], []
    for t in tasks:
        vals = (t.taskid, t.stakeholder, t.agenda, STATUSES.get(t.status, t.status), MATRIX.get(t.matrix, ""),
                value_text(t, "lead"), fmt_dt(t.start_at), fmt_d(t.deadline))
        rows_h.append("<tr>" + "".join(f'<td style="{CSS_TD}">' + (
            f'<a href="{_h.escape(config.public_url)}/shutro/tasks/{t.id}">{_cell(v)}</a>' if i == 0 else _cell(v))
            + "</td>" for i, v in enumerate(vals)) + "</tr>")
        rows_t.append(" | ".join(vals))
    body_h = (f'<div style="font:14px Arial,Helvetica,sans-serif"><h2 style="font-size:18px">{_h.escape(title)}</h2>'
              f'<p style="color:#57606a">{len(tasks)} task(s)</p><table style="{CSS_TABLE};max-width:1200px">'
              f'<tr>{th}</tr>{"".join(rows_h)}</table><p><a href="{_h.escape(url)}">Open IlmAIS TeamFlow</a></p></div>')
    body_t = f"{title}\n{len(tasks)} task(s)\n\n" + " | ".join(cols) + "\n" + "\n".join(rows_t) + f"\n\n{url}"
    return body_t, body_h


def user_by_id(db: Session, uid) -> User | None:
    return db.get(User, uid) if uid else None
