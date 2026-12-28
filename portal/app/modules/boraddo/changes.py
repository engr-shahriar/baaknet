"""Change requests: create (bulk change or CSV import), approve (approver may edit the values), reject, cancel.
Nothing changes in `boraddo_numbers` until a request is approved."""
from __future__ import annotations

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import config
from ...core import audit, fmt_ts, get_bool, get_int, get_setting, notify, queue_email, subject_matches_user
from ...models import BoraddoNumber, BoraddoRequest, BoraddoRequestItem, BoraddoRequestMessage, User, utcnow
from ...rbac import user_permissions
from .pool import (FIELD_LABELS, FIELDS, STATUS_LABELS, PoolError, set_extra, locked, parse_date, prefix_of, prefixes, rows_for,
                   today, username, values_of)


class RequestError(ValueError):
    pass


# ------------------------------------------------------------------ approvers
def approver_subjects(db: Session) -> list[tuple[str, str]]:
    out = []
    for line in (get_setting(db, "boraddo_approvers") or "").splitlines():
        kind, _, value = line.strip().partition(":")
        kind, value = kind.strip().lower(), value.strip()
        if kind in ("role", "group", "email", "domain") and value:
            out.append((kind, value))
    return out


def is_approver(db: Session, user: User) -> bool:
    if "boraddo.approve" in user_permissions(user):
        return True
    return any(subject_matches_user(k, v, user) for k, v in approver_subjects(db))


def can_decide(db: Session, user: User, req: BoraddoRequest) -> bool:
    if req.status != "pending" or not is_approver(db, user):
        return False
    return req.requested_by.lower() != user.email.lower() or get_bool(db, "boraddo_self_approve")


def approver_emails(db: Session, req: BoraddoRequest) -> list[str]:
    own_ok = get_bool(db, "boraddo_self_approve")
    out = []
    for u in db.scalars(select(User).where(User.is_active.is_(True))):
        if u.email.lower() == req.requested_by.lower() and not own_ok:
            continue
        if is_approver(db, u):
            out.append(u.email)
    return sorted(out)


def _mail_ok(email: str) -> bool:
    return "@" in email and not email.endswith("@local")


# ------------------------------------------------------------------ texts
def fields_text(fields: dict) -> str:
    parts = []
    for k in FIELDS:
        if k in fields:
            v = fields[k]
            if k == "status":
                v = STATUS_LABELS.get(v, v)
            parts.append(f"{FIELD_LABELS[k]} = {v if v != '' else '(empty)'}")
    return "; ".join(parts)


def summary(req: BoraddoRequest) -> str:
    rng = req.first_number if req.count == 1 else f"{req.first_number} … {req.last_number}"
    what = fields_text(req.fields) if req.fields else ("CSV import" if req.source == "import" else "change")
    if req.source == "import" and req.fields:
        what = "CSV import, " + what
    return f"{req.count} number{'s' if req.count != 1 else ''} ({rng}): {what}"


def _numbers_block(req: BoraddoRequest, limit: int = 60) -> str:
    lines = []
    for it in req.items[:limit]:
        vals = {**json.loads(it.values_json or "{}"), **req.fields}
        lines.append(f"  {it.number}  {fields_text(vals)}" if req.source == "import" else f"  {it.number}")
    if req.count > limit:
        lines.append(f"  … and {req.count - limit} more (see the link)")
    return "\n".join(lines)


def _mail(db: Session, to: list[str], severity: str, subject: str, event: str, who: str, action: str,
          req: BoraddoRequest, extra: str = "") -> None:
    to = [e for e in to if _mail_ok(e)]
    if not to:
        return
    body = (f"EVENT    : {event}\nWHO      : {who}\nACTION   : {action}\n"
            f"LINK     : {config.public_url}/boraddo/requests/{req.id}\n"
            "----------------------------------------\n"
            f"Request  : #{req.id} ({'CSV import' if req.source == 'import' else 'change'}), {req.status}\n"
            f"Severity : {severity}\n"
            f"Requested by: {req.requested_by} ({fmt_ts(req.created_at)})\n"
            + (f"{'Approved' if req.status == 'approved' else 'Rejected' if req.status == 'rejected' else 'Decided'} by : "
               f"{req.decided_by} ({fmt_ts(req.decided_at)})\n" if req.decided_by and req.status in ("approved", "rejected") else "")
            + 
            f"Numbers  : {req.count} ({req.first_number} … {req.last_number})\n"
            + (f"Note     : {req.note}\n" if req.note else "")
            + "----------------------------------------\n\n"
            + "Requested changes:\n" + (fields_text(req.fields) or "per number, see below") + "\n\n"
            + (extra + "\n\n" if extra else "")
            + "Numbers:\n" + _numbers_block(req) + "\n\n"
            + f"-- \n{config.app_name} - IlmAIS TelcoCore (Search, Book, Allot). This is an automatic message.\n")
    for addr in to:  # one email per person
        queue_email(db, subject, body, to=[addr], module="boraddo")


# ------------------------------------------------------------------ status limit (3.31.0)
REQUESTER_STATUSES = ("free", "prebooked")


def allowed_statuses(user) -> tuple[str, ...]:
    """Statuses this user may request: all with boraddo.status_all (or as an approver), else Free / Prebooked."""
    from .pool import STATUSES
    if not isinstance(user, User):   # API sources and other system actors
        return STATUSES
    return STATUSES if "boraddo.status_all" in user_permissions(user) else REQUESTER_STATUSES


def check_statuses(user, fields: dict, per_number: dict[str, dict] | None = None) -> None:
    ok = allowed_statuses(user)
    wanted = {fields["status"]} if fields.get("status") else set()
    wanted |= {v["status"] for v in (per_number or {}).values() if v.get("status")}
    bad = sorted(wanted - set(ok))
    if bad:
        raise RequestError("You may only request the status " + " or ".join(STATUS_LABELS[s] for s in ok)
                           + f" (not {', '.join(STATUS_LABELS.get(s, s) for s in bad)}). An approver sets the other "
                           "statuses, or ask an administrator for the permission boraddo.status_all.")


# ------------------------------------------------------------------ create
def create(db: Session, user: User, numbers: list[str], fields: dict, note: str = "", source: str = "change",
           per_number: dict[str, dict] | None = None) -> BoraddoRequest:
    """Open a pending request. `fields` = values for all numbers, `per_number` = own values (import)."""
    pfx = prefixes(db)
    seen, clean = set(), []
    for n in numbers:
        if n in seen:
            continue
        seen.add(n)
        if prefix_of(pfx, n) is None:
            raise RequestError(f"{n} is not a number of an allowed prefix")
        clean.append(n)
    if not clean:
        raise RequestError("Choose at least one number.")
    limit = 10 ** 9 if getattr(user, "is_superadmin", False) else max(1, get_int(db, "boraddo_max_request", 10000))   # 3.44.0
    if len(clean) > limit:
        raise RequestError(f"{len(clean):,} numbers: at most {limit:,} per request (IlmAIS TelcoCore settings).")
    if not fields and not any(per_number.values() if per_number else []):
        raise RequestError("Nothing to change: tick at least one field.")
    check_statuses(user, fields, per_number)
    held = locked(db, clean)
    if held:
        sample = ", ".join(f"{n} (#{r})" for n, r in list(held.items())[:5])
        raise RequestError(f"{len(held)} number(s) are already in a pending request: {sample}"
                           + (" …" if len(held) > 5 else "") + ". Wait for that decision or cancel it first.")
    clean.sort()
    rows = rows_for(db, clean)
    req = BoraddoRequest(requested_by=user.email, source=source, status="pending", note=note.strip()[:2000],
                         fields_json=json.dumps(fields), requested_fields_json=json.dumps(fields), count=len(clean),
                         first_number=clean[0], last_number=clean[-1])
    db.add(req)
    for n in clean:
        req.items.append(BoraddoRequestItem(number=n, values_json=json.dumps((per_number or {}).get(n, {})),
                                            before_json=json.dumps(values_of(rows.get(n)))))
    db.flush()
    audit(db, user.email, "boraddo.request", f"#{req.id}", summary(req), module="boraddo")
    to = approver_emails(db, req)
    title = f"Approval needed #{req.id}: {username(user.email)} requests {summary(req)}"
    notify(db, to, "approval", title, req.note, f"/boraddo/requests/{req.id}", module="boraddo")
    _mail(db, to, "WARNING", f"APPROVAL NEEDED: number request #{req.id} by {user.email}",
          f"Approval needed: {summary(req)}", user.email,
          f"Open the link (sign in first), check the values (you may change them), then Approve or Reject request "
          f"#{req.id}. Until then the numbers keep their current status and cannot be requested again.", req)
    return req


# ------------------------------------------------------------------ decide
def compute_after(before: dict, vals: dict, requester: str, on: str) -> dict:
    after = dict(before)
    for k in FIELDS:
        if k in vals:
            after[k] = vals[k]
    if "status" in vals and vals["status"] != before.get("status"):
        if "status_by" not in vals:
            after["status_by"] = username(requester)
        if "status_on" not in vals:
            after["status_on"] = on
        if vals["status"] == "free" and "client" not in vals:
            after["client"] = ""
    return after


def item_values(req: BoraddoRequest, it: BoraddoRequestItem) -> dict:
    try:
        own = json.loads(it.values_json or "{}")
    except ValueError:
        own = {}
    return {**own, **req.fields}


def preview(db: Session, req: BoraddoRequest, limit: int = 1000) -> list[tuple]:
    """[(number, before, after, changed_keys)] with the current values (pending) or the stored ones (decided)."""
    items = req.items[:limit]
    out = []
    if req.status == "approved":
        for it in items:
            b, a = json.loads(it.before_json or "{}"), json.loads(it.after_json or "{}")
            out.append((it.number, b, a, {k for k in FIELDS if b.get(k) != a.get(k)}))
        return out
    rows = rows_for(db, [it.number for it in items])
    on = today().isoformat()
    for it in items:
        b = values_of(rows.get(it.number)) if req.status == "pending" else json.loads(it.before_json or "{}")
        a = compute_after(b, item_values(req, it), req.requested_by, on)
        out.append((it.number, b, a, {k for k in FIELDS if b.get(k) != a.get(k)}))
    return out


def apply_values(row: BoraddoNumber, after: dict, who: str) -> None:
    """Write the values of a number (after approval, or from an API source) to its row."""
    row.status, row.client, row.status_by, row.remarks = (after["status"], after["client"], after["status_by"],
                                                          after["remarks"])
    row.channel, row.shortcode = after.get("channel", ""), after.get("shortcode", "")
    set_extra(row, after)
    try:
        row.status_on = parse_date(after["status_on"])
    except PoolError:
        row.status_on = None
    row.updated_at, row.updated_by = utcnow(), who[:255]


def approve(db: Session, req: BoraddoRequest, user: User, fields: dict | None, note: str) -> int:
    if req.status != "pending":
        raise RequestError(f"Request #{req.id} is already {req.status}.")
    if fields is not None and fields != req.fields:
        req.fields_json = json.dumps(fields)
    if not req.fields and not any(json.loads(it.values_json or "{}") for it in req.items):
        raise RequestError("Nothing left to change: tick at least one field, or reject the request.")
    rows = rows_for(db, [it.number for it in req.items])
    pfx = prefixes(db)
    on = today().isoformat()
    who = f"{req.requested_by} (approved by {user.email})"
    changed = 0
    for it in req.items:
        row = rows.get(it.number)
        before = values_of(row)
        after = compute_after(before, item_values(req, it), req.requested_by, on)
        it.before_json, it.after_json = json.dumps(before), json.dumps(after)
        if after == before:
            continue
        if row is None:
            p = prefix_of(pfx, it.number)
            row = BoraddoNumber(number=it.number, prefix=p.prefix if p else it.number[:5])
            db.add(row)
            rows[it.number] = row
        apply_values(row, after, who)
        changed += 1
    req.status, req.decided_by, req.decided_at, req.decision_note = "approved", user.email, utcnow(), note.strip()[:2000]
    edited = req.fields != req.requested_fields
    audit(db, user.email, "boraddo.approve", f"#{req.id}",
          f"{summary(req)}; {changed} changed" + (f"; approver changed the values (requested: "
                                                   f"{fields_text(req.requested_fields)})" if edited else ""),
          module="boraddo")
    extra = (f"The approver changed the requested values.\nRequested: {fields_text(req.requested_fields) or '-'}\n"
             f"Approved : {fields_text(req.fields) or '-'}" if edited else "")
    if req.decision_note:
        extra = (extra + "\n" if extra else "") + f"Approver's note: {req.decision_note}"
    title = f"Approved #{req.id}: {summary(req)} (requested by {req.requested_by}, approved by {user.email})"
    for person in dict.fromkeys([req.requested_by, user.email]):  # each one individually
        notify(db, [person], "success", title, extra, f"/boraddo/requests/{req.id}", module="boraddo")
    _mail(db, list(dict.fromkeys([req.requested_by, user.email])), "INFO",
          f"APPROVED: number request #{req.id} (requested by {req.requested_by}, approved by {user.email})",
          f"Approved: {summary(req)} - requested by {req.requested_by}, approved by {user.email}", user.email,
          f"None. The {changed} changed number(s) are saved in IlmAIS TelcoCore.", req, extra)
    return changed


def reject(db: Session, req: BoraddoRequest, user: User, note: str, status: str = "rejected") -> None:
    if req.status != "pending":
        raise RequestError(f"Request #{req.id} is already {req.status}.")
    rows = rows_for(db, [it.number for it in req.items])
    for it in req.items:
        it.before_json = json.dumps(values_of(rows.get(it.number)))
    req.status, req.decided_by, req.decided_at, req.decision_note = status, user.email, utcnow(), note.strip()[:2000]
    audit(db, user.email, f"boraddo.{'reject' if status == 'rejected' else 'cancel'}", f"#{req.id}", summary(req),
          module="boraddo")
    if status == "rejected":
        title = f"Rejected #{req.id}: {summary(req)} (requested by {req.requested_by}, rejected by {user.email})"
        for person in dict.fromkeys([req.requested_by, user.email]):
            notify(db, [person], "warning", title, req.decision_note, f"/boraddo/requests/{req.id}", module="boraddo")
        _mail(db, list(dict.fromkeys([req.requested_by, user.email])), "WARNING",
              f"REJECTED: number request #{req.id} (requested by {req.requested_by}, rejected by {user.email})",
              f"Rejected: {summary(req)} - requested by {req.requested_by}, rejected by {user.email}", user.email,
              "None. The numbers keep their status; they can be requested again.", req,
              f"Approver's note: {req.decision_note}" if req.decision_note else "")


# ------------------------------------------------------------------ conversation before the decision (3.31.0)
def messages(db: Session, req: BoraddoRequest) -> list[BoraddoRequestMessage]:
    return list(db.scalars(select(BoraddoRequestMessage).where(BoraddoRequestMessage.request_id == req.id)
                           .order_by(BoraddoRequestMessage.created_at, BoraddoRequestMessage.id)))


def is_requester(user: User, req: BoraddoRequest) -> bool:
    return req.requested_by.lower() == user.email.lower()


def ask(db: Session, req: BoraddoRequest, user: User, text: str) -> None:
    """An approver asks the requester a question; the request waits for the reply (it stays pending)."""
    text = (text or "").strip()[:4000]
    if req.status != "pending":
        raise RequestError(f"Request #{req.id} is already {req.status}.")
    if not text:
        raise RequestError("Write your question first.")
    db.add(BoraddoRequestMessage(request_id=req.id, by=user.email, kind="query", body=text))
    req.awaiting = "requester"
    audit(db, user.email, "boraddo.query", f"#{req.id}", text[:500], module="boraddo")
    title = f"Question on your request #{req.id} from {username(user.email)}"
    notify(db, [req.requested_by], "approval", title, text, f"/boraddo/requests/{req.id}", module="boraddo")
    _mail(db, [req.requested_by], "WARNING", f"QUESTION: number request #{req.id}", title, user.email,
          f"Open the link (sign in first) and Reply, or Edit the request, before it can be approved.", req,
          f"Question from {user.email}:\n{text}")


def reply(db: Session, req: BoraddoRequest, user: User, text: str) -> None:
    text = (text or "").strip()[:4000]
    if req.status != "pending":
        raise RequestError(f"Request #{req.id} is already {req.status}.")
    if not text:
        raise RequestError("Write your reply first.")
    db.add(BoraddoRequestMessage(request_id=req.id, by=user.email, kind="reply", body=text))
    req.awaiting = ""
    audit(db, user.email, "boraddo.reply", f"#{req.id}", text[:500], module="boraddo")
    _tell_approvers(db, req, user, f"Reply on request #{req.id} from {username(user.email)}", text,
                    f"REPLY: number request #{req.id}", f"Reply from {user.email}:\n{text}")


def _tell_approvers(db: Session, req: BoraddoRequest, user: User, title: str, text: str, subject: str, extra: str) -> None:
    asked = {m.by for m in messages(db, req) if m.kind == "query"}
    to = [e for e in dict.fromkeys(list(asked) + approver_emails(db, req)) if e.lower() != user.email.lower()]
    notify(db, to, "approval", title, text, f"/boraddo/requests/{req.id}", module="boraddo")
    _mail(db, to, "WARNING", subject, title, user.email,
          f"Open the link (sign in first), check the request, then Approve, Reject or ask again (#{req.id}).", req, extra)


def edit(db: Session, req: BoraddoRequest, user: User, fields: dict | None, note: str, remove: list[str]) -> str:
    """The requester changes a pending request: values for all numbers (change requests), note, numbers to drop.
    Returns what changed (also stored as an "edit" message)."""
    if req.status != "pending":
        raise RequestError(f"Request #{req.id} is already {req.status}: it can no longer be edited.")
    if not is_requester(user, req):
        raise RequestError("Only the requester can edit the request.")
    done = []
    if fields is not None and fields != req.fields:
        if not fields and not any(json.loads(it.values_json or "{}") for it in req.items):
            raise RequestError("Nothing to change: tick at least one field (or cancel the request).")
        check_statuses(user, fields)
        done.append(f"values: {fields_text(req.fields) or '-'} -> {fields_text(fields) or '-'}")
        req.fields_json = req.requested_fields_json = json.dumps(fields)
    note = (note or "").strip()[:2000]
    if note != (req.note or ""):
        done.append(f"note: \"{req.note or ''}\" -> \"{note}\"")
        req.note = note
    drop = {n for n in remove if n}
    if drop:
        keep = [it for it in req.items if it.number not in drop]
        gone = len(req.items) - len(keep)
        if gone:
            if not keep:
                raise RequestError("A request needs at least one number: cancel it instead.")
            for it in [it for it in req.items if it.number in drop]:
                req.items.remove(it)
            req.count = len(keep)
            req.first_number, req.last_number = keep[0].number, keep[-1].number
            done.append(f"{gone} number(s) removed: " + ", ".join(sorted(drop)[:20]) + (" …" if len(drop) > 20 else ""))
    if not done:
        raise RequestError("Nothing was changed.")
    text = "; ".join(done)
    db.add(BoraddoRequestMessage(request_id=req.id, by=user.email, kind="edit", body=text))
    req.awaiting = ""
    audit(db, user.email, "boraddo.request_edit", f"#{req.id}", text[:1000], module="boraddo")
    _tell_approvers(db, req, user, f"Request #{req.id} edited by {username(user.email)}", text,
                    f"EDITED: number request #{req.id}", f"Changed by {user.email}:\n{text}")
    return text
