"""3.37.0: approval of IlmAIS Fortify access grant changes (add / edit / delete).

Every change of an access grant (Host groups & access page, the "Who can access" cards on host, host group,
policy and policy group pages) waits for approval, except when a superadmin makes it (superadmins are never
held, like firewall changes). Approvers: the approvers named on the requester's role(s) (Roles page), plus
everyone with ruddho.approvals.manage; superadmins when nobody else resolves. Nobody approves their own change.
Pending requests are listed on IlmAIS Fortify -> Approvals ("Access grant changes") with Approve / Reject.
Emails (and bell) say clearly who requested and who approved / rejected.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import config
from ...core import audit, local_time, notify, queue_email
from ...db import get_db
from ...models import AccessGrant, GrantRequest, User, utcnow
from ...rbac import user_permissions
from ...web import PermissionDenied, client_ip, current_user, flash, form_data
from .access import describe

router = APIRouter(prefix="/ruddho")
FIELDS = ("subject_kind", "subject_value", "host_scope", "host_ref", "profile_scope", "profile_ref", "level", "manage_host")
LEVEL_TEXT = {"view": "view only", "apply": "apply", "edit": "edit rules + apply"}


def grant_dict(g: AccessGrant) -> dict:
    return {k: getattr(g, k) for k in FIELDS} | {"manage_host": bool(g.manage_host)}


def text(db: Session, v: dict) -> str:
    """'role NOC: apply on host web-01 x all policies (+ manage host)'"""
    if not v:
        return "-"
    d = describe(AccessGrant(**v), db)
    return (f"{v['subject_kind']} {v['subject_value']}: {LEVEL_TEXT.get(v['level'], v['level'])} on {d['hosts']} x "
            f"{d['profiles']}" + (" + manage host" if v.get("manage_host") else ""))


def summary(db: Session, req: GrantRequest) -> str:
    if req.action == "add":
        return f"ADD access grant {text(db, req.values)}"
    if req.action == "delete":
        return f"REMOVE access grant {text(db, req.before)}"
    return f"CHANGE access grant {text(db, req.before)} -> {text(db, req.values)}"


def _approvers(user: User) -> list[dict]:
    from .approvals import user_approvers
    return user_approvers(user)


def can_decide(user: User, req: GrantRequest) -> bool:
    from .approvals import subject_matches
    if user.email.lower() == req.requested_by.lower():
        return False
    if user.is_superadmin or "ruddho.approvals.manage" in user_permissions(user):
        return True
    return any(subject_matches(s, user) for s in req.approvers)


def approver_emails(db: Session, req: GrantRequest) -> list[str]:
    users = db.scalars(select(User).where(User.is_active.is_(True))).all()
    out = {u.email.lower() for u in users if can_decide(u, req) and not u.is_superadmin}
    if not out:
        out = {u.email.lower() for u in users if u.is_superadmin and u.email.lower() != req.requested_by.lower()}
    return sorted(e for e in out if "@" in e and not e.endswith("@local"))


def apply(db: Session, req: GrantRequest) -> str:
    """Carry out the change. Returns "" or why it could not be done."""
    g = db.get(AccessGrant, req.grant_id) if req.grant_id else None
    if req.action == "add":
        g = AccessGrant(**req.values, created_by=req.requested_by)
        db.add(g)
        db.flush()
        req.grant_id = g.id
    elif g is None:
        return "the grant was removed meanwhile"
    elif req.action == "delete":
        db.delete(g)
    else:
        for k, v in req.values.items():
            setattr(g, k, v)
    return ""


def request_change(db: Session, user: User, action: str, g: AccessGrant | None, values: dict | None,
                   return_to: str, ip: str = "") -> tuple[str, str]:
    """A user changes a grant: done at once for a superadmin, otherwise a pending request. -> (flash, category)"""
    req = GrantRequest(action=action, grant_id=g.id if g else None, values_json=json.dumps(values or {}),
                       before_json=json.dumps(grant_dict(g) if g else {}), requested_by=user.email,
                       approvers_json=json.dumps(_approvers(user)), return_to=return_to[:255])
    req.what = summary(db, req)[:255]
    if user.is_superadmin:
        apply(db, req)
        req.status, req.decided_by, req.decided_at, req.decision_note = "approved", user.email, utcnow(), "superadmin: no approval needed"
        db.add(req)
        audit(db, user.email, f"grant.{action}", f"grant request #{req.grant_id or '-'}", req.what, module="ruddho", ip=ip)
        return f"Done: {req.what}.", "success"
    open_same = db.scalar(select(GrantRequest).where(GrantRequest.status == "pending", GrantRequest.grant_id == req.grant_id)) \
        if req.grant_id else None
    if open_same is not None:
        return (f"Grant change #{open_same.id} on this grant is already waiting for approval; decide or cancel it "
                "first (IlmAIS Fortify -> Approvals)."), "warning"
    db.add(req)
    db.flush()
    to = approver_emails(db, req)
    link = f"{config.public_url}/ruddho/approvals#grants"
    body = (f"ACCESS GRANT CHANGE #{req.id} NEEDS APPROVAL\n\n"
            f"Requested by : {user.email}\nRequested at : {local_time(db)}\nChange       : {req.what}\n"
            + (f"Before       : {text(db, req.before)}\n" if req.action != "add" else "")
            + (f"After        : {text(db, req.values)}\n" if req.action != "delete" else "")
            + f"\nApprove or reject it on IlmAIS Fortify -> Approvals (Access grant changes):\n{link}\n"
            "Until then nothing changes.")
    queue_email(db, f"APPROVAL NEEDED: access grant change #{req.id} by {user.email}", body, to=to, module="ruddho")
    notify(db, to, "approval", f"Access grant change #{req.id} by {user.email} needs approval", req.what,
           "/ruddho/approvals#grants", module="ruddho")
    audit(db, user.email, "grant.request", f"grant request #{req.id}", req.what, module="ruddho", ip=ip)
    return (f"Sent for approval (grant change #{req.id}) to {', '.join(to) or 'nobody: no approver has an email'}. "
            "Nothing changes until it is approved."), "info"


def decide(db: Session, req: GrantRequest, user: User, approve: bool, note: str, ip: str = "") -> str:
    why = apply(db, req) if approve else ""
    if why:
        approve, note = False, f"could not be applied: {why}" + (f" ({note})" if note else "")
    req.status = "approved" if approve else ("cancelled" if user.email.lower() == req.requested_by.lower() else "rejected")
    req.decided_by, req.decided_at, req.decision_note = user.email, utcnow(), note
    word = {"approved": "APPROVED", "rejected": "REJECTED", "cancelled": "CANCELLED"}[req.status]
    body = (f"ACCESS GRANT CHANGE #{req.id} {word}\n\n"
            f"Requested by : {req.requested_by}  ({local_time(db, req.created_at)})\n"
            f"{word.capitalize() + ' by':13}: {user.email}  ({local_time(db, req.decided_at)})\n"
            f"Change       : {req.what}\n" + (f"Note         : {note}\n" if note else "")
            + ("\nThe change is in force now." if approve else "\nNothing was changed."))
    to = sorted({req.requested_by.lower(), *approver_emails(db, req)} - {""})
    queue_email(db, f"{word}: access grant change #{req.id} (requested by {req.requested_by}, "
                    f"{req.status} by {user.email})", body, to=to, module="ruddho")
    notify(db, [req.requested_by], "success" if approve else "warning",
           f"Access grant change #{req.id} {req.status} by {user.email}", req.what, "/ruddho/access", module="ruddho")
    audit(db, user.email, f"grant.{req.status}", f"grant request #{req.id}",
          f"{req.what}; requested by {req.requested_by}" + (f"; {note}" if note else ""), module="ruddho", ip=ip)
    return word.lower()


def pending(db: Session) -> list[GrantRequest]:
    return db.scalars(select(GrantRequest).where(GrantRequest.status == "pending").order_by(GrantRequest.id)).all()


@router.post("/grant-requests/{rid}/{action}")
async def grant_request_action(rid: int, action: str, request: Request, user: User = Depends(current_user),
                               db: Session = Depends(get_db)):
    data = await form_data(request)
    req = db.get(GrantRequest, rid)
    if req is None or req.status != "pending" or action not in ("approve", "reject", "cancel"):
        flash(request, "This grant change is no longer pending.", "warning")
        return RedirectResponse("/ruddho/approvals#grants", 303)
    if action == "cancel":
        if user.email.lower() != req.requested_by.lower():
            raise PermissionDenied("Only the requester can cancel this request.")
    elif not can_decide(user, req):
        raise PermissionDenied("You are not an approver for this grant change.")
    done = decide(db, req, user, action == "approve", str(data.get("note", "")).strip()[:1000], client_ip(request))
    db.commit()
    flash(request, f"Grant change #{rid} {done}.", "success" if done == "approved" else "info")
    back = str(data.get("return_to", "")) or "/ruddho/approvals"
    return RedirectResponse((back if back.startswith("/ruddho/") else "/ruddho/approvals") + "#grants", 303)
