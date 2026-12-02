"""Change approval for Baak Ruddho.

A role can name approvers (roles, emails or domains): Roles page -> "Approvers". When a member of such a
role changes what reaches a host (apply / remove / enable / disable / reorder / push a profile, baseline,
auto-push of a profile they edited, CSV import), the host is *held*:

  * the agent keeps getting the last approved desired state (Host.held_desired_json);
  * the changes collect in a ChangeRequest (draft), which is submitted with "Submit for approval" or
    automatically after `approval_submit_minutes` quiet minutes;
  * the approvers get an email with the change list, the difference and the full expected
    iptables-save, plus a link to /ruddho/approvals/<id> (sign in, then Approve or Reject);
  * Approve -> the hold is lifted and the agent applies the new rules on its next poll;
    Reject / Discard -> the host's assignments and baseline are put back as they were.

Superadmins and roles without approvers are never held. Changes made by anyone on a held host join the
open request, so an approver always sees the complete result.
"""
from __future__ import annotations

import datetime as dt
import difflib
import json

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import config
from ...core import audit, email_matches_domain, get_int, queue_email
from ...db import get_db
from ...models import ChangeRequest, Host, HostProfile, Profile, User, utcnow
from ...rbac import user_permissions
from ...web import PermissionDenied, client_ip, current_user, flash, form_data, render
from .access import Access
from .rules import build_desired, current_save, desired_hash, expected_save

router = APIRouter(prefix="/ruddho")
OPEN = ("draft", "pending")


# ------------------------------------------------------------------ who needs / gives approval
def needs_approval(user: User | None) -> bool:
    return bool(user is not None and not user.is_superadmin and user.role is not None and user.role.approvers)


def subject_matches(subject: dict, user: User) -> bool:
    kind, value = subject.get("kind"), str(subject.get("value", ""))
    if kind == "email":
        return value.lower() == user.email.lower()
    if kind == "domain":
        return email_matches_domain(user.email, value)
    if kind == "role":
        return user.role is not None and user.role.name == value
    return False


def can_approve(user: User, req: ChangeRequest) -> bool:
    if user.email.lower() == req.requested_by.lower():
        return False  # nobody approves their own change
    if user.is_superadmin or "ruddho.approvals.manage" in user_permissions(user):
        return True
    return any(subject_matches(s, user) for s in req.approvers)


def approver_emails(db: Session, req: ChangeRequest) -> list[str]:
    out: set[str] = set()
    users = [u for u in db.scalars(select(User).where(User.is_active.is_(True)))]
    for s in req.approvers:
        if s.get("kind") == "email":
            out.add(str(s.get("value", "")).lower())
        else:
            out.update(u.email for u in users if subject_matches(s, u) and not u.email.endswith("@local"))
    out.discard(req.requested_by.lower())
    if not out:  # nobody resolvable: fall back to superadmins
        out.update(u.email for u in users if u.is_superadmin and not u.email.endswith("@local"))
    return sorted(e for e in out if "@" in e)


# ------------------------------------------------------------------ holding a host
def open_request(db: Session, host: Host) -> ChangeRequest | None:
    return db.scalar(select(ChangeRequest).where(ChangeRequest.host_id == host.id,
                                                 ChangeRequest.status.in_(OPEN))
                     .order_by(ChangeRequest.id.desc()))


def host_state(host: Host) -> dict:
    return {
        "assignments": [{"profile_id": a.profile_id, "position": a.position, "enabled": bool(a.enabled),
                         "applied_version": a.applied_version, "snapshot_json": a.snapshot_json,
                         "applied_by": a.applied_by,
                         "applied_at": a.applied_at.isoformat() if a.applied_at else None}
                        for a in host.assignments],
        "baseline": {"baseline_drop": host.baseline_drop, "base_established": bool(host.base_established),
                     "base_loopback": bool(host.base_loopback), "base_icmp": bool(host.base_icmp)},
    }


def restore_state(db: Session, host: Host, state: dict) -> None:
    host.assignments.clear()
    db.flush()
    for a in state.get("assignments", []):
        if db.get(Profile, a["profile_id"]) is None:
            continue  # profile deleted meanwhile
        at = None
        if a.get("applied_at"):
            try:
                at = dt.datetime.fromisoformat(a["applied_at"])
            except ValueError:
                at = None
        host.assignments.append(HostProfile(
            profile_id=a["profile_id"], position=a["position"], enabled=a["enabled"],
            applied_version=a["applied_version"], snapshot_json=a["snapshot_json"], applied_by=a["applied_by"],
            applied_at=at or utcnow()))
    for k, v in (state.get("baseline") or {}).items():
        setattr(host, k, v)


def begin_change(db: Session, host: Host, user: User | None) -> ChangeRequest | None:
    """Call BEFORE changing what reaches a host. Opens (or returns) the host's change request when
    the host is already held or the user needs approval; returns None for a normal, immediate change."""
    req = open_request(db, host)
    if req is not None or not needs_approval(user):
        return req
    req = ChangeRequest(host=host, requested_by=user.email, approvers_json=json.dumps(user.role.approvers),
                        before_json=json.dumps(host_state(host)))
    host.held_desired_json = json.dumps(build_desired(host))
    db.add(req)
    db.flush()
    return req


def record_change(db: Session, host: Host, actor: str, text: str) -> ChangeRequest | None:
    """Call AFTER the change. Held host: log it on the request (the agent keeps the approved rules).
    Otherwise bump the revision so the agent applies it on its next poll."""
    host.last_change_by = actor
    req = open_request(db, host)
    if req is None:
        host.desired_revision += 1
        return None
    acts = req.actions
    acts.append({"ts": utcnow().isoformat(timespec="seconds"), "by": actor, "text": text})
    req.actions_json = json.dumps(acts)
    req.updated_at = utcnow()
    if req.status == "pending":  # changed after it was sent: approvers must see the new version
        req.status, req.submitted_hash = "draft", ""
    return req


def drop_if_empty(db: Session, host: Host) -> None:
    """Undo a hold that ended up with no change (e.g. a CSV row that changed nothing)."""
    req = open_request(db, host)
    if req is not None and req.status == "draft" and not req.actions:
        host.held_desired_json = None
        db.delete(req)
        db.flush()


def held_desired(host: Host) -> dict | None:
    if host.held_desired_json:
        try:
            return json.loads(host.held_desired_json)
        except ValueError:
            return None
    return None


# ------------------------------------------------------------------ decisions
def diff_text(host: Host) -> str:
    before = current_save(host).splitlines()
    after = [l for l in expected_save(host).splitlines() if not l.startswith("#")]
    d = list(difflib.unified_diff(before, after, "now (live)", "after approval", lineterm="", n=1))
    return "\n".join(d) if d else "(no difference in the iptables rules)"


def submit(db: Session, req: ChangeRequest, by: str) -> list[str]:
    host = req.host
    req.status, req.submitted_at, req.updated_at = "pending", utcnow(), utcnow()
    req.submitted_hash = desired_hash(host)
    to = approver_emails(db, req)
    url = f"{config.public_url}/ruddho/approvals/{req.id}"
    changes = "\n".join(f"  - {a['ts'].replace('T', ' ')}  {a['by']}: {a['text']}" for a in req.actions) or "  (none)"
    body = (f"Approval needed: firewall changes on host {host.name} ({host.ip})\n"
            f"Requested by: {req.requested_by}   Submitted by: {by}\n\n"
            f"Approve or reject here (sign in first, the link then opens the request):\n{url}\n\n"
            f"Until it is approved the host keeps its current rules.\n\n"
            f"Changes:\n{changes}\n\n"
            f"Difference in iptables (- now, + after approval):\n{diff_text(host)}\n\n"
            f"Complete iptables-save after approval (expected):\n{expected_save(host)}")
    if to:
        queue_email(db, f"Approval needed: {host.name} changes by {req.requested_by} (#{req.id})", body, to)
    audit(db, by, "approval.submit", host.name, f"request #{req.id} to {', '.join(to) or 'nobody'}",
          module="ruddho")
    return to


def approve(db: Session, req: ChangeRequest, user: User, note: str) -> None:
    host = req.host
    req.status, req.decided_by, req.decided_at, req.decision_note = "approved", user.email, utcnow(), note
    host.held_desired_json = None
    host.desired_revision += 1
    host.last_change_by = f"{req.requested_by} (approved by {user.email})"
    _notify(db, req, f"Approved by {user.email}. The agent applies the new rules on its next poll.")


def reject(db: Session, req: ChangeRequest, user: User, note: str, status: str = "rejected") -> None:
    host = req.host
    try:
        restore_state(db, host, json.loads(req.before_json or "{}"))
    except ValueError:
        pass
    req.status, req.decided_by, req.decided_at, req.decision_note = status, user.email, utcnow(), note
    host.held_desired_json = None
    host.desired_revision += 1  # same content as before: the agent changes nothing
    host.last_change_by = f"{req.requested_by} ({status} by {user.email})"
    if status == "rejected":
        _notify(db, req, f"Rejected by {user.email}. The host was put back as it was before the request.")


def _notify(db: Session, req: ChangeRequest, what: str) -> None:
    if req.requested_by.endswith("@local") or "@" not in req.requested_by:
        return
    body = (f"Your change request #{req.id} for host {req.host.name}: {what}\n"
            + (f"Note: {req.decision_note}\n" if req.decision_note else "")
            + f"\n{config.public_url}/ruddho/approvals/{req.id}\n")
    queue_email(db, f"Change request #{req.id} on {req.host.name} {req.status}", body, [req.requested_by])


def auto_submit(db: Session) -> int:
    """Worker: submit drafts nobody touched for `approval_submit_minutes` (0 = only by the button)."""
    minutes = get_int(db, "approval_submit_minutes", 5)
    if minutes <= 0:
        return 0
    quiet = utcnow() - dt.timedelta(minutes=minutes)
    n = 0
    for req in db.scalars(select(ChangeRequest).where(ChangeRequest.status == "draft",
                                                      ChangeRequest.updated_at <= quiet)):
        if not req.actions:
            reject(db, req, _system_user(), "", status="cancelled")
            continue
        submit(db, req, "worker (automatic)")
        n += 1
    db.commit()
    return n


def _system_user() -> User:
    return User(email="worker (automatic)", name="worker", is_superadmin=True)


# ------------------------------------------------------------------ pages
def _req(db: Session, rid: int, user: User) -> tuple[ChangeRequest, Access]:
    req = db.get(ChangeRequest, rid)
    acc = Access(user, db)
    if req is None or req.host is None:
        raise PermissionDenied("Change request not found.")
    if not (can_approve(user, req) or acc.can_view_host(req.host) or req.requested_by == user.email):
        raise PermissionDenied("You may not see this change request.")
    return req, acc


@router.get("/approvals")
def approvals_page(request: Request, show: str = "open", user: User = Depends(current_user),
                   db: Session = Depends(get_db)):
    acc = Access(user, db)
    q = select(ChangeRequest).order_by(ChangeRequest.id.desc())
    if show == "open":
        q = q.where(ChangeRequest.status.in_(OPEN))
    rows = [r for r in db.scalars(q.limit(300)) if r.host is not None
            and (can_approve(user, r) or r.requested_by == user.email or acc.can_view_host(r.host))]
    return render(request, "ruddho/approvals.html", {
        "rows": rows, "show": show, "mine_to_approve": [r for r in rows if r.status == "pending" and can_approve(user, r)],
        "can_approve": {r.id: can_approve(user, r) for r in rows}})


@router.get("/approvals/{rid}")
def approval_detail(rid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    req, acc = _req(db, rid, user)
    host = req.host
    live = req.is_open
    return render(request, "ruddho/approval_detail.html", {
        "r": req, "host": host, "can_approve": can_approve(user, req) and req.status == "pending",
        "can_submit": req.status == "draft" and (req.requested_by == user.email or acc.can_apply_any(host)),
        "can_discard": live and (req.requested_by == user.email or can_approve(user, req)),
        "diff": diff_text(host) if live else "", "expected": expected_save(host) if live else "",
        "hash": desired_hash(host) if live else "",
        "changed_since_submit": req.status == "pending" and req.submitted_hash != desired_hash(host),
        "approvers": approver_emails(db, req),
    })


def _back(rid: int) -> RedirectResponse:
    return RedirectResponse(f"/ruddho/approvals/{rid}", 303)


@router.post("/approvals/{rid}/{action}")
async def approval_action(rid: int, action: str, request: Request, user: User = Depends(current_user),
                          db: Session = Depends(get_db)):
    data = await form_data(request)
    req, acc = _req(db, rid, user)
    note = str(data.get("note", "")).strip()[:1000]
    ip = client_ip(request)
    if action == "submit" and req.status == "draft":
        if not (req.requested_by == user.email or acc.can_apply_any(req.host)):
            raise PermissionDenied("Only the requester or someone who may apply on this host can submit.")
        if not req.actions:
            flash(request, "Nothing to submit yet.", "warning")
            return _back(rid)
        to = submit(db, req, user.email)
        db.commit()
        flash(request, f"Submitted for approval. Emailed: {', '.join(to) or 'nobody (no approver has an email)'}.")
    elif action in ("approve", "reject") and req.status == "pending":
        if not can_approve(user, req):
            raise PermissionDenied("You are not an approver for this request.")
        if action == "approve":
            if data.get("hash") != desired_hash(req.host):
                flash(request, "The request changed while you were reading it. Review it again.", "warning")
                return _back(rid)
            approve(db, req, user, note)
            audit(db, user.email, "approval.approve", req.host.name, f"request #{rid} {note}", module="ruddho", ip=ip)
            flash(request, f"Approved. {req.host.name} gets the new rules on the agent's next poll.")
        else:
            reject(db, req, user, note)
            audit(db, user.email, "approval.reject", req.host.name, f"request #{rid} {note}", module="ruddho", ip=ip)
            flash(request, "Rejected. The host's profiles and baseline were put back as before the request.")
        db.commit()
    elif action == "discard" and req.is_open:
        if not (req.requested_by == user.email or can_approve(user, req)):
            raise PermissionDenied("Only the requester or an approver can discard this request.")
        reject(db, req, user, note, status="cancelled")
        audit(db, user.email, "approval.discard", req.host.name, f"request #{rid}", module="ruddho", ip=ip)
        db.commit()
        flash(request, "Changes discarded. The host is back as it was.")
    return _back(rid)
