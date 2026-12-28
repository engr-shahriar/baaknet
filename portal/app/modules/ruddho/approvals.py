"""Change approval for IlmAIS Fortify.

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
from ...core import alert_recipients, audit, fmt_ts, subject_matches_user, get_bool, get_int, notify, queue_host_mail
from ...db import get_db
from ...models import ChangeRequest, Host, HostProfile, Profile, User, utcnow
from ...rbac import user_permissions
from ...web import PermissionDenied, client_ip, current_user, flash, form_data, render
from .access import Access
from .rules import build_desired, current_save, desired_hash, expected_save

router = APIRouter(prefix="/ruddho")
OPEN = ("draft", "pending")


# ------------------------------------------------------------------ who needs / gives approval
def approval_roles(user: User | None) -> list:
    """Roles of the user (own + user groups) that require approval. Any one of them is enough."""
    if user is None or user.is_superadmin:
        return []
    return [r for r in user.roles if r.approvers]


def needs_approval(user: User | None) -> bool:
    return bool(approval_roles(user))


def user_approvers(user: User) -> list[dict]:
    out: list[dict] = []
    for r in approval_roles(user):
        out += [a for a in r.approvers if a not in out]
    return out


def subject_matches(subject: dict, user: User) -> bool:
    return subject_matches_user(subject.get("kind", ""), subject.get("value", ""), user)


def can_approve(user: User, req: ChangeRequest) -> bool:
    if user.email.lower() == req.requested_by.lower():
        return False  # nobody approves their own change
    if user.is_superadmin or "ruddho.approvals.manage" in user_permissions(user):
        return True
    return any(subject_matches(s, user) for s in req.approvers)


def is_approver(user: User | None) -> bool:
    """3.37.0: may approve something in IlmAIS Fortify: superadmin, ruddho.approvals.manage, or named as approver
    (role, user group, email or domain) on any role."""
    if user is None:
        return False
    if user.is_superadmin or "ruddho.approvals.manage" in user_permissions(user):
        return True
    from ...db import SessionLocal
    from ...models import Role
    with SessionLocal() as db:
        return any(subject_matches(s, user) for r in db.scalars(select(Role)) for s in r.approvers)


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
        "baseline": {"baseline_drop": host.baseline_drop, "base_top": bool(host.base_top),
                     "fw_backend": host.fw_backend or "iptables",   # 3.62.0
                     "base_docker": bool(host.base_docker), "base_docker_open": host.base_docker_open or "",
                     "base_rules_json": host.base_rules_json,
                     "base_established": bool(host.base_established),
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
    req = ChangeRequest(host=host, requested_by=user.email, approvers_json=json.dumps(user_approvers(user)),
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
        if get_bool(db, "notify_portal_changes"):
            queue_host_mail(db, host, "info", f"CHANGE: {action_label(text)} on {host.name}", actor=actor,
                            action="None (information). The agent applies it on its next poll (about 15 s).",
                            events=f"Change made in the portal:\n  {action_label(text)}\n  by {actor}",
                            desired=build_desired(host))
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


def action_label(text: str) -> str:
    """'disable profile Customer SIP' -> 'DISABLE profile Customer SIP' (the verb stands out)."""
    head, sep, rest = (text or "change").partition(" ")
    if head.lower() in ("move",) and rest.startswith(("up ", "down ")):  # "move up profile X"
        word, _, rest = rest.partition(" ")
        head = f"{head} {word}"
    return head.upper() + sep + rest


def changes_block(req: ChangeRequest) -> str:
    lines = [f"  {i}. {action_label(a['text'])}   (by {a['by']}, {fmt_ts(a['ts'])})"
             for i, a in enumerate(req.actions, 1)]
    return "Requested changes:\n" + ("\n".join(lines) or "  (none)")


def summary(req: ChangeRequest) -> str:
    labels = [action_label(a["text"]) for a in req.actions]
    text = "; ".join(dict.fromkeys(labels))
    return text if len(text) <= 120 else text[:117] + "..."


def _people(db: Session, req: ChangeRequest, alerts: bool = False) -> list[str]:
    to = set(approver_emails(db, req))
    if "@" in req.requested_by and not req.requested_by.endswith("@local"):
        to.add(req.requested_by.lower())
    if alerts:
        to.update(alert_recipients(db))
    return sorted(to)


def held_desired(host: Host) -> dict | None:
    if host.held_desired_json:
        try:
            return json.loads(host.held_desired_json)
        except ValueError:
            return None
    return None


# ------------------------------------------------------------------ decisions
def diff_text(host: Host) -> str:
    from .fwbackend import is_native
    from .rules import managed_lines
    after_text = expected_save(host)
    if is_native(after_text) or is_native(host.last_ruleset or ""):   # 3.62.0: compare the managed rules only
        d = list(difflib.unified_diff(managed_lines(host.last_ruleset or ""), managed_lines(after_text), "now (live)",
                                      "after approval", lineterm="", n=1))
        return "\n".join(d) if d else "(no difference in the firewall rules)"
    before = current_save(host).splitlines()
    after = [l for l in expected_save(host).splitlines() if not l.startswith("#")]
    d = list(difflib.unified_diff(before, after, "now (live)", "after approval", lineterm="", n=1))
    return "\n".join(d) if d else "(no difference in the iptables rules)"


def _who_block(req: ChangeRequest, word: str, by: str, note: str = "") -> str:
    """3.37.0: who requested and who decided, on top of every decision email."""
    return (f"Requested by : {req.requested_by}  ({fmt_ts(req.submitted_at or req.created_at)})\n"
            f"{word + ' by':13}: {by}  ({fmt_ts(req.decided_at)})\n" + (f"Note         : {note}\n" if note else "") + "\n")


def submit(db: Session, req: ChangeRequest, by: str) -> list[str]:
    host = req.host
    req.status, req.submitted_at, req.updated_at = "pending", utcnow(), utcnow()
    req.submitted_hash = desired_hash(host)
    to = approver_emails(db, req)
    url = f"{config.public_url}/ruddho/approvals/{req.id}"
    if to:
        queue_host_mail(
            db, host, "warning", f"APPROVAL NEEDED #{req.id}: {req.requested_by} requests {summary(req)} on {host.name}",
            actor=req.requested_by,
            action=f"Approve or reject request #{req.id} with the button / link below (sign in first). "
                   f"Until then {host.name} keeps its current rules.",
            link=url, to=_people(db, req), desired=build_desired(host), mutable=False,   # 3.34.0: never muted
            events=f"Requested by : {req.requested_by}\nSubmitted by : {by}\n\n" + changes_block(req) + "\n\nApprovers: "
                   + ", ".join(f"{a['kind']}:{a['value']}" for a in req.approvers))
    audit(db, by, "approval.submit", host.name, f"request #{req.id} to {', '.join(to) or 'nobody'}",
          module="ruddho")
    notify(db, to, "approval", f"Approval needed #{req.id}: {req.requested_by} requests {summary(req)} on {host.name}",
           link=f"/ruddho/approvals/{req.id}", module="ruddho")
    return to


def approve(db: Session, req: ChangeRequest, user: User, note: str) -> None:
    host = req.host
    req.status, req.decided_by, req.decided_at, req.decision_note = "approved", user.email, utcnow(), note
    host.held_desired_json = None
    host.desired_revision += 1
    host.last_change_by = f"{req.requested_by} (approved by {user.email})"
    queue_host_mail(db, host, "info", f"APPROVED #{req.id}: {summary(req)} on {host.name} (requested by {req.requested_by}, "
                    f"approved by {user.email})", actor=f"requested by {req.requested_by}, approved by {user.email}",
                    action="None. The agent applies the approved rules on its next poll (about 15 s).",
                    link=f"{config.public_url}/ruddho/approvals/{req.id}", to=_people(db, req, alerts=True),
                    desired=build_desired(host),
                    events=_who_block(req, "Approved", user.email, note) + changes_block(req))
    notify(db, [req.requested_by, user.email], "success", f"Approved #{req.id}: {summary(req)} on {host.name} (requested by {req.requested_by}, approved by {user.email})",
           note, f"/ruddho/approvals/{req.id}", module="ruddho")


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
    if req.actions and user.email != "worker (automatic)":
        word = "REJECTED" if status == "rejected" else "DISCARDED"
        queue_host_mail(db, host, "info", f"{word} #{req.id}: {summary(req)} on {host.name} (requested by {req.requested_by}, "
                        f"{status} by {user.email})", actor=f"requested by {req.requested_by}, {status} by {user.email}",
                        action=f"None. {host.name} was put back as it was before the request.",
                        link=f"{config.public_url}/ruddho/approvals/{req.id}", to=_people(db, req),
                        desired=build_desired(host),
                        events=_who_block(req, status.capitalize(), user.email, note) + changes_block(req))
        notify(db, [req.requested_by], "warning", f"{word.capitalize()} #{req.id}: {summary(req)} on {host.name}",
               note, f"/ruddho/approvals/{req.id}", module="ruddho")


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
    if not (can_approve(user, req) or req.requested_by.lower() == user.email.lower()
            or (acc.can_apply_any(req.host) and req.status == "draft")):   # 3.37.0: approvers + requester (+ co-editors of a draft)
        raise PermissionDenied("You may not see this change request.")
    return req, acc


@router.get("/approvals")
def approvals_page(request: Request, show: str = "open", user: User = Depends(current_user),
                   db: Session = Depends(get_db)):
    """3.37.0: approvers see every request they may decide; anyone else only their own requests."""
    from . import grant_requests as gr
    from ...models import GrantRequest
    approver = is_approver(user)
    q = select(ChangeRequest).order_by(ChangeRequest.id.desc())
    if show == "open":
        q = q.where(ChangeRequest.status.in_(OPEN))
    rows = [r for r in db.scalars(q.limit(300)) if r.host is not None
            and (can_approve(user, r) or r.requested_by.lower() == user.email.lower())]
    gq = select(GrantRequest).order_by(GrantRequest.id.desc())
    if show == "open":
        gq = gq.where(GrantRequest.status == "pending")
    grows = [g for g in db.scalars(gq.limit(200)) if gr.can_decide(user, g) or g.requested_by.lower() == user.email.lower()]
    return render(request, "ruddho/approvals.html", {
        "rows": rows, "show": show, "mine_to_approve": [r for r in rows if r.status == "pending" and can_approve(user, r)],
        "can_approve": {r.id: can_approve(user, r) for r in rows}, "approver": approver,
        "grows": grows, "grant_can": {g.id: gr.can_decide(user, g) for g in grows}, "grant_text": lambda v: gr.text(db, v)})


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
            flash(request, "Rejected. The host's policies and baseline were put back as before the request.")
        db.commit()
    elif action == "discard" and req.is_open:
        if not (req.requested_by == user.email or can_approve(user, req)):
            raise PermissionDenied("Only the requester or an approver can discard this request.")
        reject(db, req, user, note, status="cancelled")
        audit(db, user.email, "approval.discard", req.host.name, f"request #{rid}", module="ruddho", ip=ip)
        db.commit()
        flash(request, "Changes discarded. The host is back as it was.")
    return _back(rid)
