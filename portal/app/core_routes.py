"""Core portal pages: dashboard, login allowlist, users, roles, settings, audit."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import config
from .core import (SETTING_DEFAULTS, alert_recipients, audit, get_setting, normalize_domain, queue_email,
                   set_setting, smtp_send)
from .db import get_db
from .models import AccessRule, AuditLog, EmailOutbox, Host, HostEvent, Profile, Role, User
from .rbac import PERMISSIONS
from .web import client_ip, current_user, flash, form_data, render, require

router = APIRouter()
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DOMAIN_RE = re.compile(r"^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$")


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, 303)


@router.get("/")
def dashboard(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    counts = dict(db.execute(select(Host.status, func.count()).group_by(Host.status)).all())
    events = db.scalars(select(HostEvent).order_by(HostEvent.id.desc()).limit(15)).all()
    return render(request, "dashboard.html", {
        "counts": counts,
        "host_total": sum(counts.values()),
        "profile_total": db.scalar(select(func.count()).select_from(Profile)) or 0,
        "events": events,
    })


# ------------------------------------------------------------- login allowlist
@router.get("/admin/access")
def access_page(request: Request, user: User = Depends(require("access.manage")), db: Session = Depends(get_db)):
    return render(request, "access.html", {
        "rules": db.scalars(select(AccessRule).order_by(AccessRule.kind, AccessRule.value)).all(),
        "roles": db.scalars(select(Role).order_by(Role.name)).all(),
        "superadmins": config.superadmin_emails,
    })


@router.post("/admin/access")
async def access_add(request: Request, user: User = Depends(require("access.manage")),
                     db: Session = Depends(get_db)):
    data = await form_data(request)
    kind, value = data.get("kind", ""), data.get("value", "").strip().lower()
    if kind == "domain":
        value = normalize_domain(value)
        ok = bool(DOMAIN_RE.match(value))
    else:
        kind, ok = "email", bool(EMAIL_RE.match(value))
    if not ok:
        flash(request, f"'{value}' is not a valid {kind}.", "danger")
        return back("/admin/access")
    if db.scalar(select(AccessRule).where(AccessRule.kind == kind, AccessRule.value == value)):
        flash(request, "That entry already exists.", "warning")
        return back("/admin/access")
    role_id = int(data["role_id"]) if data.get("role_id") else None
    db.add(AccessRule(kind=kind, value=value, default_role_id=role_id, created_by=user.email))
    audit(db, user.email, "access.add", f"{kind}:{value}", ip=client_ip(request))
    db.commit()
    flash(request, f"Allowed {kind} {value}.")
    return back("/admin/access")


@router.post("/admin/access/{rid}/delete")
async def access_delete(rid: int, request: Request, user: User = Depends(require("access.manage")),
                        db: Session = Depends(get_db)):
    await form_data(request)
    r = db.get(AccessRule, rid)
    if r:
        audit(db, user.email, "access.delete", f"{r.kind}:{r.value}", ip=client_ip(request))
        db.delete(r)
        db.commit()
        flash(request, "Entry removed. Existing sessions of matching users end at next login.")
    return back("/admin/access")


# ------------------------------------------------------------------- users
@router.get("/admin/users")
def users_page(request: Request, user: User = Depends(require("users.manage")), db: Session = Depends(get_db)):
    return render(request, "users.html", {
        "users": db.scalars(select(User).order_by(User.email)).all(),
        "roles": db.scalars(select(Role).order_by(Role.name)).all(),
    })


@router.post("/admin/users/{uid}")
async def user_update(uid: int, request: Request, user: User = Depends(require("users.manage")),
                      db: Session = Depends(get_db)):
    data = await form_data(request)
    target = db.get(User, uid)
    if target is None:
        return back("/admin/users")
    if target.is_superadmin and not user.is_superadmin:
        flash(request, "Only a superadmin can change a superadmin.", "danger")
        return back("/admin/users")
    target.role_id = int(data["role_id"]) if data.get("role_id") else None
    target.is_active = data.get("is_active") == "on"
    if target.id == user.id and not target.is_active:
        target.is_active = True
        flash(request, "You cannot deactivate yourself.", "warning")
    audit(db, user.email, "user.update", target.email,
          f"role={target.role.name if target.role else '-'} active={target.is_active}", ip=client_ip(request))
    db.commit()
    flash(request, f"Updated {target.email}.")
    return back("/admin/users")


# ------------------------------------------------------------------- roles
@router.get("/admin/roles")
def roles_page(request: Request, user: User = Depends(require("roles.manage")), db: Session = Depends(get_db)):
    roles = db.scalars(select(Role).order_by(Role.name)).all()
    usage = dict(db.execute(select(User.role_id, func.count()).group_by(User.role_id)).all())
    return render(request, "roles.html", {"roles": roles, "usage": usage})


@router.get("/admin/roles/new")
def role_new_page(request: Request, user: User = Depends(require("roles.manage")), db: Session = Depends(get_db)):
    return role_edit_page(request, 0, user, db)


@router.get("/admin/roles/{rid:int}")
def role_edit_page(request: Request, rid: int, user: User = Depends(require("roles.manage")),
                   db: Session = Depends(get_db)):
    role = db.get(Role, rid) if rid else None
    groups: dict[str, list] = {}
    for key, (group, desc) in PERMISSIONS.items():
        groups.setdefault(group, []).append((key, desc))
    return render(request, "role_edit.html", {"role": role, "groups": groups})


@router.post("/admin/roles/save")
async def role_save(request: Request, user: User = Depends(require("roles.manage")), db: Session = Depends(get_db)):
    data = await form_data(request)
    rid = int(data["id"]) if data.get("id") else None
    name = data.get("name", "").strip()
    if not name:
        flash(request, "Role name is required.", "danger")
        return back("/admin/roles")
    perms = data.get("perms[]", [])
    perms = [perms] if isinstance(perms, str) else perms
    perms = [p for p in perms if p in PERMISSIONS]
    if "access.manage" in perms and not user.is_superadmin:
        perms.remove("access.manage")
        flash(request, "Only a superadmin can grant access.manage.", "warning")
    role = db.get(Role, rid) if rid else None
    clash = db.scalar(select(Role).where(Role.name == name))
    if clash and (role is None or clash.id != role.id):
        flash(request, "A role with that name already exists.", "danger")
        return back("/admin/roles")
    if role is None:
        role = Role(name=name)
        db.add(role)
    role.name, role.description = name, data.get("description", "").strip()
    role.permissions = perms
    audit(db, user.email, "role.save", name, ",".join(sorted(perms)), ip=client_ip(request))
    db.commit()
    flash(request, f"Role '{name}' saved.")
    return back("/admin/roles")


@router.post("/admin/roles/{rid}/delete")
async def role_delete(rid: int, request: Request, user: User = Depends(require("roles.manage")),
                      db: Session = Depends(get_db)):
    await form_data(request)
    role = db.get(Role, rid)
    if role:
        audit(db, user.email, "role.delete", role.name, ip=client_ip(request))
        db.delete(role)
        db.commit()
        flash(request, "Role deleted. Users who had it now have no role.")
    return back("/admin/roles")


# ----------------------------------------------------------------- settings
SETTINGS_FORM = [
    ("Notifications", [
        ("notify_emails", "Extra notification emails (comma separated)", "text"),
        ("notify_admins", "Also email every user whose role has 'alerts.receive'", "bool"),
        ("notify_on_apply", "Email when profiles are applied / fail to apply", "bool"),
        ("notify_any_change", "Email on ANY iptables change made outside the portal", "bool"),
    ]),
    ("Agent monitoring", [
        ("agent_poll_seconds", "Agent poll interval (seconds)", "number"),
        ("drop_grace_minutes", "Auto-restore when INPUT has no DROP for (minutes)", "number"),
        ("auto_restore", "Auto-restore the last good filter table when DROP is missing", "bool"),
        ("enforce_managed", "Re-apply Baak Ruddho chains automatically when tampered", "bool"),
        ("offline_minutes", "Mark host offline after no contact for (minutes)", "number"),
        ("ignore_chain_regex", "Ignore changes in chains matching (regex, e.g. Docker)", "text"),
    ]),
    ("Login", [("default_role", "Default role for new users (when allowlist entry has none)", "role")]),
    ("SMTP", [
        ("smtp_host", "SMTP host", "text"), ("smtp_port", "SMTP port", "number"),
        ("smtp_tls", "Encryption (starttls / ssl / none)", "text"), ("smtp_user", "SMTP username", "text"),
        ("smtp_password", "SMTP password (leave blank to keep)", "password"), ("smtp_from", "From address", "text"),
    ]),
]


@router.get("/admin/settings")
def settings_page(request: Request, user: User = Depends(require("settings.manage")),
                  db: Session = Depends(get_db)):
    values = {k: get_setting(db, k) for k in SETTING_DEFAULTS}
    outbox = db.scalars(select(EmailOutbox).order_by(EmailOutbox.id.desc()).limit(10)).all()
    return render(request, "settings.html", {
        "form": SETTINGS_FORM, "values": values, "roles": db.scalars(select(Role).order_by(Role.name)).all(),
        "recipients": alert_recipients(db), "outbox": outbox,
    })


@router.post("/admin/settings")
async def settings_save(request: Request, user: User = Depends(require("settings.manage")),
                        db: Session = Depends(get_db)):
    data = await form_data(request)
    for _, fields in SETTINGS_FORM:
        for key, _, kind in fields:
            if kind == "bool":
                set_setting(db, key, "true" if data.get(key) == "on" else "false")
            elif kind == "password":
                if data.get(key):
                    set_setting(db, key, data[key])
            elif kind == "number":
                v = data.get(key, "").strip()
                if v.isdigit():
                    set_setting(db, key, v)
            else:
                v = data.get(key, "").strip()
                if key == "ignore_chain_regex" and v:
                    try:
                        re.compile(v)
                    except re.error:
                        flash(request, "Ignore regex is invalid; kept the previous value.", "warning")
                        continue
                set_setting(db, key, v)
    audit(db, user.email, "settings.update", ip=client_ip(request))
    db.commit()
    flash(request, "Settings saved. Agents pick up monitoring settings on their next poll.")
    return back("/admin/settings")


@router.post("/admin/settings/test-email")
async def settings_test_email(request: Request, user: User = Depends(require("settings.manage")),
                              db: Session = Depends(get_db)):
    await form_data(request)
    to = alert_recipients(db)
    if not to:
        flash(request, "No recipients: add notification emails or give a role 'alerts.receive'.", "warning")
        return back("/admin/settings")
    try:
        smtp_send(db, to, "[Baak Net] Test email", f"Test email sent by {user.email} from {config.public_url}.")
        flash(request, f"Test email sent to {', '.join(to)}.")
    except Exception as exc:  # noqa: BLE001
        flash(request, f"Sending failed: {exc}", "danger")
    return back("/admin/settings")


# -------------------------------------------------------------------- audit
@router.get("/admin/audit")
def audit_page(request: Request, page: int = 1, q: str = "", user: User = Depends(require("audit.view")),
               db: Session = Depends(get_db)):
    stmt = select(AuditLog)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(AuditLog.actor.like(like) | AuditLog.action.like(like) | AuditLog.target.like(like))
    rows = db.scalars(stmt.order_by(AuditLog.id.desc()).offset((page - 1) * 100).limit(101)).all()
    return render(request, "audit.html", {"rows": rows[:100], "page": page, "has_next": len(rows) > 100, "q": q})


__all__ = ["router", "queue_email"]
