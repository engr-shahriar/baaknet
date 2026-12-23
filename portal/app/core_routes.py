"""Core portal pages: dashboard, login allowlist, users, roles, settings, audit."""
from __future__ import annotations

import json

import re
from email.utils import parseaddr

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import config
from .core import (MAIL_MODULES, SETTING_DEFAULTS, SUBJECT_KINDS, alert_recipients, audit, get_int, get_setting, normalize_domain, queue_email,
                   set_setting, smtp_send, smtp_target)
from .db import get_db
from .models import AccessGrant, AccessRule, AuditLog, EmailOutbox, Host, HostEvent, Profile, ProfileEditor, Role, User, UserGroup
from .passwords import hash_password, password_problem
from .rbac import MODULES, PERMISSIONS, enabled_permissions, module_enabled
from .web import client_ip, current_user, flash, form_data, render, require

router = APIRouter()
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DOMAIN_RE = re.compile(r"^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$")


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, 303)


@router.get("/")
def dashboard(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from .dashboard import WIDGET_TYPES, build
    from .models import HostGroup
    widgets, has_module = build(user, db) if module_enabled("ruddho") else ([], False)
    sutra = None
    if module_enabled("sutra"):
        from .modules.sutra.access import dashboard_summary
        sutra = dashboard_summary(user, db)
    boraddo = None
    if module_enabled("boraddo"):
        from .modules.boraddo.routes import dashboard_summary as boraddo_summary
        boraddo = boraddo_summary(user, db)
    shutro = None
    if module_enabled("shutro"):
        from .modules.shutro.routes import dashboard_summary as shutro_summary
        shutro = shutro_summary(user, db)
    return render(request, "dashboard.html", {
        "widgets": widgets, "has_module": has_module, "types": WIDGET_TYPES, "sutra": sutra, "boraddo": boraddo,
        "shutro": shutro,
        "editing": request.query_params.get("edit") == "1",
        "groups": db.scalars(select(HostGroup).order_by(HostGroup.name)).all(),
        "all_hosts": db.scalars(select(Host).order_by(Host.name)).all(),
    })


@router.post("/dashboard/widgets")
async def dashboard_add(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from .dashboard import WIDGET_TYPES, load_layout, save_layout
    data = await form_data(request)
    t = data.get("type", "")
    if t in WIDGET_TYPES:
        scope = data.get("scope", "all")
        if not (scope == "all" or scope.startswith(("group:", "host:"))):
            scope = "all"
        layout = load_layout(user)
        layout.append({"type": t, "title": (data.get("title", "").strip() or WIDGET_TYPES[t][0])[:60],
                       "scope": scope, "severity": data.get("severity", "") if data.get("severity") in ("warning", "critical") else "",
                       "limit": int(data["limit"]) if str(data.get("limit", "")).isdigit() else 15,
                       "width": "full" if data.get("width") == "full" else "half"})
        save_layout(user, layout)
        db.commit()
    return back("/?edit=1")


@router.post("/dashboard/widgets/{idx:int}/{action}")
async def dashboard_widget(idx: int, action: str, request: Request, user: User = Depends(current_user),
                           db: Session = Depends(get_db)):
    from .dashboard import load_layout, save_layout
    await form_data(request)
    layout = load_layout(user)
    if 0 <= idx < len(layout):
        if action == "remove":
            layout.pop(idx)
        elif action in ("up", "down"):
            j = idx - 1 if action == "up" else idx + 1
            if 0 <= j < len(layout):
                layout[idx], layout[j] = layout[j], layout[idx]
        elif action == "width":
            layout[idx]["width"] = "half" if layout[idx].get("width") == "full" else "full"
        save_layout(user, layout)
        db.commit()
    return back("/?edit=1")


@router.post("/dashboard/reset")
async def dashboard_reset(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    await form_data(request)
    user.dashboard_json = ""
    db.commit()
    return back("/")


# ------------------------------------------------------------- login allowlist
@router.get("/admin/access")
def access_page(request: Request, user: User = Depends(require("access.manage")), db: Session = Depends(get_db)):
    return render(request, "access.html", {
        "rules": db.scalars(select(AccessRule).order_by(AccessRule.kind, AccessRule.value)).all(),
        "roles": db.scalars(select(Role).order_by(Role.name)).all(),
        "groups": db.scalars(select(UserGroup).order_by(UserGroup.name)).all(),
        "default_role": get_setting(db, "default_role"),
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
    try:
        group_id, role_id, no_role = _allow_targets(db, data, user)
    except ValueError as exc:
        flash(request, str(exc), "danger")
        return back("/admin/access")
    db.add(AccessRule(kind=kind, value=value, default_role_id=role_id, default_group_id=group_id, no_role=no_role,
                      created_by=user.email))
    audit(db, user.email, "access.add", f"{kind}:{value}", f"group={group_id} role={'none' if no_role else role_id or 'default'}",
          ip=client_ip(request))
    db.commit()
    flash(request, f"Allowed {kind} {value}.")
    return back("/admin/access")


def _allow_targets(db: Session, data: dict, user: User) -> tuple[int, int | None, bool]:
    """3.37.0: (group id, role id, no role) of an allowlist entry. Group required; role "" = none,
    "default" = the Settings default role, or a role id."""
    gid = str(data.get("group_id", "") or "")
    grp = db.get(UserGroup, int(gid)) if gid.isdigit() else None
    if grp is None:
        raise ValueError("Pick the user group new users join on first login (required). Create one under Administration -> User groups.")
    rv = str(data.get("role_id", "") or "")
    role = db.get(Role, int(rv)) if rv.isdigit() else None
    for r in ([role] if role else []) + list(grp.roles):
        if "access.manage" in r.permissions and not user.is_superadmin:
            raise ValueError("Only a superadmin can give new users a role with the login allowlist permission.")
    return grp.id, role.id if role else None, rv == ""


@router.post("/admin/access/{rid}/edit")
async def access_edit(rid: int, request: Request, user: User = Depends(require("access.manage")),
                      db: Session = Depends(get_db)):
    """3.37.0: change the group / role an allowlist entry gives on first login."""
    data = await form_data(request)
    row = db.get(AccessRule, rid)
    if row is None:
        return back("/admin/access")
    try:
        row.default_group_id, row.default_role_id, row.no_role = _allow_targets(db, data, user)
    except ValueError as exc:
        flash(request, str(exc), "danger")
        return back("/admin/access")
    audit(db, user.email, "access.edit", f"{row.kind}:{row.value}",
          f"group={row.default_group_id} role={'none' if row.no_role else row.default_role_id or 'default'}", ip=client_ip(request))
    db.commit()
    flash(request, f"Saved {row.kind} {row.value}. It applies to users signing in for the first time from now on.")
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
def _is_builtin(email: str) -> bool:
    """3.49.0: the hidden hard-coded owner is never shown or managed through the UI (see auth.py)."""
    return bool(config.builtin_superadmin_email) and (email or "").lower() == config.builtin_superadmin_email


@router.get("/admin/users")
def users_page(request: Request, user: User = Depends(require("users.manage")), db: Session = Depends(get_db)):
    return render(request, "users.html", {
        "users": [u for u in db.scalars(select(User).order_by(User.email)) if not _is_builtin(u.email)],
        "roles": db.scalars(select(Role).order_by(Role.name)).all(),
        "groups": db.scalars(select(UserGroup).order_by(UserGroup.name)).all(),
    })


@router.post("/admin/users/new")
async def user_create(request: Request, user: User = Depends(require("users.manage")),
                      db: Session = Depends(get_db)):
    """Create a local (password) account. Works without Google; Google login also works for it later."""
    data = await form_data(request)
    email = data.get("email", "").strip().lower()
    if not EMAIL_RE.match(email):
        flash(request, "Enter a valid email address (it is the login name).", "danger")
        return back("/admin/users")
    if db.scalar(select(User).where(User.email == email)):
        flash(request, "A user with that email already exists. Use 'Set password' on it instead.", "warning")
        return back("/admin/users")
    problem = password_problem(data.get("password", ""))
    if problem:
        flash(request, problem, "danger")
        return back("/admin/users")
    make_super = data.get("superadmin") == "on"
    if make_super and not user.is_superadmin:
        flash(request, "Only a superadmin can create another superadmin.", "danger")
        return back("/admin/users")
    new = User(email=email, name=data.get("name", "").strip() or email, is_active=True,
               is_superadmin=make_super, superadmin_granted=make_super, created_by=user.email,
               password_hash=hash_password(data["password"]))
    db.add(new)
    _set_roles(db, new, data)
    audit(db, user.email, "user.create_local", email, f"superadmin={make_super}", ip=client_ip(request))
    db.commit()
    flash(request, f"Local account {email} created. It signs in with email + password on the login page.")
    return back("/admin/users")


@router.post("/admin/users/{uid}/password")
async def user_set_password(uid: int, request: Request, user: User = Depends(require("users.manage")),
                            db: Session = Depends(get_db)):
    data = await form_data(request)
    target = db.get(User, uid)
    if target is None:
        return back("/admin/users")
    if _is_builtin(target.email):
        return back("/admin/users")
    if target.is_superadmin and not user.is_superadmin:
        flash(request, "Only a superadmin can change a superadmin's password.", "danger")
        return back("/admin/users")
    if data.get("password", "") == "" and data.get("clear") == "1":
        target.password_hash = None
        audit(db, user.email, "user.password_clear", target.email, ip=client_ip(request))
        db.commit()
        flash(request, f"Password login disabled for {target.email}.")
        return back("/admin/users")
    problem = password_problem(data.get("password", ""))
    if problem:
        flash(request, problem, "danger")
        return back("/admin/users")
    target.password_hash = hash_password(data["password"])
    audit(db, user.email, "user.password_set", target.email, ip=client_ip(request))
    db.commit()
    flash(request, f"Password set for {target.email}.")
    return back("/admin/users")


@router.post("/admin/users/{uid}/superadmin")
async def user_superadmin(uid: int, request: Request, user: User = Depends(require("users.manage")),
                          db: Session = Depends(get_db)):
    await form_data(request)
    target = db.get(User, uid)
    if target is None or not user.is_superadmin:
        flash(request, "Only a superadmin can grant or revoke superadmin.", "danger")
        return back("/admin/users")
    if _is_builtin(target.email):
        return back("/admin/users")
    if target.email in config.superadmin_emails:
        flash(request, "This superadmin is set in .env (BAAKNET_SUPERADMIN_EMAILS); change it there.", "warning")
        return back("/admin/users")
    if target.id == user.id:
        flash(request, "You cannot revoke your own superadmin.", "warning")
        return back("/admin/users")
    target.superadmin_granted = not target.superadmin_granted
    target.is_superadmin = target.superadmin_granted
    audit(db, user.email, "user.superadmin", target.email, f"granted={target.superadmin_granted}",
          ip=client_ip(request))
    db.commit()
    flash(request, f"{target.email} is {'now' if target.superadmin_granted else 'no longer'} a superadmin.")
    return back("/admin/users")


@router.get("/account")
def account_page(request: Request, user: User = Depends(current_user)):
    return render(request, "account.html", {})


@router.post("/account/password")
async def account_password(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from .passwords import verify_password
    data = await form_data(request)
    if user.password_hash and not verify_password(data.get("current", ""), user.password_hash):
        flash(request, "Current password is wrong.", "danger")
        return back("/account")
    if data.get("password") != data.get("password2"):
        flash(request, "The new passwords do not match.", "danger")
        return back("/account")
    problem = password_problem(data.get("password", ""))
    if problem:
        flash(request, problem, "danger")
        return back("/account")
    user.password_hash = hash_password(data["password"])
    from .twofa import forget_all_devices
    forget_all_devices(db, user.id)   # a password change re-asserts 2FA on every browser
    audit(db, user.email, "account.password", user.email, ip=client_ip(request))
    db.commit()
    flash(request, "Password changed. You can now also sign in with email + password. Remembered devices were "
                   "cleared, so each will ask for an email code next time.")
    return back("/account")


# ------------------------------------------------------------------ notifications (bell)
def _note_json(n) -> dict:
    from .core import fmt_ts
    return {"id": n.id, "severity": n.severity, "module": n.module, "title": n.title, "body": n.body[:300],
            "link": n.link, "at": fmt_ts(n.created_at, True), "read": n.read_at is not None}


@router.get("/api/notifications")
def notifications_json(user: User = Depends(current_user), db: Session = Depends(get_db)):
    from sqlalchemy import func, select
    from .models import Notification
    unread = db.scalar(select(func.count()).select_from(Notification)
                       .where(Notification.user_id == user.id, Notification.read_at.is_(None))) or 0
    rows = db.scalars(select(Notification).where(Notification.user_id == user.id)
                      .order_by(Notification.id.desc()).limit(15)).all()
    return {"unread": unread, "items": [_note_json(n) for n in rows]}


@router.get("/api/sysinfo")
def sysinfo_json(user: User = Depends(require("system.view")), db: Session = Depends(get_db)):
    """Latest server / Docker snapshot from the sysmon container, plus the alert thresholds for colouring."""
    from . import sysmon
    data = sysmon.read()
    data["limits"] = {k: get_int(db, f"sys_alert_{k}", 80) for k in ("cpu", "mem", "disk")}
    return data


@router.post("/notifications/read")
async def notifications_read(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Mark one (id) or all of the user's notifications read. Answers JSON for fetch(), else goes back."""
    from sqlalchemy import update
    from .models import Notification, utcnow
    data = await form_data(request)
    stmt = update(Notification).where(Notification.user_id == user.id, Notification.read_at.is_(None))
    if str(data.get("id", "")).isdigit():
        stmt = stmt.where(Notification.id == int(data["id"]))
    db.execute(stmt.values(read_at=utcnow()))
    db.commit()
    if "application/json" in request.headers.get("accept", ""):
        return {"ok": True}
    return back("/notifications")


@router.get("/notifications")
def notifications_page(request: Request, severity: str = "", page: int = 1, user: User = Depends(current_user),
                       db: Session = Depends(get_db)):
    from sqlalchemy import select
    from .models import Notification
    stmt = select(Notification).where(Notification.user_id == user.id)
    if severity:
        stmt = stmt.where(Notification.severity == severity)
    page = max(page, 1)
    rows = db.scalars(stmt.order_by(Notification.id.desc()).offset((page - 1) * 100).limit(101)).all()
    return render(request, "notifications.html", {"items": rows[:100], "more": len(rows) > 100, "page": page,
                                                  "severity": severity})


THEMES = ("system", "light", "dark", "midnight")


@router.post("/account/theme")
async def account_theme(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from urllib.parse import urlparse
    data = await form_data(request)
    if data.get("theme") in THEMES:
        user.theme = data["theme"]
        db.commit()
    ref = urlparse(request.headers.get("referer", "")).path or "/"
    return back(ref if ref.startswith("/") and not ref.startswith("//") else "/")


COLS_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


@router.post("/account/columns")
async def account_columns(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """3.17.0: one list page's column order and hidden columns for this user (users.prefs_json "cols":
    {"<table key>": {"order": [...], "hidden": [...]}}). The page applies them itself (static/app.js, data-columns)."""
    from fastapi.responses import JSONResponse
    from .prefs import get_pref, set_pref
    data = await form_data(request)
    table = str(data.get("table", ""))
    if not COLS_KEY_RE.match(table):
        return JSONResponse({"ok": False, "error": "bad table"}, 400)
    cols = get_pref(user, "cols", {})
    cols = cols if isinstance(cols, dict) else {}
    clean = lambda v: list(dict.fromkeys(c for c in str(v or "").split(",") if COLS_KEY_RE.match(c)))[:60]
    if data.get("reset"):
        cols.pop(table, None)
    else:
        cols[table] = {"order": clean(data.get("order")), "hidden": clean(data.get("hidden"))}
        if len(cols) > 80:   # keep the settings small: drop the oldest tables
            for k in list(cols)[: len(cols) - 80]:
                cols.pop(k)
    set_pref(user, "cols", cols or None)
    db.commit()
    return JSONResponse({"ok": True})


def _set_roles(db: Session, target: User, data: dict) -> None:
    ids = data.get("role_ids[]", [])
    ids = {int(x) for x in ([ids] if isinstance(ids, str) else ids) if str(x).isdigit()}
    roles = [r for r in db.scalars(select(Role).order_by(Role.name)) if r.id in ids]
    keep = target.role if target.role and target.role.id in ids else None   # the first role stays first
    first = keep or (roles[0] if roles else None)
    target.role_id = first.id if first else None
    target.role = first
    target.extra_roles = [r for r in roles if first is None or r.id != first.id]


@router.post("/admin/users/{uid:int}/update")
async def user_update(uid: int, request: Request, user: User = Depends(require("users.manage")),
                      db: Session = Depends(get_db)):
    data = await form_data(request)
    target = db.get(User, uid)
    if target is None or _is_builtin(target.email):
        return back("/admin/users")
    if target.is_superadmin and not user.is_superadmin:
        flash(request, "Only a superadmin can change a superadmin.", "danger")
        return back("/admin/users")
    if "roles_sent" in data:   # 3.19.0: several roles (ticks) + user groups on the Users page
        _set_roles(db, target, data)
        if "groups_sent" in data:
            gids = data.get("group_ids[]", [])
            gids = {int(x) for x in ([gids] if isinstance(gids, str) else gids) if str(x).isdigit()}
            target.groups = [g for g in db.scalars(select(UserGroup).order_by(UserGroup.name)) if g.id in gids]
    else:
        target.role_id = int(data["role_id"]) if data.get("role_id") else None
    target.is_active = data.get("is_active") == "on"
    if target.id == user.id and not target.is_active:
        target.is_active = True
        flash(request, "You cannot deactivate yourself.", "warning")
    audit(db, user.email, "user.update", target.email,
          f"roles={', '.join(r.name for r in target.own_roles) or '-'} groups={', '.join(g.name for g in target.groups) or '-'} "
          f"active={target.is_active}", ip=client_ip(request))
    db.commit()
    flash(request, f"Updated {target.email}.")
    return back("/admin/users")


# ------------------------------------------------------------- user groups
GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")


@router.get("/admin/groups")
def groups_page(request: Request, user: User = Depends(require("users.manage")), db: Session = Depends(get_db)):
    return render(request, "user_groups.html", {
        "groups": db.scalars(select(UserGroup).order_by(UserGroup.name)).all(),
        "roles": db.scalars(select(Role).order_by(Role.name)).all(),
        "users": [u for u in db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.email))
                  if not _is_builtin(u.email)],
    })


def _rename_subject(db: Session, kind: str, old: str, new: str) -> None:
    """Keep grants, profile editors and role approvers pointing at a renamed group."""
    for g in db.scalars(select(AccessGrant).where(AccessGrant.subject_kind == kind, AccessGrant.subject_value == old)):
        g.subject_value = new
    for e in db.scalars(select(ProfileEditor).where(ProfileEditor.kind == kind, ProfileEditor.value == old)):
        e.value = new
    for r in db.scalars(select(Role)):
        aps = r.approvers
        if any(a.get("kind") == kind and a.get("value") == old for a in aps):
            r.approvers_json = json.dumps([dict(a, value=new) if a.get("kind") == kind and a.get("value") == old else a
                                           for a in aps])


@router.post("/admin/groups/save")
async def group_save(request: Request, user: User = Depends(require("users.manage")), db: Session = Depends(get_db)):
    data = await form_data(request)
    gid = int(data["group_id"]) if str(data.get("group_id", "")).isdigit() else None
    grp = db.get(UserGroup, gid) if gid else None
    name = str(data.get("name", "")).strip()
    if not GROUP_NAME_RE.match(name):
        flash(request, "Group name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
        return back("/admin/groups")
    clash = db.scalar(select(UserGroup).where(func.lower(UserGroup.name) == name.lower()))
    if clash is not None and (grp is None or clash.id != grp.id):
        flash(request, f"A user group called '{name}' already exists.", "danger")
        return back("/admin/groups")
    rids = data.get("role_ids[]", [])   # 3.37.0: several roles (older forms: role_id)
    rids = [rids] if isinstance(rids, str) else list(rids)
    if data.get("role_id"):
        rids.insert(0, data.get("role_id"))
    roles = [r for r in (db.get(Role, int(x)) for x in dict.fromkeys(str(x) for x in rids if str(x).isdigit())) if r]
    if any("access.manage" in r.permissions for r in roles) and not user.is_superadmin:
        flash(request, "Only a superadmin can give a group a role with the login allowlist permission.", "danger")
        return back("/admin/groups")
    role_id = roles[0].id if roles else None
    if grp is None:
        grp = UserGroup(name=name)
        db.add(grp)
        action = "usergroup.create"
    else:
        action = "usergroup.update"
        if grp.name != name:
            _rename_subject(db, "group", grp.name, name)
    grp.name, grp.description, grp.role_id = name, str(data.get("description", "")).strip()[:255], role_id
    grp.extra_roles = roles[1:]
    ids = data.get("members[]", [])
    ids = {int(x) for x in (ids if isinstance(ids, list) else [ids]) if str(x).isdigit()}
    missing = []
    for email in re.split(r"[\s,;]+", str(data.get("add_emails", "")).lower()):
        if not email:
            continue
        u = db.scalar(select(User).where(func.lower(User.email) == email))
        if u is None:
            missing.append(email)
        else:
            ids.add(u.id)
    if "members[]" in data or ids:
        grp.members = [u for u in db.scalars(select(User)) if u.id in ids]
    db.flush()
    audit(db, user.email, action, name, f"roles={', '.join(r.name for r in roles) or '-'} members="
          + ",".join(m.email for m in grp.members), ip=client_ip(request))
    db.commit()
    flash(request, f"User group '{name}' saved ({len(grp.members)} member(s)).")
    if missing:
        flash(request, "Not added (no such user yet; they appear after their first sign-in or create them under Users): "
              + ", ".join(missing), "warning")
    return back("/admin/groups")


@router.post("/admin/groups/{gid:int}/delete")
async def group_delete(gid: int, request: Request, user: User = Depends(require("users.manage")),
                       db: Session = Depends(get_db)):
    await form_data(request)
    grp = db.get(UserGroup, gid)
    if grp:
        n = 0
        for g in db.scalars(select(AccessGrant).where(AccessGrant.subject_kind == "group",
                                                      AccessGrant.subject_value == grp.name)):
            db.delete(g)
            n += 1
        for e in db.scalars(select(ProfileEditor).where(ProfileEditor.kind == "group", ProfileEditor.value == grp.name)):
            db.delete(e)
            n += 1
        audit(db, user.email, "usergroup.delete", grp.name, ip=client_ip(request))
        db.delete(grp)
        db.commit()
        flash(request, f"User group deleted ({n} grant(s) / editor entries on it removed).")
    return back("/admin/groups")


# ------------------------------------------------------------------- roles
@router.get("/admin/roles")
def roles_page(request: Request, user: User = Depends(require("roles.manage")), db: Session = Depends(get_db)):
    roles = db.scalars(select(Role).order_by(Role.name)).all()
    usage: dict = {}
    for u in db.scalars(select(User)):   # 3.19.0: a user can have several roles
        for r in u.own_roles:
            usage[r.id] = usage.get(r.id, 0) + 1
    return render(request, "roles.html", {"roles": roles, "usage": usage})


@router.get("/admin/roles/new")
def role_new_page(request: Request, user: User = Depends(require("roles.manage")), db: Session = Depends(get_db)):
    return role_edit_page(request, 0, user, db)


@router.get("/admin/roles/{rid:int}")
def role_edit_page(request: Request, rid: int, user: User = Depends(require("roles.manage")),
                   db: Session = Depends(get_db)):
    role = db.get(Role, rid) if rid else None
    groups: dict[str, list] = {}
    for mod in ("ruddho", "sutra", "boraddo", "shutro", "admin"):  # one card per installed module, Administration last
        items = [(k, d) for k, (m, d) in enabled_permissions().items() if m == mod]
        if items:
            groups[mod] = items
    return render(request, "role_edit.html", {"role": role, "groups": groups, "modules": MODULES,
                                              "all_roles": db.scalars(select(Role).order_by(Role.name)).all()})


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
    # keep permissions of modules that are not installed here (the form does not show them)
    hidden = {p for p in (role.permissions if role.id else set()) if p in PERMISSIONS and p not in enabled_permissions()}
    role.permissions = sorted(set(perms) | hidden)
    approvers, bad = [], []
    for line in str(data.get("approvers", "")).replace(",", "\n").splitlines():
        line = line.strip()
        if not line:
            continue
        kind, sep, value = line.partition(":")
        kind, value = kind.strip().lower(), value.strip()
        if not sep or kind not in SUBJECT_KINDS or not value:
            bad.append(line)
            continue
        if kind in ("email", "domain"):
            value = value.lower().lstrip("@")
        if kind == "role" and value == name:
            bad.append(line + " (a role cannot approve itself)")
            continue
        approvers.append({"kind": kind, "value": value})
    if bad:
        flash(request, "Approver lines ignored (use role:Name, group:Name, email:user@x.com or domain:x.com): " + "; ".join(bad),
              "warning")
    role.approvers_json = json.dumps(approvers)
    audit(db, user.email, "role.save", name, ",".join(sorted(perms))
          + (" approvers=" + ",".join(f"{a['kind']}:{a['value']}" for a in approvers) if approvers else ""),
          ip=client_ip(request))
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
        ("notify_admins_bell", "Bell notification for every user whose role has 'alerts.receive' (host alerts)", "bool"),
        ("notify_on_apply", "Email when profiles are applied / fail to apply", "bool"),
        ("notify_portal_changes", "Email every change made in the portal (apply, remove, disable, push, baseline) to the alert recipients", "bool"),
        ("notify_any_change", "Email on ANY iptables change made outside the portal", "bool"),
        ("notify_resolved", "Email RESOLVED when an alerted problem is fixed (agent back online, DROP back, apply ok, ...), with the same subject as the alert so it joins its email thread; the alert's bell notification turns green either way", "bool"),
        ("auto_push_now", "Push policy edits to all hosts of the policy right away, on save (recommended)", "bool"),
        ("auto_push_minutes", "If the switch above is off: auto-push edited policies after (quiet minutes, 0 = only manual Push)", "number"),
        ("approval_submit_minutes", "Submit held change requests for approval automatically after (quiet minutes, 0 = only by the Submit button)", "number"),
        ("email_timezone", "Time zone for portal pages and emails (e.g. Asia/Dhaka = UTC+6, UTC)", "text"),
        ("email_subject_template", "Email subject", "template"),
        ("email_body_template", "Email body", "textarea"),
    ]),
    ("Agent monitoring", [
        ("agent_poll_seconds", "Agent poll interval (seconds)", "number"),
        ("drop_grace_minutes", "Auto-restore when INPUT has no DROP for (minutes)", "number"),
        ("auto_restore", "Auto-restore the last good filter table when DROP is missing", "bool"),
        ("enforce_managed", "Re-apply Baak Songjom chains automatically when tampered", "bool"),
        ("agent_auto_upgrade", "Agents upgrade themselves automatically when the portal has a newer agent version (agent 1.9.0 or newer)", "bool"),
        ("offline_minutes", "Mark host offline after no contact for (minutes)", "number"),
        ("ignore_chain_regex", "Ignore changes in chains matching (regex, e.g. Docker)", "text"),
    ]),
    ("Baakkalap: remote sessions", [
        ("sutra_idle_minutes", "Close SSH / RDP / VNC sessions after this many minutes without keyboard or mouse input (0 = never)", "number"),
        ("sutra_log_default", "Tick \"keep a session log\" by default for new SSH sessions", "bool"),
        ("sutra_log_force", "Always log SSH sessions (users cannot switch the log off)", "bool"),
        ("sutra_log_keep_days", "Delete session logs older than (days, 0 = keep)", "number"),
        ("sutra_log_keep_count", "Keep at most this many session logs, oldest deleted first (0 = no limit)", "number"),
        ("sutra_sftp_max_mb", "Largest file moved through the SFTP browser (MB)", "number"),
        ("sutra_session_alert", "Email the session administrators (permission sutra.sessions.manage) when one user has this many sessions open at once (0 = off)", "number"),
    ]),
    ("Hosts: Baak Songjom and Baakkalap", [
        ("host_sync", "One host list for both modules, matched by IP address (groups, policies and access stay separate per module)",
         "choice:off=Off: each module has its own host list|names=Same IP = same name: a rename in one module follows in the other|full=Same names, and a host added in one module is added to the other"),
    ]),
    ("Server monitor", [
        ("sys_alert_cpu", "Alert when CPU use (1-minute average) reaches (%, 0 = off)", "number"),
        ("sys_alert_mem", "Alert when memory use reaches (%, 0 = off)", "number"),
        ("sys_alert_disk", "Alert when the root storage reaches (%, 0 = off)", "number"),
        ("sys_alert_repeat_minutes", "Repeat the alert while it lasts every (minutes, 0 = only once)", "number"),
    ]),
    ("Backups", [
        ("auto_backup_hours", "Automatic backup to /opt/baaknet/backups every (hours, 0 = off)", "number"),
        ("auto_backup_keep", "Keep this many automatic backups", "number"),
    ]),
    ("Login", [
        ("default_role", "Default role for new users (when allowlist entry has none)", "role"),
        ("twofa_enabled", "Force an email verification code at every password / Google sign-in (needs SMTP; "
                          "the .env break-glass admin stays exempt so you can never be locked out)", "bool"),
        ("twofa_code_minutes", "A sign-in code stays valid for (minutes)", "number"),
        ("twofa_remember_days", "\"Remember this device\" lets a browser skip the code for (days, 0 = never offer)", "number"),
    ]),
    ("SMTP", [
        ("smtp_host", "SMTP host", "text"), ("smtp_port", "SMTP port", "number"),
        ("smtp_tls", "Connection security", "choice:none=None|starttls=STARTTLS|ssl=SSL/TLS"),
        ("smtp_helo", "SMTP HELO name (e.g. your mail domain; empty = automatic)", "text"),
        ("smtp_user", "SMTP username (empty = no authentication)", "text"),
        ("smtp_password", "SMTP password (leave blank to keep)", "password"),
        ("smtp_from", "From (e.g. IPT Alert <iptalert@example.com>)", "text"),
        ("email_format", "Message format", "choice:html=HTML|text=Plain text"),
    ]),
]


SECTION_MODULE = {"Agent monitoring": "ruddho", "Baakkalap: remote sessions": "sutra",
                  "Hosts: Baak Songjom and Baakkalap": "ruddho+sutra"}


def mail_section() -> tuple:
    """3.24.3: From address and subject prefix of each running module's emails."""
    fields = []
    for m, label in MAIL_MODULES.items():
        if m == "core" or module_enabled(m):
            fields += [(f"mail_from_{m}", f"{label}: From (empty = SMTP From above)", "text"),
                       (f"mail_prefix_{m}", f"{label}: subject prefix (empty = none)", "text")]
    return ("Email per module: From and subject prefix", fields)


def settings_form() -> list:
    """Settings sections of the installed modules only (hidden sections keep their stored values)."""
    return [(sec, fields) for sec, fields in SETTINGS_FORM
            if all(module_enabled(m) for m in SECTION_MODULE.get(sec, "admin").split("+"))] + [mail_section()]


def _global_base_counts(db: Session) -> dict | None:
    """3.30.0: how many global baseline rules Baak Songjom has (None when the module is off)."""
    if not module_enabled("ruddho"):
        return None
    from .modules.ruddho.baseline import load_global
    g = load_global(db)
    return {c: len(g[c]) for c in g}


def _tls_ctx() -> dict:
    from . import tls_cert
    return {"https": config.public_url.startswith("https"), "info": tls_cert.describe(), "can_write": tls_cert.can_write(),
            "backup": tls_cert.has_backup(), "host": tls_cert.portal_host()}


@router.get("/admin/settings")
def settings_page(request: Request, user: User = Depends(require("settings.manage")),
                  db: Session = Depends(get_db)):
    values = {k: get_setting(db, k) for k in SETTING_DEFAULTS}
    for k in ("email_subject_template", "email_body_template"):
        values[k] = values[k] or SETTING_DEFAULTS[k]
    outbox = db.scalars(select(EmailOutbox).order_by(EmailOutbox.id.desc()).limit(10)).all()
    try:
        sync_skipped = json.loads(values.get("host_sync_skipped") or "[]")
    except ValueError:
        sync_skipped = []
    return render(request, "settings.html", {
        "global_base": _global_base_counts(db),
        "form": settings_form(), "values": values, "sync_skipped": sync_skipped, "roles": db.scalars(select(Role).order_by(Role.name)).all(),
        "recipients": alert_recipients(db), "outbox": outbox, **_notify_ctx(db),
        "mail_modules": [(k, v) for k, v in MAIL_MODULES.items() if k == "core" or module_enabled(k)],
        "mod_installed": [(k, MODULES[k]) for k in ("ruddho", "sutra", "boraddo", "shutro") if k in config.installed_modules],
        "tls": _tls_ctx(), "mod_on": config.modules, "winbox_installed": bool(config.winbox_installed), "winbox_on": bool(config.winbox_gateway),
    })


@router.post("/admin/settings/modules")
async def settings_modules(request: Request, user: User = Depends(require("settings.manage")),
                           db: Session = Depends(get_db)):
    """3.20.0: switch installed modules (and the WinBox gateway) on or off without the installer. Superadmins only."""
    data = await form_data(request)
    if not user.is_superadmin:
        flash(request, "Only a superadmin can switch modules on or off.", "danger")
        return back("/admin/settings#modules")
    off = sorted(k for k in config.installed_modules if data.get(f"on_{k}") != "on")
    before_off = sorted(config.installed_modules - config.modules)
    set_setting(db, "modules_off", ",".join(off))
    wb = "true" if data.get("winbox") == "on" else "false"
    if config.winbox_installed:
        set_setting(db, "winbox_enabled", wb)
    audit(db, user.email, "settings.modules", "modules",
          f"on: {', '.join(sorted(config.installed_modules - set(off))) or 'none'}; off: {', '.join(off) or 'none'}"
          + (f"; WinBox gateway {'on' if wb == 'true' else 'off'}" if config.winbox_installed else ""), ip=client_ip(request))
    db.commit()
    config.forget_switches()
    flash(request, "Modules saved: " + (", ".join(MODULES[k]["title"] for k in sorted(config.modules)) or "Administration only")
          + ". Switched-off modules keep their data and come back as they were when switched on again."
          + (" The background worker follows within a minute." if off != before_off else ""))
    return back("/admin/settings#modules")


@router.post("/admin/settings/certificate")
async def settings_certificate(request: Request, user: User = Depends(require("settings.manage")),
                               db: Session = Depends(get_db)):
    """3.42.0: install the portal's own TLS certificate (certificate file(s) + private key). Superadmins only."""
    from . import tls_cert
    from .web import form_with_files
    fields, files = await form_with_files(request, multi=True)
    if not user.is_superadmin:
        flash(request, "Only a superadmin can change the certificate.", "danger")
        return back("/admin/settings#certificate")
    action = str(fields.get("action", "install"))
    try:
        if action == "revert":
            tls_cert.revert()
            audit(db, user.email, "settings.certificate", "revert", "previous certificate restored", ip=client_ip(request))
            db.commit()
            flash(request, "The previous certificate is back. The web server reloads it within about 30 seconds.")
            return back("/admin/settings#certificate")
        certs = [b for _, b in (files.get("certs") or []) if b]
        keys = [b for _, b in (files.get("key") or []) if b]
        if not certs or not keys:
            raise tls_cert.CertError("Choose the certificate file(s) and the private key file.")
        if sum(len(b) for b in certs) > 200_000 or len(keys[0]) > 20_000:
            raise tls_cert.CertError("The files are too large for a certificate.")
        built = tls_cert.build(certs, keys[0], force=fields.get("force") == "on")
        note = tls_cert.install(built)
    except tls_cert.CertError as e:
        flash(request, str(e), "danger")
        return back("/admin/settings#certificate")
    audit(db, user.email, "settings.certificate", "install", built["info"], ip=client_ip(request))
    db.commit()
    flash(request, "Certificate installed: " + built["info"] + ". The web server reloads it within about 30 seconds "
          "(press Ctrl+F5 afterwards). Agents 1.10.0+ switch to the system trust store by themselves." + note)
    for w in built["warnings"]:
        flash(request, w, "warning")
    return back("/admin/settings#certificate")


# ------------------------------------------------- notification rules + messages (3.19.0)
RULE_SEVERITIES = ("critical", "warning", "approval", "info", "success")
CHANNELS = {"bell": "Bell", "email": "Email", "both": "Bell + email"}


def _notify_ctx(db: Session) -> dict:
    from .models import NotifyRule
    ctx = {"rules": db.scalars(select(NotifyRule).order_by(NotifyRule.id)).all(), "rule_sevs": RULE_SEVERITIES,
           "channels": CHANNELS, "host_groups": {}, "hosts_by_id": {}, "msg_choices": None}
    if module_enabled("ruddho"):
        from .models import HostGroup
        ctx["host_groups"] = {g.id: g for g in db.scalars(select(HostGroup).order_by(HostGroup.name))}
        ctx["hosts_by_id"] = {h.id: h for h in db.scalars(select(Host).order_by(Host.name))}
    users = [u for u in db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.email))]
    ctx["msg_choices"] = {"roles": db.scalars(select(Role).order_by(Role.name)).all(),
                          "groups": db.scalars(select(UserGroup).order_by(UserGroup.name)).all(), "users": users}
    return ctx


def _id_list(data: dict, key: str) -> list[int]:
    v = data.get(key, [])
    return sorted({int(x) for x in ([v] if isinstance(v, str) else v) if str(x).isdigit()})


@router.post("/admin/settings/notify-rules")
async def notify_rule_save(request: Request, user: User = Depends(require("settings.manage")),
                           db: Session = Depends(get_db)):
    from .core import parse_subject
    from .models import NotifyRule
    data = await form_data(request)
    rid = str(data.get("id", ""))
    if rid.isdigit() and data.get("action") in ("delete", "toggle"):
        r = db.get(NotifyRule, int(rid))
        if r is not None:
            if data["action"] == "delete":
                db.delete(r)
            else:
                r.enabled = not r.enabled
            audit(db, user.email, f"notify_rule.{data['action']}", f"{r.subject_kind}:{r.subject_value}", ip=client_ip(request))
            db.commit()
        return back("/admin/settings#notifyRules")
    kind, value = parse_subject(data)
    sevs = [x for x in RULE_SEVERITIES if x in (data.get("severities[]") if isinstance(data.get("severities[]"), list)
                                                 else [data.get("severities[]", "")])]
    scope = data.get("host_scope", "all") if data.get("host_scope") in ("all", "groups", "hosts") else "all"
    gids, hids = _id_list(data, "group_ids[]"), _id_list(data, "host_ids[]")
    channel = data.get("channel") if data.get("channel") in CHANNELS else "both"
    if not kind or not sevs:
        flash(request, "Choose who and at least one severity.", "danger")
        return back("/admin/settings#notifyRules")
    if (scope == "groups" and not gids) or (scope == "hosts" and not hids):
        flash(request, "Tick the host groups / hosts for this rule, or choose 'all hosts'.", "danger")
        return back("/admin/settings#notifyRules")
    r = NotifyRule(subject_kind=kind, subject_value=value, severities=",".join(sevs), host_scope=scope,
                   group_ids=",".join(map(str, gids)) if scope == "groups" else "",
                   host_ids=",".join(map(str, hids)) if scope == "hosts" else "", channel=channel,
                   created_by=user.email)
    db.add(r)
    audit(db, user.email, "notify_rule.add", f"{kind}:{value}", f"{r.severities} · {scope} · {channel}", ip=client_ip(request))
    db.commit()
    flash(request, f"Notification rule added for {kind} {value}.")
    return back("/admin/settings#notifyRules")


@router.post("/admin/settings/message")
async def send_message(request: Request, user: User = Depends(require("settings.manage")),
                       db: Session = Depends(get_db)):
    """Send a text to users / user groups / roles as a bell notification, an email, or both."""
    from .core import notify, queue_email, subject_matches_user
    data = await form_data(request)
    title = str(data.get("title", "")).strip()[:200]
    body = str(data.get("body", "")).replace("\r\n", "\n").strip()[:20000]
    sev = data.get("severity") if data.get("severity") in RULE_SEVERITIES else "info"
    channel = data.get("channel") if data.get("channel") in CHANNELS else "both"
    picks = data.get("to[]", [])
    picks = [picks] if isinstance(picks, str) else picks
    subjects = [p.split(":", 1) for p in picks if ":" in p and p.split(":", 1)[0] in ("role", "group", "email")]
    if not title or not subjects:
        flash(request, "Write a title and choose at least one user, user group or role.", "danger")
        return back("/admin/settings#sendMessage")
    users = [u for u in db.scalars(select(User).where(User.is_active.is_(True)))
             if any(subject_matches_user(k, v, u) for k, v in subjects)]
    if not users:
        flash(request, "Nobody active matches those choices.", "warning")
        return back("/admin/settings#sendMessage")
    n_bell = n_mail = 0
    text = body + f"\n\n— {user.name or user.email} ({user.email}) via {config.app_name}"
    if channel in ("bell", "both"):
        link = str(data.get("link", "")).strip()[:255]
        if not (link.startswith("/") and not link.startswith("//")) and not link.startswith("https://"):
            link = "/notifications"
        n_bell = notify(db, [u.email for u in users], sev, title, text, link)
    if channel in ("email", "both"):
        to = sorted({u.email.lower() for u in users if "@" in u.email and not u.email.endswith("@local")})
        for i in range(0, len(to), 50):   # at most 50 addresses per email
            queue_email(db, title, text, to=to[i:i + 50])
        n_mail = len(to)
    audit(db, user.email, "message.send", ", ".join(picks)[:255], f"[{sev}/{channel}] {title}: {body[:1500]}",
          ip=client_ip(request))
    db.commit()
    flash(request, f"Message sent: {n_bell} bell notification(s), {n_mail} email address(es)"
                   + (" (emails go out within a minute)" if n_mail else "") + ".")
    return back("/admin/settings#sendMessage")


@router.post("/admin/settings")
async def settings_save(request: Request, user: User = Depends(require("settings.manage")),
                        db: Session = Depends(get_db)):
    data = await form_data(request)
    for _, fields in settings_form():
        for key, _, kind in fields:
            if kind == "bool":
                if f"has_{key}" not in data:   # 3.43.2: a page opened before an upgrade has no such switch: leave it alone
                    continue
                set_setting(db, key, "true" if data.get(key) == "on" else "false")
            elif kind == "password":
                if data.get(key):
                    set_setting(db, key, data[key])
            elif kind == "number":
                v = data.get(key, "").strip()
                if v.isdigit():
                    set_setting(db, key, v)
            elif kind.startswith("choice:"):
                allowed = [c.split("=", 1)[0] for c in kind[7:].split("|")]
                if data.get(key) in allowed:
                    set_setting(db, key, data[key])
            elif kind == "textarea":
                v = data.get(key, "").replace("\r\n", "\n").strip("\n")
                set_setting(db, key, (v + "\n") if v else "")
            else:
                v = data.get(key, "").strip()
                if key.startswith("mail_from_") and v and "@" not in parseaddr(v)[1]:
                    flash(request, f"'{v}' is not an email address; kept the previous From.", "warning")
                    continue
                if key == "ignore_chain_regex" and v:
                    try:
                        re.compile(v)
                    except re.error:
                        flash(request, "Ignore regex is invalid; kept the previous value.", "warning")
                        continue
                set_setting(db, key, v)
    audit(db, user.email, "settings.update", ip=client_ip(request))
    db.commit()
    from .core import _TZ_CACHE
    _TZ_CACHE["at"] = 0.0  # time zone change shows at once
    flash(request, "Settings saved. Agents pick up monitoring settings on their next poll.")
    return back("/admin/settings")


@router.post("/admin/settings/test-email")
async def settings_test_email(request: Request, user: User = Depends(require("settings.manage")),
                              db: Session = Depends(get_db)):
    data = await form_data(request)
    from .core import mail_from, mail_prefix
    module = data.get("module") if data.get("module") in MAIL_MODULES else "core"
    to = alert_recipients(db)
    if not to:
        flash(request, "No recipients: add notification emails or give a role 'alerts.receive'.", "warning")
        return back("/admin/settings")
    try:
        pre, sender = mail_prefix(db, module), mail_from(db, module)
        smtp_send(db, to, f"{pre} Test email ({MAIL_MODULES[module]})".strip(),
                  f"Test email sent by {user.email} from {config.public_url}.\nSMTP: {smtp_target(db)}\n"
                  f"Module: {MAIL_MODULES[module]}\nFrom: {sender}", sender=sender)
        flash(request, f"Test email ({MAIL_MODULES[module]}, From {sender}) sent to {', '.join(to)} via {smtp_target(db)}.")
    except Exception as exc:  # noqa: BLE001
        text = str(exc)
        hint = ""
        if "Relay access denied" in text or "relay" in text.lower() and ("454" in text or "554" in text):
            hint = (" The mail server refuses to relay for this server's IP address. Ask the mail admin to allow "
                    "this server's IP (as Zabbix's is) or set an SMTP username and password. "
                    "The From address does not matter.")
        elif "Connection refused" in text or "Errno 111" in text:
            hint = " Nothing listens on that host/port; check the port (25, 587 or 465) and the firewall."
        flash(request, f"Sending failed via {smtp_target(db)}: {text}{hint}", "danger")
    return back("/admin/settings")


@router.post("/admin/settings/retry-failed")
async def settings_retry_failed(request: Request, user: User = Depends(require("settings.manage")),
                                db: Session = Depends(get_db)):
    await form_data(request)
    rows = db.scalars(select(EmailOutbox).where(EmailOutbox.status == "failed")).all()
    for r in rows:
        r.status, r.attempts, r.last_error = "pending", 0, ""
    audit(db, user.email, "settings.retry_failed_emails", str(len(rows)), ip=client_ip(request))
    db.commit()
    flash(request, f"{len(rows)} failed email(s) queued again; the worker retries within 20 s.")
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
