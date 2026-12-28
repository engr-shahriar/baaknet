"""Core portal pages: dashboard, login allowlist, users, roles, audit (settings: settings_routes.py)."""
from __future__ import annotations

import json
import re

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import config
from .core import SUBJECT_KINDS, audit, get_int, get_setting, normalize_domain, queue_email
from .db import get_db
from .models import AccessGrant, AccessRule, AuditLog, Host, ProfileEditor, Role, User, UserGroup
from .passwords import hash_password, password_problem
from .rbac import MODULES, PERMISSIONS, SETTINGS_CARD, SUPERADMIN_GRANTS, enabled_permissions, module_enabled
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
        if r.permissions & SUPERADMIN_GRANTS and not user.is_superadmin:
            raise ValueError(f"Only a superadmin can give new users the role {r.name} (login allowlist, branding, modules, certificate or high availability permission).")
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
    if _reserved_refused(request, db, user, _reserved(new)):
        return back("/admin/users")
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


def _reserved(target: User) -> set[str]:
    """Permissions only a superadmin can hand out that this user holds through roles and user groups."""
    return {p for r in target.roles for p in r.permissions if p in SUPERADMIN_GRANTS}


def _reserved_refused(request: Request, db: Session, user: User, new: set[str]) -> bool:
    if user.is_superadmin or not new:
        return False
    db.rollback()
    flash(request, f"Not saved: only a superadmin can give someone a role or user group with {', '.join(sorted(new))}.", "danger")
    return True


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
    before = _reserved(target)
    if "roles_sent" in data:   # 3.19.0: several roles (ticks) + user groups on the Users page
        _set_roles(db, target, data)
        if "groups_sent" in data:
            gids = data.get("group_ids[]", [])
            gids = {int(x) for x in ([gids] if isinstance(gids, str) else gids) if str(x).isdigit()}
            target.groups = [g for g in db.scalars(select(UserGroup).order_by(UserGroup.name)) if g.id in gids]
    else:
        target.role = db.get(Role, int(data["role_id"])) if str(data.get("role_id") or "").isdigit() else None
        target.role_id = target.role.id if target.role else None
    if _reserved_refused(request, db, user, _reserved(target) - before):
        return back("/admin/users")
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
    if any(r.permissions & SUPERADMIN_GRANTS for r in roles) and not user.is_superadmin:
        flash(request, "Only a superadmin can give a group a role with the login allowlist, branding, modules, certificate or high availability permission.", "danger")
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
    for mod in ("ruddho", "sutra", "boraddo", "shutro", "admin", "settings"):  # one card per installed module, Administration last
        items = [(k, d) for k, (m, d) in enabled_permissions().items() if m == mod]
        if items:
            groups[mod] = items
    return render(request, "role_edit.html", {"role": role, "groups": groups, "modules": {**MODULES, "settings": SETTINGS_CARD},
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
    role = db.get(Role, rid) if rid else None
    refused = set() if user.is_superadmin else set(perms) & SUPERADMIN_GRANTS - (role.permissions if role else set())
    if refused:
        perms = [p for p in perms if p not in refused]
        flash(request, f"Only a superadmin can grant {', '.join(sorted(refused))}.", "warning")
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
