"""Baak Ruddho web pages: target hosts, whitelist profiles, applying profiles to hosts."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import secrets

from fastapi import APIRouter, Depends, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...config import config
from ...core import audit, email_matches_domain
from ...db import get_db
from ...models import Host, HostEvent, HostProfile, Profile, ProfileEditor, ProfileRule, Role, User, utcnow
from ...rbac import user_permissions
from ...web import PermissionDenied, client_ip, flash, form_data, render, require
from .rules import (PROTOCOLS, TABLE_CHAINS, RuleError, build_desired, chain_name, make_slug,
                    preview_commands, profile_snapshot, rule_comment, ssh_allowed, validate_rule)

router = APIRouter(prefix="/ruddho")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
ENROLL_TTL_HOURS = 24


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, 303)


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def log(db, request, user, action, target, details=""):
    audit(db, user.email, action, target, details, module="ruddho", ip=client_ip(request))


def can_edit_profile(user: User, profile: Profile) -> bool:
    perms = user_permissions(user)
    if "ruddho.profiles.edit_all" in perms:
        return True
    if "ruddho.profiles.edit" in perms and profile.created_by == user.email:
        return True
    for e in profile.editors:  # ACL granted by an admin works even without the global edit permission
        if e.kind == "email" and e.value == user.email:
            return True
        if e.kind == "domain" and email_matches_domain(user.email, e.value):
            return True
        if e.kind == "role" and user.role and user.role.name == e.value:
            return True
    return False


def bump_profile(profile: Profile, user: User) -> None:
    profile.version += 1
    profile.updated_by, profile.updated_at = user.email, utcnow()


def bump_host(host: Host, user: User) -> None:
    host.desired_revision += 1
    host.last_change_by = user.email


def new_enroll_token(host: Host) -> str:
    token = secrets.token_urlsafe(24)
    host.enroll_token_hash = sha(token)
    host.enroll_expires = utcnow() + dt.timedelta(hours=ENROLL_TTL_HOURS)
    return token


def enroll_command(token: str) -> str:
    insecure = "k" if config.public_url.startswith("https") else ""
    return (f"curl -fsSL{insecure} '{config.public_url}/agent/install.sh?token={token}' | sudo bash")


# ===================================================================== hosts
@router.get("/hosts")
def hosts(request: Request, user: User = Depends(require("ruddho.hosts.view")), db: Session = Depends(get_db)):
    rows = db.scalars(select(Host).order_by(Host.name)).all()
    return render(request, "ruddho/hosts.html", {"hosts": rows})


@router.post("/hosts")
async def host_create(request: Request, user: User = Depends(require("ruddho.hosts.manage")),
                      db: Session = Depends(get_db)):
    data = await form_data(request)
    name, ip = data.get("name", "").strip(), data.get("ip", "").strip()
    if not NAME_RE.match(name):
        flash(request, "Host name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
        return back("/ruddho/hosts")
    import ipaddress
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        flash(request, f"'{ip}' is not a valid IP address.", "danger")
        return back("/ruddho/hosts")
    if db.scalar(select(Host).where(Host.name == name)):
        flash(request, "A host with that name already exists.", "danger")
        return back("/ruddho/hosts")
    host = Host(name=name, ip=ip, description=data.get("description", "").strip()[:255], created_by=user.email)
    token = new_enroll_token(host)
    db.add(host)
    db.flush()
    log(db, request, user, "host.create", name, ip)
    db.commit()
    request.session[f"enroll_{host.id}"] = token
    flash(request, "Host added. Run the enrollment command on it to install the agent.")
    return back(f"/ruddho/hosts/{host.id}")


def _host(db, hid) -> Host:
    host = db.get(Host, hid)
    if host is None:
        raise PermissionDenied("Host not found.")
    return host


@router.get("/hosts/{hid}")
def host_detail(hid: int, request: Request, user: User = Depends(require("ruddho.hosts.view")),
                db: Session = Depends(get_db)):
    host = _host(db, hid)
    assigned = {a.profile_id for a in host.assignments}
    available = [p for p in db.scalars(select(Profile).order_by(Profile.name)) if p.id not in assigned]
    events = db.scalars(select(HostEvent).where(HostEvent.host_id == hid)
                        .order_by(HostEvent.id.desc()).limit(50)).all()
    token = request.session.pop(f"enroll_{hid}", None)
    return render(request, "ruddho/host_detail.html", {
        "host": host, "available": available, "events": events, "status": host.last_status,
        "enroll_cmd": enroll_command(token) if token else None,
        "preview": preview_commands(host),
        "ssh_ok": ssh_allowed(host),
        "chain_name": chain_name,
    })


@router.get("/hosts/{hid}/ruleset", response_class=PlainTextResponse)
def host_ruleset(hid: int, user: User = Depends(require("ruddho.hosts.view")), db: Session = Depends(get_db)):
    host = _host(db, hid)
    return host.last_ruleset or "# The agent has not reported a ruleset yet."


@router.post("/hosts/{hid}/edit")
async def host_edit(hid: int, request: Request, user: User = Depends(require("ruddho.hosts.manage")),
                    db: Session = Depends(get_db)):
    data = await form_data(request)
    host = _host(db, hid)
    name = data.get("name", "").strip()
    if NAME_RE.match(name) and not db.scalar(select(Host).where(Host.name == name, Host.id != hid)):
        host.name = name
    host.ip = data.get("ip", host.ip).strip() or host.ip
    host.description = data.get("description", "").strip()[:255]
    log(db, request, user, "host.edit", host.name)
    db.commit()
    flash(request, "Host updated.")
    return back(f"/ruddho/hosts/{hid}")


@router.post("/hosts/{hid}/enroll-token")
async def host_token(hid: int, request: Request, user: User = Depends(require("ruddho.hosts.manage")),
                     db: Session = Depends(get_db)):
    await form_data(request)
    host = _host(db, hid)
    token = new_enroll_token(host)
    log(db, request, user, "host.enroll_token", host.name, "new token; previous agent key revoked on enroll")
    db.commit()
    request.session[f"enroll_{hid}"] = token
    flash(request, f"New enrollment command generated (valid {ENROLL_TTL_HOURS}h).")
    return back(f"/ruddho/hosts/{hid}")


@router.post("/hosts/{hid}/delete")
async def host_delete(hid: int, request: Request, user: User = Depends(require("ruddho.hosts.manage")),
                      db: Session = Depends(get_db)):
    await form_data(request)
    host = _host(db, hid)
    log(db, request, user, "host.delete", host.name)
    db.delete(host)
    db.commit()
    flash(request, "Host deleted. Uninstall the agent on it with: sudo /opt/baakruddho/uninstall.sh")
    return back("/ruddho/hosts")


@router.post("/hosts/{hid}/apply")
async def host_apply(hid: int, request: Request, user: User = Depends(require("ruddho.apply")),
                     db: Session = Depends(get_db)):
    data = await form_data(request)
    host = _host(db, hid)
    ids = data.get("profile_ids[]", [])
    ids = [ids] if isinstance(ids, str) else ids
    n = _apply_profiles(db, request, user, host, [int(i) for i in ids if str(i).isdigit()])
    db.commit()
    if not ids:
        flash(request, "Tick at least one profile to apply.", "warning")
    else:
        flash(request, f"{n} profile(s) queued for {host.name}. The agent applies them on its next poll.")
    if n and host.baseline_drop != "off" and not ssh_allowed(host):
        flash(request, "Warning: no applied profile allows SSH (tcp/22). With the default DROP active, new SSH "
              "sessions will be dropped.", "warning")
    return back(f"/ruddho/hosts/{hid}")


def _apply_profiles(db, request, user, host: Host, profile_ids: list[int]) -> int:
    pos = max([a.position for a in host.assignments] or [0])
    count = 0
    for pid in profile_ids:
        profile = db.get(Profile, pid)
        if profile is None or any(a.profile_id == pid for a in host.assignments):
            continue
        if not profile.rules:
            flash(request, f"Profile '{profile.name}' has no rules; skipped.", "warning")
            continue
        pos += 1
        host.assignments.append(HostProfile(
            profile=profile, position=pos, applied_version=profile.version,
            snapshot_json=json.dumps(profile_snapshot(profile)), applied_by=user.email))
        log(db, request, user, "profile.apply", f"{profile.name} -> {host.name}", f"v{profile.version}")
        count += 1
    if count:
        bump_host(host, user)
    return count


@router.post("/hosts/{hid}/assignments/{aid}/{action}")
async def assignment_action(hid: int, aid: int, action: str, request: Request,
                            user: User = Depends(require("ruddho.apply")), db: Session = Depends(get_db)):
    await form_data(request)
    host = _host(db, hid)
    a = next((x for x in host.assignments if x.id == aid), None)
    if a is None:
        return back(f"/ruddho/hosts/{hid}")
    ordered = sorted(host.assignments, key=lambda x: (x.position, x.id))
    if action == "remove":
        host.assignments.remove(a)
        log(db, request, user, "profile.remove", f"{a.profile.name} -> {host.name}")
        flash(request, f"Removing '{a.profile.name}' from {host.name}: its chains are deleted on next poll.")
    elif action in ("up", "down"):
        i = ordered.index(a)
        j = i - 1 if action == "up" else i + 1
        if 0 <= j < len(ordered):
            ordered[i], ordered[j] = ordered[j], ordered[i]
        for k, x in enumerate(ordered, 1):
            x.position = k
        log(db, request, user, "profile.reorder", host.name, action)
    elif action == "push":
        a.snapshot_json = json.dumps(profile_snapshot(a.profile))
        a.applied_version, a.applied_by, a.applied_at = a.profile.version, user.email, utcnow()
        log(db, request, user, "profile.push", f"{a.profile.name} -> {host.name}", f"v{a.profile.version}")
        flash(request, f"Pushing latest '{a.profile.name}' (v{a.profile.version}) to {host.name}.")
    else:
        return back(f"/ruddho/hosts/{hid}")
    bump_host(host, user)
    db.commit()
    return back(f"/ruddho/hosts/{hid}")


@router.post("/hosts/{hid}/baseline")
async def host_baseline(hid: int, request: Request, user: User = Depends(require("ruddho.apply")),
                        db: Session = Depends(get_db)):
    data = await form_data(request)
    host = _host(db, hid)
    mode = data.get("baseline_drop", "auto")
    host.baseline_drop = mode if mode in ("auto", "always", "off") else "auto"
    host.base_established = data.get("base_established") == "on"
    host.base_loopback = data.get("base_loopback") == "on"
    host.base_icmp = data.get("base_icmp") == "on"
    host.base_portal = data.get("base_portal") == "on"
    bump_host(host, user)
    log(db, request, user, "host.baseline", host.name,
        f"drop={host.baseline_drop} established={host.base_established} lo={host.base_loopback} icmp={host.base_icmp}")
    db.commit()
    flash(request, "Baseline saved. The agent applies it on its next poll.")
    if host.baseline_drop != "off" and not ssh_allowed(host):
        flash(request, "Warning: no applied profile allows SSH (tcp/22) in INPUT. Once the default DROP is "
              "active, NEW SSH sessions to this host will be dropped (open sessions stay up).", "warning")
    return back(f"/ruddho/hosts/{hid}")


@router.post("/hosts/{hid}/resync")
async def host_resync(hid: int, request: Request, user: User = Depends(require("ruddho.apply")),
                      db: Session = Depends(get_db)):
    await form_data(request)
    host = _host(db, hid)
    bump_host(host, user)
    log(db, request, user, "host.resync", host.name)
    db.commit()
    flash(request, "Re-apply requested. The agent rebuilds all Baak Ruddho chains on its next poll.")
    return back(f"/ruddho/hosts/{hid}")


@router.get("/events")
def events_page(request: Request, severity: str = "", page: int = 1,
                user: User = Depends(require("ruddho.hosts.view")), db: Session = Depends(get_db)):
    stmt = select(HostEvent)
    if severity:
        stmt = stmt.where(HostEvent.severity == severity)
    rows = db.scalars(stmt.order_by(HostEvent.id.desc()).offset((page - 1) * 100).limit(101)).all()
    return render(request, "ruddho/events.html",
                  {"events": rows[:100], "page": page, "has_next": len(rows) > 100, "severity": severity})


@router.get("/events/{eid}", response_class=PlainTextResponse)
def event_detail(eid: int, user: User = Depends(require("ruddho.hosts.view")), db: Session = Depends(get_db)):
    e = db.get(HostEvent, eid)
    if e is None:
        return "not found"
    who = f"Who: {e.actor}\n" if e.actor else ""
    return f"{e.ts} [{e.severity}] {e.host.name}: {e.type}\n{e.message}\n{who}\n{e.details}"


# ================================================================== profiles
@router.get("/profiles")
def profiles(request: Request, user: User = Depends(require("ruddho.profiles.view")),
             db: Session = Depends(get_db)):
    rows = db.scalars(select(Profile).order_by(Profile.name)).all()
    return render(request, "ruddho/profiles.html", {"profiles": rows})


@router.post("/profiles")
async def profile_create(request: Request, user: User = Depends(require("ruddho.profiles.create")),
                         db: Session = Depends(get_db)):
    data = await form_data(request)
    name = data.get("name", "").strip()
    if not NAME_RE.match(name):
        flash(request, "Profile name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
        return back("/ruddho/profiles")
    try:
        slug = make_slug(name)
    except RuleError as exc:
        flash(request, str(exc), "danger")
        return back("/ruddho/profiles")
    if db.scalar(select(Profile).where((Profile.name == name) | (Profile.slug == slug))):
        flash(request, f"A profile with that name (chain id {slug}) already exists.", "danger")
        return back("/ruddho/profiles")
    p = Profile(name=name, slug=slug, description=data.get("description", "").strip()[:255],
                created_by=user.email, updated_by=user.email)
    db.add(p)
    db.flush()
    log(db, request, user, "profile.create", name)
    db.commit()
    flash(request, f"Profile '{name}' created. Add its whitelist rules below.")
    return back(f"/ruddho/profiles/{p.id}")


def _profile(db, pid) -> Profile:
    p = db.get(Profile, pid)
    if p is None:
        raise PermissionDenied("Profile not found.")
    return p


def _editable(user, profile):
    if not can_edit_profile(user, profile):
        raise PermissionDenied("You are not allowed to edit this profile. Ask an admin to add you to its editors.")


@router.get("/profiles/{pid}")
def profile_detail(pid: int, request: Request, edit: int | None = None,
                   user: User = Depends(require("ruddho.profiles.view")), db: Session = Depends(get_db)):
    p = _profile(db, pid)
    assigned_host_ids = {a.host_id for a in p.assignments}
    perms = user_permissions(user)
    return render(request, "ruddho/profile_detail.html", {
        "p": p, "can_edit": can_edit_profile(user, p), "edit_rule": next((r for r in p.rules if r.id == edit), None),
        "can_acl": "ruddho.profiles.edit_all" in perms,
        "tables": TABLE_CHAINS, "protocols": PROTOCOLS, "today": dt.date.today().isoformat(),
        "comment": rule_comment, "chain_name": chain_name,
        "hosts": [h for h in db.scalars(select(Host).order_by(Host.name)) if h.id not in assigned_host_ids],
        "roles": db.scalars(select(Role).order_by(Role.name)).all(),
    })


@router.post("/profiles/{pid}/edit")
async def profile_edit(pid: int, request: Request, user: User = Depends(require("ruddho.profiles.view")),
                       db: Session = Depends(get_db)):
    data = await form_data(request)
    p = _profile(db, pid)
    _editable(user, p)
    p.description = data.get("description", "").strip()[:255]
    bump_profile(p, user)
    log(db, request, user, "profile.edit", p.name)
    db.commit()
    flash(request, "Profile updated.")
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/{pid}/rules")
async def rule_save(pid: int, request: Request, user: User = Depends(require("ruddho.profiles.view")),
                    db: Session = Depends(get_db)):
    data = await form_data(request)
    p = _profile(db, pid)
    _editable(user, p)
    try:
        values = validate_rule(data)
    except RuleError as exc:
        flash(request, str(exc), "danger")
        return back(f"/ruddho/profiles/{pid}")
    rid = int(data["rule_id"]) if data.get("rule_id", "").isdigit() else None
    rule = next((r for r in p.rules if r.id == rid), None) if rid else None
    if rule is None:
        rule = ProfileRule(created_by=user.email, position=max([r.position for r in p.rules] or [0]) + 1)
        p.rules.append(rule)
        action = "rule.add"
    else:
        action = "rule.edit"
    for k, v in values.items():
        setattr(rule, k, v)
    bump_profile(p, user)
    log(db, request, user, action, p.name, json.dumps(values, default=str))
    db.commit()
    outdated = sum(1 for a in p.assignments)
    msg = "Rule saved."
    if outdated:
        msg += f" Profile is applied on {outdated} host(s): use 'Push to all hosts' to deploy the change."
    flash(request, msg)
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/{pid}/rules/{rid}/{action}")
async def rule_action(pid: int, rid: int, action: str, request: Request,
                      user: User = Depends(require("ruddho.profiles.view")), db: Session = Depends(get_db)):
    await form_data(request)
    p = _profile(db, pid)
    _editable(user, p)
    rule = next((r for r in p.rules if r.id == rid), None)
    if rule is None:
        return back(f"/ruddho/profiles/{pid}")
    if action == "delete":
        p.rules.remove(rule)
    elif action in ("up", "down"):
        ordered = list(p.rules)
        i = ordered.index(rule)
        j = i - 1 if action == "up" else i + 1
        if 0 <= j < len(ordered):
            ordered[i], ordered[j] = ordered[j], ordered[i]
        for k, r in enumerate(ordered, 1):
            r.position = k
    bump_profile(p, user)
    log(db, request, user, f"rule.{action}", p.name, f"rule {rid}")
    db.commit()
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/{pid}/editors")
async def editor_add(pid: int, request: Request, user: User = Depends(require("ruddho.profiles.edit_all")),
                     db: Session = Depends(get_db)):
    data = await form_data(request)
    p = _profile(db, pid)
    kind, value = data.get("kind", ""), data.get("value", "").strip()
    if kind not in ("role", "email", "domain") or not value:
        flash(request, "Choose a type and a value.", "danger")
        return back(f"/ruddho/profiles/{pid}")
    if kind != "role":
        value = value.lower().lstrip("@")
    p.editors.append(ProfileEditor(kind=kind, value=value))
    log(db, request, user, "profile.editor_add", p.name, f"{kind}:{value}")
    db.commit()
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/{pid}/editors/{eid}/delete")
async def editor_delete(pid: int, eid: int, request: Request,
                        user: User = Depends(require("ruddho.profiles.edit_all")), db: Session = Depends(get_db)):
    await form_data(request)
    p = _profile(db, pid)
    e = next((x for x in p.editors if x.id == eid), None)
    if e:
        p.editors.remove(e)
        log(db, request, user, "profile.editor_remove", p.name, f"{e.kind}:{e.value}")
        db.commit()
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/{pid}/push")
async def profile_push(pid: int, request: Request, user: User = Depends(require("ruddho.apply")),
                       db: Session = Depends(get_db)):
    await form_data(request)
    p = _profile(db, pid)
    snap = json.dumps(profile_snapshot(p))
    n = 0
    for a in p.assignments:
        if a.applied_version != p.version:
            a.snapshot_json, a.applied_version, a.applied_by, a.applied_at = snap, p.version, user.email, utcnow()
            bump_host(a.host, user)
            n += 1
    log(db, request, user, "profile.push_all", p.name, f"v{p.version} to {n} host(s)")
    db.commit()
    flash(request, f"Pushed v{p.version} of '{p.name}' to {n} host(s).")
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/{pid}/delete")
async def profile_delete(pid: int, request: Request, user: User = Depends(require("ruddho.profiles.delete")),
                         db: Session = Depends(get_db)):
    await form_data(request)
    p = _profile(db, pid)
    for a in list(p.assignments):
        bump_host(a.host, user)
    log(db, request, user, "profile.delete", p.name, f"removed from {len(p.assignments)} host(s)")
    db.delete(p)
    db.commit()
    flash(request, "Profile deleted and removed from all hosts.")
    return back("/ruddho/profiles")


__all__ = ["router", "build_desired", "func"]
