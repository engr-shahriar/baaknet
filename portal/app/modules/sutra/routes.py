"""IlmAIS AccessHub pages, JSON helpers and the two WebSocket endpoints (SSH, Guacamole)."""
from __future__ import annotations

import datetime as dt
import io
import os
import re
import uuid
import zipfile

from fastapi import APIRouter, Depends, Request, WebSocket
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ... import hostsync
from ...config import config
from ...core import audit, get_bool, get_int, parse_subject, subject_matches_user
from ...db import SessionLocal, get_db
from ...models import SutraCredential, SutraGrant, SutraHost, SutraHostGroup, SutraSession, User, utcnow
from ...rbac import user_permissions
from ...web import PermissionDenied, client_ip, current_user, flash, form_data, form_with_files, render, require
from . import logs, vault
from .access import LEVELS, PROTOCOLS, SutraAccess
from .csvio import SECURITY, export_csv, import_csv, valid_address
from .live import LIVE

router = APIRouter(prefix="/sutra")
NAME_RE = re.compile(r"^[^\W_][\w\u0980-\u09ff .()\[\]@#+,:/&'-]{0,63}$")  # starts with a letter or digit (any language); max 64
NAME_RULE = "starts with a letter or digit; then letters, digits, space and . _ - ( ) [ ] @ # + , : / & ' (max 64; not ; or |)"
USER_RE = re.compile(r"^[^\s:]{1,128}$")


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, 303)


def _return_to(data: dict, default: str) -> str:
    r = str(data.get("return_to", "") or "")
    return r if r.startswith("/sutra/") and "//" not in r else default


def log_action(db: Session, request: Request, user: User, action: str, target: str, details: str = "") -> None:
    audit(db, user.email, action, target, details, module="sutra", ip=client_ip(request))


def _acc(user: User, db: Session) -> SutraAccess:
    acc = SutraAccess(user, db)
    if not acc.can_see_module():
        raise PermissionDenied("Missing permission: sutra.hosts.view / sutra.connect (or a IlmAIS AccessHub access grant)")
    return acc


def _host(db: Session, hid: int, acc: SutraAccess) -> SutraHost:
    h = db.get(SutraHost, hid)
    if h is None or not acc.can_view(h):
        raise PermissionDenied("Host not found.")
    return h


# ================================================================== hosts
@router.get("/hosts")
def hosts_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = _acc(user, db)
    hosts = acc.visible_hosts()
    active: dict[int, int] = {}
    for lv in LIVE.values():
        hid = next((h.id for h in hosts if h.name == lv.host_name), None)
        if hid:
            active[hid] = active.get(hid, 0) + 1
    return render(request, "sutra/hosts.html", {
        "hosts": hosts, "acc": acc, "active": active,
        "can_add": "sutra.hosts.manage" in acc.perms,
        "groups": db.scalars(select(SutraHostGroup).order_by(SutraHostGroup.name)).all(),
        "winbox_gw": _winbox_health() if config.winbox_gateway and "sutra.hosts.manage" in acc.perms else None,
        # "Add it to IlmAIS AccessHub" on a IlmAIS Fortify host page opens the form filled in
        "prefill": {"name": request.query_params.get("name", "")[:64],
                    "address": request.query_params.get("address", "")[:255]}
        if request.query_params.get("add") else None,
    })


def _winbox_health() -> dict:
    from .winbox import health
    return health()


def _host_values(data: dict) -> dict:
    name, addr = str(data.get("name", "")).strip(), str(data.get("address", "")).strip()
    if not NAME_RE.match(name):
        raise ValueError(f"Host name: {NAME_RULE}.")
    if not valid_address(addr):
        raise ValueError("Address: an IP address or a DNS name.")
    proto = str(data.get("protocol", "ssh"))
    if proto not in PROTOCOLS:
        raise ValueError("Protocol: ssh, telnet, rdp, vnc or winbox.")
    out = {"name": name, "address": addr, "protocol": proto,
           "description": str(data.get("description", "")).strip()[:255],
           "rdp_security": data.get("rdp_security", "any") if data.get("rdp_security") in SECURITY else "any",
           "rdp_ignore_cert": data.get("rdp_ignore_cert") == "on"}
    for k, d in (("ssh_port", 22), ("telnet_port", 23), ("rdp_port", 3389), ("vnc_port", 5900), ("winbox_port", 0)):
        v = str(data.get(k, "") or d)
        if not v.isdigit() or not (1 if d else 0) <= int(v) <= 65535:
            raise ValueError(f"{k.replace('_', ' ')}: 1-65535" + (" (0 = not a MikroTik)" if not d else ""))
        out[k] = int(v)
    if proto == "winbox" and not out["winbox_port"]:
        out["winbox_port"] = 8291  # WinBox as default protocol: it is a MikroTik
    return out


@router.post("/hosts")
async def host_add(request: Request, user: User = Depends(require("sutra.hosts.manage")), db: Session = Depends(get_db)):
    data = await form_data(request)
    try:
        v = _host_values(data)
    except ValueError as exc:
        flash(request, str(exc), "danger")
        return back("/sutra/hosts")
    if db.scalar(select(SutraHost).where(func.lower(SutraHost.name) == v["name"].lower())):
        flash(request, f"A host called '{v['name']}' already exists.", "danger")
        return back("/sutra/hosts")
    ask, plan = hostsync.on_create(request, db, user, "sutra", v["name"], v["address"], data, "/sutra/hosts")
    if ask:
        return ask
    h = SutraHost(created_by=user.email, **v)
    gids = data.get("groups[]", [])
    gids = [gids] if isinstance(gids, str) else gids
    if "sutra.access.manage" in user_permissions(user):
        h.groups = [g for g in db.scalars(select(SutraHostGroup)) if str(g.id) in gids]
    db.add(h)
    log_action(db, request, user, "sutra.host.create", v["name"], f"{v['protocol']} {v['address']}")
    hostsync.finish_create(request, db, user, "sutra", h, plan)
    db.commit()
    flash(request, f"Host '{h.name}' added.")
    return back(f"/sutra/hosts/{h.id}")


@router.get("/hosts/{hid:int}")
def host_detail(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = _acc(user, db)
    h = _host(db, hid, acc)
    sessions = db.scalars(select(SutraSession).where(SutraSession.host_id == h.id)
                          .order_by(SutraSession.started_at.desc()).limit(30)).all()
    if "sutra.sessions.manage" not in acc.perms and "sutra.logs.view" not in acc.perms:
        sessions = [s for s in sessions if s.user_email == user.email]
    return render(request, "sutra/host_detail.html", {
        "h": h, "acc": acc, "can_manage": acc.can_manage(h), "protocols": acc.protocols(h), "sessions": sessions,
        "groups": db.scalars(select(SutraHostGroup).order_by(SutraHostGroup.name)).all(),
        "grants": _grants_for(db, h), "can_grant": "sutra.access.manage" in acc.perms,
        "fp": _fingerprint(h.ssh_host_key),
    })


def _fingerprint(key: str) -> str:
    if not key:
        return ""
    try:
        import asyncssh
        return asyncssh.import_public_key(key).get_fingerprint("sha256")
    except Exception:  # noqa: BLE001
        return "(unreadable)"


def _grants_for(db: Session, h: SutraHost) -> list[tuple[SutraGrant, str]]:
    out = []
    for g in db.scalars(select(SutraGrant).order_by(SutraGrant.id)):
        if g.host_scope == "all":
            out.append((g, "all hosts"))
        elif g.host_scope == "host" and g.host_ref == h.id:
            out.append((g, "this host"))
        elif g.host_scope == "group" and any(x.id == g.host_ref for x in h.groups):
            grp = next(x for x in h.groups if x.id == g.host_ref)
            out.append((g, f"group {grp.name}"))
    return out


@router.post("/hosts/{hid:int}/edit")
async def host_edit(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    acc = _acc(user, db)
    h = _host(db, hid, acc)
    if not acc.can_manage(h):
        raise PermissionDenied("You may not change this host.")
    try:
        v = _host_values(data)
    except ValueError as exc:
        flash(request, str(exc), "danger")
        return back(f"/sutra/hosts/{hid}")
    clash = db.scalar(select(SutraHost).where(func.lower(SutraHost.name) == v["name"].lower(), SutraHost.id != h.id))
    if clash:
        flash(request, f"A host called '{v['name']}' already exists.", "danger")
        return back(f"/sutra/hosts/{hid}")
    if v["address"] != h.address or v["ssh_port"] != h.ssh_port:
        h.ssh_host_key = ""  # another machine / port: trust its key on first use again
    for k, val in v.items():
        setattr(h, k, val)
    if "sutra.access.manage" in acc.perms and "groups_sent" in data:
        gids = data.get("groups[]", [])
        gids = [gids] if isinstance(gids, str) else gids
        h.groups = [g for g in db.scalars(select(SutraHostGroup)) if str(g.id) in gids]
    log_action(db, request, user, "sutra.host.edit", h.name, f"{h.protocol} {h.address}")
    db.commit()
    flash(request, "Host saved.")
    return back(f"/sutra/hosts/{hid}")


@router.post("/hosts/{hid:int}/reset-key")
async def host_reset_key(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    await form_data(request)
    acc = _acc(user, db)
    h = _host(db, hid, acc)
    if not acc.can_manage(h):
        raise PermissionDenied("You may not change this host.")
    h.ssh_host_key = ""
    log_action(db, request, user, "sutra.host.reset_key", h.name)
    db.commit()
    flash(request, "SSH host key forgotten: the key of the next connection is trusted and saved.", "warning")
    return back(f"/sutra/hosts/{hid}")


def drop_host(db: Session, h: SutraHost) -> None:
    """Delete a host and the grants on it."""
    for g in db.scalars(select(SutraGrant).where(SutraGrant.host_scope == "host", SutraGrant.host_ref == h.id)):
        db.delete(g)
    db.delete(h)


@router.post("/hosts/{hid:int}/delete")
async def host_delete(hid: int, request: Request, user: User = Depends(require("sutra.hosts.manage")),
                      db: Session = Depends(get_db)):
    data = await form_data(request)
    h = db.get(SutraHost, hid)
    if h:
        ask, others = hostsync.on_delete(request, db, user, "sutra", [h], data, f"/sutra/hosts/{hid}")
        if ask:
            return ask
        log_action(db, request, user, "sutra.host.delete", h.name)
        drop_host(db, h)
        hostsync.finish_delete(request, db, user, "sutra", [h], others)
        db.commit()
        flash(request, "Host deleted (its session history is kept).")
    return back("/sutra/hosts")


@router.post("/hosts/bulk")
async def hosts_bulk(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Several hosts at once from the Hosts list (3.12.0): delete, add to / remove from a group, default protocol."""
    data = await form_data(request)
    acc = _acc(user, db)
    action = data.get("action", "")
    raw = data.get("ids", [])
    raw = [raw] if isinstance(raw, str) else raw
    want = {int(i) for i in raw if str(i).isdigit()}
    hosts = [h for h in acc.visible_hosts() if h.id in want]
    if not hosts:
        flash(request, "Tick at least one host.", "warning")
        return back("/sutra/hosts")
    names = ", ".join(h.name for h in hosts)
    if action in ("delete", "protocol") and "sutra.hosts.manage" not in acc.perms:
        raise PermissionDenied("This needs the permission sutra.hosts.manage.")
    if action in ("group_add", "group_remove") and "sutra.access.manage" not in acc.perms:
        raise PermissionDenied("Changing host groups needs the permission sutra.access.manage.")
    if action == "delete":
        ask, others = hostsync.on_delete(request, db, user, "sutra", hosts, data, "/sutra/hosts")
        if ask:
            return ask
        for h in hosts:
            log_action(db, request, user, "sutra.host.delete", h.name, "bulk")
            drop_host(db, h)
        hostsync.finish_delete(request, db, user, "sutra", hosts, others)
        db.commit()
        flash(request, f"{len(hosts)} host(s) deleted (their session history is kept): {names}.")
    elif action in ("group_add", "group_remove"):
        gid = str(data.get("group_id", ""))
        g = db.get(SutraHostGroup, int(gid)) if gid.isdigit() else None
        if g is None:
            flash(request, "Choose a host group.", "warning")
            return back("/sutra/hosts")
        n = 0
        for h in hosts:
            if action == "group_add" and g not in h.groups:
                h.groups.append(g)
                n += 1
            elif action == "group_remove" and g in h.groups:
                h.groups.remove(g)
                n += 1
        log_action(db, request, user, "sutra.group.members", g.name, f"bulk {action.split('_')[1]}: {names}")
        db.commit()
        flash(request, f"{n} host(s) {'added to' if action == 'group_add' else 'removed from'} group {g.name}.")
    elif action == "protocol":
        proto = data.get("protocol", "")
        if proto not in PROTOCOLS:
            flash(request, "Choose a protocol.", "warning")
            return back("/sutra/hosts")
        ok = [h for h in hosts if proto != "winbox" or h.winbox_port]
        for h in ok:
            h.protocol = proto
        log_action(db, request, user, "sutra.host.edit", f"{len(ok)} host(s)", f"bulk default protocol {proto}: "
                   + ", ".join(h.name for h in ok))
        db.commit()
        skipped = len(hosts) - len(ok)
        flash(request, f"Default protocol {proto.upper()} set on {len(ok)} host(s)."
              + (f" {skipped} skipped: no WinBox port set." if skipped else ""))
    else:
        flash(request, "Choose an action.", "warning")
    return back("/sutra/hosts")


# ---- CSV
@router.get("/export/{kind}.csv")
def export(kind: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = _acc(user, db)
    if kind not in ("hosts", "groups"):
        raise PermissionDenied("Unknown export.")
    hosts = acc.visible_hosts()
    groups = db.scalars(select(SutraHostGroup).order_by(SutraHostGroup.name)).all()
    if "sutra.access.manage" not in acc.perms:
        ids = {h.id for h in hosts}
        groups = [g for g in groups if any(h.id in ids for h in g.hosts)]
    body = export_csv(kind, hosts, groups)
    return Response(body, media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="ilmgrid-sutra-{kind}-{utcnow():%Y%m%d-%H%M}.csv"'})


@router.post("/import")
async def import_route(request: Request, user: User = Depends(require("sutra.hosts.manage")),
                       db: Session = Depends(get_db)):
    data, files = await form_with_files(request)
    if "file" not in files:
        flash(request, "Choose a CSV file.", "warning")
        return back("/sutra/hosts")
    blob = files["file"][1]
    try:
        text = blob.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = blob.decode("latin-1")
    dry = data.get("dry_run") == "on"
    had_hosts = set(db.scalars(select(SutraHost.id)))
    try:
        rep = import_csv(text, "update" if data.get("mode") == "update" else "add", user, db,
                         "sutra.access.manage" in user_permissions(user))
    except (ValueError, PermissionDenied) as exc:
        db.rollback()
        flash(request, f"Import failed: {exc}", "danger")
        return back("/sutra/hosts")
    also = hostsync.add_imported(request, db, user, "sutra", had_hosts) if data.get("also_other") == "on" else ""   # 3.59.0
    if dry:
        db.rollback()
    else:
        log_action(db, request, user, "sutra.import", rep.kind, rep.summary())
        db.commit()
    flash(request, ("Dry run (nothing saved): " if dry else "Imported: ") + rep.summary(), "info" if dry else "success")
    if also:
        flash(request, ("Dry run: " if dry else "") + also, "info")
    for line in rep.lines[:30]:
        flash(request, line, "warning")
    return back("/sutra/hosts")


# ================================================================== host groups & access grants
@router.get("/access")
def access_page(request: Request, user: User = Depends(require("sutra.access.manage")), db: Session = Depends(get_db)):
    groups = db.scalars(select(SutraHostGroup).order_by(SutraHostGroup.name)).all()
    hosts = db.scalars(select(SutraHost).order_by(SutraHost.name)).all()
    grants = []
    for g in db.scalars(select(SutraGrant).order_by(SutraGrant.id)):
        if g.host_scope == "group":
            grp = db.get(SutraHostGroup, g.host_ref) if g.host_ref else None
            scope = f"group {grp.name}" if grp else "group (deleted)"
        elif g.host_scope == "host":
            hh = db.get(SutraHost, g.host_ref) if g.host_ref else None
            scope = f"host {hh.name}" if hh else "host (deleted)"
        else:
            scope = "all hosts"
        grants.append((g, scope))
    return render(request, "sutra/access.html", {"groups": groups, "hosts": hosts, "grants": grants})


@router.post("/access/groups/save")
async def group_save(request: Request, user: User = Depends(require("sutra.access.manage")),
                     db: Session = Depends(get_db)):
    data = await form_data(request)
    gid = int(data["group_id"]) if str(data.get("group_id", "")).isdigit() else None
    name = str(data.get("name", "")).strip()
    if not NAME_RE.match(name):
        flash(request, f"Group name: {NAME_RULE}.", "danger")
        return back("/sutra/access")
    clash = db.scalar(select(SutraHostGroup).where(func.lower(SutraHostGroup.name) == name.lower(),
                                                   SutraHostGroup.id != (gid or 0)))
    if clash:
        flash(request, f"A host group called '{name}' already exists.", "danger")
        return back("/sutra/access")
    g = db.get(SutraHostGroup, gid) if gid else None
    if g is None:
        g = SutraHostGroup(name=name)
        db.add(g)
    g.name, g.description = name, str(data.get("description", "")).strip()[:255]
    ids = data.get("hosts[]", [])
    ids = [ids] if isinstance(ids, str) else ids
    g.hosts = [h for h in db.scalars(select(SutraHost)) if str(h.id) in ids]
    log_action(db, request, user, "sutra.group.save", name, ",".join(h.name for h in g.hosts))
    db.commit()
    flash(request, f"Host group '{name}' saved ({len(g.hosts)} host(s)).")
    return back("/sutra/access")


@router.post("/access/groups/{gid:int}/delete")
async def group_delete(gid: int, request: Request, user: User = Depends(require("sutra.access.manage")),
                       db: Session = Depends(get_db)):
    await form_data(request)
    g = db.get(SutraHostGroup, gid)
    if g:
        n = 0
        for gr in db.scalars(select(SutraGrant).where(SutraGrant.host_scope == "group", SutraGrant.host_ref == gid)):
            db.delete(gr)
            n += 1
        log_action(db, request, user, "sutra.group.delete", g.name)
        db.delete(g)
        db.commit()
        flash(request, f"Host group deleted ({n} grant(s) on it removed).")
    return back("/sutra/access")


@router.post("/access/grants")
async def grant_add(request: Request, user: User = Depends(require("sutra.access.manage")),
                    db: Session = Depends(get_db)):
    data = await form_data(request)
    ret = _return_to(data, "/sutra/access")
    kind, value = parse_subject(data)
    if not kind:
        flash(request, "Choose who the grant is for (role, user group, domain or user; Custom to type one).", "danger")
        return back(ret)
    scope = str(data.get("host_choice", "all"))
    host_scope, ref = "all", None
    if scope[:1] == "g" and scope[1:].isdigit():
        host_scope, ref = "group", int(scope[1:])
    elif scope[:1] == "h" and scope[1:].isdigit():
        host_scope, ref = "host", int(scope[1:])
    level = data.get("level") if data.get("level") in LEVELS else "connect"
    protos = data.get("protocols[]", [])
    protos = [protos] if isinstance(protos, str) else protos
    protos = [p for p in protos if p in PROTOCOLS] or list(PROTOCOLS)
    g = SutraGrant(subject_kind=kind, subject_value=value, host_scope=host_scope, host_ref=ref, level=level,
                   protocols=",".join(protos), created_by=user.email)
    db.add(g)
    log_action(db, request, user, "sutra.grant.add", f"{kind}:{value}", f"{level} {host_scope}:{ref} {g.protocols}")
    db.commit()
    flash(request, f"Access granted: {kind} {value} → {level} ({g.protocols}).")
    return back(ret)


@router.post("/access/grants/{gid:int}/delete")
async def grant_delete(gid: int, request: Request, user: User = Depends(require("sutra.access.manage")),
                       db: Session = Depends(get_db)):
    data = await form_data(request)
    g = db.get(SutraGrant, gid)
    if g:
        log_action(db, request, user, "sutra.grant.delete", f"{g.subject_kind}:{g.subject_value}", g.level)
        db.delete(g)
        db.commit()
        flash(request, "Grant removed.")
    return back(_return_to(data, "/sutra/access"))


# ================================================================== my credentials (strictly private)
def _connect_ok(user: User, db: Session) -> SutraAccess:
    acc = _acc(user, db)
    if "sutra.connect" not in acc.perms and not any(LEVELS.get(g.level, 0) >= 2 for g in acc.grants):
        raise PermissionDenied("Missing permission: sutra.connect (or a IlmAIS AccessHub grant with connect)")
    return acc


@router.get("/credentials")
def credentials_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _connect_ok(user, db)
    creds = db.scalars(select(SutraCredential).where(SutraCredential.owner_id == user.id)
                       .order_by(SutraCredential.name)).all()
    return render(request, "sutra/credentials.html", {"creds": creds})


@router.post("/credentials/save")
async def credential_save(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    _connect_ok(user, db)
    cid = int(data["cred_id"]) if str(data.get("cred_id", "")).isdigit() else None
    c = db.get(SutraCredential, cid) if cid else None
    if c is not None and c.owner_id != user.id:
        raise PermissionDenied("Credential not found.")
    name, username = str(data.get("name", "")).strip()[:64], str(data.get("username", "")).strip()
    kind = "key" if data.get("kind") == "key" else "password"
    if not name or not USER_RE.match(username):
        flash(request, "Give the credential a name and a user name (no spaces).", "danger")
        return back("/sutra/credentials")
    clash = db.scalar(select(SutraCredential).where(SutraCredential.owner_id == user.id, SutraCredential.name == name,
                                                    SutraCredential.id != (cid or 0)))
    if clash:
        flash(request, f"You already have a credential called '{name}'.", "danger")
        return back("/sutra/credentials")
    secret = str(data.get("key" if kind == "key" else "password", ""))
    if kind == "key" and secret.strip():
        import asyncssh
        try:
            asyncssh.import_private_key(secret.strip(), str(data.get("passphrase", "")) or None)
        except (asyncssh.KeyImportError, ValueError) as exc:
            flash(request, f"Private key not usable: {exc}", "danger")
            return back("/sutra/credentials")
    if c is None:
        if not secret:
            flash(request, "Enter the password or the private key.", "danger")
            return back("/sutra/credentials")
        c = SutraCredential(owner_id=user.id)
        db.add(c)
    c.name, c.username, c.kind, c.domain = name, username, kind, str(data.get("domain", "")).strip()[:128]
    if secret:  # empty on edit = keep the stored secret
        c.secret_enc = vault.seal(user.id, user.email, secret.strip() if kind == "key" else secret)
        c.passphrase_enc = vault.seal(user.id, user.email, str(data.get("passphrase", ""))) if kind == "key" else ""
    log_action(db, request, user, "sutra.credential.save", name, f"{kind} for {username}")  # never the secret
    db.commit()
    flash(request, f"Credential '{name}' saved. Only you can see and use it.")
    return back("/sutra/credentials")


@router.post("/credentials/{cid:int}/delete")
async def credential_delete(cid: int, request: Request, user: User = Depends(current_user),
                            db: Session = Depends(get_db)):
    await form_data(request)
    c = db.get(SutraCredential, cid)
    if c is None or c.owner_id != user.id:
        raise PermissionDenied("Credential not found.")
    log_action(db, request, user, "sutra.credential.delete", c.name)
    db.delete(c)
    db.commit()
    flash(request, "Credential deleted.")
    return back("/sutra/credentials")


# ================================================================== console
@router.get("/console")
def console(request: Request, host: int = 0, protocol: str = "", user: User = Depends(current_user),
            db: Session = Depends(get_db)):
    acc = _connect_ok(user, db)
    hosts = [h for h in acc.visible_hosts() if acc.protocols(h)]
    creds = db.scalars(select(SutraCredential).where(SutraCredential.owner_id == user.id)
                       .order_by(SutraCredential.name)).all()
    return render(request, "sutra/console.html", {
        "hosts": [{"id": h.id, "name": h.name, "address": h.address, "protocol": h.protocol,
                   "protocols": acc.protocols(h), "description": h.description,
                   "ports": {p: h.port_for(p) for p in acc.protocols(h)}} for h in hosts],
        "creds": [{"id": c.id, "name": c.name, "username": c.username, "kind": c.kind} for c in creds],
        "open_host": host, "open_protocol": protocol,
        "log_default": get_bool(db, "sutra_log_default") or get_bool(db, "sutra_log_force"),
        "log_force": get_bool(db, "sutra_log_force"),
        "idle": get_int(db, "sutra_idle_minutes", 15),
        "can_idle": _can_idle(user), "idle_choices": IDLE_CHOICES,
    })


@router.post("/guac/ticket")
async def guac_ticket(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """One-time ticket for an RDP / VNC tunnel (keeps the login out of URLs)."""
    from .guac_ws import new_ticket
    data = await form_data(request)
    acc = _connect_ok(user, db)
    hid = int(data.get("host") or 0)
    protocol = str(data.get("protocol", ""))
    h = db.get(SutraHost, hid)
    if h is None or protocol not in ("rdp", "vnc", "winbox") or not acc.protocols(h).count(protocol):
        return JSONResponse({"error": "not allowed"}, 403)
    username, password, domain = str(data.get("username", "")), str(data.get("password", "")), str(data.get("domain", ""))
    cid = int(data.get("cred") or 0)
    if cid:
        c = db.get(SutraCredential, cid)
        if c is None or c.owner_id != user.id:  # strictly private
            return JSONResponse({"error": "credential not found"}, 403)
        username = username or c.username
        domain = domain or c.domain
        if c.kind == "password":
            password = vault.open_(user.id, user.email, c.secret_enc)
    port = str(data.get("port", "")).strip()
    if port and (not port.isdigit() or not 1 <= int(port) <= 65535):
        return JSONResponse({"error": "port must be 1-65535"}, 400)
    sid = str(uuid.uuid4())  # the console knows its session id up front (idle timeout, showing it again)
    t = new_ticket({"user_id": user.id, "host_id": h.id, "protocol": protocol, "username": username,
                    "password": password, "domain": domain, "sid": sid, "port": int(port) if port else 0})
    return {"ticket": t, "session": sid}


def _ws_user(ws: WebSocket) -> User | None:
    origin = ws.headers.get("origin", "")
    host = ws.headers.get("host", "")
    if origin and origin.split("://", 1)[-1] != host:  # cross-site WebSocket hijacking guard
        return None
    uid = ws.session.get("uid") if "session" in ws.scope else None
    if not uid:
        return None
    with SessionLocal() as db:
        u = db.get(User, uid)
        if u is None or not u.is_active:
            return None
        db.expunge(u)
        return u


def _ws_ip(ws: WebSocket) -> str:
    fwd = ws.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else (ws.client.host if ws.client else "")


@router.websocket("/ws/ssh")
async def ws_ssh(ws: WebSocket, host: int = 0, attach: str = "", proto: str = "ssh"):
    """SSH and (3.35.0) telnet terminals; attach = a running session of either."""
    from .ssh_ws import attach_ssh, run_ssh
    proto = "telnet" if proto == "telnet" else "ssh"
    user = _ws_user(ws)
    await ws.accept()
    if user is None:
        await ws.close(4401)
        return
    if attach:  # the console came back: show the user's own running session again
        await attach_ssh(ws, user, attach)
        return
    with SessionLocal() as db:
        u = db.get(User, user.id)
        h = db.get(SutraHost, host)
        ok = h is not None and proto in SutraAccess(u, db).protocols(h)
        if h is not None:
            db.expunge(h)
        db.expunge(u)
    if not ok:
        await ws.send_text('{"t": "error", "msg": "You may not open %s sessions to this host."}' % proto.upper())
        await ws.close(4403)
        return
    if proto == "telnet":
        from .telnet_ws import run_telnet
        await run_telnet(ws, u, h, _ws_ip(ws))
        return
    await run_ssh(ws, u, h, _ws_ip(ws))


@router.websocket("/ws/guac")
async def ws_guac(ws: WebSocket, ticket: str = "", width: int = 1280, height: int = 720, dpi: int = 96,
                  attach: str = ""):
    from .guac_ws import attach_guac, run_guac, take_ticket
    user = _ws_user(ws)
    await ws.accept(subprotocol="guacamole")
    if attach:
        if user is None:
            await ws.close(code=1008, reason="769")
            return
        await attach_guac(ws, user, attach, {"width": min(max(width, 320), 7680),
                                             "height": min(max(height, 200), 4320), "dpi": min(max(dpi, 48), 300)})
        return
    t = take_ticket(ticket)
    if user is None or t is None or t["user_id"] != user.id:
        await ws.close(code=1008, reason="769")  # CLIENT_UNAUTHORIZED
        return
    with SessionLocal() as db:
        u = db.get(User, user.id)
        h = db.get(SutraHost, t["host_id"])
        ok = h is not None and SutraAccess(u, db).can_connect(h, t["protocol"])
        if h is not None:
            db.expunge(h)
        db.expunge(u)
    if not ok:
        await ws.close(code=1008, reason="771")  # CLIENT_FORBIDDEN
        return
    t.update(width=min(max(width, 320), 7680), height=min(max(height, 200), 4320), dpi=min(max(dpi, 48), 300))
    await run_guac(ws, u, h, t["protocol"], t, _ws_ip(ws))


# ================================================================== sessions & logs
def _session_scope(user: User) -> tuple[bool, bool]:
    perms = user_permissions(user)
    return "sutra.sessions.manage" in perms, "sutra.logs.view" in perms


@router.get("/sessions")
def sessions_page(request: Request, q: str = "", user: User = Depends(current_user), db: Session = Depends(get_db)):
    _acc(user, db)
    manage, logs_all = _session_scope(user)
    live = sorted(LIVE.values(), key=lambda x: x.started)
    if not manage:
        live = [x for x in live if x.user_email == user.email]
    stmt = select(SutraSession).where(SutraSession.status != "active")
    if not (manage or logs_all):
        stmt = stmt.where(SutraSession.user_email == user.email)
    for w in q.split():
        like = f"%{w}%"
        stmt = stmt.where(or_(SutraSession.host_name.ilike(like), SutraSession.user_email.ilike(like),
                              SutraSession.login.ilike(like), SutraSession.protocol.ilike(like),
                              SutraSession.address.ilike(like), SutraSession.log_file.ilike(like),
                              SutraSession.status.ilike(like), SutraSession.client_ip.ilike(like)))
    history = db.scalars(stmt.order_by(SutraSession.started_at.desc()).limit(300)).all()
    return render(request, "sutra/sessions.html", {
        "live": live, "history": history, "manage": manage, "logs_all": logs_all, "q": q,
        "now": dt.datetime.now().timestamp(), "idle": get_int(db, "sutra_idle_minutes", 15),
        "keep_days": get_int(db, "sutra_log_keep_days", 90), "keep_count": get_int(db, "sutra_log_keep_count", 2000),
        "keep_mb": get_int(db, "sutra_log_keep_mb", 5120), "keep_on": get_bool(db, "retention_enabled"),
        "log_exists": {s.log_file: bool(logs.path_of(s.log_file)) for s in history if s.log_file},
        "many": _many(live, get_int(db, "sutra_session_alert", 10)) if manage else [],
        "mem": {x.id: _session_mem(x) for x in live},
    })


def _many(live: list, limit: int) -> list[tuple[str, int]]:
    """Users with `limit` or more sessions open at once (the alert limit in Settings)."""
    if limit <= 0:
        return []
    counts: dict[str, int] = {}
    for x in live:
        counts[x.user_email] = counts.get(x.user_email, 0) + 1
    return sorted(((u, n) for u, n in counts.items() if n >= limit), key=lambda t: -t[1])


def _session_mem(x) -> dict:
    """Server memory of one live session for its console tab: {"mem": bytes, "mem_note": how it was measured}."""
    from . import procmem
    if x.protocol in ("ssh", "telnet"):
        ring = len(getattr(x.handler, "ring", b"") or b"")
        return {"mem": procmem.SSH_BASE + ring, "mem_note": f"estimate: {x.protocol.upper()} runs inside the portal process"}
    b = procmem.rss(x.mem_pid)
    note = "guacd connection process" if b else "guacd process not visible to the portal"
    if x.protocol == "winbox":
        from .winbox import memory_of
        wb = memory_of(getattr(x.handler, "gw_id", ""))
        b, note = b + wb, note + " + WinBox desktop on the gateway"
    return {"mem": b, "mem_note": note}


IDLE_CHOICES = (5, 10, 15, 30, 45, 60, 90, 120, 180, 240, 360, 480)


def _can_idle(user: User) -> bool:
    perms = user_permissions(user)
    return "sutra.sessions.idle" in perms or "sutra.sessions.manage" in perms


@router.get("/api/sessions")
def sessions_json(mine: int = 0, user: User = Depends(current_user)):
    from .live import idle_limit
    if mine:  # the console's own tabs: every live session of this user, to show again
        rows = sorted((x for x in LIVE.values() if x.user_email == user.email and not (x.closing is not None and x.closing.done())),
                      key=lambda x: x.started)
        return {"can_idle": _can_idle(user), "sessions": [
            {"id": x.id, "host_id": x.host_id, "host": x.host_name, "protocol": x.protocol, "login": x.login,
             "log": x.log_name, "sftp": bool(getattr(x.handler, "want_sftp", False)), "attached": x.attached,
             **_session_mem(x),
             "idle_minutes": idle_limit(x), "started": x.started} for x in rows]}
    manage, _ = _session_scope(user)
    rows = [x for x in LIVE.values() if manage or x.user_email == user.email]
    return {"count": len(rows), "sessions": [{"id": x.id, "user": x.user_email, "host": x.host_name,
                                              "protocol": x.protocol, "login": x.login, "started": x.started,
                                              "idle": dt.datetime.now().timestamp() - x.last_input} for x in rows]}


@router.post("/sessions/{sid}/terminate")
async def session_terminate(sid: str, request: Request, user: User = Depends(current_user),
                            db: Session = Depends(get_db)):
    await form_data(request)
    manage, _ = _session_scope(user)
    lv = LIVE.get(sid)
    if lv is None:
        flash(request, "That session has already ended.", "warning")
        return back("/sutra/sessions")
    if not manage and lv.user_email != user.email:
        raise PermissionDenied("Missing permission: sutra.sessions.manage")
    lv.request_close("killed", f"terminated by {user.email}")
    log_action(db, request, user, "sutra.session.terminate", lv.host_name, f"{lv.user_email} {lv.protocol} {sid}")
    db.commit()
    flash(request, f"Session of {lv.user_email} on {lv.host_name} terminated.")
    return back("/sutra/sessions")


@router.post("/sessions/{sid}/idle")
async def session_idle(sid: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Change the idle timeout of one live session (until it ends; the global setting stays)."""
    data = await form_data(request)
    lv = LIVE.get(sid)
    if lv is None:
        return JSONResponse({"error": "that session has ended"}, 404)
    manage, _ = _session_scope(user)
    if not (manage or (lv.user_email == user.email and _can_idle(user))):
        return JSONResponse({"error": "missing permission: sutra.sessions.idle"}, 403)
    try:
        minutes = int(data.get("minutes", 0))
    except ValueError:
        minutes = 0
    if minutes not in IDLE_CHOICES:
        return JSONResponse({"error": "choose one of " + ", ".join(map(str, IDLE_CHOICES)) + " minutes"}, 400)
    lv.idle_minutes = minutes
    lv.touch()
    log_action(db, request, user, "sutra.session.idle", lv.host_name, f"{lv.user_email} {lv.protocol} {sid} -> {minutes} min")
    db.commit()
    return {"ok": True, "idle_minutes": minutes}


def _log_allowed(db: Session, user: User, name: str) -> SutraSession | None:
    s = db.scalar(select(SutraSession).where(SutraSession.log_file == name))
    if s is None:
        return None
    _, logs_all = _session_scope(user)
    return s if logs_all or s.user_email == user.email else None


@router.get("/logs/{name}")
def log_download(name: str, request: Request, raw: int = 0, view: int = 0, user: User = Depends(current_user),
                 db: Session = Depends(get_db)):
    s = _log_allowed(db, user, name)
    p = logs.path_of(name)
    if s is None or p is None:
        raise PermissionDenied("Log not found (it may have been rotated away).")
    with open(p, "rb") as fh:
        data = fh.read()
    if not raw:
        data = logs.plain_text(data)
    if view:
        return PlainTextResponse(data.decode("utf-8", "replace"))
    fname = name if not raw else name.replace(".log", ".raw.log")
    return Response(data, media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@router.post("/logs/export")
async def logs_export(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    names = data.get("logs[]", [])
    names = [names] if isinstance(names, str) else names
    buf = io.BytesIO()
    n = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in names:
            p = logs.path_of(name)
            if p and _log_allowed(db, user, name):
                with open(p, "rb") as fh:
                    z.writestr(name, logs.plain_text(fh.read()))
                n += 1
    if not n:
        flash(request, "Tick at least one log that still exists.", "warning")
        return back("/sutra/sessions")
    log_action(db, request, user, "sutra.logs.export", f"{n} log(s)")
    db.commit()
    return Response(buf.getvalue(), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="ilmgrid-sutra-logs-{utcnow():%Y%m%d-%H%M}.zip"'})


@router.post("/logs/{name}/delete")
async def log_delete(name: str, request: Request, user: User = Depends(require("sutra.logs.view")),
                     db: Session = Depends(get_db)):
    await form_data(request)
    p = logs.path_of(name)
    if p:
        os.remove(p)
        log_action(db, request, user, "sutra.log.delete", name)
        db.commit()
        flash(request, f"Log {name} deleted.")
    return back("/sutra/sessions")


def user_can_use_cred(user: User, c: SutraCredential) -> bool:  # documented helper: owner only, no exceptions
    return c.owner_id == user.id


__all__ = ["router", "subject_matches_user", "config"]
