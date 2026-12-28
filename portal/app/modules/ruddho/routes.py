"""IlmAIS Fortify web pages: target hosts, whitelist profiles, applying profiles to hosts."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import secrets

from fastapi import APIRouter, Depends, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, object_session

from ...config import config
from ...core import audit, get_int, get_setting, parse_subject, set_setting, subject_matches_user
from ...db import get_db
from ...models import (AccessGrant, GeoList, Host, HostEvent, HostGroup, HostProfile, PolicyGroup, Profile, ProfileEditor, ProfileRule,
                       Role, User, utcnow)
from . import geoip
from ... import hostsync
from ...rbac import user_permissions
from ...web import PermissionDenied, client_ip, current_user, flash, form_data, form_with_files, render, require
from .access import Access, describe
from .agent_api import agent_outdated
from .approvals import begin_change, needs_approval, open_request, record_change
from .rules import (PROTOCOLS, iface_rules_skipped, TABLE_CHAINS, RuleError, build_desired, chain_name, make_slug,
                    preview_commands, profile_snapshot, rule_comment, ssh_allowed, validate_rule, parse_rule_date,
                    raw_rules_held, raw_values)
from . import fwbackend as fwb
from . import rawrule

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
    # ACL granted by an admin works even without the global edit permission
    return any(subject_matches_user(e.kind, e.value, user) for e in profile.editors)


def bump_profile(profile: Profile, user: User) -> None:
    profile.version += 1
    profile.updated_by, profile.updated_at = user.email, utcnow()
    db = object_session(profile)
    if db is not None and get_setting(db, "auto_push_now") == "true":
        push_profile_now(db, profile, user)


def push_profile_now(db: Session, profile: Profile, user: User) -> int:
    """3.24.2: an edited policy goes to every host that has it right away (no Push button). A host whose change
    needs approval (the editor's role, or a change request already open on it) gets it held in that request."""
    db.flush()
    if not profile.rules:
        return 0
    stale = [a for a in profile.assignments if a.applied_version != profile.version]
    if not stale:
        return 0
    from .rules import profile_snapshot
    snap = json.dumps(profile_snapshot(profile))
    for a in stale:
        begin_change(db, a.host, user)
        a.snapshot_json, a.applied_version = snap, profile.version
        a.applied_by, a.applied_at = f"{user.email} (auto-push)", utcnow()
        record_change(db, a.host, user.email, f"auto-push v{profile.version} of policy {profile.name}")
    return len(stale)


def bump_host(host: Host, user: User, text: str = "change") -> None:
    """After a change that reaches the host: new revision, or logged on the open change request (held)."""
    record_change(object_session(host), host, user.email, text)


def approval_guard(request: Request, db: Session, host: Host, user: User) -> None:
    """Before a change that reaches the host: hold it when the user's role needs approval."""
    req = begin_change(db, host, user)
    if req is not None and req.requested_by == user.email and not request.session.get(f"held_{host.id}_{req.id}"):
        request.session[f"held_{host.id}_{req.id}"] = 1
        flash(request, f"Your role needs approval: changes on {host.name} are held in change request #{req.id}. "
              "Submit it for approval on the host page when you are done.", "info")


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
def hosts(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = Access(user, db)
    if not acc.can_see_module():
        raise PermissionDenied("Missing permission: ruddho.hosts.view (or a scoped access grant)")
    from .mutes import muted_hosts
    return render(request, "ruddho/hosts.html", {"hosts": acc.visible_hosts(), "acc": acc, **_csv_ctx(request),
                                                 "mutes": muted_hosts(db), "me": user.email.lower(),
                                                 "groups": db.scalars(select(HostGroup).order_by(HostGroup.name)).all()})


def _csv_ctx(request: Request) -> dict:
    """3.21.0: what the Import / export drop-down and the import report need on a list page."""
    from .csvio import COLUMNS
    return {"csv_columns": COLUMNS, "import_report": request.session.pop("import_report", None)}


def _bulk_ids(data: dict) -> list[int]:
    ids = data.get("ids", [])
    ids = [ids] if isinstance(ids, str) else ids
    return sorted({int(i) for i in ids if str(i).isdigit()})


@router.post("/hosts/bulk")
async def hosts_bulk(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Several hosts at once from the Hosts list (3.12.0): delete, add to / remove from a host group."""
    data = await form_data(request)
    acc = Access(user, db)
    perms = user_permissions(user)
    action = data.get("action", "")
    visible = {h.id: h for h in acc.visible_hosts()}
    hosts = [visible[i] for i in _bulk_ids(data) if i in visible]
    if not hosts:
        flash(request, "Tick at least one host.", "warning")
        return back("/ruddho/hosts")
    names = ", ".join(h.name for h in hosts)
    if action == "delete":
        if "ruddho.hosts.manage" not in perms:
            raise PermissionDenied("Deleting hosts needs ruddho.hosts.manage.")
        ask, others = hostsync.on_delete(request, db, user, "ruddho", hosts, data, "/ruddho/hosts")
        if ask:
            return ask
        for h in hosts:
            log(db, request, user, "host.delete", h.name, "bulk")
            db.delete(h)
        hostsync.finish_delete(request, db, user, "ruddho", hosts, others)
        db.commit()
        flash(request, f"{len(hosts)} host(s) deleted: {names}. Uninstall the agent on each with: "
                       "sudo /opt/nirbaak/uninstall.sh")
    elif action in ("group_add", "group_remove"):
        if "ruddho.access.manage" not in perms:
            raise PermissionDenied("Changing host groups needs ruddho.access.manage.")
        g = db.get(HostGroup, int(data.get("group_id") or 0)) if str(data.get("group_id", "")).isdigit() else None
        if g is None:
            flash(request, "Choose a host group.", "warning")
            return back("/ruddho/hosts")
        n = 0
        for h in hosts:
            if action == "group_add" and g not in h.groups:
                h.groups.append(g)
                n += 1
            elif action == "group_remove" and g in h.groups:
                h.groups.remove(g)
                n += 1
        log(db, request, user, "group.members", g.name, f"bulk {'add' if action == 'group_add' else 'remove'}: {names}")
        db.commit()
        flash(request, f"{n} host(s) {'added to' if action == 'group_add' else 'removed from'} group {g.name}.")
    else:
        flash(request, "Choose an action.", "warning")
    return back("/ruddho/hosts")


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
    ask, plan = hostsync.on_create(request, db, user, "ruddho", name, ip, data, "/ruddho/hosts")
    if ask:
        return ask
    host = Host(name=name, ip=ip, description=data.get("description", "").strip()[:255], created_by=user.email)
    token = new_enroll_token(host)
    db.add(host)
    db.flush()
    log(db, request, user, "host.create", name, ip)
    hostsync.finish_create(request, db, user, "ruddho", host, plan)
    db.commit()
    request.session[f"enroll_{host.id}"] = token
    flash(request, "Host added. Run the enrollment command on it to install the agent.")
    return back(f"/ruddho/hosts/{host.id}")


@router.post("/hosts/{hid}/duplicate")
async def host_duplicate(hid: int, request: Request, user: User = Depends(require("ruddho.hosts.manage")),
                         db: Session = Depends(get_db)):
    """New host with the same description, host groups, baseline and policies (same order, on/off, same frozen
    rule versions) as an existing one (3.11.0). It gets its own enrollment command; nothing of the agent is copied."""
    import ipaddress
    data = await form_data(request)
    acc = Access(user, db)
    src = _host(db, hid, acc)
    name, ip = str(data.get("name", "")).strip(), str(data.get("ip", "")).strip()
    if not NAME_RE.match(name):
        flash(request, "Host name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
        return back(f"/ruddho/hosts/{hid}")
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        flash(request, f"'{ip}' is not a valid IP address.", "danger")
        return back(f"/ruddho/hosts/{hid}")
    if db.scalar(select(Host).where(Host.name == name)):
        flash(request, "A host with that name already exists.", "danger")
        return back(f"/ruddho/hosts/{hid}")
    ask, plan = hostsync.on_create(request, db, user, "ruddho", name, ip, data, f"/ruddho/hosts/{hid}")
    if ask:
        return ask
    host = Host(name=name, ip=ip, description=src.description, created_by=user.email,
                baseline_drop=src.baseline_drop, base_established=src.base_established,
                base_loopback=src.base_loopback, base_icmp=src.base_icmp, base_portal=True, base_top=src.base_top,
                base_docker=src.base_docker, base_docker_open=src.base_docker_open, fw_backend=src.fw_backend or "iptables")
    host.groups = list(src.groups)
    for a in sorted(src.assignments, key=lambda x: (x.position, x.id)):
        host.assignments.append(HostProfile(profile=a.profile, position=a.position, enabled=a.enabled,
                                            applied_version=a.applied_version, snapshot_json=a.snapshot_json,
                                            applied_by=user.email, applied_at=utcnow()))
    token = new_enroll_token(host)
    db.add(host)
    db.flush()
    log(db, request, user, "host.duplicate", name, f"{ip}, copy of {src.name} ({len(host.assignments)} policy(ies))")
    hostsync.finish_create(request, db, user, "ruddho", host, plan)
    db.commit()
    request.session[f"enroll_{host.id}"] = token
    flash(request, f"Host {name} created as a copy of {src.name}: {len(host.assignments)} policy(ies), "
                   f"{len(host.groups)} group(s), same baseline. Run the enrollment command on it to install the agent.")
    return back(f"/ruddho/hosts/{host.id}")


def _host(db, hid, acc: Access | None = None, need: str = "view") -> Host:
    """Load a host and check the caller's access: need = view | manage | apply_any."""
    host = db.get(Host, hid)
    if host is None:
        raise PermissionDenied("Host not found.")
    if acc is not None:
        ok = {"view": acc.can_view_host, "manage": acc.can_manage_host, "apply_any": acc.can_apply_any}[need](host)
        if not ok:
            raise PermissionDenied("You do not have access to this host." if need == "view"
                                   else "You are not allowed to change this host.")
    return host


def _target_held(host) -> list[str]:
    from .rules import target_chains_held
    return target_chains_held(host)


def _targets() -> list[str]:
    from .rules import TARGETS
    return TARGETS


def _bl():
    from . import baseline
    return baseline


def _agent_at_least(host, v: tuple) -> bool:
    try:
        return tuple(int(x) for x in (host.agent_version or "0").split(".")[:3]) >= v
    except ValueError:
        return False


@router.get("/hosts/{hid}")
def host_detail(hid: int, request: Request, user: User = Depends(current_user),
                db: Session = Depends(get_db)):
    acc = Access(user, db)
    host = _host(db, hid, acc)
    assigned = {a.profile_id for a in host.assignments}
    available = [p for p in db.scalars(select(Profile).order_by(Profile.name))
                 if p.id not in assigned and acc.can_apply(host, p)]
    events = db.scalars(select(HostEvent).where(HostEvent.host_id == hid)
                        .order_by(HostEvent.id.desc()).limit(50)).all()
    token = request.session.pop(f"enroll_{hid}", None)
    return render(request, "ruddho/host_detail.html", {
        "host": host, "available": available, "events": events, "status": host.last_status,
        "enroll_cmd": enroll_command(token) if token else None,
        "preview": preview_commands(host),
        "base": (base := _bl().load(host)), "base_text": lambda r, c: fwb.base_words(r, c, fwb.effective(host)), "base_labels": _bl().LABELS, "raw_command": _bl().raw_command,
        "base_first": {c: _bl().enforced_count(base, c) for c in ("top", "end", "out")},
        "can_override": "ruddho.baseline.override" in user_permissions(user),
        "base_rules_ok": _agent_at_least(host, _bl().BASE_RULES_AGENT_MIN),
        "docker_ok": _agent_at_least(host, _bl().DOCKER_AGENT_MIN),
        "ssh_ok": ssh_allowed(host),
        "chain_name": chain_name, "acc": acc,
        "can_manage": acc.can_manage_host(host),
        "can_apply": {a.id: acc.can_apply(host, a.profile) for a in host.assignments},
        "can_apply_any": acc.can_apply_any(host),
        "gc": _grant_ctx(db, acc, host=host),
        "change_req": open_request(db, host),
        "iface_skipped": iface_rules_skipped(host),
        "target_held": _target_held(host),
        "raw_held": raw_rules_held(host), "raw_draft": request.session.pop("raw_draft_h", None),   # 3.48.0
        "fw": fw_info(host),   # 3.62.0: firewall type (iptables / nftables / ufw)
        "agent_new": agent_outdated(host),
        "net_views": NET_VIEWS, "can_command": "ruddho.hosts.command" in user_permissions(user) and Access(user, db).can_manage_host(host),
        "can_script": "ruddho.scripts.run" in user_permissions(user) and Access(user, db).can_manage_host(host),
        "remote": _remote_access(user, db, host),
        "mutes": _mt().active(db, host.id), "mute_durations": _mt().DURATIONS, "me": user.email.lower(),
        "mute_users": [u.email for u in db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.email))
                       if "@" in u.email] if acc.can_manage_host(host) else [],
    })


def _mt():
    from . import mutes
    return mutes


@router.post("/hosts/{hid}/mute")
async def host_mute(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """3.34.0: mute this host's notifications for me / another user / everyone (needs the right to edit the host)."""
    data = await form_data(request)
    host = _host(db, hid, Access(user, db), "manage")
    who = str(data.get("who", "me"))
    if who == "all":
        email = None
    elif who == "user":
        email = str(data.get("user_email", "")).strip().lower()
        if not db.scalar(select(User).where(func.lower(User.email) == email)):
            flash(request, "Pick a user from the list.", "danger")
            return back(f"/ruddho/hosts/{hid}#mute")
    else:
        email = user.email.lower()
    try:
        minutes = max(0, min(int(data.get("minutes", 0)), 60 * 24 * 366))
    except (TypeError, ValueError):
        minutes = 0
    m = _mt().set_mute(db, host.id, email, minutes, str(data.get("reason", "")), user.email)
    log(db, request, user, "host.mute", host.name, _mt().describe(m) + (f" ({m.reason})" if m.reason else ""))
    db.commit()
    flash(request, f"Notifications of {host.name} muted for {_mt().describe(m)}. Events are still recorded here.")
    return back(f"/ruddho/hosts/{hid}#mute")


@router.post("/hosts/{hid}/unmute")
async def host_unmute(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    host = _host(db, hid, Access(user, db), "manage")
    from ...models import HostMute
    m = db.get(HostMute, int(data.get("id", 0) or 0)) if str(data.get("id", "")).isdigit() else None
    if m is None or m.host_id != host.id:
        return back(f"/ruddho/hosts/{hid}#mute")
    log(db, request, user, "host.unmute", host.name, f"{m.user_email or 'everyone'} (muted by {m.by})")
    db.delete(m)
    db.commit()
    flash(request, f"Notifications of {host.name} are back on for {m.user_email or 'everyone'}.")
    return back(f"/ruddho/hosts/{hid}#mute")


def _remote_access(user: User, db: Session, host: Host) -> dict | None:
    """IlmAIS AccessHub buttons on the host page (3.9.0): the IlmAIS AccessHub host with the same IP and the protocols this
    user may open there. None when IlmAIS AccessHub is not installed."""
    from ...rbac import module_enabled, user_permissions
    if not module_enabled("sutra"):
        return None
    from ...models import SutraHost
    from ..sutra.access import SutraAccess
    match = [h for h in db.scalars(select(SutraHost)) if h.address.strip() == host.ip.strip()]
    if not match:
        return {"host": None, "protocols": [], "can_add": "sutra.hosts.manage" in user_permissions(user)}
    sacc = SutraAccess(user, db)
    match.sort(key=lambda x: x.name != host.name)   # same name first when several share the IP
    h = next((x for x in match if sacc.protocols(x)), match[0])
    return {"host": h, "protocols": sacc.protocols(h), "can_add": False}


@router.get("/hosts/{hid}/ruleset", response_class=PlainTextResponse)
def host_ruleset(hid: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    host = _host(db, hid, Access(user, db))
    return host.last_ruleset or "# The agent has not reported a ruleset yet."


@router.get("/hosts/{hid}/listing")
def host_listing(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Readable 'iptables -nvL' view. Opening the page asks the agent for a fresh one (next sync)."""
    from .agent_api import agent_supports_listing
    from .rules import listing_from_save
    host = _host(db, hid, Access(user, db))
    live = agent_supports_listing(host)
    if live and (host.listing_at is None or (utcnow() - host.listing_at).total_seconds() > 10) \
            and (host.listing_wanted_at is None or (utcnow() - host.listing_wanted_at).total_seconds() > 5):
        host.listing_wanted_at = utcnow()
        db.commit()
    waiting = live and (host.listing_at is None or host.listing_at < (host.listing_wanted_at or host.listing_at))
    text = host.listing_text if live and host.listing_text else listing_from_save(host.last_ruleset)
    return render(request, "ruddho/listing.html", {
        "host": host, "live": live, "waiting": waiting, "text": text or "",
        "poll": max(5, get_int(db, "agent_poll_seconds", 15)),
    })


@router.get("/hosts/{hid}/listing.json")
def host_listing_state(hid: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    host = _host(db, hid, Access(user, db))
    ready = bool(host.listing_at and host.listing_wanted_at and host.listing_at >= host.listing_wanted_at)
    return {"ready": ready, "status": host.status}


NET_VIEWS = {"ifconfig": ("ifconfig", "ethernet", "Network interfaces of the host (ifconfig -a, or ip addr where ifconfig is not installed)"),
             "route": ("route -n", "signpost-split", "Routing table of the host (route -n, or ip route)"),
             "ping": ("ping -4", "broadcast", "Ping from the ilmGRID server to the host's IP (4 packets)")}


@router.get("/hosts/{hid}/net/{what}")
def host_net(hid: int, what: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """ifconfig / route -n from the host (asked from the agent, arrives with its next sync) or ping from the server."""
    import json as _json
    from .agent_api import agent_supports_diag, diag_state
    if what not in NET_VIEWS:
        raise PermissionDenied("Unknown view.")
    host = _host(db, hid, Access(user, db))
    text, at, waiting, live = "", None, False, True
    if what != "ping":
        live = agent_supports_diag(host)
        have, wanted = diag_state(host)
        cur = have.get(what) or {}
        text, at = cur.get("text", ""), cur.get("at")
        fresh = at and (utcnow() - dt.datetime.fromisoformat(at)).total_seconds() < 10
        if live and not fresh and (not wanted.get(what) or (utcnow() - dt.datetime.fromisoformat(wanted[what])).total_seconds() > 5):
            wanted[what] = utcnow().isoformat()
            host.diag_wanted_json = _json.dumps(wanted)
            db.commit()
        waiting = live and (not at or at < (wanted.get(what) or ""))
    return render(request, "ruddho/net.html", {
        "host": host, "what": what, "views": NET_VIEWS, "text": text, "at": at, "waiting": waiting, "live": live,
        "poll": max(5, get_int(db, "agent_poll_seconds", 15)),
    })


# ------------------------------------------------------------------ run a command on the host (3.10.0)
def _command_host(db: Session, user: User, hid: int, perm: str = "ruddho.hosts.command") -> Host:
    """Run command needs ruddho.hosts.command (preset scripts: ruddho.scripts.run) AND manage access to this host.
    perm "any" = either one (to read a result)."""
    have = user_permissions(user)
    ok = ({"ruddho.hosts.command", "ruddho.scripts.run"} & have) if perm == "any" else perm in have
    if not ok:
        raise PermissionDenied("This needs the permission " + ("ruddho.hosts.command or ruddho.scripts.run"
                                                                if perm == "any" else perm) + " on your role.")
    return _host(db, hid, Access(user, db), need="manage")


def _queue_command(db: Session, request: Request, user: User, host: Host, cmd: str, timeout: int, script: str = "",
                   run_id: int | None = None, commit: bool = True):
    from ...models import HostCommand
    c = HostCommand(host_id=host.id, command=cmd, timeout=timeout, requested_by=user.email, script_name=script,
                    run_id=run_id)
    db.add(c)
    db.flush()
    what = f"script '{script}'" if script else "command"
    audit(db, user.email, "ruddho.host.script" if script else "ruddho.host.command", host.name,
          f"#{c.id} {what} (timeout {timeout} s): {cmd[:2000]}", module="ruddho", ip=client_ip(request))
    db.add(HostEvent(host=host, type="script" if script else "command", severity="info", actor=user.email,
                     message=f"{'Script ' + repr(script) if script else 'Command'} #{c.id} pushed by {user.email}"
                             + (f" (run #{run_id})" if run_id else "") + ("" if script else f": {cmd[:300]}"),
                     details=cmd))
    if commit:
        db.commit()
    return c


def script_command(body: str) -> str:
    """What the agent runs for a preset script: the text itself with /bin/sh, or - when it starts with #! (bash,
    python …) - written to a private temp file and executed with that interpreter."""
    body = body.replace("\r\n", "\n")
    if not body.startswith("#!"):
        return body
    tag = "BAAK_SCRIPT_" + secrets.token_hex(6)
    return (f"f=$(mktemp /tmp/baak-script.XXXXXX) || exit 1\ncat > \"$f\" <<'{tag}'\n{body.rstrip(chr(10))}\n{tag}\n"
            "chmod 700 \"$f\"; \"$f\"; rc=$?; rm -f \"$f\"; exit $rc")


def _command_json(c) -> dict:
    from .agent_api import command_state
    return {"id": c.id, "state": command_state(c), "command": c.command, "script": c.script_name, "by": c.requested_by,
            "at": c.requested_at.isoformat(timespec="seconds"), "rc": c.exit_code, "output": c.output,
            "done_at": c.done_at.isoformat(timespec="seconds") if c.done_at else None}


@router.get("/hosts/{hid}/command")
def host_command_page(hid: int, request: Request, c: int = 0, user: User = Depends(current_user),
                      db: Session = Depends(get_db)):
    from ...models import HostCommand
    from .agent_api import agent_supports_commands, command_state
    host = _command_host(db, user, hid)
    recent = db.scalars(select(HostCommand).where(HostCommand.host_id == host.id)
                        .order_by(HostCommand.id.desc()).limit(25)).all()
    return render(request, "ruddho/command.html", {
        "host": host, "recent": recent, "state": command_state, "views": NET_VIEWS, "focus": c,
        "live": agent_supports_commands(host), "poll": max(5, get_int(db, "agent_poll_seconds", 15)),
        "last": recent[0] if recent else None,
    })


@router.post("/hosts/{hid}/command")
async def host_command_run(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from ...models import HostCommand
    from .agent_api import COMMAND_MAX_TIMEOUT, agent_supports_commands
    host = _command_host(db, user, hid)
    data = await form_data(request)
    cmd = str(data.get("command", "")).replace("\r\n", "\n").strip()
    if not cmd:
        return RedirectResponse(f"/ruddho/hosts/{host.id}/command", 303)
    if len(cmd) > 8000:
        raise PermissionDenied("The command is longer than 8,000 characters.")
    if not agent_supports_commands(host):
        flash(request, "This host's agent is older than 1.12.0 and cannot run commands yet (it upgrades itself).", "warning")
        return RedirectResponse(f"/ruddho/hosts/{host.id}/command", 303)
    try:
        timeout = max(1, min(COMMAND_MAX_TIMEOUT, int(data.get("timeout") or 30)))
    except ValueError:
        timeout = 30
    c = _queue_command(db, request, user, host, cmd, timeout)
    return RedirectResponse(f"/ruddho/hosts/{host.id}/command?c={c.id}", 303)


@router.get("/hosts/{hid}/script")
def host_script_page(hid: int, request: Request, c: int = 0, user: User = Depends(current_user),
                     db: Session = Depends(get_db)):
    from ...models import HostCommand, RuddhoScript
    from .agent_api import agent_supports_commands, command_state
    host = _command_host(db, user, hid, "ruddho.scripts.run")
    recent = db.scalars(select(HostCommand).where(HostCommand.host_id == host.id, HostCommand.script_name != "")
                        .order_by(HostCommand.id.desc()).limit(25)).all()
    return render(request, "ruddho/command.html", {
        "mode": "script", "host": host, "recent": recent, "state": command_state, "views": NET_VIEWS, "focus": c,
        "live": agent_supports_commands(host), "poll": max(5, get_int(db, "agent_poll_seconds", 15)),
        "last": recent[0] if recent else None,
        "scripts": db.scalars(select(RuddhoScript).order_by(RuddhoScript.name)).all(),
    })


@router.post("/hosts/{hid}/script")
async def host_script_run(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from ...models import RuddhoScript
    from .agent_api import agent_supports_commands
    host = _command_host(db, user, hid, "ruddho.scripts.run")
    data = await form_data(request)
    sid = str(data.get("script_id", ""))
    sc = db.get(RuddhoScript, int(sid)) if sid.isdigit() else None
    if sc is None:
        flash(request, "Choose a script.", "warning")
        return RedirectResponse(f"/ruddho/hosts/{host.id}/script", 303)
    if not agent_supports_commands(host):
        flash(request, "This host's agent is older than 1.12.0 and cannot run scripts yet (it upgrades itself).", "warning")
        return RedirectResponse(f"/ruddho/hosts/{host.id}/script", 303)
    c = _queue_command(db, request, user, host, script_command(sc.body), sc.timeout, sc.name)
    return RedirectResponse(f"/ruddho/hosts/{host.id}/script?c={c.id}", 303)


# ------------------------------------------------------------------ preset scripts (3.13.0)
SCRIPT_TIMEOUTS = (10, 30, 60, 120, 300, 600)


@router.get("/scripts")
def scripts_page(request: Request, edit: int = 0, new: int = 0, user: User = Depends(current_user),
                 db: Session = Depends(get_db)):
    from ...models import RuddhoScript
    perms = user_permissions(user)
    if not {"ruddho.scripts.manage", "ruddho.scripts.run"} & perms:
        raise PermissionDenied("Missing permission: ruddho.scripts.manage or ruddho.scripts.run")
    can = "ruddho.scripts.manage" in perms
    cur = db.get(RuddhoScript, edit) if edit and can else None
    run_ctx = {}
    if "ruddho.scripts.run" in perms and not cur and not new:
        from ...models import ScriptRun
        from .agent_api import agent_supports_commands
        acc = Access(user, db)
        hosts = [h for h in acc.visible_hosts() if acc.can_manage_host(h)]
        ok_ids = {h.id for h in hosts}
        q = select(ScriptRun).order_by(ScriptRun.id.desc()).limit(15)
        if "ruddho.scripts.manage" not in perms:
            q = q.where(ScriptRun.created_by == user.email)
        run_ctx = {"run_hosts": hosts, "run_ids": ok_ids, "cmd_ok": agent_supports_commands,
                   "run_groups": [g for g in db.scalars(select(HostGroup).order_by(HostGroup.name))
                                  if any(h.id in ok_ids for h in g.hosts)],
                   "runs": db.scalars(q).all()}
    return render(request, "ruddho/scripts.html", {
        **run_ctx, **_csv_ctx(request),
        "scripts": db.scalars(select(RuddhoScript).order_by(RuddhoScript.name)).all(), "can_manage": can,
        "edit": cur if cur else ({"id": 0, "name": "", "description": "", "body": "", "timeout": 60} if new and can else None),
        "timeouts": SCRIPT_TIMEOUTS,
    })


@router.post("/scripts")
async def script_save(request: Request, user: User = Depends(require("ruddho.scripts.manage")),
                      db: Session = Depends(get_db)):
    from ...models import RuddhoScript
    data = await form_data(request)
    sid = str(data.get("id", "0"))
    sc = db.get(RuddhoScript, int(sid)) if sid.isdigit() and int(sid) else None
    if data.get("action") == "delete" and sc is not None:
        log(db, request, user, "script.delete", sc.name)
        db.delete(sc)
        db.commit()
        flash(request, f"Script '{sc.name}' deleted (earlier results on the hosts are kept).")
        return back("/ruddho/scripts")
    name = str(data.get("name", "")).strip()
    body = str(data.get("body", "")).replace("\r\n", "\n").strip("\n")
    back_to = f"/ruddho/scripts?edit={sc.id}" if sc else "/ruddho/scripts?new=1"
    if not NAME_RE.match(name):
        flash(request, "Script name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
        return back(back_to)
    if not body.strip() or len(body) > 60000:
        flash(request, "The script is empty or longer than 60,000 characters.", "danger")
        return back(back_to)
    other = db.scalar(select(RuddhoScript).where(func.lower(RuddhoScript.name) == name.lower()))
    if data.get("action") == "duplicate" and sc is not None:
        sc = None   # save as a new script
        other = db.scalar(select(RuddhoScript).where(func.lower(RuddhoScript.name) == name.lower()))
    if other is not None and (sc is None or other.id != sc.id):
        flash(request, f"Another script is already called '{name}'.", "danger")
        return back(back_to)
    try:
        timeout = int(data.get("timeout") or 60)
    except ValueError:
        timeout = 60
    timeout = timeout if timeout in SCRIPT_TIMEOUTS else 60
    if sc is None:
        sc = RuddhoScript(name=name, body=body, created_by=user.email)
        db.add(sc)
        act = "script.create"
    else:
        act = "script.edit"
    sc.name, sc.description, sc.body, sc.timeout = name, str(data.get("description", "")).strip()[:255], body, timeout
    sc.updated_by, sc.updated_at = user.email, utcnow()
    db.flush()
    log(db, request, user, act, name, body[:2000])
    db.commit()
    flash(request, f"Script '{name}' saved.")
    return back("/ruddho/scripts")


# ------------------------------------------------------------------ run scripts on several hosts (3.19.0)
EMAIL_ADDR_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


def _ids(data: dict, key: str) -> set[int]:
    v = data.get(key, [])
    v = [v] if isinstance(v, str) else v
    return {int(x) for x in v if str(x).isdigit()}


@router.post("/scripts/run")
async def scripts_run(request: Request, user: User = Depends(require("ruddho.scripts.run")), db: Session = Depends(get_db)):
    """Queue the ticked scripts on the ticked hosts and every host of the ticked host groups. Each host needs
    manage access for this user (same rule as Run preset script on a host page)."""
    from ...models import RuddhoScript, ScriptRun
    from .agent_api import agent_supports_commands
    data = await form_data(request)
    acc = Access(user, db)
    scripts = [sc for sc in db.scalars(select(RuddhoScript).order_by(RuddhoScript.name))
               if sc.id in _ids(data, "script_ids[]")]
    host_ids = _ids(data, "host_ids[]")
    groups = [g for g in db.scalars(select(HostGroup)) if g.id in _ids(data, "group_ids[]")]
    for g in groups:
        host_ids |= {h.id for h in g.hosts}
    hosts = [h for h in (db.get(Host, i) for i in sorted(host_ids)) if h is not None and acc.can_view_host(h)
             and acc.can_manage_host(h)]
    if not scripts or not hosts:
        flash(request, "Tick at least one script and one host or host group (hosts you may manage).", "warning")
        return back("/ruddho/scripts")
    if len(scripts) * len(hosts) > 2000:
        flash(request, "That is more than 2,000 script runs at once: pick fewer hosts or scripts.", "danger")
        return back("/ruddho/scripts")
    to = []
    if data.get("email_me") == "on" and "@" in user.email and not user.email.endswith("@local"):
        to.append(user.email.lower())
    for a in re.split(r"[,;\s]+", str(data.get("email_also", ""))):
        if a and EMAIL_ADDR_RE.match(a) and a.lower() not in to:
            to.append(a.lower())
    to = to[:10]
    skipped = [h.name for h in hosts if not agent_supports_commands(h)]
    hosts = [h for h in hosts if agent_supports_commands(h)]
    if not hosts:
        flash(request, "None of those hosts has an agent that can run scripts (agent 1.12.0 or newer, enrolled).", "warning")
        return back("/ruddho/scripts")
    run = ScriptRun(scripts=", ".join(sc.name for sc in scripts)[:1024], host_count=len(hosts),
                    targets="; ".join(filter(None, ["groups: " + ", ".join(g.name for g in groups) if groups else "",
                                                    f"{len(_ids(data, 'host_ids[]'))} host(s) ticked"])),
                    created_by=user.email, email_to=",".join(to), per_host=data.get("email_split") == "host",
                    email_mode=data.get("email_split") if data.get("email_split") in ("all", "host", "compare") else "all")
    if run.per_host:
        run.targets += " · one email per host"
    elif run.email_mode == "compare":
        run.targets += " · comparison email (script x host table)"
    db.add(run)
    db.flush()
    for h in hosts:
        for sc in scripts:
            _queue_command(db, request, user, h, script_command(sc.body), sc.timeout, sc.name, run_id=run.id, commit=False)
    log(db, request, user, "script.run_many", f"run #{run.id}",
        f"{run.scripts} on {len(hosts)} host(s): {', '.join(h.name for h in hosts)[:1500]}"
        + (f"; results by email to {', '.join(to)}" if to else ""))
    db.commit()
    msg = f"Run #{run.id}: {len(scripts)} script(s) queued on {len(hosts)} host(s); agents pick them up on their next poll."
    if skipped:
        msg += f" Skipped (agent too old or not enrolled): {', '.join(skipped[:20])}."
    if to:
        msg += f" The results are emailed to {', '.join(to)} when every host has answered."
    flash(request, msg, "warning" if skipped else "success")
    return back(f"/ruddho/scripts/runs/{run.id}")


def _run_for(db: Session, user: User, rid: int):
    from ...models import ScriptRun
    run = db.get(ScriptRun, rid)
    perms = user_permissions(user)
    if run is None or not ({"ruddho.scripts.run", "ruddho.scripts.manage"} & perms) or (
            run.created_by != user.email and "ruddho.scripts.manage" not in perms):
        raise PermissionDenied("Script run not found.")
    return run


def run_commands(db: Session, run_id: int) -> list:
    from ...models import HostCommand
    return db.scalars(select(HostCommand).where(HostCommand.run_id == run_id).order_by(HostCommand.id)).all()


@router.get("/scripts/runs/{rid}")
def script_run_page(rid: int, request: Request, view: str = "", user: User = Depends(current_user),
                    db: Session = Depends(get_db)):
    from .agent_api import command_state
    from .scriptruns import compare_grid
    run = _run_for(db, user, rid)
    acc = Access(user, db)
    cmds = [c for c in run_commands(db, rid) if acc.can_view_host(c.host)]
    states = {c.id: command_state(c) for c in cmds}
    return render(request, "ruddho/script_run.html", {
        "run": run, "cmds": cmds, "states": states, "view": "compare" if view == "compare" else "list",
        "grid": compare_grid(cmds, states),
        "open": sum(1 for v in states.values() if v in ("waiting", "running")),
        "poll": max(5, get_int(db, "agent_poll_seconds", 15)),
    })


@router.get("/scripts/runs/{rid}/{view}.csv")
def script_run_csv(rid: int, view: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """3.54.0: the results as CSV, laid out like the List or the Compare view; the same hosts as on the page."""
    from ...core import fmt_ts, to_local
    from .agent_api import command_state
    from .scriptruns import compare_csv, list_csv
    run = _run_for(db, user, rid)
    if view not in ("list", "compare"):
        raise PermissionDenied("Unknown export.")
    acc = Access(user, db)
    cmds = [c for c in run_commands(db, rid) if acc.can_view_host(c.host)]
    states = {c.id: command_state(c) for c in cmds}
    text = compare_csv(cmds, states) if view == "compare" else list_csv(cmds, states, fmt_ts)
    name = f"songjom-script-run-{run.id}-{view}-{to_local(run.created_at)[0]:%Y%m%d-%H%M}.csv"
    return Response(("\ufeff" + text).encode("utf-8", "replace"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@router.get("/hosts/{hid}/command-state/{cid}")
def host_command_state(hid: int, cid: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from ...models import HostCommand
    host = _command_host(db, user, hid, "any")
    c = db.get(HostCommand, cid)
    if c is None or c.host_id != host.id:
        raise PermissionDenied("Command not found.")
    return _command_json(c)


@router.get("/hosts/{hid}/net-state/{what}")
def host_net_state(hid: int, what: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    from .agent_api import diag_state
    host = _host(db, hid, Access(user, db))
    if what == "ping":
        from ...sysmon import ping_via_monitor
        return {"ready": True, "text": ping_via_monitor(host.ip)}
    have, wanted = diag_state(host)
    at = (have.get(what) or {}).get("at") or ""
    return {"ready": bool(at and at >= (wanted.get(what) or "")), "status": host.status}


@router.post("/hosts/{hid}/edit")
async def host_edit(hid: int, request: Request, user: User = Depends(current_user),
                    db: Session = Depends(get_db)):
    data = await form_data(request)
    host = _host(db, hid, Access(user, db), "manage")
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
async def host_token(hid: int, request: Request, user: User = Depends(current_user),
                     db: Session = Depends(get_db)):
    await form_data(request)
    host = _host(db, hid, Access(user, db), "manage")
    token = new_enroll_token(host)
    log(db, request, user, "host.enroll_token", host.name, "new token; previous agent key revoked on enroll")
    db.commit()
    request.session[f"enroll_{hid}"] = token
    flash(request, f"New enrollment command generated (valid {ENROLL_TTL_HOURS}h).")
    return back(f"/ruddho/hosts/{hid}")


@router.post("/hosts/{hid}/delete")
async def host_delete(hid: int, request: Request, user: User = Depends(require("ruddho.hosts.manage")),
                      db: Session = Depends(get_db)):
    data = await form_data(request)
    host = _host(db, hid)
    ask, others = hostsync.on_delete(request, db, user, "ruddho", [host], data, f"/ruddho/hosts/{hid}")
    if ask:
        return ask
    log(db, request, user, "host.delete", host.name)
    db.delete(host)
    hostsync.finish_delete(request, db, user, "ruddho", [host], others)
    db.commit()
    flash(request, "Host deleted. Uninstall the agent on it with: sudo /opt/nirbaak/uninstall.sh")
    return back("/ruddho/hosts")


@router.post("/hosts/{hid}/apply")
async def host_apply(hid: int, request: Request, user: User = Depends(current_user),
                     db: Session = Depends(get_db)):
    data = await form_data(request)
    acc = Access(user, db)
    host = _host(db, hid, acc, "apply_any")
    ids = data.get("profile_ids[]", [])
    ids = [ids] if isinstance(ids, str) else ids
    n = _apply_profiles(db, request, user, host, [int(i) for i in ids if str(i).isdigit()], acc)
    db.commit()
    if not ids:
        flash(request, "Tick at least one policy to apply.", "warning")
    else:
        flash(request, f"{n} policy(ies) queued for {host.name}. The agent applies them on its next poll.")
    if n and host.baseline_drop != "off" and not ssh_allowed(host):
        flash(request, "Warning: no applied policy allows SSH (tcp/22). With the default DROP active, new SSH "
              "sessions will be dropped.", "warning")
    return back(f"/ruddho/hosts/{hid}")


def _apply_profiles(db, request, user, host: Host, profile_ids: list[int], acc: Access) -> int:
    pos = max([a.position for a in host.assignments] or [0])
    count, names = 0, []
    for pid in profile_ids:
        profile = db.get(Profile, pid)
        if profile is None or any(a.profile_id == pid for a in host.assignments):
            continue
        if not acc.can_apply(host, profile):
            flash(request, f"You may not apply '{profile.name}' on {host.name}; skipped.", "warning")
            continue
        if not profile.rules:
            flash(request, f"Policy '{profile.name}' has no rules; skipped.", "warning")
            continue
        if count == 0:
            approval_guard(request, db, host, user)
        pos += 1
        host.assignments.append(HostProfile(
            profile=profile, position=pos, applied_version=profile.version,
            snapshot_json=json.dumps(profile_snapshot(profile)), applied_by=user.email))
        log(db, request, user, "profile.apply", f"{profile.name} -> {host.name}", f"v{profile.version}")
        count += 1
        names.append(profile.name)
        if fwb.of_policy(profile) != fwb.effective(host):   # 3.62.0
            flash(request, f"'{profile.name}' is made for {fwb.of_policy(profile)} and {host.name} uses {fwb.effective(host)}: it waits "
                           f"there without any effect until the host's firewall type is changed to {fwb.of_policy(profile)}.", "warning")
    if count:
        bump_host(host, user, f"apply policy(ies) {', '.join(names)}")
    return count


MOVE_ACTIONS = ("up", "down", "top", "bottom", "move")


def _reorder(ordered: list, item, action: str, to=None) -> list:
    """Move item in ordered: up / down one place, to the top / bottom, or to position `to` (1-based, 3.23.1)."""
    i = ordered.index(item)
    ordered.pop(i)
    if action == "up":
        j = max(0, i - 1)
    elif action == "down":
        j = min(len(ordered), i + 1)
    elif action == "top":
        j = 0
    elif action == "bottom":
        j = len(ordered)
    else:
        try:
            j = min(max(int(str(to).strip()) - 1, 0), len(ordered))
        except (TypeError, ValueError):
            j = i
    ordered.insert(j, item)
    for k, x in enumerate(ordered, 1):
        x.position = k
    return ordered


@router.post("/hosts/{hid}/assignments/{aid}/{action}")
async def assignment_action(hid: int, aid: int, action: str, request: Request,
                            user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    acc = Access(user, db)
    host = _host(db, hid, acc)
    a = next((x for x in host.assignments if x.id == aid), None)
    if a is None:
        return back(f"/ruddho/hosts/{hid}")
    if not acc.can_apply(host, a.profile):
        raise PermissionDenied(f"You are not allowed to change '{a.profile.name}' on {host.name}.")
    if action not in ("remove", "disable", "enable", "push") + MOVE_ACTIONS:
        return back(f"/ruddho/hosts/{hid}")
    approval_guard(request, db, host, user)
    ordered = sorted(host.assignments, key=lambda x: (x.position, x.id))
    if action == "remove":
        host.assignments.remove(a)
        log(db, request, user, "profile.remove", f"{a.profile.name} -> {host.name}")
        flash(request, f"Removing '{a.profile.name}' from {host.name}: its chains are deleted on next poll.")
    elif action in MOVE_ACTIONS:
        before = ordered.index(a) + 1
        _reorder(ordered, a, action, data.get("to"))
        after = ordered.index(a) + 1
        if after == before:
            return back(f"/ruddho/hosts/{hid}")
        log(db, request, user, "profile.reorder", host.name, f"{a.profile.name}: position {before} -> {after}")
    elif action in ("disable", "enable"):
        a.enabled = action == "enable"
        log(db, request, user, f"profile.{action}_on_host", f"{a.profile.name} -> {host.name}")
        flash(request, f"'{a.profile.name}' {'enabled' if a.enabled else 'disabled'} on {host.name}. "
              + ("Its chains are re-created" if a.enabled else "Its chains are removed (the assignment is kept)")
              + " on the next poll.")
    elif action == "push":
        a.snapshot_json = json.dumps(profile_snapshot(a.profile))
        a.applied_version, a.applied_by, a.applied_at = a.profile.version, user.email, utcnow()
        log(db, request, user, "profile.push", f"{a.profile.name} -> {host.name}", f"v{a.profile.version}")
        flash(request, f"Pushing latest '{a.profile.name}' (v{a.profile.version}) to {host.name}.")
    bump_host(host, user, {"remove": "remove policy", "disable": "disable policy", "enable": "enable policy",
                           "push": f"push v{a.profile.version} of policy"}.get(action, "move policy")
              + f" {a.profile.name}" + (f" to position {ordered.index(a) + 1}" if action in MOVE_ACTIONS else ""))
    db.commit()
    return back(f"/ruddho/hosts/{hid}")


def fw_info(host: Host) -> dict:
    """What the host page shows about the firewall type (3.62.0)."""
    seen = host.last_status.get("fw") or {}
    now = fwb.effective(host)
    return {"now": now, "set": host.fw_backend or "iptables", "seen": seen, "badge": fwb.BADGE, "types": fwb.BACKENDS,
            "waiting": {hp.id for hp in fwb.waiting(host)}, "base_left": fwb.base_left_out(host),
            "switch": {b: dict(zip(("stop", "warn"), fwb.switch_check(host, b))) for b in fwb.BACKENDS
                       if b != (host.fw_backend or "iptables")}}


@router.post("/hosts/{hid}/backend")
async def host_backend(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """3.62.0: switch the host between iptables, nftables and ufw. Policies made for another type stay assigned but wait."""
    data = await form_data(request)
    host = _host(db, hid, Access(user, db), "manage")
    to = f"/ruddho/hosts/{hid}#firewallType"
    try:
        new = fwb.norm_backend(str(data.get("backend", "")), host.fw_backend or "iptables")
    except RuleError as exc:
        flash(request, str(exc), "danger")
        return back(to)
    old = host.fw_backend or "iptables"
    if new == old:
        return back(to)
    stop, warn = fwb.switch_check(host, new)
    if stop:
        flash(request, f"{host.name} was not switched to {new}: " + " ".join(stop), "danger")
        return back(to)
    if warn and data.get("confirm") != "1":
        flash(request, f"{host.name} was not switched to {new}. Read the notes and tick the confirmation: " + " ".join(warn), "warning")
        return back(to)
    approval_guard(request, db, host, user)
    host.fw_backend = new
    bump_host(host, user, f"change firewall type from {old} to {new}")
    log(db, request, user, "host.backend", host.name, f"{old} -> {new}")
    db.commit()
    flash(request, f"{host.name} uses {new} from the agent's next poll: it puts the {new} rules in place first, then removes the "
                   f"{old} ones. If that fails, the host keeps its {old} rules and reports why.")
    return back(to)


@router.post("/hosts/{hid}/baseline")
async def host_baseline(hid: int, request: Request, user: User = Depends(current_user),
                        db: Session = Depends(get_db)):
    data = await form_data(request)
    host = _host(db, hid, Access(user, db), "manage")
    approval_guard(request, db, host, user)
    mode = data.get("baseline_drop", "auto")
    host.baseline_drop = mode if mode in ("auto", "always", "off") else "auto"
    if "base_end_switch" in data and data.get("base_end") != "on":   # 3.23.1: BR_BASE_END_IN switch
        host.baseline_drop = "off"
    if "base_top_switch" in data:                                      # 3.23.1: BR_BASE_TOP_IN switch
        host.base_top = data.get("base_top") == "on"
    if "base_docker_switch" in data:                                   # 3.25.0: Docker guard
        try:
            ports = _bl().parse_open_ports(str(data.get("base_docker_open", "")))
        except RuleError as exc:
            flash(request, str(exc), "danger")
            return back(f"/ruddho/hosts/{hid}")
        if data.get("base_docker") == "on" and fwb.effective(host) == "ufw":   # 3.62.0
            flash(request, "ufw cannot do the Docker guard (BR_BASE_DOCKER); it was left off. Use nftables or iptables on this host "
                           "for that.", "warning")
            data["base_docker"] = ""
        host.base_docker = data.get("base_docker") == "on"
        host.base_docker_open = _bl().open_ports_text(ports)
    if "base_flags" in data:   # forms before 3.23.2 (the rules table switches them since)
        host.base_established = data.get("base_established") == "on"
        host.base_loopback = data.get("base_loopback") == "on"
        host.base_icmp = data.get("base_icmp") == "on"
    host.base_portal = True  # always on: the agent must keep reaching the portal
    bump_host(host, user, f"baseline: BR_BASE_TOP_IN {'on' if host.base_top else 'off'}, Docker guard "
                          f"{'on (open: ' + (host.base_docker_open or 'none') + ')' if host.base_docker else 'off'}, default DROP "
                          f"{host.baseline_drop}, established {host.base_established}, "
                          f"loopback {host.base_loopback}, icmp {host.base_icmp}")
    log(db, request, user, "host.baseline", host.name,
        f"top={host.base_top} docker={host.base_docker} open={host.base_docker_open} drop={host.baseline_drop} established={host.base_established} lo={host.base_loopback} "
        f"icmp={host.base_icmp}")
    db.commit()
    flash(request, "Baseline saved. The agent applies it on its next poll.")
    if host.base_docker and not host.base_docker_open:
        flash(request, "Docker guard is on with no port open to everyone: published container ports (e.g. this "
              "portal's web port) are now reachable only from the sources your policies allow.", "warning")
    if host.base_docker and not _agent_at_least(host, _bl().DOCKER_AGENT_MIN):
        flash(request, "The Docker guard needs agent 1.21.0; this host's agent upgrades itself if automatic "
              "upgrade is on, until then the switch has no effect.", "warning")
    if not host.base_top:
        flash(request, "BR_BASE_TOP_IN is off: loopback, RELATED,ESTABLISHED and ICMP are no longer accepted by "
              "IlmAIS Fortify; your own rules (policies or another firewall) must allow them. The portal stays reachable "
              "(accepted just before the default DROP; with no default DROP the chain keeps only the portal rule). "
              "Needs agent 1.18.0; older agents keep the chain.", "warning")
    if host.baseline_drop != "off" and not ssh_allowed(host):
        flash(request, "Warning: no applied policy allows SSH (tcp/22) in INPUT. Once the default DROP is "
              "active, NEW SSH sessions to this host will be dropped (open sessions stay up).", "warning")
    return back(f"/ruddho/hosts/{hid}")


@router.post("/hosts/{hid}/baseline/rules")
async def baseline_rule_save(hid: int, request: Request, user: User = Depends(current_user),
                             db: Session = Depends(get_db)):
    """3.23.2: add or edit a custom rule of BR_BASE_TOP_IN / BR_BASE_END_IN."""
    from . import baseline as bl
    data = await form_data(request)
    host = _host(db, hid, Access(user, db), "manage")
    base = bl.load(host)
    rid = str(data.get("id") or "")
    chain, old = bl.find(base, rid) if rid else (None, None)
    if rid and old is None:
        return back(f"/ruddho/hosts/{hid}#baseRules")
    if old is not None and old["kind"] == "global":
        flash(request, "This is a global baseline rule: change it on IlmAIS Fortify → Global baseline (it changes on every "
              "host). On this host you can only switch it off or move it.", "warning")
        return back(f"/ruddho/hosts/{hid}#baseRules")
    if old is None:
        chain = data.get("chain") if data.get("chain") in bl.CHAINS else "top"
    try:
        rule = bl.validate_custom(data, chain)
    except RuleError as e:
        flash(request, str(e), "danger")
        return back(f"/ruddho/hosts/{hid}#baseRules")
    if chain in ("top", "out") and bl.is_catch_all(rule):
        flash(request, f"A rule that drops everything cannot go in {bl.CHAINS[chain]}: it would stop every policy below "
              "it. Use the default DROP (BR_BASE_END_IN) for that.", "danger")
        return back(f"/ruddho/hosts/{hid}#baseRules")
    approval_guard(request, db, host, user)
    if old is not None and old["kind"] == "custom":
        old.update(rule)
        what = "edit"
    elif old is None:
        rule.update(id=bl._new_id(), on=True)
        base[chain].append(rule)
        what = "add"
    else:
        return back(f"/ruddho/hosts/{hid}#baseRules")
    bl.save(host, base)
    name = bl.CHAINS[chain]
    bump_host(host, user, f"baseline: {what} rule in {name}: {bl.text(rule)}")
    log(db, request, user, f"host.baseline_rule_{what}", host.name, f"{name}: {bl.text(rule)}")
    db.commit()
    flash(request, f"Rule {'added to' if what == 'add' else 'changed in'} {name}. The agent applies it on its next poll"
          " (agent 1.20.0+).")
    return back(f"/ruddho/hosts/{hid}#baseRules")


@router.post("/hosts/{hid}/baseline/raw")
async def baseline_raw_save(hid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """3.48.0: add rules typed as iptables commands to a baseline chain, or save an edited raw one."""
    from . import baseline as bl
    data = await form_data(request)
    host = _host(db, hid, Access(user, db), "manage")
    base = bl.load(host)
    rid = str(data.get("id") or "")
    chain, old = bl.find(base, rid) if rid else (None, None)
    if rid and (old is None or old["kind"] != "custom" or not old.get("raw")):
        return back(f"/ruddho/hosts/{hid}#baseRules")
    try:
        chain, parsed = bl.parse_raw(data.get("commands", ""), chain or data.get("chain"), old is not None, _raw_at(data))
    except RuleError as exc:
        flash(request, str(exc), "danger")
        _raw_draft(request, "raw_draft_h", data)
        return back(f"/ruddho/hosts/{hid}#rawForm")
    approval_guard(request, db, host, user)
    rules = [bl.raw_rule(x, data.get("comment", "")) for x in parsed]
    name = bl.CHAINS[chain]
    if old is not None:
        old.update(rules[0])
        what, place = "edit raw", ""
    else:
        for r in rules:
            r.update(id=bl._new_id(), on=True)
        pos = bl.insert_raw(base[chain], rules, parsed, bl.enforced_count(base, chain), _raw_at(data))
        what, place = "add raw", f" at position {pos}"
    bl.save(host, base)
    text = "; ".join(bl.text(r) for r in rules)
    bump_host(host, user, f"baseline: {what} rule in {name}{place}: {text}")
    log(db, request, user, f"host.baseline_rule_{what.split()[0]}", host.name, f"{name}{place}: {text}")
    db.commit()
    flash(request, (f"Raw rule changed in {name}." if old is not None else
                    f"{'Raw rule' if len(rules) == 1 else str(len(rules)) + ' raw rules'} added to {name}{place}.")
          + " The agent applies it on its next poll (agent 1.22.0+).")
    made_for = "nftables" if rules[0].get("raw_fw") == "nftables" else "iptables"
    if made_for != fwb.effective(host):   # 3.62.0
        flash(request, f"This is a rule for {made_for} and {host.name} uses {fwb.effective(host)}: the rule has no effect here until "
                       f"the host uses {made_for}.", "warning")
    return back(f"/ruddho/hosts/{hid}#baseRules")


@router.post("/hosts/{hid}/baseline/rules/{rid}/{action}")
async def baseline_rule_action(hid: int, rid: str, action: str, request: Request, user: User = Depends(current_user),
                               db: Session = Depends(get_db)):
    """3.23.2: on / off, delete and move (top, up, down, bottom, position) of a baseline rule."""
    from . import baseline as bl
    data = await form_data(request)
    host = _host(db, hid, Access(user, db), "manage")
    base = bl.load(host)
    chain, r = bl.find(base, rid)
    if r is None or action not in ("toggle", "delete") + MOVE_ACTIONS or r["kind"] == "portal":
        return back(f"/ruddho/hosts/{hid}#baseRules")
    if action == "delete" and r["kind"] != "custom":
        return back(f"/ruddho/hosts/{hid}#baseRules")
    if r["kind"] == "global" and "ruddho.baseline.override" not in user_permissions(user):
        flash(request, "Global baseline rules are enforced on every host. Switching one off or moving it on a host needs "
              "the permission ruddho.baseline.override.", "danger")
        return back(f"/ruddho/hosts/{hid}#baseRules")
    before = base[chain].index(r)
    if action in MOVE_ACTIONS:
        bl.move(base, chain, r, action, data.get("to"))
        if base[chain].index(r) == before:
            return back(f"/ruddho/hosts/{hid}#baseRules")
    approval_guard(request, db, host, user)
    name = bl.CHAINS[chain]
    if action == "toggle":
        r["on"] = not r.get("on")
        what = f"{'enable' if r['on'] else 'disable'} {'global ' if r['kind'] == 'global' else ''}rule"
    elif action == "delete":
        base[chain].remove(r)
        what = "delete rule"
    else:
        what = f"move rule to position {base[chain].index(r) + 1}"
    bl.save(host, base)
    bump_host(host, user, f"baseline: {what} in {name}: {bl.text(r)}")
    log(db, request, user, "host.baseline_rule", host.name, f"{what} in {name}: {bl.text(r)}")
    db.commit()
    return back(f"/ruddho/hosts/{hid}#baseRules")


@router.post("/hosts/{hid}/resync")
async def host_resync(hid: int, request: Request, user: User = Depends(current_user),
                      db: Session = Depends(get_db)):
    await form_data(request)
    host = _host(db, hid, Access(user, db), "apply_any")
    host.desired_revision += 1  # re-apply the current (or, while held, the last approved) rules
    host.last_change_by = user.email
    log(db, request, user, "host.resync", host.name)
    db.commit()
    flash(request, "Re-apply requested. The agent rebuilds all IlmAIS Fortify chains on its next poll.")
    return back(f"/ruddho/hosts/{hid}")


@router.get("/events")
def events_page(request: Request, severity: str = "", page: int = 1, q: str = "",
                user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = Access(user, db)
    if not acc.can_see_module():
        raise PermissionDenied("Missing permission: ruddho.hosts.view (or a scoped access grant)")
    stmt = select(HostEvent)
    if "ruddho.hosts.view" not in acc.perms:
        stmt = stmt.where(HostEvent.host_id.in_([h.id for h in acc.visible_hosts()] or [0]))
    if severity:
        stmt = stmt.where(HostEvent.severity == severity)
    q = q.strip()[:200]
    for word in q.split():  # every word must match somewhere: host, IP, type, message, who or details
        like = f"%{word}%"
        stmt = stmt.where(or_(HostEvent.message.ilike(like), HostEvent.type.ilike(like), HostEvent.actor.ilike(like),
                              HostEvent.details.ilike(like), HostEvent.severity.ilike(like),
                              HostEvent.host_id.in_(select(Host.id).where(or_(Host.name.ilike(like), Host.ip.ilike(like),
                                                                               Host.hostname.ilike(like))))))
    page = max(1, page)
    rows = db.scalars(stmt.order_by(HostEvent.id.desc()).offset((page - 1) * 100).limit(101)).all()
    return render(request, "ruddho/events.html",
                  {"events": rows[:100], "page": page, "has_next": len(rows) > 100, "severity": severity, "q": q})


@router.get("/events/{eid}", response_class=PlainTextResponse)
def event_detail(eid: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    e = db.get(HostEvent, eid)
    if e is None or not Access(user, db).can_view_host(e.host):
        return "not found"
    who = f"Who: {e.actor}\n" if e.actor else ""
    return f"{e.ts} [{e.severity}] {e.host.name}: {e.type}\n{e.message}\n{who}\n{e.details}"


# ================================================================== profiles
@router.get("/profiles")
def profiles(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = Access(user, db)
    if not acc.can_see_module():
        raise PermissionDenied("Missing permission: ruddho.profiles.view (or a scoped access grant)")
    pgroups = db.scalars(select(PolicyGroup).order_by(PolicyGroup.name)).all()
    return render(request, "ruddho/profiles.html", {"profiles": acc.visible_profiles(), "pgroups": pgroups,
                                                    **_csv_ctx(request)})


@router.post("/profiles")
async def profile_create(request: Request, user: User = Depends(require("ruddho.profiles.create")),
                         db: Session = Depends(get_db)):
    data = await form_data(request)
    name = data.get("name", "").strip()
    # 3.18.0: "Add new policy" on a host page sends for_host; the new policy is then offered for that host
    for_host = None
    if str(data.get("for_host", "")).isdigit():
        for_host = db.get(Host, int(data["for_host"]))
        if for_host is not None and not Access(user, db).can_view_host(for_host):
            for_host = None
    err_to = f"/ruddho/hosts/{for_host.id}" if for_host else "/ruddho/profiles"
    if not NAME_RE.match(name):
        flash(request, "Policy name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
        return back(err_to)
    try:
        slug = make_slug(name)
        backend = fwb.norm_backend(str(data.get("backend", "")), fwb.effective(for_host) if for_host else "iptables")   # 3.62.0
    except RuleError as exc:
        flash(request, str(exc), "danger")
        return back(err_to)
    if db.scalar(select(Profile).where((Profile.name == name) | (Profile.slug == slug))):
        flash(request, f"A policy with that name (chain id {slug}) already exists.", "danger")
        return back(err_to)
    p = Profile(name=name, slug=slug, description=data.get("description", "").strip()[:255],
                backend=backend, created_by=user.email, updated_by=user.email)
    db.add(p)
    db.flush()
    log(db, request, user, "profile.create", name, backend + (f", from host {for_host.name}" if for_host else ""))
    db.commit()
    if for_host:
        made = dict(request.session.get("policy_for_host") or {})
        made[str(p.id)] = for_host.id
        request.session["policy_for_host"] = dict(list(made.items())[-20:])
        flash(request, f"{backend} policy '{name}' created for {for_host.name}. Add its whitelist rules below, then press "
                       f"'Apply on {for_host.name}'.")
    else:
        flash(request, f"{backend} policy '{name}' created. Add its whitelist rules below.")
    return back(f"/ruddho/profiles/{p.id}")


RULE_COPY_FIELDS = ("table_name", "chain", "src", "sport", "dst", "protocol", "dport", "in_iface", "out_iface",
                    "rule_date", "reference", "src_geo", "target", "raw")


def _unique_slug(db: Session, name: str) -> str:
    """Slug for a new policy; when the name's slug is taken (long names share the first characters) add _2, _3 …"""
    from .rules import SLUG_MAX
    base = make_slug(name)
    taken = set(db.scalars(select(Profile.slug)))
    if base not in taken:
        return base
    for n in range(2, 1000):
        cand = f"{base[:SLUG_MAX - len(str(n)) - 1].rstrip('_')}_{n}"
        if cand not in taken:
            return cand
    raise RuleError("No free chain id for this name: choose a different name.")


@router.post("/profiles/{pid}/duplicate")
async def profile_duplicate(pid: int, request: Request, user: User = Depends(require("ruddho.profiles.create")),
                            db: Session = Depends(get_db)):
    """New policy with the same description, rules and policy groups (3.11.0 / 3.31.0). Not applied to any host, no editors copied.
    3.62.0: the copy may be for another firewall type; rules that type cannot hold are left out and named."""
    data = await form_data(request)
    src = _profile(db, pid, Access(user, db))
    name = str(data.get("name", "")).strip()
    if not NAME_RE.match(name):
        flash(request, "Policy name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
        return back(f"/ruddho/profiles/{pid}")
    if db.scalar(select(Profile).where(func.lower(Profile.name) == name.lower())):
        flash(request, f"A policy called '{name}' already exists.", "danger")
        return back(f"/ruddho/profiles/{pid}")
    try:
        slug = _unique_slug(db, name)
        backend = fwb.norm_backend(str(data.get("backend", "")), fwb.of_policy(src))
    except RuleError as exc:
        flash(request, str(exc), "danger")
        return back(f"/ruddho/profiles/{pid}")
    p = Profile(name=name, slug=slug, description=src.description, backend=backend, created_by=user.email, updated_by=user.email)
    rules, left = fwb.convert_rules(list(src.rules), fwb.of_policy(src), backend)
    p.groups = list(src.groups)   # 3.31.0: same policy groups, so the same grants cover the copy
    for n, r in enumerate(rules, 1):
        p.rules.append(ProfileRule(position=n, created_by=user.email,
                                   **{k: getattr(r, k) for k in RULE_COPY_FIELDS}))
    db.add(p)
    db.flush()
    log(db, request, user, "profile.duplicate", name, f"copy of '{src.name}' ({len(rules)} rule(s)), {backend}")
    db.commit()
    flash(request, f"{backend} policy '{name}' created as a copy of '{src.name}' with {len(rules)} rule(s). "
                   "It is not applied to any host yet.")
    if left:
        flash(request, f"{len(left)} rule(s) of '{src.name}' are not in the copy: " + "; ".join(left[:15])
              + (" …" if len(left) > 15 else ""), "warning")
    return back(f"/ruddho/profiles/{p.id}")


def _profile(db, pid, acc: Access | None = None) -> Profile:
    p = db.get(Profile, pid)
    if p is None or (acc is not None and not acc.can_view_profile(p)):
        raise PermissionDenied("Policy not found.")
    return p


def _editable(acc: Access, profile):
    if not acc.can_edit_profile(profile):
        raise PermissionDenied("You are not allowed to edit this policy. Ask an admin to add you to its editors.")


@router.get("/profiles/{pid}")
def profile_detail(pid: int, request: Request, edit: int | None = None,
                   user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = Access(user, db)
    p = _profile(db, pid, acc)
    assigned_host_ids = {a.host_id for a in p.assignments}
    perms = user_permissions(user)
    fh_id = (request.session.get("policy_for_host") or {}).get(str(p.id))
    for_host = db.get(Host, fh_id) if fh_id else None
    if for_host is not None and (for_host.id in assigned_host_ids or not acc.can_apply(for_host, p)):
        for_host = None
    return render(request, "ruddho/profile_detail.html", {
        "for_host": for_host,
        "p": p, "can_edit": acc.can_edit_profile(p),
        "assignments": [a for a in p.assignments if acc.can_view_host(a.host)],
        "can_push_to": {a.id for a in p.assignments if acc.can_apply(a.host, p)}, "edit_rule": next((r for r in p.rules if r.id == edit), None),
        "can_acl": "ruddho.profiles.edit_all" in perms,
        "backend": (b := fwb.of_policy(p)), "backends": fwb.BACKENDS, "fw_badge": fwb.BADGE, "fw_effective": fwb.effective,   # 3.62.0
        "tables": {"filter": TABLE_CHAINS["filter"]} if b == "ufw" else TABLE_CHAINS,
        "protocols": [x for x in PROTOCOLS if x != "icmp" or b != "ufw"], "today": dt.date.today().isoformat(),
        "targets": [x for x in _targets() if x != "RETURN" or b != "ufw"],
        "comment": rule_comment, "chain_name": chain_name, "geo_names": geoip.COUNTRIES,
        # 3.14.0: hosts this user may apply this policy on (scoped grants / ruddho.apply), for "Apply on hosts"
        "hosts": [h for h in sorted(acc.visible_hosts(), key=lambda x: x.name.lower())
                  if h.id not in assigned_host_ids and acc.can_apply(h, p)],
        "roles": db.scalars(select(Role).order_by(Role.name)).all(),
        "gc": _grant_ctx(db, acc, profile=p),
        "raw_view": lambda raw: rawrule.view(raw, b), "raw_command": lambda t, c, raw: rawrule.command(t, c, raw, b),
        "raw_draft": request.session.pop(f"raw_draft_{p.id}", None),   # 3.48.0
        "rule_draft": request.session.pop(f"rule_draft_{p.id}", None),   # 3.40.0: rules sent back after an error
        "pgroups": db.scalars(select(PolicyGroup).order_by(PolicyGroup.name)).all(),   # 3.31.0
    })


@router.post("/profiles/{pid}/apply")
async def profile_apply(pid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Apply this policy on ticked hosts from the policy page (3.14.0); same checks as applying from a host page."""
    data = await form_data(request)
    acc = Access(user, db)
    p = _profile(db, pid, acc)
    ids = data.get("host_ids[]", [])
    ids = [ids] if isinstance(ids, str) else ids
    done = []
    for hid in sorted({int(i) for i in ids if str(i).isdigit()}):
        host = db.get(Host, hid)
        if host is None or not acc.can_view_host(host):
            continue
        if _apply_profiles(db, request, user, host, [p.id], acc):
            done.append(host.name)
    db.commit()
    if done:
        flash(request, f"'{p.name}' queued for {len(done)} host(s): {', '.join(done)}. The agents apply it on their next poll.")
        made = dict(request.session.get("policy_for_host") or {})
        if made.pop(str(p.id), None) is not None:
            request.session["policy_for_host"] = made
    elif not ids:
        flash(request, "Tick at least one host.", "warning")
    ret = str(data.get("return_host", ""))
    if done and ret.isdigit() and int(ret) in {int(i) for i in ids if str(i).isdigit()}:
        return back(f"/ruddho/hosts/{ret}")
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/{pid}/edit")
async def profile_edit(pid: int, request: Request, user: User = Depends(current_user),
                       db: Session = Depends(get_db)):
    data = await form_data(request)
    acc = Access(user, db)
    p = _profile(db, pid, acc)
    _editable(acc, p)
    name = data.get("name", p.name).strip()
    if name != p.name:
        # only the display name changes: the slug (and so the BR_<SLUG>_* chain names on the hosts) stays
        if not NAME_RE.match(name):
            flash(request, "Policy name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
            return back(f"/ruddho/profiles/{pid}")
        if db.scalar(select(Profile).where(func.lower(Profile.name) == name.lower(), Profile.id != p.id)):
            flash(request, f"Another policy is already called '{name}'.", "danger")
            return back(f"/ruddho/profiles/{pid}")
        log(db, request, user, "profile.rename", name, f"renamed from '{p.name}' to '{name}' (chains keep BR_{p.slug}_*)")
        p.name = name
        p.updated_by, p.updated_at = user.email, utcnow()
    description = data.get("description", p.description or "").strip()[:255]
    if description != (p.description or ""):
        p.description = description
        bump_profile(p, user)
        log(db, request, user, "profile.edit", p.name)
    db.commit()
    flash(request, "Policy updated.")
    return back(f"/ruddho/profiles/{pid}")


RULE_FIELDS = ("table_name", "chain", "src", "src_geo", "sport", "dst", "in_iface", "out_iface", "protocol", "dport",
               "target", "rule_date", "reference")


def _rule_blocks(data) -> list[dict]:
    """3.40.0: the rule form can carry several rules: the first with plain field names, the others with __2, __3 ..."""
    blocks = [{k: data.get(k, "") for k in RULE_FIELDS}]
    nums = sorted({int(m.group(1)) for k in data for m in [re.match(r"^[a-z_]+__(\d+)$", str(k))] if m})
    for n in nums[:50]:
        blocks.append({k: data.get(f"{k}__{n}", "") for k in RULE_FIELDS})
    return blocks


@router.post("/profiles/{pid}/rules")
async def rule_save(pid: int, request: Request, user: User = Depends(current_user),
                    db: Session = Depends(get_db)):
    """Add one or several rules (3.40.0: "+ Another rule"), or save the edited rule. Several rules are saved all
    together or, if one is wrong, none of them (the form comes back filled in)."""
    data = await form_data(request)
    acc = Access(user, db)
    p = _profile(db, pid, acc)
    _editable(acc, p)
    rid = int(data["rule_id"]) if data.get("rule_id", "").isdigit() else None
    rule = next((r for r in p.rules if r.id == rid), None) if rid else None
    blocks = _rule_blocks(data) if rule is None else [{k: data.get(k, "") for k in RULE_FIELDS}]
    many = len(blocks) > 1
    checked = []
    for i, raw in enumerate(blocks, 1):
        try:
            values = validate_rule(raw, fwb.of_policy(p))
            if not values["reference"]:
                raise RuleError("Reference is required: give the ticket, change request or reason for this rule.")
        except RuleError as exc:
            flash(request, (f"Rule {i}: " if many else "") + str(exc) + (" Nothing was saved; the rules are still in the form."
                                                                      if many else ""), "danger")
            if rule is None:
                request.session[f"rule_draft_{pid}"] = blocks
            return back(f"/ruddho/profiles/{pid}" + ("#ruleForm" if rule is None else ""))
        checked.append(values)
    if rule is not None:
        for k, v in checked[0].items():
            setattr(rule, k, v)
        log(db, request, user, "rule.edit", p.name, json.dumps(checked[0], default=str))
    else:
        pos = max([r.position for r in p.rules] or [0])
        for values in checked:
            pos += 1
            new = ProfileRule(created_by=user.email, position=pos)
            for k, v in values.items():
                setattr(new, k, v)
            p.rules.append(new)
            log(db, request, user, "rule.add", p.name, json.dumps(values, default=str))
    bump_profile(p, user)   # one new version for all the rules
    db.commit()
    outdated = sum(1 for a in p.assignments)
    msg = f"{len(checked)} rules added." if len(checked) > 1 else "Rule saved."
    if outdated and get_setting(db, "auto_push_now") == "true":
        msg += f" Pushed to its {outdated} host(s) right away; the agents apply it on their next poll."
    elif outdated:
        auto = get_int(db, "auto_push_minutes", 0)
        msg += (f" Applied on {outdated} host(s): pushed automatically after {auto} quiet minute(s), or push now."
                if auto > 0 else f" Applied on {outdated} host(s): use 'Push to all hosts' to deploy the change.")
    flash(request, msg)
    _geo_notice(request, db, ",".join(dict.fromkeys(c for v in checked for c in (v.get("src_geo") or "").split(",") if c)))
    return back(f"/ruddho/profiles/{pid}")


def _raw_draft(request: Request, key: str, data: dict) -> None:
    """3.48.0: after an error the raw command form comes back filled in (short texts only: it lives in the cookie)."""
    if len(str(data.get("commands") or "")) <= 1200:
        request.session[key] = {k: str(data.get(k) or "")[:1200] for k in
                                ("commands", "at", "chain", "reference", "comment", "id", "rule_id", "rule_date")}


def _raw_at(data: dict) -> int | None:
    at = str(data.get("at") or "").strip()
    return max(1, int(at[:6])) if at.isdigit() else None


@router.post("/profiles/{pid}/raw")
async def raw_rule_save(pid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """3.48.0: add rules typed as iptables commands (one per line, all or none), or save an edited raw rule.
    Table and chain come from the command; place = "at" (position in the policy) or -I [n] / -A."""
    data = await form_data(request)
    acc = Access(user, db)
    p = _profile(db, pid, acc)
    _editable(acc, p)
    rid = int(data["rule_id"]) if str(data.get("rule_id", "")).isdigit() else None
    rule = next((r for r in p.rules if r.id == rid and r.raw), None) if rid else None
    if rid and rule is None:
        return back(f"/ruddho/profiles/{pid}")
    try:
        parsed = rawrule.parse_many(data.get("commands", ""), rule.table_name if rule else "", rule.chain if rule else "",
                                    fwb.of_policy(p))
        for x in parsed:
            own = x["br"] and x["br"] != chain_name(p.slug, x["chain"])
            if own:
                raise RuleError(f"{x['br']} is another chain: write {x['chain']} (the rule goes into this policy's "
                                f"{chain_name(p.slug, x['chain'])}).")
        if rule is not None and len(parsed) != 1:
            raise RuleError("One command only when editing a rule.")
        if not str(data.get("reference") or "").strip():
            raise RuleError("Reference is required: give the ticket, change request or reason for this rule.")
        when = parse_rule_date(data["rule_date"]) if str(data.get("rule_date") or "").strip() else dt.date.today()
    except RuleError as exc:
        flash(request, str(exc), "danger")
        _raw_draft(request, f"raw_draft_{pid}", data)
        return back(f"/ruddho/profiles/{pid}#rawForm")
    values = [raw_values(x, when, data["reference"]) for x in parsed]
    if rule is not None:
        for k, v in values[0].items():
            setattr(rule, k, v)
        log(db, request, user, "rule.edit", p.name, json.dumps(values[0], default=str))
        msg = "Raw rule saved."
    else:
        ordered, at, spots = list(p.rules), _raw_at(data), []
        for n, (x, v) in enumerate(zip(parsed, values)):
            if at is not None:
                j = at - 1 + n
            elif x["insert"]:   # -I n: the n-th rule of this policy's chain
                same = [i for i, r in enumerate(ordered) if (r.table_name, r.chain) == (x["table"], x["chain"])]
                j = same[x["pos"] - 1] if x["pos"] <= len(same) else (same[-1] + 1 if same else len(ordered))
            else:
                j = len(ordered)
            new = ProfileRule(created_by=user.email, **v)
            ordered.insert(min(j, len(ordered)), new)
            p.rules.append(new)
            spots.append(new)
            log(db, request, user, "rule.add", p.name, json.dumps(v, default=str))
        for k, r in enumerate(ordered, 1):
            r.position = k
        p.rules.sort(key=lambda r: r.position)
        msg = (f"Raw rule added at position {spots[0].position}." if len(spots) == 1 else
               f"{len(spots)} raw rules added at positions {', '.join(str(r.position) for r in spots)}.")
    bump_profile(p, user)
    db.commit()
    if p.assignments:
        msg += (f" Pushed to its {len(p.assignments)} host(s) right away; the agents (1.22.0+) apply it on their next poll."
                if get_setting(db, "auto_push_now") == "true" else " Push it to the hosts to deploy the change.")
    flash(request, msg)
    return back(f"/ruddho/profiles/{pid}")


def _geo_notice(request: Request, db: Session, codes: str) -> None:
    """3.21.0: tell the user about source countries with no list yet (the worker downloads them) or unknown codes."""
    if not codes:
        return
    cc = codes.split(",")
    unknown = [c for c in cc if c not in geoip.COUNTRIES]
    if unknown:
        flash(request, f"{', '.join(unknown)}: not a known country code; check it on the GeoIP countries page.", "warning")
    missing = [c for c in cc if c not in unknown and not (db.get(GeoList, c) and db.get(GeoList, c).sha)]
    if missing:
        flash(request, f"The GeoIP list of {', '.join(missing)} is not downloaded yet. The portal downloads it within a "
                       f"minute (see GeoIP countries); the hosts load it at their next sync.", "info")


@router.post("/profiles/{pid}/rules/{rid}/{action}")
async def rule_action(pid: int, rid: int, action: str, request: Request,
                      user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    acc = Access(user, db)
    p = _profile(db, pid, acc)
    _editable(acc, p)
    rule = next((r for r in p.rules if r.id == rid), None)
    if rule is None:
        return back(f"/ruddho/profiles/{pid}")
    if action == "delete":
        p.rules.remove(rule)
    elif action == "duplicate":   # 3.11.0: the copy goes right below the original
        ordered = list(p.rules)
        copy = ProfileRule(created_by=user.email, **{k: getattr(rule, k) for k in RULE_COPY_FIELDS})
        ordered.insert(ordered.index(rule) + 1, copy)
        p.rules.append(copy)
        for k, r in enumerate(ordered, 1):
            r.position = k
        db.flush()
        flash(request, "Rule duplicated below the original. Edit the copy (highlighted).")
        bump_profile(p, user)
        log(db, request, user, "rule.duplicate", p.name, f"rule {rid} -> {copy.id}")
        db.commit()
        return back(f"/ruddho/profiles/{pid}?edit={copy.id}#ruleForm")
    elif action in MOVE_ACTIONS:
        ordered = list(p.rules)
        before = ordered.index(rule) + 1
        _reorder(ordered, rule, action, data.get("to"))
        if ordered.index(rule) + 1 == before:
            return back(f"/ruddho/profiles/{pid}")
        p.rules.sort(key=lambda r: r.position)
    else:
        return back(f"/ruddho/profiles/{pid}")
    bump_profile(p, user)
    log(db, request, user, f"rule.{action}", p.name, f"rule {rid}")
    db.commit()
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/{pid}/editors")
async def editor_add(pid: int, request: Request, user: User = Depends(require("ruddho.profiles.edit_all")),
                     db: Session = Depends(get_db)):
    data = await form_data(request)
    p = _profile(db, pid)
    kind, value = parse_subject(data, "kind", "value")
    if not kind:
        flash(request, "Choose who may edit: a role, user group, domain or user (or Custom and type it).", "danger")
        return back(f"/ruddho/profiles/{pid}")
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
async def profile_push(pid: int, request: Request, user: User = Depends(current_user),
                       db: Session = Depends(get_db)):
    await form_data(request)
    acc = Access(user, db)
    p = _profile(db, pid, acc)
    snap = json.dumps(profile_snapshot(p))
    n = 0
    for a in p.assignments:
        if a.applied_version != p.version and acc.can_apply(a.host, p):
            approval_guard(request, db, a.host, user)
            a.snapshot_json, a.applied_version, a.applied_by, a.applied_at = snap, p.version, user.email, utcnow()
            bump_host(a.host, user, f"push v{p.version} of policy {p.name}")
            n += 1
    log(db, request, user, "profile.push_all", p.name, f"v{p.version} to {n} host(s)")
    db.commit()
    flash(request, f"Pushed v{p.version} of '{p.name}' to {n} host(s).")
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/{pid}/toggle")
async def profile_toggle(pid: int, request: Request, user: User = Depends(current_user),
                         db: Session = Depends(get_db)):
    """Disable a profile everywhere (chains removed from every host, nothing deleted) or enable it again."""
    await form_data(request)
    acc = Access(user, db)
    p = _profile(db, pid, acc)
    _editable(acc, p)
    if needs_approval(user):
        # A role under approval cannot flip the global switch; instead every host it may apply on gets a
        # held "disable / enable on this host" change, which the approvers then see per host.
        target = not (p.enabled and any(a.enabled for a in p.assignments))
        n = 0
        for a in p.assignments:
            if a.enabled != target and acc.can_apply(a.host, p):
                approval_guard(request, db, a.host, user)
                a.enabled = target
                bump_host(a.host, user, f"{'enable' if target else 'disable'} policy {p.name}")
                n += 1
        log(db, request, user, f"profile.{'enable' if target else 'disable'}_request", p.name, f"{n} host(s)")
        db.commit()
        flash(request, f"{'Enabling' if target else 'Disabling'} '{p.name}' on {n} host(s) is waiting for approval "
              "(see Approvals). The hosts keep their current rules until it is approved.", "info")
        return back(f"/ruddho/profiles/{pid}")
    p.enabled = not p.enabled
    for a in p.assignments:
        bump_host(a.host, user, f"{'enable' if p.enabled else 'disable'} policy {p.name} everywhere")
    log(db, request, user, "profile.enable" if p.enabled else "profile.disable", p.name,
        f"{len(p.assignments)} host(s)")
    db.commit()
    flash(request, f"Policy '{p.name}' {'enabled' if p.enabled else 'disabled'} on {len(p.assignments)} host(s). "
          + ("Chains are re-created" if p.enabled else "Its chains are removed (rules and assignments are kept)")
          + " on the next agent poll.")
    return back(f"/ruddho/profiles/{pid}")


@router.post("/profiles/bulk")
async def profiles_bulk(request: Request, user: User = Depends(require("ruddho.profiles.delete")),
                        db: Session = Depends(get_db)):
    """Delete several policies at once from the Policies list (3.12.0); same rules as the single delete."""
    data = await form_data(request)
    if data.get("action") != "delete":
        return back("/ruddho/profiles")
    acc = Access(user, db)
    done, held = [], []
    for pid in _bulk_ids(data):
        p = db.get(Profile, pid)
        if p is None or not acc.can_view_profile(p):
            continue
        if needs_approval(user) and p.assignments:
            held.append(p.name)
            continue
        for a in list(p.assignments):
            bump_host(a.host, user, f"delete policy {p.name}")
        log(db, request, user, "profile.delete", p.name, f"bulk, removed from {len(p.assignments)} host(s)")
        done.append(p.name)
        db.delete(p)
    db.commit()
    if done:
        flash(request, f"{len(done)} policy(ies) deleted and removed from their hosts: {', '.join(done)}.")
    if held:
        flash(request, "Not deleted (your role needs approval for firewall changes; remove them from their hosts "
                       f"first): {', '.join(held)}.", "warning")
    return back("/ruddho/profiles")


@router.post("/profiles/{pid}/delete")
async def profile_delete(pid: int, request: Request, user: User = Depends(require("ruddho.profiles.delete")),
                         db: Session = Depends(get_db)):
    await form_data(request)
    p = _profile(db, pid)
    if needs_approval(user) and p.assignments:
        flash(request, "Your role needs approval for firewall changes: remove the policy from its hosts first "
              "(through approval), then delete it.", "warning")
        return back(f"/ruddho/profiles/{pid}")
    for a in list(p.assignments):
        bump_host(a.host, user, f"delete policy {p.name}")
    log(db, request, user, "profile.delete", p.name, f"removed from {len(p.assignments)} host(s)")
    db.delete(p)
    db.commit()
    flash(request, "Policy deleted and removed from all hosts.")
    return back("/ruddho/profiles")


# ============================================================ groups & scoped access
@router.get("/access")
def access_page(request: Request, user: User = Depends(require("ruddho.access.manage")),
                db: Session = Depends(get_db)):
    grants = db.scalars(select(AccessGrant).order_by(AccessGrant.subject_kind, AccessGrant.subject_value)).all()
    return render(request, "ruddho/access.html", {
        "groups": db.scalars(select(HostGroup).order_by(HostGroup.name)).all(),
        "pgroups": db.scalars(select(PolicyGroup).order_by(PolicyGroup.name)).all(),
        "hosts": db.scalars(select(Host).order_by(Host.name)).all(),
        "profiles": db.scalars(select(Profile).order_by(Profile.name)).all(),
        "roles": db.scalars(select(Role).order_by(Role.name)).all(),
        "grants": [(g, describe(g, db)) for g in grants], **_csv_ctx(request),
        "pending": _gr().pending(db), "grant_text": lambda v: _gr().text(db, v),
    })


def _gr():
    from . import grant_requests
    return grant_requests


def _ids(data, key) -> set[int]:
    v = data.get(key, [])
    v = [v] if isinstance(v, str) else v
    return {int(x) for x in v if str(x).isdigit()}


@router.post("/access/groups")
async def group_save(request: Request, user: User = Depends(require("ruddho.access.manage")),
                     db: Session = Depends(get_db)):
    data = await form_data(request)
    gid = int(data["group_id"]) if str(data.get("group_id", "")).isdigit() else None
    name = data.get("name", "").strip()
    if not NAME_RE.match(name):
        flash(request, "Group name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
        return back("/ruddho/access")
    clash = db.scalar(select(HostGroup).where(HostGroup.name == name, HostGroup.id != (gid or 0)))
    if clash:
        flash(request, "A group with that name already exists.", "danger")
        return back("/ruddho/access")
    g = db.get(HostGroup, gid) if gid else None
    if g is None:
        g = HostGroup(name=name)
        db.add(g)
    g.name, g.description = name, data.get("description", "").strip()[:255]
    wanted = _ids(data, "host_ids[]")
    g.hosts = [h for h in db.scalars(select(Host).order_by(Host.name)) if h.id in wanted]
    log(db, request, user, "group.save", name, f"{len(g.hosts)} host(s)")
    db.commit()
    flash(request, f"Host group '{name}' saved with {len(g.hosts)} host(s).")
    return back("/ruddho/access")


@router.post("/access/groups/{gid}/delete")
async def group_delete(gid: int, request: Request, user: User = Depends(require("ruddho.access.manage")),
                       db: Session = Depends(get_db)):
    await form_data(request)
    g = db.get(HostGroup, gid)
    if g:
        n = 0
        for gr in db.scalars(select(AccessGrant).where(AccessGrant.host_scope == "group", AccessGrant.host_ref == gid)):
            db.delete(gr)
            n += 1
        log(db, request, user, "group.delete", g.name, f"{n} grant(s) removed")
        db.delete(g)
        db.commit()
        flash(request, f"Group deleted ({n} access grant(s) on it removed).")
    return back("/ruddho/access")


def _choice(data, choice_key: str, kinds: dict) -> tuple[str, int | None] | None:
    """One side of a grant: (scope, ref) from a drop-down value: "" / "none" / "-" = none, "all", "<prefix><id>"
    (compact cards send the fixed side as a hidden field of the same name). None = invalid."""
    v = str(data.get(choice_key) or "").strip()
    if v in ("", "none", "-"):
        return "none", None
    if v == "all":
        return "all", None
    for prefix, scope in sorted(kinds.items(), key=lambda kv: -len(kv[0])):   # "pg" before "p"
        if prefix and v.startswith(prefix) and v[len(prefix):].isdigit():
            return scope, int(v[len(prefix):])
    if v.isdigit() and "" in kinds:   # compact host-page cards before 3.37.0: a bare policy id
        return kinds[""], int(v)
    return None


def grant_values(db: Session, data) -> dict:
    """3.37.0: the grant a form asks for. Blank hosts / policies = none (not all); "All" is its own choice."""
    kind, value = parse_subject(data)
    if not kind:
        raise ValueError("Choose who the grant is for (role, user group, domain or user; Custom to type one).")
    hs = _choice(data, "host_choice", {"g": "group", "h": "host"})
    ps = _choice(data, "profile_choice", {"pg": "group", "p": "profile", "": "profile"})
    if hs is None or ps is None:
        raise ValueError("Pick the hosts and the policies of this grant again.")
    (host_scope, host_ref), (profile_scope, profile_ref) = hs, ps
    if host_scope == "group" and not db.get(HostGroup, host_ref or 0) or host_scope == "host" and not db.get(Host, host_ref or 0):
        raise ValueError("That host / host group no longer exists.")
    if profile_scope == "group" and not db.get(PolicyGroup, profile_ref or 0) \
            or profile_scope == "profile" and not db.get(Profile, profile_ref or 0):
        raise ValueError("That policy / policy group no longer exists.")
    if host_scope == "none" and profile_scope == "none":
        raise ValueError("Pick hosts, policies or both: a grant on no hosts and no policies gives nothing.")
    level = data.get("level", "view")
    level = level if level in ("view", "apply", "edit") else "view"
    return {"subject_kind": kind, "subject_value": value, "host_scope": host_scope, "host_ref": host_ref,
            "profile_scope": profile_scope, "profile_ref": profile_ref, "level": level,
            "manage_host": data.get("manage_host") == "on" and host_scope != "none"}


@router.post("/access/grants")
async def grant_add(request: Request, user: User = Depends(require("ruddho.access.manage")),
                    db: Session = Depends(get_db)):
    """Add a grant, or (grant_id given, 3.37.0) change one. Needs approval unless the user is a superadmin."""
    from . import grant_requests as gr
    data = await form_data(request)
    ret = _return_to(data)
    gid = str(data.get("grant_id", "") or "")
    g = db.get(AccessGrant, int(gid)) if gid.isdigit() else None
    if gid and g is None:
        flash(request, "That grant no longer exists.", "warning")
        return back(ret)
    try:
        values = grant_values(db, data)
    except ValueError as exc:
        flash(request, str(exc), "danger")
        return back(ret)
    if g is not None and gr.grant_dict(g) == values:
        flash(request, "Nothing changed.", "info")
        return back(ret)
    msg, cat = gr.request_change(db, user, "edit" if g else "add", g, values, ret.split("#")[0], client_ip(request))
    db.commit()
    flash(request, msg, cat)
    return back(ret)


@router.post("/access/grants/{gid}/delete")
async def grant_delete(gid: int, request: Request, user: User = Depends(require("ruddho.access.manage")),
                       db: Session = Depends(get_db)):
    from . import grant_requests as gr
    data = await form_data(request)
    ret = _return_to(data)
    g = db.get(AccessGrant, gid)
    if g:
        msg, cat = gr.request_change(db, user, "delete", g, None, ret.split("#")[0], client_ip(request))
        db.commit()
        flash(request, msg, cat)
    return back(ret)


RETURN_RE = re.compile(r"^/ruddho/(access|hosts/\d+|profiles/\d+|groups/\d+|policy-groups/\d+)$")


def _return_to(data) -> str:
    r = str(data.get("return_to", ""))
    return r + "#access" if RETURN_RE.match(r) else "/ruddho/access"


def _grant_ctx(db: Session, acc: Access, host: Host | None = None, group: HostGroup | None = None,
               profile: Profile | None = None, pgroup: PolicyGroup | None = None) -> dict | None:
    """Data for the 'Who can access' card on a host, host group or profile page (access managers only)."""
    if "ruddho.access.manage" not in acc.perms:
        return None
    rows = []
    for g in db.scalars(select(AccessGrant).order_by(AccessGrant.subject_kind, AccessGrant.subject_value)):
        if host is not None:
            gids = {x.id for x in host.groups}
            if g.host_scope == "host" and g.host_ref == host.id:
                own = True
            elif g.host_scope == "all" or (g.host_scope == "group" and g.host_ref in gids):
                own = False
            else:
                continue
        elif group is not None:
            if not (g.host_scope == "group" and g.host_ref == group.id):
                continue
            own = True
        elif pgroup is not None:   # 3.31.0
            if g.profile_scope == "group" and g.profile_ref == pgroup.id:
                own = True
            elif g.profile_scope == "all":
                own = False
            else:
                continue
        else:
            if g.profile_scope == "profile" and g.profile_ref == profile.id:
                own = True
            elif g.profile_scope == "all" or (g.profile_scope == "group" and g.profile_ref in {x.id for x in profile.groups}):
                own = False
            else:
                continue
        rows.append((g, describe(g, db), own))
    from . import grant_requests as gr

    def mine(v: dict) -> bool:   # a grant (as a dict) shown on this card
        if host is not None:
            return v.get("host_scope") == "host" and v.get("host_ref") == host.id
        if group is not None:
            return v.get("host_scope") == "group" and v.get("host_ref") == group.id
        if pgroup is not None:
            return v.get("profile_scope") == "group" and v.get("profile_ref") == pgroup.id
        return v.get("profile_scope") == "profile" and v.get("profile_ref") == profile.id
    ctx = {"grants": rows, "roles": db.scalars(select(Role).order_by(Role.name)).all(),
           "pgroups": db.scalars(select(PolicyGroup).order_by(PolicyGroup.name)).all(),
           "pending": [r for r in gr.pending(db) if mine(r.values) or mine(r.before)],
           "grant_text": lambda v: gr.text(db, v)}
    if host is not None:
        ctx.update(what=f"host {host.name}", short="this host", pick="profile", return_to=f"/ruddho/hosts/{host.id}",
                   fixed={"host_choice": f"h{host.id}"},
                   profiles=db.scalars(select(Profile).order_by(Profile.name)).all())
    elif group is not None:
        ctx.update(what=f"group {group.name}", short="these hosts", pick="profile",
                   return_to=f"/ruddho/groups/{group.id}", fixed={"host_choice": f"g{group.id}"},
                   profiles=db.scalars(select(Profile).order_by(Profile.name)).all())
    elif pgroup is not None:
        ctx.update(what=f"policy group {pgroup.name}", short="", pick="host", return_to=f"/ruddho/policy-groups/{pgroup.id}",
                   fixed={"profile_choice": f"pg{pgroup.id}"},
                   hosts=db.scalars(select(Host).order_by(Host.name)).all(),
                   groups=db.scalars(select(HostGroup).order_by(HostGroup.name)).all())
    else:
        ctx.update(what=f"policy {profile.name}", short="", pick="host", return_to=f"/ruddho/profiles/{profile.id}",
                   fixed={"profile_choice": f"p{profile.id}"},
                   hosts=db.scalars(select(Host).order_by(Host.name)).all(),
                   groups=db.scalars(select(HostGroup).order_by(HostGroup.name)).all())
    return ctx


@router.get("/groups/{gid}")
def group_detail(gid: int, request: Request, user: User = Depends(require("ruddho.access.manage")),
                 db: Session = Depends(get_db)):
    g = db.get(HostGroup, gid)
    if g is None:
        return back("/ruddho/access")
    acc = Access(user, db)
    return render(request, "ruddho/group_detail.html", {
        "g": g, "gc": _grant_ctx(db, acc, group=g), "hosts": db.scalars(select(Host).order_by(Host.name)).all()})


# ============================================================ policy groups (3.31.0)
@router.post("/access/policy-groups")
async def pgroup_save(request: Request, user: User = Depends(require("ruddho.access.manage")),
                      db: Session = Depends(get_db)):
    """Create / edit a policy group: name, description, member policies. Grants on the group then cover every
    policy in it (also policies added later)."""
    data = await form_data(request)
    gid = int(data["group_id"]) if str(data.get("group_id", "")).isdigit() else None
    ret = f"/ruddho/policy-groups/{gid}" if gid and data.get("from") == "detail" else "/ruddho/access#policyGroups"
    name = data.get("name", "").strip()
    if not NAME_RE.match(name):
        flash(request, "Policy group name: letters, digits, space, dot, dash, underscore (max 64).", "danger")
        return back(ret)
    if db.scalar(select(PolicyGroup).where(func.lower(PolicyGroup.name) == name.lower(), PolicyGroup.id != (gid or 0))):
        flash(request, "A policy group with that name already exists.", "danger")
        return back(ret)
    g = db.get(PolicyGroup, gid) if gid else None
    if g is None:
        g = PolicyGroup(name=name)
        db.add(g)
    g.name, g.description = name, data.get("description", "").strip()[:255]
    wanted = _ids(data, "profile_ids[]")
    g.profiles = [p for p in db.scalars(select(Profile).order_by(Profile.name)) if p.id in wanted]
    log(db, request, user, "policy_group.save", name, ", ".join(p.name for p in g.profiles) or "no policies")
    db.commit()
    flash(request, f"Policy group '{name}' saved with {len(g.profiles)} policy(ies).")
    return back(ret)


@router.post("/access/policy-groups/{gid}/delete")
async def pgroup_delete(gid: int, request: Request, user: User = Depends(require("ruddho.access.manage")),
                        db: Session = Depends(get_db)):
    await form_data(request)
    g = db.get(PolicyGroup, gid)
    if g:
        n = 0
        for gr in db.scalars(select(AccessGrant).where(AccessGrant.profile_scope == "group", AccessGrant.profile_ref == gid)):
            db.delete(gr)
            n += 1
        log(db, request, user, "policy_group.delete", g.name, f"{n} grant(s) removed")
        db.delete(g)
        db.commit()
        flash(request, f"Policy group deleted ({n} access grant(s) on it removed). The policies themselves are kept.")
    return back("/ruddho/access#policyGroups")


@router.post("/profiles/{pid}/groups")
async def profile_groups(pid: int, request: Request, user: User = Depends(require("ruddho.access.manage")),
                         db: Session = Depends(get_db)):
    """The policy groups of one policy, from the policy page."""
    data = await form_data(request)
    p = db.get(Profile, pid)
    if p is None:
        return back("/ruddho/profiles")
    wanted = _ids(data, "pgroup_ids[]")
    p.groups = [g for g in db.scalars(select(PolicyGroup).order_by(PolicyGroup.name)) if g.id in wanted]
    log(db, request, user, "profile.groups", p.name, ", ".join(g.name for g in p.groups) or "none")
    db.commit()
    flash(request, f"Policy groups of '{p.name}' saved.")
    return back(f"/ruddho/profiles/{pid}")


@router.get("/policy-groups/{gid}")
def pgroup_detail(gid: int, request: Request, user: User = Depends(require("ruddho.access.manage")),
                  db: Session = Depends(get_db)):
    g = db.get(PolicyGroup, gid)
    if g is None:
        return back("/ruddho/access")
    return render(request, "ruddho/policy_group_detail.html", {
        "g": g, "gc": _grant_ctx(db, Access(user, db), pgroup=g),
        "profiles": db.scalars(select(Profile).order_by(Profile.name)).all()})


# ============================================================ CSV import / export
# ============================================================ GeoIP countries (3.21.0)
@router.get("/geoip")
def geoip_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    perms = user_permissions(user)
    if "ruddho.geoip.manage" not in perms and not Access(user, db).can_see_module():
        raise PermissionDenied("Missing permission: ruddho.geoip.manage or ruddho.profiles.view")
    used: dict[str, list] = {}
    for r in db.scalars(select(ProfileRule).where(ProfileRule.src_geo != "")):
        for cc in (r.src_geo or "").split(","):
            if cc and r.profile not in used.setdefault(cc, []):
                used[cc].append(r.profile)
    lists = {g.cc: g for g in db.scalars(select(GeoList))}
    rows = [{"cc": cc, "name": geoip.COUNTRIES.get(cc, "?"), "row": lists.get(cc), "policies": used.get(cc, [])}
            for cc in sorted(set(used) | set(lists))]
    hosts = [h for h in db.scalars(select(Host).order_by(Host.name)) if geoip.host_geo(db, h)]
    return render(request, "ruddho/geoip.html", {
        "rows": rows, "countries": geoip.COUNTRIES, "can_manage": "ruddho.geoip.manage" in perms,
        "geo_hosts": hosts, "agent_ok": geoip_agent_ok,
        "geoip_url": get_setting(db, "geoip_url"), "default_url": geoip.DEFAULT_URL,
        "refresh_days": get_int(db, "geoip_refresh_days", 7),
    })


def geoip_agent_ok(host) -> bool:
    from .rules import agent_supports_geo
    return agent_supports_geo(host)


@router.post("/geoip/update")
async def geoip_update(request: Request, user: User = Depends(require("ruddho.geoip.manage")),
                       db: Session = Depends(get_db)):
    from starlette.concurrency import run_in_threadpool
    data = await form_data(request)
    cc = str(data.get("cc", ""))
    codes = sorted(geoip.used_codes(db)) if cc == "all" else [cc.upper()]
    ok, bad = [], []

    def fetch():   # downloads block: run them off the event loop
        for c in codes[:60]:
            if c not in geoip.COUNTRIES:
                bad.append(f"{c}: unknown country code")
                continue
            try:
                geoip.download(db, c)
                ok.append(c)
            except Exception as exc:  # noqa: BLE001
                bad.append(f"{c}: {exc}")
            db.commit()
    await run_in_threadpool(fetch)
    if ok:
        log(db, request, user, "geoip.update", ",".join(ok))
        db.commit()
        flash(request, f"Downloaded: {', '.join(ok)}. Hosts load the new lists at their next sync.")
    for b in bad:
        flash(request, f"Download failed for {b}", "danger")
    if not codes:
        flash(request, "No policy rule uses a source country yet.", "info")
    return back("/ruddho/geoip")


@router.post("/geoip/upload")
async def geoip_upload(request: Request, user: User = Depends(require("ruddho.geoip.manage")),
                       db: Session = Depends(get_db)):
    data, files = await form_with_files(request)
    cc = str(data.get("cc", "")).upper()
    if cc not in geoip.COUNTRIES or "file" not in files:
        flash(request, "Pick a country and a file with one network (CIDR) per line.", "warning")
        return back("/ruddho/geoip")
    name, blob = files["file"]
    nets = geoip.parse_networks(blob.decode("utf-8", "replace"))
    if not nets:
        flash(request, "The file has no IPv4 networks.", "danger")
        return back("/ruddho/geoip")
    geoip.store(db, cc, nets, f"upload {name} by {user.email}")
    log(db, request, user, "geoip.upload", cc, f"{name}: {len(nets)} networks")
    db.commit()
    flash(request, f"{cc}: {len(nets)} networks loaded from {name}. Hosts load the new list at their next sync.")
    return back("/ruddho/geoip")


@router.post("/geoip/settings")
async def geoip_settings(request: Request, user: User = Depends(require("ruddho.geoip.manage")),
                         db: Session = Depends(get_db)):
    data = await form_data(request)
    url = str(data.get("geoip_url", "")).strip()
    if url and (not url.startswith(("http://", "https://")) or "{cc}" not in url.lower()):
        flash(request, "The address must start with http(s):// and contain {cc} (the country code).", "danger")
        return back("/ruddho/geoip")
    days = str(data.get("geoip_refresh_days", "7")).strip()
    set_setting(db, "geoip_url", url)
    set_setting(db, "geoip_refresh_days", str(max(0, min(365, int(days)))) if days.isdigit() else "7")
    log(db, request, user, "geoip.settings", url or "default", f"refresh every {days} day(s)")
    db.commit()
    flash(request, "GeoIP settings saved.")
    return back("/ruddho/geoip")


@router.get("/transfer")
def transfer_page():
    """Until 3.20.0 a separate page; since 3.21.0 every list page has its own Import / export drop-down."""
    return back("/ruddho/hosts")


@router.get("/export/{kind}.csv")
def export_csv_route(kind: str, request: Request, ids: str = "", group: int = 0,
                     user: User = Depends(current_user), db: Session = Depends(get_db)):
    from .csvio import export_csv
    acc = Access(user, db)
    if kind not in ("hosts", "groups", "profiles", "scripts") or (kind != "scripts" and not acc.can_see_module()):
        raise PermissionDenied("Nothing to export.")
    sel = {int(x) for x in ids.split(",") if x.strip().isdigit()} or None
    try:
        text = export_csv(kind, acc, db, sel, group or None)
    except ValueError as exc:
        raise PermissionDenied(str(exc)) from exc
    log(db, request, user, f"csv.export_{kind}", f"{len(text.splitlines()) - 1} row(s)")
    db.commit()
    return Response(text.encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="ilmgrid-{kind}-{utcnow():%Y%m%d-%H%M}.csv"'})


IMPORT_RETURN = {"/ruddho/hosts", "/ruddho/profiles", "/ruddho/access", "/ruddho/scripts"}
IMPORT_ORDER = {"scripts": 0, "profiles": 1, "hosts": 2, "groups": 3}   # policies first so hosts can name them, groups last


@router.post("/import")
async def import_csv_route(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Import one or several CSV files at once (3.21.0: from the hosts / policies / host groups pages).
    All files are imported in one go (policies, then hosts, then groups); a dry run rolls all of them back."""
    from .csvio import SCRIPT_FILE_EXT, detect_kind, import_csv, import_script_file, read_rows
    data, files = await form_with_files(request, multi=True)
    ret = str(data.get("return_to", ""))
    ret = ret if ret in IMPORT_RETURN else "/ruddho/hosts"
    uploads = files.get("file") or []
    if not uploads:
        flash(request, "Choose one or more files.", "warning")
        return back(ret)
    dry = data.get("dry_run") == "on"
    forced = data.get("kind") if data.get("kind") in ("hosts", "groups", "profiles", "scripts") else None
    mode = "update" if data.get("mode") == "update" else "add"
    jobs = []
    for name, blob in uploads[:20]:
        try:
            text = blob.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = blob.decode("latin-1")
        if not name.lower().endswith(SCRIPT_FILE_EXT) and forced in (None, "scripts"):
            kind = "scriptfile"   # 3.22.2: a .sh / .txt / .md ... file is one preset script
        else:
            kind = forced or detect_kind(read_rows(text)[0])
        jobs.append((IMPORT_ORDER.get("scripts" if kind == "scriptfile" else kind or "", 9), name, text, kind))
    results = []
    had_groups = set(db.scalars(select(HostGroup.name)))
    had_hosts = set(db.scalars(select(Host.id)))
    new_groups: set[str] = set()
    for _, name, text, kind in sorted(jobs, key=lambda j: j[0]):
        if kind == "groups":   # groups a hosts file of this import created count as new for the groups file
            new_groups = set(db.scalars(select(HostGroup.name))) - had_groups
        try:   # import_csv raises only before it writes anything (unknown file type, missing permission)
            rep = (import_script_file(name, text, mode, user, db) if kind == "scriptfile"
                   else import_csv(text, mode, user, db, kind, new_groups))
        except (ValueError, PermissionDenied) as exc:
            results.append({"file": name[:80], "title": f"Not imported: {getattr(exc, 'message', exc)}", "messages": [], "bad": True})
            continue
        if not dry:
            log(db, request, user, f"csv.import_{rep.kind}", name, rep.summary)
        left = max(0, 40 - sum(len(r["messages"]) for r in results))   # the report travels in the session cookie
        msgs = [m[:160] for m in rep.messages[:left]] + ([f"... and {len(rep.messages) - left} more"] if len(rep.messages) > left else [])
        results.append({"file": name[:80], "title": rep.summary, "messages": msgs, "bad": False})
    if data.get("also_other") == "on":   # 3.59.0
        text = hostsync.add_imported(request, db, user, "ruddho", had_hosts)
        if text:
            results.append({"file": "IlmAIS AccessHub", "title": text, "messages": [], "bad": False})
    if dry:
        db.rollback()
    else:
        db.commit()
    request.session["import_report"] = {
        "title": ("Dry run (nothing saved)" if dry else "Imported") + f": {len(results)} file(s)",
        "files": results}
    return back(ret)


__all__ = ["router", "build_desired", "func"]
