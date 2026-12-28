"""Agent-facing API. Agents PULL their desired state (no inbound port needed on targets).

  GET  /agent/install.sh?token=...   one-line installer, pins the portal certificate
  GET  /agent/files/{name}           agent program + systemd unit + uninstaller
  POST /api/agent/enroll             exchange one-time enrollment token for an agent key
  POST /api/agent/sync               heartbeat: status + events up, desired state down
  POST /api/agent/geo                one GeoIP country list (IPv4 networks) the host's rules use (agent 1.15.0+)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import ssl

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ... import ha
from ...config import config
from ...core import get_bool, get_int, get_setting, new_names, queue_alert, queue_email
from ...db import get_db
from ...ha.portal import note_contact
import datetime as dt

from ...models import GeoList, Host, HostCommand, HostEvent, utcnow
from .approvals import held_desired
from .rules import agent_supports_geo, build_desired
from . import geoip

router = APIRouter()
# 3.22.2: the agent is NirBAAK-agent. Old names stay served for agents <= 1.16 (self-upgrade downloads
# baakruddho-agent.py) and older bulk installers: same program, old unit (the agent then moves itself).
AGENT_FILES = {"nirbaak-agent.py": "nirbaak-agent.py", "NirBAAK-agent.service": "NirBAAK-agent.service",
               "uninstall.sh": "uninstall.sh",
               "baakruddho-agent.py": "nirbaak-agent.py", "baakruddho-agent.service": "legacy-baakruddho-agent.service"}
SEVERITIES = {"info", "warning", "critical"}


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def cert_is_self_signed(path: str) -> bool:
    """True for the installer's self-signed certificate (issuer == subject); False for a CA-issued one
    (e.g. Let's Encrypt), which agents verify with the OS CA store instead of pinning it."""
    try:
        info = ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - stdlib, no extra dependency
        return info.get("issuer") == info.get("subject")
    except (OSError, ValueError, AttributeError, ssl.SSLError):
        return True


def _ca_pem() -> str:
    """Certificate pinned by new agents: only the self-signed one. A publicly trusted certificate is not
    pinned (it is renewed every few weeks); agents then use the OS CA store."""
    try:
        if os.path.isfile(config.agent_ca_file) and config.public_url.startswith("https") \
                and cert_is_self_signed(config.agent_ca_file):
            with open(config.agent_ca_file, encoding="ascii") as fh:
                return fh.read().strip()
    except OSError:
        pass
    return ""


@router.get("/agent/install.sh", response_class=PlainTextResponse)
def install_script(token: str = "", db: Session = Depends(get_db)):
    host = db.scalar(select(Host).where(Host.enroll_token_hash == sha(token))) if token else None
    if host is None or host.enroll_expires is None or host.enroll_expires < utcnow():
        return PlainTextResponse("echo 'IlmAIS Fortify: invalid or expired enrollment token' >&2; exit 1\n", 403)
    with open(os.path.join(config.agent_dir, "install-agent.sh"), encoding="utf-8") as fh:
        script = fh.read()
    from ...branding import text as names
    return (names(script).replace("__PORTAL_URL__", config.public_url)   # 3.61.0: customized names in its messages
            .replace("__TOKEN__", token)
            .replace("__CA_PEM__", _ca_pem()))


@router.get("/agent/files/{name}")
def agent_file(name: str):
    if name not in AGENT_FILES:
        raise HTTPException(404)
    return FileResponse(os.path.join(config.agent_dir, AGENT_FILES[name]), media_type="text/plain")


@router.get("/portal-cert.crt")
def portal_cert():
    """The portal's own certificate, so admins can trust the self-signed one in their browser (README §6.1)."""
    if not os.path.isfile(config.agent_ca_file):
        raise HTTPException(404)
    return FileResponse(config.agent_ca_file, media_type="application/x-x509-ca-cert", filename="ilmgrid-portal.crt")


@router.post("/api/agent/enroll")
async def enroll(request: Request, db: Session = Depends(get_db)):
    data = await request.json()
    token = str(data.get("token", ""))
    host = db.scalar(select(Host).where(Host.enroll_token_hash == sha(token))) if token else None
    if host is None or host.enroll_expires is None or host.enroll_expires < utcnow():
        raise HTTPException(403, "invalid or expired enrollment token")
    agent_id = f"br-{secrets.token_hex(8)}"
    agent_key = secrets.token_urlsafe(40)
    host.agent_id, host.agent_key_hash = agent_id, sha(agent_key)
    host.enroll_token_hash, host.enroll_expires = None, None
    host.enrolled_at, host.status, host.last_seen = utcnow(), "online", utcnow()
    host.hostname = str(data.get("hostname", ""))[:255]
    host.os_info = str(data.get("os", ""))[:255]
    host.agent_version = str(data.get("agent_version", ""))[:32]
    host.applied_revision = 0
    db.add(HostEvent(host=host, type="enrolled", severity="info",
                     message=f"Agent enrolled from {host.hostname} ({request.client.host if request.client else '?'})"))
    db.commit()
    return {"agent_id": agent_id, "agent_key": agent_key, "host_name": host.name}


def _auth(request: Request, db: Session) -> Host:
    agent_id = request.headers.get("x-agent-id", "")
    auth = request.headers.get("authorization", "")
    key = auth[7:] if auth.lower().startswith("bearer ") else ""
    host = db.scalar(select(Host).where(Host.agent_id == agent_id)) if agent_id else None
    if host is None or not host.agent_key_hash or not hmac.compare_digest(host.agent_key_hash, sha(key)):
        raise HTTPException(401, "unknown agent")
    return host


_AGENT_INFO: dict = {}
VERSION_RE = re.compile(r'^VERSION = "([0-9][0-9A-Za-z.\-]{0,30})"', re.M)


def agent_release() -> dict:
    """Version + sha256 of the agent program this portal serves (cached by file mtime)."""
    path = os.path.join(config.agent_dir, "nirbaak-agent.py")
    try:
        mtime = os.path.getmtime(path)
        if _AGENT_INFO.get("mtime") != mtime:
            with open(path, "rb") as fh:
                data = fh.read()
            m = VERSION_RE.search(data.decode("utf-8", "replace"))
            _AGENT_INFO.clear()
            _AGENT_INFO.update(mtime=mtime, version=m.group(1) if m else "",
                               sha256=hashlib.sha256(data).hexdigest())
    except OSError:
        return {}
    return {"version": _AGENT_INFO["version"], "sha256": _AGENT_INFO["sha256"]}


def version_tuple(v: str) -> tuple:
    out = []
    for part in (v or "0").split(".")[:3]:
        m = re.match(r"\d+", part)
        out.append(int(m.group()) if m else 0)
    return tuple(out + [0] * (3 - len(out)))


def agent_outdated(host: Host) -> str:
    """The newer version the portal serves, or "" when the host is current."""
    rel = agent_release()
    if rel.get("version") and host.agent_version and version_tuple(rel["version"]) > version_tuple(host.agent_version):
        return rel["version"]
    return ""


LISTING_AGENT_MIN = (1, 10, 0)
DIAG_AGENT_MIN = (1, 11, 0)       # ifconfig / route -n on demand
DIAG_NAMES = ("ifconfig", "route")


def agent_supports_diag(host: Host) -> bool:
    return bool(host.agent_version) and version_tuple(host.agent_version) >= DIAG_AGENT_MIN


def diag_state(host: Host) -> tuple[dict, dict]:
    try:
        have = json.loads(host.diag_json or "{}")
    except ValueError:
        have = {}
    try:
        wanted = json.loads(host.diag_wanted_json or "{}")
    except ValueError:
        wanted = {}
    return have, wanted


def diag_pending(host: Host) -> list[str]:
    if not agent_supports_diag(host):
        return []
    have, wanted = diag_state(host)
    return [n for n, at in wanted.items() if n in DIAG_NAMES and (n not in have or have[n].get("at", "") < at)]


SECURITY_AGENT_MIN = (1, 23, 0)   # security facts for the hardening report (3.53.0)
SECURITY_PICKUP_MINUTES = 30      # a host that did not answer by then is not asked any more


def agent_supports_security(host: Host) -> bool:
    return bool(host.agent_version) and version_tuple(host.agent_version) >= SECURITY_AGENT_MIN


def security_pending(host: Host) -> bool:
    at = host.security_wanted_at
    return bool(at and agent_supports_security(host) and (host.security_at is None or host.security_at < at)
                and utcnow() - at < dt.timedelta(minutes=SECURITY_PICKUP_MINUTES))


COMMAND_AGENT_MIN = (1, 12, 0)    # Run command on the host page (3.10.0)
COMMAND_PICKUP_MINUTES = 10       # a command the agent did not pick up by then is dropped (never runs late)
COMMAND_MAX_TIMEOUT = 600


def agent_supports_commands(host: Host) -> bool:
    return bool(host.agent_version) and version_tuple(host.agent_version) >= COMMAND_AGENT_MIN


def command_state(c: HostCommand) -> str:
    """waiting | running | done | expired (never picked up) | lost (picked up, no answer)."""
    now = utcnow()
    if c.done_at:
        return "done"
    if c.sent_at is None:
        return "expired" if now - c.requested_at > dt.timedelta(minutes=COMMAND_PICKUP_MINUTES) else "waiting"
    return "lost" if now - c.sent_at > dt.timedelta(seconds=c.timeout + 300) else "running"


def _commands_for_agent(db: Session, host: Host) -> list[dict]:
    if not agent_supports_commands(host):
        return []
    since = utcnow() - dt.timedelta(minutes=COMMAND_PICKUP_MINUTES)
    out = []
    for c in db.scalars(select(HostCommand).where(HostCommand.host_id == host.id, HostCommand.sent_at.is_(None),
                                                  HostCommand.requested_at >= since).order_by(HostCommand.id)):
        c.sent_at = utcnow()
        out.append({"id": c.id, "command": c.command, "timeout": c.timeout})
    return out


def agent_supports_listing(host: Host) -> bool:
    return bool(host.agent_version) and version_tuple(host.agent_version) >= LISTING_AGENT_MIN


def listing_pending(host: Host) -> bool:
    return bool(host.listing_wanted_at and agent_supports_listing(host)
                and (host.listing_at is None or host.listing_at < host.listing_wanted_at))


def agent_settings(db: Session) -> dict:
    return {
        "poll_seconds": max(5, get_int(db, "agent_poll_seconds", 15)),
        "drop_grace_seconds": max(60, get_int(db, "drop_grace_minutes", 10) * 60),
        "auto_restore": get_bool(db, "auto_restore"),
        "enforce_managed": get_bool(db, "enforce_managed"),
        "ignore_chain_regex": get_setting(db, "ignore_chain_regex"),
    }


def _should_email(db: Session, ev: HostEvent) -> bool:
    if ev.type in ("apply_ok", "apply_failed"):
        return get_bool(db, "notify_on_apply") or ev.type == "apply_failed"
    if ev.type == "ruleset_changed":
        return get_bool(db, "notify_any_change")
    return ev.severity in ("warning", "critical")


PORTAL_MOVE_MIN = (1, 16, 0)   # agents that follow a portal address / certificate change by themselves


def portal_info() -> dict:
    """3.22.0: what agents 1.16.0+ need to follow a change of the portal's address or certificate:
    urls (first = the address to use, the rest = fallbacks) and ca (pinned self-signed certificate + the
    coming one that reconfigure.sh --prepare made)."""
    urls = list(dict.fromkeys([config.public_url.rstrip("/")] + config.agent_urls_extra))
    out: dict = {"urls": urls}
    pems = [_ca_pem()]
    try:
        nxt = config.agent_next_ca_file
        if nxt and os.path.isfile(nxt) and cert_is_self_signed(nxt):
            with open(nxt, encoding="ascii") as fh:
                pems.append(fh.read().strip())
    except OSError:
        pass
    peer = (ha.state().get("peer") or {}) if ha.paired() else {}   # 3.63.0: the second server
    if peer.get("url"):
        out["urls"] = list(dict.fromkeys(urls + [peer["url"].rstrip("/")]))
        pems.append(peer.get("ca") or "")
    pems = [p for p in dict.fromkeys(pems) if p]
    if pems:
        out["ca"] = "\n".join(pems)
    return out


@router.post("/api/agent/sync")
async def sync(request: Request, db: Session = Depends(get_db)):
    host = _auth(request, db)
    data = await request.json()
    was_offline = host.status == "offline"
    host.last_seen, host.status = utcnow(), "online"
    host.hostname = str(data.get("hostname", host.hostname))[:255]
    host.os_info = str(data.get("os", host.os_info))[:255]
    host.agent_version = str(data.get("agent_version", host.agent_version))[:32]
    try:
        host.applied_revision = int(data.get("revision", host.applied_revision))
    except (TypeError, ValueError):
        pass
    note_contact(host.agent_id, data.get("ha") or {}, host.agent_version)   # 3.63.0
    if isinstance(data.get("status"), dict):
        host.last_status_json = json.dumps(data["status"])[:60000]
    if isinstance(data.get("ruleset"), str):
        host.last_ruleset = data["ruleset"][:2_000_000]
    if isinstance(data.get("listing"), str):
        host.listing_text, host.listing_at = data["listing"][:2_000_000], utcnow()
    if isinstance(data.get("diag"), dict):
        have, _ = diag_state(host)
        for name, text in data["diag"].items():
            if name in DIAG_NAMES and isinstance(text, str):
                have[name] = {"text": text[:500_000], "at": utcnow().isoformat()}
        host.diag_json = json.dumps(have)
    if isinstance(data.get("security"), dict):   # 3.53.0: too big = not stored (never cut JSON)
        text = json.dumps(data["security"])
        if len(text) > 2_000_000:
            text = json.dumps({"error": "the answer was too big"})
        host.security_json, host.security_at = text, utcnow()
    for res in (data.get("command_results") or [])[:50]:
        if not isinstance(res, dict):
            continue
        c = db.get(HostCommand, int(res.get("id") or 0))
        if c is None or c.host_id != host.id or c.done_at:
            continue
        c.done_at, c.output = utcnow(), str(res.get("output", ""))[:1_000_000]
        try:
            c.exit_code = int(res.get("rc"))
        except (TypeError, ValueError):
            c.exit_code = None

    mail: list[HostEvent] = []
    new: list[HostEvent] = []   # 3.40.0: every new event, for resolve()
    if was_offline:
        ev = HostEvent(host=host, type="online", severity="info", message="Agent is back online")
        db.add(ev)
        mail.append(ev)
        new.append(ev)
    for raw in (data.get("events") or [])[:200]:
        if not isinstance(raw, dict):
            continue
        sev = raw.get("severity", "info")
        ev = HostEvent(host=host, type=str(raw.get("type", "event"))[:48],
                       severity=sev if sev in SEVERITIES else "info",
                       message=new_names(str(raw.get("message", "")))[:512], details=str(raw.get("details", ""))[:200_000],
                       actor=str(raw.get("actor", "") or "")[:255])
        db.add(ev)
        new.append(ev)
        if _should_email(db, ev):
            mail.append(ev)
    if new:   # 3.40.0: problems these events fix -> RESOLVED email in the alert's thread, green bell
        from .resolve import resolve
        told = resolve(db, host, new)
        mail = [e for e in mail if e not in told]
    if mail:
        _email_events(db, host, mail)
    db.commit()

    resp = {"revision": host.desired_revision, "settings": agent_settings(db)}
    rel = agent_release()
    if rel:
        # agents >= 1.9.0 download, verify and restart into a newer version by themselves
        resp["agent"] = dict(rel, auto_upgrade=get_bool(db, "agent_auto_upgrade"))
    if listing_pending(host):
        resp["want_listing"] = True
    want = diag_pending(host)
    if want:
        resp["want_diag"] = want
    if security_pending(host):
        resp["want_security"] = True
    cmds = _commands_for_agent(db, host)
    if cmds:
        resp["run_commands"] = cmds
        db.commit()   # marked as sent: a command is handed out once, never twice
    if host.applied_revision != host.desired_revision or data.get("want_desired"):
        # while a change request is open the agent keeps the last approved state
        resp["desired"] = held_desired(host) or build_desired(host)
    if version_tuple(host.agent_version or "0") >= PORTAL_MOVE_MIN:
        resp["portal"] = portal_info()
    if ha.paired():
        resp["ha"] = {"term": int(ha.state().get("term") or 0)}
    if agent_supports_geo(host):
        geo = {cc: digest for cc, digest in geoip.host_geo(db, host).items() if digest}
        if geo:
            resp["geo"] = geo
    return resp


@router.post("/api/agent/geo")
async def geo_list(request: Request, db: Session = Depends(get_db)):
    """One country's networks, only for a country this host's rules use."""
    host = _auth(request, db)
    data = await request.json()
    cc = str(data.get("cc", "")).upper()
    if cc not in geoip.host_geo(db, host):
        raise HTTPException(404, "country not used by this host")
    row = db.get(GeoList, cc)
    if row is None or not row.sha:
        raise HTTPException(404, "country list not downloaded yet")
    return {"cc": cc, "sha": row.sha, "cidrs": [x for x in (row.cidrs or "").split("\n") if x]}


def _email_events(db: Session, host: Host, events: list[HostEvent]) -> None:
    extra = ""
    if any(e.type in ("apply_ok", "apply_failed") for e in events):
        extra = (f"Last change requested by: {host.last_change_by or '-'}\nProfiles: "
                 + (", ".join(f"{a.profile.name} (v{a.applied_version})" for a in host.assignments) or "none"))
    queue_alert(db, host, events, extra)
