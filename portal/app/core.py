"""Shared helpers: settings store, audit log, email outbox, email/domain matching."""
from __future__ import annotations

import base64
import datetime as dt
import json
import smtplib
import ssl
from email.message import EmailMessage

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import config
from .models import AuditLog, EmailOutbox, Notification, Setting, User, utcnow
from .rbac import user_permissions

SETTING_DEFAULTS: dict[str, str] = {
    "shutro_att_mb": "10",               # 3.50.0: largest file attached to a Shutro task update (MB)
    "shutro_att_files": "10",
    "shutro_att_mail_mb": "5",           # 3.52.0: files of one update sent as email attachments up to this total (MB); the rest is linked            # 3.50.0: most files per save
    "default_role": "Viewer",
    "notify_emails": "",                 # comma separated extra recipients
    "notify_admins": "true",             # users holding alerts.receive
    "notify_admins_bell": "true",        # 3.19.0: bell for every alerts.receive holder (else only the rules)
    "notify_on_apply": "true",
    "notify_any_change": "true",         # any iptables change outside the portal
    "email_subject_template": "{prefix} {severity}: {host}",  # one mail thread per host + severity; 3.24.3 {prefix}
    "email_body_template": (
        "EVENT    : {title}\n"
        "WHO      : {actor}\n"
        "ACTION   : {action}\n"
        "LINK     : {link}\n"
        "----------------------------------------\n"
        "Host     : {host} ({ip}), hostname {hostname}\n"
        "Severity : {severity}\n"
        "Time     : {time}\n"
        "----------------------------------------\n\n"
        "{events}\n\n"
        "Changes (- current, + requested):\n{changes}\n\n"
        "Current managed rules:\n{current_rules}\n\n"
        "Requested managed rules:\n{requested_rules}\n\n"
        "-- \n{app} - System Hardening, Orchestration, Inventory & Lifecycle Integration. This is an automatic message.\n"),
    "email_timezone": "Asia/Dhaka",
    "agent_poll_seconds": "15",
    "drop_grace_minutes": "10",          # no DROP in INPUT for this long -> auto restore
    "auto_restore": "true",
    "enforce_managed": "false",          # re-apply managed chains automatically when tampered
    "agent_auto_upgrade": "true",        # agents (>= 1.9.0) upgrade themselves to the version this portal serves
    "offline_minutes": "3",
    "ignore_chain_regex": r"^(DOCKER|DOCKER-.*|KUBE-.*|CNI-.*|f2b-.*)$",
    "smtp_host": config.smtp_host,
    "smtp_port": str(config.smtp_port),
    "smtp_user": config.smtp_user,
    "smtp_password": config.smtp_password,
    "smtp_from": config.smtp_from,
    "smtp_tls": config.smtp_tls,
    "smtp_helo": "",                     # EHLO/HELO name, e.g. your mail domain (empty = container name)
    "email_format": "html",              # html | text
    # 3.49.0: forced email second factor at login (modules twofa.py). Needs SMTP; off automatically when SMTP is unset.
    "twofa_enabled": "true",             # force an email code at every password / Google sign-in
    "twofa_code_minutes": "10",          # how long a code stays valid
    "twofa_remember_days": "30",         # "Remember this device" skips the code for this long (0 = never offer)
    # 3.24.3: per module From address (empty = SMTP From) and subject prefix (empty = none), see MAIL_MODULES
    **{f"mail_from_{m}": "" for m in ("core", "ruddho", "sutra", "boraddo", "shutro")},
    **{f"mail_prefix_{m}": "[{app}]" for m in ("core", "ruddho", "sutra", "boraddo", "shutro")},
    "auto_push_minutes": "5",
    "ruddho_global_base": "{}",          # 3.30.0: global baseline rules (modules/ruddho/baseline.py)
    "auto_push_now": "true",   # 3.24.2: push policy edits to their hosts on save
    "approval_submit_minutes": "1",
    "notify_portal_changes": "true",   # email every change made in the portal
    "notify_resolved": "true",         # 3.40.0: email RESOLVED (same subject as the alert) when a problem is fixed
    "auto_backup_hours": "24",           # automatic server-side backup every N hours (0 = off)
    "auto_backup_keep": "14",            # how many automatic backups to keep
    "auto_backup_last": "",
    # IlmAIS AccessHub (remote access)
    "sutra_idle_minutes": "15",          # close SSH / RDP / VNC sessions after N minutes without input (0 = never)
    "sutra_log_default": "true",         # "keep a session log" ticked by default for new SSH sessions
    "sutra_log_force": "false",          # always log SSH sessions (users cannot untick)
    "sutra_log_keep_days": "90",         # delete session logs older than N days (0 = keep)
    "sutra_log_keep_count": "2000",      # keep at most N session logs, oldest deleted first (0 = no limit)
    "sutra_session_alert": "10",         # email session admins when one user has N+ sessions open at once (0 = off)
    "sutra_log_keep_mb": "5120",         # 3.51.0: all session logs together at most N MB, oldest deleted first (0 = no limit)
    # 3.51.0 storage retention (retention.py, Settings -> Storage & retention): days / newest files to keep, 0 = forever
    "retention_enabled": "true",         # the daily clean-up; off = nothing is deleted
    "retention_time": "03:30",           # portal time zone
    "keep_audit_days": "365",
    "keep_notifications_days": "90",
    "keep_outbox_sent_days": "30",
    "keep_outbox_failed_days": "90",
    "keep_restore_backups": "10",        # safety copies made before a restore
    "keep_manual_backups": "0",
    "keep_events_info_days": "90",
    "keep_events_alert_days": "365",
    "keep_host_commands_days": "90",
    "keep_host_reports_days": "30",
    "keep_change_requests_days": "365",
    "keep_sutra_sessions_days": "365",
    "keep_boraddo_requests_days": "0",
    "keep_shutro_history_days": "0",
    "keep_shutro_files_days": "0",       # files on finished tasks, days after completion
    "db_compact": "monthly",             # off | weekly | monthly: give freed table space back to the disk (OPTIMIZE TABLE)
    "db_compact_min_mb": "100",          # only tables with at least this much unused space
    # used by install.sh / backup.sh on the server (backups/retention.conf)
    "keep_server_backups": "0",          # 0 = the number given to backup.sh (--keep, default 14)
    "keep_install_logs": "10",
    "keep_image_versions": "2",
    "docker_log_max_mb": "10",
    "docker_log_files": "5",
    "retention_request": "", "retention_running": "", "retention_history": "[]",   # internal
    "retention_last_slot": "", "retention_last_compact": "",                       # internal
    # Hosts shared by IlmAIS Fortify and IlmAIS AccessHub (hostsync.py)
    "host_sync": "names",                # off | names (same IP = same name) | full (names + add missing hosts both ways)
    "host_sync_names": "{}",             # internal: last synced name per IP
    "host_sync_except": "[]",            # internal: IPs a user wants in one module only (3.59.0)
    "host_sync_skipped": "[]",           # internal: hosts the last sync could not match / add (shown in Settings)
    # Server monitor (container sysmon)
    "sys_alert_cpu": "80",               # alert when CPU (1-minute average) reaches this % (0 = off)
    "sys_alert_mem": "80",               # alert when memory use reaches this % (0 = off)
    "sys_alert_disk": "80",              # alert when the root file system reaches this % (0 = off)
    "sys_alert_repeat_minutes": "60",    # repeat the alert while it lasts every N minutes (0 = only once)
    "sys_alert_state": "{}",             # internal: which alerts are active
    # IlmAIS TelcoCore (number pool)
    "boraddo_prefixes": "[]",           # JSON [{"prefix": "09609", "length": 11, "name": ""}]
    "boraddo_approvers": "role:Number Approver",  # who approves number changes (role:/group:/email:/domain: lines)
    "boraddo_self_approve": "false",     # may an approver approve their own request
    "boraddo_max_request": "10000",      # most numbers in one change request
    "boraddo_api_sources": "[]",         # JSON list of API sources (modules/boraddo/apisync.py)
    "sutra_sftp_max_mb": "200",          # largest file moved through the SFTP browser            # push edited profiles to their hosts after N quiet minutes (0 = manual)
}


def get_setting(db: Session, key: str) -> str:
    row = db.get(Setting, key)
    if row is not None:
        return row.value
    return SETTING_DEFAULTS.get(key, "")


def get_bool(db: Session, key: str) -> bool:
    return get_setting(db, key).strip().lower() in ("1", "true", "yes", "on")


def get_int(db: Session, key: str, fallback: int) -> int:
    try:
        return int(get_setting(db, key))
    except ValueError:
        return fallback


def set_setting(db: Session, key: str, value: str) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value


def audit(db: Session, actor: str, action: str, target: str = "", details: str = "",
          module: str = "core", ip: str = "") -> None:
    db.add(AuditLog(actor=actor, action=action, target=target[:255], details=details, module=module, ip=ip))


# ------------------------------------------------------------------ allowlist
def normalize_domain(value: str) -> str:
    v = value.strip().lower().lstrip("@")
    return v


SUBJECT_KINDS = ("role", "group", "email", "domain")
SUBJECT_LABELS = {"role": "role", "group": "user group", "email": "email", "domain": "domain"}


def subject_matches_user(kind: str, value: str, user) -> bool:
    """One rule for every "who" in the portal (grants, approvers, profile editors):
    role = the user's own role or a role carried by one of their user groups; group = member of that group."""
    value = str(value or "")
    if kind == "email":
        return value.lower() == user.email.lower()
    if kind == "domain":
        return email_matches_domain(user.email, value)
    if kind == "role":
        return value in user.role_names
    if kind == "group":
        return value in user.group_names
    return False


def parse_subject(data: dict, kind_key: str = "subject_kind", value_key: str = "subject_value") -> tuple[str, str]:
    """Read a subject picker: 'subject' = 'role:NAME' / 'group:..' / 'email:..' / 'domain:..', or 'custom' with
    the kind and value typed in the two extra fields. Returns ("", "") when invalid."""
    pick = str(data.get("subject", "") or "")
    if pick and pick != "custom":
        kind, _, value = pick.partition(":")
    else:
        kind, value = str(data.get(kind_key, "")), str(data.get(value_key, ""))
    kind, value = kind.strip().lower(), value.strip()
    if kind not in SUBJECT_KINDS or not value:
        return "", ""
    if kind in ("email", "domain"):
        value = value.lower().lstrip("@")
    return kind, value


def subject_choices() -> dict:
    """Pre-filled values for the subject pickers (roles, user groups, domains, users)."""
    from sqlalchemy import select as _select
    from .db import SessionLocal
    from .models import AccessRule, Role, User, UserGroup
    with SessionLocal() as db:
        users = [u.email for u in db.scalars(_select(User).where(User.is_active.is_(True)).order_by(User.email))
                 if not u.email.endswith("@local")]
        domains = {r.value.lower() for r in db.scalars(_select(AccessRule).where(AccessRule.kind == "domain"))}
        domains |= {e.split("@", 1)[1] for e in users if "@" in e}
        return {"roles": [r.name for r in db.scalars(_select(Role).order_by(Role.name))],
                "groups": [g.name for g in db.scalars(_select(UserGroup).order_by(UserGroup.name))],
                "domains": sorted(domains), "users": users}


def email_matches_domain(email: str, domain: str) -> bool:
    email = email.lower()
    domain = normalize_domain(domain)
    if "@" not in email:
        return False
    edom = email.split("@", 1)[1]
    if domain.startswith("*."):
        base = domain[2:]
        return edom == base or edom.endswith("." + base)
    return edom == domain


# ------------------------------------------------------------------ email
def alert_recipients(db: Session) -> list[str]:
    rcpts = {x.strip().lower() for x in get_setting(db, "notify_emails").split(",") if x.strip()}
    if get_bool(db, "notify_admins"):
        for u in db.scalars(select(User).where(User.is_active.is_(True))):
            if ("@" in u.email and not u.email.endswith("@local") and u.email.lower() != config.builtin_superadmin_email
                    and "alerts.receive" in user_permissions(u)):   # keep the hidden built-in owner invisible
                rcpts.add(u.email.lower())
    return sorted(rcpts)


SEVERITIES = ("critical", "approval", "warning", "info", "success")


def notify(db: Session, emails, severity: str, title: str, body: str = "", link: str = "", module: str = "core",
           ref: str = "") -> int:
    """Bell notification for these users (by email; unknown or inactive addresses are skipped).
    ref (3.40.0): the host alert it reports, so it can turn green when the problem is fixed."""
    want = {e.strip().lower() for e in emails if e and "@" in e}
    if not want:
        return 0
    sev = severity.lower() if severity.lower() in SEVERITIES else "info"
    from .branding import text as _names
    title, body = _names(title), _names(body)   # 3.61.0: customized names (the phone and PC apps show this text as it is)
    if link.startswith(config.public_url):
        link = link[len(config.public_url):] or "/"
    n = 0
    for u in db.scalars(select(User).where(User.is_active.is_(True))):
        if u.email.lower() in want:
            db.add(Notification(user_id=u.id, severity=sev, title=title[:255], body=body[:4000], link=link[:255],
                                module=module[:16], ref=ref[:32]))
            n += 1
    return n


def rule_targets(db: Session, host, severity: str) -> tuple[set[str], set[str]]:
    """3.19.0 notification rules: (emails for the bell, emails for email) for a host notification of this severity.
    host None = a notification about no particular host (only rules for all hosts match)."""
    from .models import NotifyRule
    sev = (severity or "info").lower()
    rules = []
    for r in db.scalars(select(NotifyRule).where(NotifyRule.enabled.is_(True))):
        if sev not in {x.strip() for x in (r.severities or "").split(",")}:
            continue
        if r.host_scope == "hosts" and (host is None or host.id not in r.ids("host_ids")):
            continue
        if r.host_scope == "groups" and (host is None or not ({g.id for g in host.groups} & r.ids("group_ids"))):
            continue
        rules.append(r)
    bell, mail = set(), set()
    if not rules:
        return bell, mail
    users = db.scalars(select(User).where(User.is_active.is_(True))).all()
    for r in rules:
        hit = [u.email.lower() for u in users if subject_matches_user(r.subject_kind, r.subject_value, u)]
        if r.subject_kind == "email" and not hit:
            hit = [r.subject_value.lower()]   # an address that is not a portal user: email only
        if r.channel in ("bell", "both"):
            bell.update(hit)
        if r.channel in ("email", "both"):
            mail.update(e for e in hit if "@" in e and not e.endswith("@local"))
    return bell, mail


def users_with(db: Session, perm: str) -> list[str]:
    """Emails of active users holding a permission (superadmins hold all)."""
    return [u.email for u in db.scalars(select(User).where(User.is_active.is_(True))) if perm in user_permissions(u)]


def notify_perm(db: Session, perm: str, severity: str, title: str, body: str = "", link: str = "",
                module: str = "core") -> int:
    return notify(db, users_with(db, perm), severity, title, body, link, module)


# 3.24.3: every email belongs to a module, which has its own From address and subject prefix (Settings)
MAIL_MODULES = {"core": "Administration (messages, server alerts, test email)", "ruddho": "IlmAIS Fortify",
                "sutra": "IlmAIS AccessHub", "boraddo": "IlmAIS TelcoCore", "shutro": "IlmAIS TeamFlow"}


def mail_prefix(db: Session, module: str = "core") -> str:
    """Subject prefix of a module's emails, e.g. "[ilmGRID]" (empty = no prefix)."""
    key = f"mail_prefix_{module if module in MAIL_MODULES else 'core'}"
    return " ".join(get_setting(db, key).replace("{app}", config.app_name).split())


def mail_from(db: Session, module: str = "core") -> str:
    """From of a module's emails; empty setting = the SMTP From. 3.61.0: an address without a sender name gets the
    module's name (the product name for administration emails)."""
    from . import branding
    own = get_setting(db, f"mail_from_{module}").strip() if module in MAIL_MODULES else ""
    addr = own or get_setting(db, "smtp_from").strip() or "baaknet@localhost"
    if "<" in addr or "@" not in addr:
        return addr
    return f"{branding.name(module if module in branding.NAMES else 'app')} <{addr}>"


def queue_email(db: Session, subject: str, body: str, to: list[str] | None = None, prefix: bool = True,
                html: str | None = None, cc: list[str] | None = None, bcc: list[str] | None = None,
                module: str = "core", attach: tuple[str, str] | None = None,
                files: list[tuple[str, str, bytes]] | None = None) -> None:
    """files (3.52.0): [(name, mime, bytes)] binary attachments (Shutro update files); kept as JSON until sent.
    attach (3.43.0): (file name, text) of one text attachment, e.g. a CSV.
    html: the email's own HTML part (3.22.0, e.g. a table); without it the HTML part is made from the text.
    cc / bcc (3.23.0): bcc goes to the envelope only. module (3.24.3): picks the From address and the
    subject prefix (Settings -> Email per module)."""
    to = to if to is not None else alert_recipients(db)
    if not to and not cc and not bcc:
        return
    module = module if module in MAIL_MODULES else "core"
    pre = mail_prefix(db, module) if prefix else ""
    subject = f"{pre} {subject}" if pre else subject
    db.add(EmailOutbox(to_addrs=",".join(to), subject=subject[:255], body=body, html=html, module=module,
                       cc_addrs=",".join(cc or []) or None, bcc_addrs=",".join(bcc or []) or None,
                       attach_name=attach[0][:255] if attach else None, attach_data=attach[1] if attach else None,
                       attach_files=json.dumps([{"name": n, "mime": m, "b64": base64.b64encode(b).decode()} for n, m, b in files]) if files else None))


def smtp_configured(db: Session) -> bool:
    """True when an SMTP host is set, so the portal can actually deliver mail (3.49.0: gates forced 2FA)."""
    return bool(get_setting(db, "smtp_host").strip())


def smtp_target(db: Session) -> str:
    mode = (get_setting(db, "smtp_tls") or "starttls").strip().lower()
    return f"{get_setting(db, 'smtp_host')}:{get_int(db, 'smtp_port', 587)} ({mode})"


SEV_COLORS = {"CRITICAL": "#b91c1c", "WARNING": "#b45309", "INFO": "#1d4ed8"}
SECTION_HEADS = ("Changes (", "Current managed rules:", "Requested managed rules:", "Requested changes:")


def html_body(subject: str, body: str) -> str:
    """HTML version of a text email: EVENT / WHO / ACTION / LINK lines become a coloured banner, an action box
    and a button; '+' / '-' lines under 'Changes' are highlighted green / red; links are clickable."""
    import html as _h
    import re as _re
    top: dict[str, str] = {}
    rest: list[str] = []
    for line in body.splitlines():
        m = _re.match(r"^(EVENT|WHO|ACTION|LINK)\s*:\s?(.*)$", line)
        if m and m.group(1) not in top and not rest:
            top[m.group(1)] = m.group(2)
        else:
            rest.append(line)
    sev = next((w for w in ("CRITICAL", "WARNING", "INFO") if w in subject.upper()), "INFO")
    m = _re.search(r"^Severity\s*:\s*(\w+)", body, _re.M)
    if m and m.group(1).upper() in SEV_COLORS:
        sev = m.group(1).upper()
    color = SEV_COLORS[sev]
    resolved = top.get("EVENT", "").upper().startswith("RESOLVED")   # 3.43.3: fixed problems get a green banner
    label = f"RESOLVED (was {sev})" if resolved else sev
    if resolved:
        color = "#15803d"
    out = ["<!doctype html><html><body style=\"margin:0;padding:16px;background:#f4f6f8;font:14px Arial,sans-serif\">"
           "<div style=\"max-width:900px;margin:auto;background:#fff;border:1px solid #e3e6ea;border-radius:8px\">"
           "<div style=\"padding:10px 16px;background:#070b18;border-radius:8px 8px 0 0;color:#fff;font-weight:600\">"
           f"{_h.escape(config.app_name)} &middot; {_h.escape(subject)}</div>"]
    if "EVENT" in top:
        out.append(f"<div style=\"padding:14px 16px;background:{color};color:#fff\">"
                   f"<div style=\"font-size:12px;opacity:.85\">{label}</div>"
                   f"<div style=\"font-size:18px;font-weight:700;line-height:1.35\">{_h.escape(top['EVENT'])}</div>"
                   + (f"<div style=\"margin-top:4px\">by <b>{_h.escape(top['WHO'])}</b></div>"
                      if top.get("WHO", "-") not in ("", "-") else "") + "</div>")
    if top.get("ACTION"):
        box = "background:#e7f6ec;border:1px solid #86cf9c" if resolved else "background:#fff7d6;border:1px solid #f0c36d"
        out.append(f"<div style=\"margin:12px 16px 0;padding:10px 12px;{box};"
                   f"border-radius:6px\"><b>What to do:</b> {_link(_h.escape(top['ACTION']))}</div>")
    if top.get("LINK"):
        url = _h.escape(top["LINK"])
        out.append(f"<div style=\"margin:12px 16px 0\"><a href=\"{url}\" style=\"display:inline-block;padding:9px 16px;"
                   f"background:#0f3d4c;color:#fff;border-radius:6px;text-decoration:none;font-weight:600\">"
                   f"Open in {_h.escape(config.app_name)}</a> <span style=\"font-size:12px;color:#555\">{url}</span></div>")
    pre, section = [], ""
    for line in rest:
        if line.startswith(SECTION_HEADS):
            section = line
            pre.append(f"<b style=\"color:#0f3d4c\">{_h.escape(line)}</b>")
            continue
        esc = _link(_h.escape(line))
        if section.startswith("Changes (") and line.startswith("+ "):
            esc = f"<span style=\"background:#dcfce7;color:#166534;display:block\">{esc}</span>"
        elif section.startswith("Changes (") and line.startswith("- "):
            esc = f"<span style=\"background:#fee2e2;color:#991b1b;display:block\">{esc}</span>"
        elif section.startswith("Requested changes:") and line.strip():
            esc = f"<b>{esc}</b>"
        pre.append(esc)
    out.append("<pre style=\"margin:0;padding:16px;font:13px/1.45 Consolas,Menlo,monospace;white-space:pre-wrap;"
               "color:#1f2430\">" + "\n".join(pre).replace("</span>\n", "</span>") + "</pre></div></body></html>")
    return "".join(out)


def _link(escaped: str) -> str:
    """Make https:// links clickable in the HTML version (e.g. approval links)."""
    import re as _re
    return _re.sub(r"(https?://[^\s<]+)", r'<a href="\1" style="color:#1d4ed8">\1</a>', escaped)


def smtp_send(db: Session, to: list[str], subject: str, body: str, html: str | None = None,
              cc: list[str] | None = None, bcc: list[str] | None = None, sender: str | None = None,
              attach: tuple[str, str] | None = None, files: list[dict] | None = None, reply_to: str = "") -> None:
    from .branding import text as _names
    subject, body, html = _names(subject), _names(body), _names(html)   # 3.61.0: customized names
    host = get_setting(db, "smtp_host").strip()
    if not host:
        raise RuntimeError("SMTP is not configured (Settings -> SMTP host)")
    port = get_int(db, "smtp_port", 587)
    mode = (get_setting(db, "smtp_tls") or "starttls").strip().lower()
    user, pwd = get_setting(db, "smtp_user").strip(), get_setting(db, "smtp_password")
    helo = get_setting(db, "smtp_helo").strip() or None
    msg = EmailMessage()
    msg["From"] = sender or mail_from(db, "core")
    if reply_to:
        msg["Reply-To"] = reply_to
    to = [a for a in to if a]
    cc, bcc = [a for a in (cc or []) if a], [a for a in (bcc or []) if a]
    if to:
        msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Subject"] = subject
    msg.set_content(body)
    if get_setting(db, "email_format").strip().lower() != "text":
        msg.add_alternative(html or html_body(subject, body), subtype="html")
    if attach:   # 3.43.0: one text attachment (CSV with a BOM so Excel reads UTF-8)
        name, data = attach
        sub = "csv" if name.lower().endswith(".csv") else "plain"
        msg.add_attachment(("\ufeff" + data if sub == "csv" else data).encode("utf-8"), maintype="text", subtype=sub,
                           filename=name)
    for f in files or []:   # 3.52.0: binary files (images, PDFs, ...)
        mt, _, st = (f.get("mime") or "application/octet-stream").partition("/")
        msg.add_attachment(base64.b64decode(f["b64"]), maintype=mt or "application", subtype=st or "octet-stream", filename=f["name"])
    ctx = ssl.create_default_context()
    try:
        if mode == "ssl":
            s = smtplib.SMTP_SSL(host, port, local_hostname=helo, timeout=20, context=ctx)
        else:
            s = smtplib.SMTP(host, port, local_hostname=helo, timeout=20)
    except OSError as exc:
        raise RuntimeError(f"cannot connect to {host}:{port} ({mode}): {exc}") from exc
    with s:
        s.ehlo()
        if mode == "starttls":
            s.starttls(context=ctx)
            s.ehlo()
        if user:
            s.login(user, pwd)
        s.send_message(msg, to_addrs=to + cc + bcc)


def process_outbox(db: Session, limit: int = 50) -> int:
    sent = 0
    rows = db.scalars(select(EmailOutbox).where(EmailOutbox.status == "pending")
                      .order_by(EmailOutbox.id).limit(limit)).all()
    for row in rows:
        try:
            smtp_send(db, (row.to_addrs or "").split(","), row.subject, row.body, row.html,
                      (row.cc_addrs or "").split(","), (row.bcc_addrs or "").split(","),
                      sender=mail_from(db, row.module or "core"),
                      attach=(row.attach_name, row.attach_data or "") if row.attach_name else None,
                      files=json.loads(row.attach_files) if row.attach_files else None)
            row.status, row.sent_at = "sent", utcnow()
            row.attach_data = None   # 3.43.0: the report keeps its own copy
            row.attach_files = None  # 3.52.0: the portal keeps the originals
            sent += 1
        except Exception as exc:  # noqa: BLE001
            row.attempts += 1
            row.last_error = str(exc)[:2000]
            if row.attempts >= 10:
                row.status = "failed"
        db.commit()
    return sent


_TZ_CACHE = {"name": "", "at": 0.0}


def display_tz() -> str:
    """Time zone for portal pages and emails (Settings -> Time zone), cached for 30 s."""
    import time
    if time.time() - _TZ_CACHE["at"] > 30 or not _TZ_CACHE["name"]:
        try:
            from .db import SessionLocal
            with SessionLocal() as db:
                _TZ_CACHE["name"] = get_setting(db, "email_timezone").strip() or "UTC"
        except Exception:  # noqa: BLE001
            _TZ_CACHE["name"] = _TZ_CACHE["name"] or SETTING_DEFAULTS["email_timezone"]
        _TZ_CACHE["at"] = time.time()
    return _TZ_CACHE["name"]


def to_local(value: dt.datetime, name: str | None = None) -> tuple[dt.datetime, str]:
    """UTC naive datetime -> (local datetime, label like 'UTC+6')."""
    name = name or display_tz()
    try:
        from zoneinfo import ZoneInfo
        local = value.replace(tzinfo=dt.timezone.utc).astimezone(ZoneInfo(name))
    except Exception:  # noqa: BLE001 - unknown zone / no tzdata
        return value, "UTC"
    off = local.utcoffset() or dt.timedelta(0)
    mins = int(off.total_seconds() // 60)
    label = "UTC" if mins == 0 else f"UTC{'+' if mins > 0 else '-'}{abs(mins) // 60}" + (
        f":{abs(mins) % 60:02d}" if mins % 60 else "")
    return local, label


def fmt_ts(value, short: bool = False) -> str:
    """Jinja filter |ts: a UTC timestamp in the configured time zone."""
    if not value:
        return "never"
    if isinstance(value, str):
        try:
            value = dt.datetime.fromisoformat(value.replace("Z", ""))
        except ValueError:
            return value
    if isinstance(value, (int, float)):  # epoch seconds (live session registry)
        value = dt.datetime.fromtimestamp(value, dt.timezone.utc).replace(tzinfo=None)
    local, label = to_local(value)
    return local.strftime("%Y-%m-%d %H:%M" if short else "%Y-%m-%d %H:%M:%S") + f" ({label})"


class _Blank(dict):
    def __missing__(self, key):
        return "{" + key + "}"


OLD_SUBJECT_DEFAULTS = {"[{app}] {severity}: {host} - {summary}", "[{app}] {severity}: {host}"}
OLD_BODY_DEFAULTS = {(
        "{app} firewall alert\n"
        "========================================\n"
        "Host      : {host} ({ip})\n"
        "Hostname  : {hostname}\n"
        "Severity  : {severity}\n"
        "Event     : {event}\n"
        "Who       : {actor}\n"
        "Time      : {time}\n"
        "Portal    : {link}\n"
        "========================================\n\n"
        "{events}\n"
        "-- \n{app} - System Hardening, Orchestration, Inventory & Lifecycle Integration. This is an automatic message.\n")}


# written in two parts so that a search-and-replace of the old names cannot destroy this table
OLD_NAMES = {**{"Baak " + old: new for old, new in (
    ("Songjom", "IlmAIS Fortify"), ("Ruddho", "IlmAIS Fortify"), ("Sutra", "IlmAIS AccessHub"), ("Boraddo", "IlmAIS TelcoCore"),
    ("Shutro", "IlmAIS TeamFlow"), ("SHOILI", "ilmGRID"), ("SAL", "ilmGRID"))},
    "BAAK " + "SONGJOM": "IlmAIS Fortify", "Baak" + "kalap": "IlmAIS AccessHub", "NirBAAK" + " agent": "IlmAgent"}


def new_names(value: str) -> str:
    """3.61.0: names from before the change to ilmGRID -> the names of today."""
    for old, new in OLD_NAMES.items():
        value = value.replace(old, new)
    return value


def new_setting_names(key: str, value: str) -> str:
    """new_names() for the settings that hold text for people (also used when an older backup is restored)."""
    if key in ("smtp_from", "email_subject_template", "email_body_template", "shutro_mail") or key.startswith(("mail_prefix_", "mail_from_")):
        return new_names(value)
    return value


def _rename_saved(db: Session) -> None:
    """Once: old names in saved subject prefixes, sender names, email texts and built-in role descriptions."""
    from .models import Role
    if get_setting(db, "names_upgraded_v360") == "true":
        return
    for row in db.scalars(select(Setting)):
        row.value = new_setting_names(row.key, row.value or "")
    for role in db.scalars(select(Role).where(Role.is_system.is_(True))):
        role.description = new_names(role.description or "")
    set_setting(db, "names_upgraded_v360", "true")


def upgrade_settings(db: Session) -> None:
    """Saved email templates that still equal an old default follow the new default."""
    _rename_saved(db)
    for key, olds in (("email_subject_template", OLD_SUBJECT_DEFAULTS), ("email_body_template", OLD_BODY_DEFAULTS)):
        row = db.get(Setting, key)
        if row is not None and (row.value or "").replace("\r\n", "\n").strip() in {o.strip() for o in olds}:
            db.delete(row)
    db.commit()


ACTION_HINTS = {
    "flushed": "Find out who flushed the firewall rules (WHO). Use 'Re-apply all' on the host page to restore the rules.",
    "managed_tampered": "Someone changed IlmAIS Fortify chains outside the portal. Check WHO; use 'Re-apply all' to restore.",
    "ruleset_changed": "Check that the change (WHO) was intended.",
    "no_drop": "INPUT has no DROP: the host is open. Check WHO and the baseline on the host page.",
    "agent_stopped": "Start the agent: systemctl start NirBAAK-agent",
    "agent_disabled": "Enable the agent: systemctl enable --now NirBAAK-agent",
    "offline": "Check the host and the agent: systemctl status NirBAAK-agent",
    "apply_failed": "Open the host's events for the error; fix the policy and push again.",
    "fw_conflict": "Another firewall on this host drops traffic that the policies accept. See 'Firewall type' on the host page: switch the other firewall off (e.g. systemctl disable --now firewalld), or allow the traffic there too.",
    "raw_rule_refused": "The host's firewall does not accept this raw rule (see the error); all other rules are in place. Edit or delete the rule, or fix the host (e.g. a missing user or kernel module) and press 'Re-apply all' on the host page.",
    "agent_upgrade_failed": "The agent keeps running its current version. Check the details; upgrade by hand if needed (README section 9).",
}


def queue_host_mail(db: Session, host, severity: str, title: str, *, actor: str = "-", action: str = "",
                    events: str = "", to: list[str] | None = None, link: str = "", desired: dict | None = None,
                    skip_bell=None, mutable: bool = True, ref: str = "", bell_rules: bool = True) -> None:
    """Every host-related email (alerts, changes, approvals) uses the same template and subject, so mail
    clients thread them per host: EVENT / WHO / ACTION / LINK on top, then details, then the change and
    the current vs requested managed rules."""
    from .modules.ruddho.rules import build_desired, managed_compare
    try:
        if desired is None:
            from .modules.ruddho.approvals import held_desired
            desired = held_desired(host) or build_desired(host)
        rules = managed_compare(host, desired)
    except Exception as exc:  # noqa: BLE001 - never lose an alert because of the preview
        rules = {"current_rules": "-", "requested_rules": f"(not available: {exc})", "changes": "-"}
    values = dict(app=config.app_name, prefix=mail_prefix(db, "ruddho"), severity=severity.upper(), host=host.name, ip=host.ip,
                  hostname=host.hostname or "-", title=title, summary=title, event=title, actor=actor or "-",
                  action=action or "None (information).", time=local_time(db),
                  link=link or f"{config.public_url}/ruddho/hosts/{host.id}", events=events.rstrip(), **rules)
    subject = fill_template(get_setting(db, "email_subject_template") or SETTING_DEFAULTS["email_subject_template"],
                            **values)
    body = fill_template(get_setting(db, "email_body_template") or SETTING_DEFAULTS["email_body_template"], **values)
    # 3.19.0: notification rules add people (by severity / host / host group, bell and / or email)
    try:
        r_bell, r_mail = rule_targets(db, host, severity)
    except Exception:  # noqa: BLE001 - never lose the main email because of a rule
        r_bell, r_mail = set(), set()
    mail = sorted({e.lower() for e in (to if to is not None else alert_recipients(db))} | r_mail)
    bell = r_bell - {e.lower() for e in (skip_bell or [])} - {e.lower() for e in (to or [])}
    if not bell_rules:   # 3.40.0: a "resolved" email turns the alert's bell notifications green instead
        bell = set()
    if mutable:   # 3.34.0: host muted for some people / everyone (modules/ruddho/mutes.py)
        from .modules.ruddho.mutes import keep
        mail, bell = keep(db, host, mail), set(keep(db, host, bell))
    if mail:
        queue_email(db, " ".join(subject.split())[:200], body, to=mail, prefix=False, module="ruddho")
    if bell:
        notify(db, bell, severity, f"{host.name}: {title}", events[:1000], f"/ruddho/hosts/{host.id}", module="ruddho",
               ref=ref)


def fill_template(template: str, **values) -> str:
    """str.format with unknown {placeholders} left as they are (admins edit these templates)."""
    try:
        return template.format_map(_Blank(**{k: ("" if v is None else v) for k, v in values.items()}))
    except (ValueError, IndexError):
        return template


def local_time(db: Session, when: dt.datetime | None = None) -> str:
    name = get_setting(db, "email_timezone").strip() or "UTC"
    local, label = to_local(when or utcnow(), name)
    return local.strftime("%Y-%m-%d %H:%M:%S") + f" {name} ({label})"


def queue_alert(db: Session, host, events: list, extra: str = "") -> None:
    """Email one or more host events (from the agent)."""
    sev_rank = {"critical": 2, "warning": 1}
    worst = max((e.severity for e in events), key=lambda s: sev_rank.get(s, 0))
    first = max(events, key=lambda e: sev_rank.get(e.severity, 0))
    title = f"{first.type.upper()}: {first.message}" + (f" (+{len(events) - 1} more)" if len(events) > 1 else "")
    actors = [e.actor for e in events if getattr(e, "actor", "")]
    blocks = []
    for e in events:
        blocks.append(f"[{e.severity.upper()}] {e.type}: {e.message}")
        if getattr(e, "actor", ""):
            blocks.append(f"  Who: {e.actor}")
        if e.details:
            blocks.append("  " + e.details[:6000].replace("\n", "\n  "))
        blocks.append("")
    if extra:
        blocks.append(extra)
    action = next((ACTION_HINTS[e.type] for e in sorted(events, key=lambda e: -sev_rank.get(e.severity, 0))
                   if e.type in ACTION_HINTS), "")
    holders = users_with(db, "alerts.receive") if get_bool(db, "notify_admins_bell") else []
    from .modules.ruddho.mutes import keep
    from .modules.ruddho.resolve import mark_alerted
    ref = mark_alerted(db, events)   # 3.40.0: problems that a later event can fix ("resolved" email, green bell)
    skip, holders = holders, keep(db, host, holders)   # 3.34.0: muted people get no bell either
    queue_host_mail(db, host, worst, title, actor=actors[-1] if actors else "-", action=action,
                    events="\n".join(blocks), skip_bell=skip, ref=ref)
    notify(db, holders, worst, f"{host.name}: {title}", "\n".join(blocks)[:1000],
           f"/ruddho/hosts/{host.id}", module="ruddho", ref=ref)
