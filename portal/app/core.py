"""Shared helpers: settings store, audit log, email outbox, email/domain matching."""
from __future__ import annotations

import datetime as dt
import smtplib
import ssl
from email.message import EmailMessage

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import config
from .models import AuditLog, EmailOutbox, Setting, User, utcnow
from .rbac import user_permissions

SETTING_DEFAULTS: dict[str, str] = {
    "default_role": "Viewer",
    "notify_emails": "",                 # comma separated extra recipients
    "notify_admins": "true",             # users holding alerts.receive
    "notify_on_apply": "true",
    "notify_any_change": "true",         # any iptables change outside the portal
    "email_subject_template": "[{app}] {severity}: {host} - {summary}",
    "email_body_template": (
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
        "-- \n{app} - Secure, Access & Log. This is an automatic message.\n"),
    "email_timezone": "Asia/Dhaka",
    "agent_poll_seconds": "15",
    "drop_grace_minutes": "10",          # no DROP in INPUT for this long -> auto restore
    "auto_restore": "true",
    "enforce_managed": "false",          # re-apply managed chains automatically when tampered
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
    "auto_push_minutes": "5",
    "approval_submit_minutes": "5",
    "auto_backup_hours": "24",           # automatic server-side backup every N hours (0 = off)
    "auto_backup_keep": "14",            # how many automatic backups to keep
    "auto_backup_last": "",            # push edited profiles to their hosts after N quiet minutes (0 = manual)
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
            if "@" in u.email and not u.email.endswith("@local") and "alerts.receive" in user_permissions(u):
                rcpts.add(u.email.lower())
    return sorted(rcpts)


def queue_email(db: Session, subject: str, body: str, to: list[str] | None = None, prefix: bool = True) -> None:
    to = to if to is not None else alert_recipients(db)
    if not to:
        return
    subject = f"[{config.app_name}] {subject}" if prefix else subject
    db.add(EmailOutbox(to_addrs=",".join(to), subject=subject[:255], body=body))


def smtp_target(db: Session) -> str:
    mode = (get_setting(db, "smtp_tls") or "starttls").strip().lower()
    return f"{get_setting(db, 'smtp_host')}:{get_int(db, 'smtp_port', 587)} ({mode})"


def html_body(subject: str, body: str) -> str:
    import html as _h
    return ("<!doctype html><html><body style=\"margin:0;padding:16px;background:#f4f6f8\">"
            "<div style=\"max-width:860px;margin:auto;background:#fff;border:1px solid #e3e6ea;border-radius:8px\">"
            "<div style=\"padding:12px 16px;background:#070b18;border-radius:8px 8px 0 0;color:#fff;"
            "font:600 15px Arial,sans-serif\"><span style=\"color:#e5262f;font-weight:800\">&#2476;&#2494;&#2453;</span> SAL "
            f"&middot; {_h.escape(subject)}</div>"
            "<pre style=\"margin:0;padding:16px;font:13px/1.45 Consolas,Menlo,monospace;white-space:pre-wrap;"
            f"color:#1f2430\">{_link(_h.escape(body))}</pre></div></body></html>")


def _link(escaped: str) -> str:
    """Make https:// links clickable in the HTML version (e.g. approval links)."""
    import re as _re
    return _re.sub(r"(https?://[^\s<]+)", r'<a href="\1" style="color:#1d4ed8">\1</a>', escaped)


def smtp_send(db: Session, to: list[str], subject: str, body: str) -> None:
    host = get_setting(db, "smtp_host").strip()
    if not host:
        raise RuntimeError("SMTP is not configured (Settings -> SMTP host)")
    port = get_int(db, "smtp_port", 587)
    mode = (get_setting(db, "smtp_tls") or "starttls").strip().lower()
    user, pwd = get_setting(db, "smtp_user").strip(), get_setting(db, "smtp_password")
    helo = get_setting(db, "smtp_helo").strip() or None
    msg = EmailMessage()
    msg["From"] = get_setting(db, "smtp_from") or "baaknet@localhost"
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg.set_content(body)
    if get_setting(db, "email_format").strip().lower() != "text":
        msg.add_alternative(html_body(subject, body), subtype="html")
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
        s.send_message(msg)


def process_outbox(db: Session, limit: int = 50) -> int:
    sent = 0
    rows = db.scalars(select(EmailOutbox).where(EmailOutbox.status == "pending")
                      .order_by(EmailOutbox.id).limit(limit)).all()
    for row in rows:
        try:
            smtp_send(db, row.to_addrs.split(","), row.subject, row.body)
            row.status, row.sent_at = "sent", utcnow()
            sent += 1
        except Exception as exc:  # noqa: BLE001
            row.attempts += 1
            row.last_error = str(exc)[:2000]
            if row.attempts >= 10:
                row.status = "failed"
        db.commit()
    return sent


def fmt_ts(value: dt.datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "never"


class _Blank(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def fill_template(template: str, **values) -> str:
    """str.format with unknown {placeholders} left as they are (admins edit these templates)."""
    try:
        return template.format_map(_Blank(**{k: ("" if v is None else v) for k, v in values.items()}))
    except (ValueError, IndexError):
        return template


def local_time(db: Session, when: dt.datetime | None = None) -> str:
    when = when or utcnow()
    name = get_setting(db, "email_timezone").strip() or "UTC"
    try:
        from zoneinfo import ZoneInfo
        local = when.replace(tzinfo=dt.timezone.utc).astimezone(ZoneInfo(name))
        return local.strftime("%Y-%m-%d %H:%M:%S ") + name
    except Exception:  # noqa: BLE001 - unknown zone / no tzdata
        return when.strftime("%Y-%m-%d %H:%M:%S UTC")


def queue_alert(db: Session, host, events: list, extra: str = "") -> None:
    """Email one or more host events using the admin-defined subject/body templates."""
    sev_rank = {"critical": 2, "warning": 1}
    worst = max((e.severity for e in events), key=lambda s: sev_rank.get(s, 0))
    first = events[0]
    summary = first.message if len(events) == 1 else f"{len(events)} firewall events"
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
    values = dict(app=config.app_name, severity=worst.upper(), host=host.name, ip=host.ip,
                  hostname=host.hostname or "-", event=first.type if len(events) == 1 else
                  ", ".join(sorted({e.type for e in events})), summary=summary,
                  actor=actors[-1] if actors else "-", time=local_time(db),
                  link=f"{config.public_url}/ruddho/hosts/{host.id}", events="\n".join(blocks).rstrip())
    subject = fill_template(get_setting(db, "email_subject_template") or SETTING_DEFAULTS["email_subject_template"],
                            **values)
    body = fill_template(get_setting(db, "email_body_template") or SETTING_DEFAULTS["email_body_template"], **values)
    queue_email(db, " ".join(subject.split())[:200], body, prefix=False)
