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


def queue_email(db: Session, subject: str, body: str, to: list[str] | None = None) -> None:
    to = to if to is not None else alert_recipients(db)
    if not to:
        return
    db.add(EmailOutbox(to_addrs=",".join(to), subject=f"[Baak Net] {subject}"[:255], body=body))


def smtp_send(db: Session, to: list[str], subject: str, body: str) -> None:
    host = get_setting(db, "smtp_host")
    if not host:
        raise RuntimeError("SMTP is not configured")
    port = get_int(db, "smtp_port", 587)
    mode = get_setting(db, "smtp_tls") or "starttls"
    user, pwd = get_setting(db, "smtp_user"), get_setting(db, "smtp_password")
    msg = EmailMessage()
    msg["From"] = get_setting(db, "smtp_from") or "baaknet@localhost"
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg.set_content(body)
    ctx = ssl.create_default_context()
    if mode == "ssl":
        s = smtplib.SMTP_SSL(host, port, timeout=20, context=ctx)
    else:
        s = smtplib.SMTP(host, port, timeout=20)
    with s:
        if mode == "starttls":
            s.starttls(context=ctx)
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
