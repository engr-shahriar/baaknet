"""3.34.0: mute a host's notifications (email + bell) for one person or for everyone.

Who: anyone who may edit the host (role permission ruddho.hosts.manage, or an access grant with "manage host")
mutes it for themselves, for another user or for all. Optional end time; otherwise until switched off.
What is muted: every host email and bell (agent alerts, offline, apply results, portal change mails, approved /
rejected mails). Not muted: "approval needed" requests to approvers (they would stall changes) and the bell
telling a requester their own request was decided. Host events are still recorded and shown on the host page.
"""
from __future__ import annotations

import datetime as dt

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models import HostMute, utcnow

# (label, minutes) for the "for how long" drop-down; 0 = until switched off
DURATIONS = [("1 hour", 60), ("4 hours", 240), ("8 hours", 480), ("1 day", 1440), ("3 days", 4320),
             ("1 week", 10080), ("Until switched off", 0)]


def active(db: Session, host_id: int) -> list[HostMute]:
    """Mutes in force on this host (expired ones are deleted)."""
    now = utcnow()
    rows = db.scalars(select(HostMute).where(HostMute.host_id == host_id).order_by(HostMute.id)).all()
    live = []
    for m in rows:
        if m.until is not None and m.until <= now:
            db.delete(m)
        else:
            live.append(m)
    return live


def muted_all(db: Session, host_id: int) -> HostMute | None:
    return next((m for m in active(db, host_id) if m.user_email is None), None)


def muted_hosts(db: Session) -> dict[int, list[HostMute]]:
    """host id -> active mutes (hosts list badge)."""
    now = utcnow()
    out: dict[int, list[HostMute]] = {}
    for m in db.scalars(select(HostMute)):
        if m.until is None or m.until > now:
            out.setdefault(m.host_id, []).append(m)
    return out


def keep(db: Session, host, emails) -> list[str]:
    """The addresses that still get this host's notifications."""
    if host is None or getattr(host, "id", None) is None:
        return [e for e in emails]
    mutes = active(db, host.id)
    if not mutes:
        return [e for e in emails]
    if any(m.user_email is None for m in mutes):
        return []
    off = {m.user_email.lower() for m in mutes}
    return [e for e in emails if e and e.lower() not in off]


def set_mute(db: Session, host_id: int, email: str | None, minutes: int, reason: str, by: str) -> HostMute:
    """Add or replace the mute for this person (email) / everyone (None)."""
    email = email.strip().lower() if email else None
    for m in active(db, host_id):
        if (m.user_email or None) == email:
            db.delete(m)
    m = HostMute(host_id=host_id, user_email=email, reason=reason.strip()[:255], by=by,
                 until=(utcnow() + dt.timedelta(minutes=minutes)) if minutes > 0 else None)
    db.add(m)
    return m


def describe(m: HostMute) -> str:
    who = m.user_email or "everyone"
    from ...core import fmt_ts
    return f"{who} until {fmt_ts(m.until)}" if m.until else f"{who} until switched off"
