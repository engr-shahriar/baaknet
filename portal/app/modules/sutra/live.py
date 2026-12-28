"""Live sessions of this portal process: registry, DB bookkeeping, idle timeout and forced termination."""
from __future__ import annotations

import asyncio
import time
import uuid

from ...core import get_int
from ...db import SessionLocal
from ...models import SutraSession, utcnow

LIVE: dict[str, "Live"] = {}


class Live:
    def __init__(self, user_email: str, host, protocol: str, login: str, client_ip: str, sid: str = ""):
        self.id = sid or str(uuid.uuid4())
        self.user_email, self.host_name, self.protocol, self.login = user_email, host.name, protocol, login
        self.host_id = host.id
        self.client_ip = client_ip
        self.attached = False       # a browser tab shows it right now (else it runs on, detached, until idle)
        self.idle_minutes: int | None = None  # per-session override from the console (None = Settings)
        self.log_name = ""
        self.sftp = False
        self.mem_pid: int | None = None  # guacd process of an RDP / VNC / WinBox session (procmem.py)
        self.handler = None         # SshSession / GuacSession: what a returning browser tab attaches to
        self.started = time.time()
        self.last_input = time.time()
        self.closing: asyncio.Future | None = None
        self.reason = ""
        self.status = "active"
        with SessionLocal() as db:
            db.add(SutraSession(id=self.id, user_email=user_email, host_id=host.id, host_name=host.name,
                                address=host.address, protocol=protocol, login=login[:128], client_ip=client_ip[:64]))
            db.commit()
        LIVE[self.id] = self
        try:
            many_sessions_alert(user_email)
        except Exception:  # noqa: BLE001 - an alert must never stop a session
            import logging
            logging.getLogger("baaknet").exception("many-sessions alert failed")

    def touch(self) -> None:
        self.last_input = time.time()

    def set_log(self, name: str) -> None:
        self.log_name = name
        with SessionLocal() as db:
            s = db.get(SutraSession, self.id)
            if s:
                s.log_file = name
                db.commit()

    def request_close(self, status: str, reason: str) -> None:
        """Ask the session's handler to close (idle timeout, admin terminate)."""
        if self.status == "active":
            self.status, self.reason = status, reason
        if self.closing is not None and not self.closing.done():
            self.closing.set_result(reason)

    def finish(self, status: str = "ended", reason: str = "", log_bytes: int = 0) -> None:
        LIVE.pop(self.id, None)
        if self.status != "active":
            status, reason = self.status, self.reason or reason
        with SessionLocal() as db:
            s = db.get(SutraSession, self.id)
            if s:
                s.status, s.end_reason, s.ended_at = status, reason[:255], utcnow()
                s.last_activity = utcnow()
                if log_bytes:
                    s.log_bytes = log_bytes
                db.commit()


ALERTED: set[str] = set()  # users already reported for the current run of many sessions


def many_sessions_alert(user_email: str) -> None:
    """Tell the session administrators (sutra.sessions.manage) when one user has N+ sessions open at once
    (Settings sutra_session_alert, default 10, 0 = off). Once per run: again only after the user went below N."""
    from ...config import config
    from ...core import audit, fmt_ts, local_time, notify_perm, queue_email
    from ...models import User
    from ...rbac import user_permissions
    from sqlalchemy import select
    mine = sorted((x for x in LIVE.values() if x.user_email == user_email), key=lambda x: x.started)
    with SessionLocal() as db:
        limit = get_int(db, "sutra_session_alert", 10)
        if limit <= 0 or len(mine) < limit:
            if len(mine) < max(limit, 1):
                ALERTED.discard(user_email)
            return
        if user_email in ALERTED:
            return
        ALERTED.add(user_email)
        to = sorted({u.email.lower() for u in db.scalars(select(User).where(User.is_active.is_(True)))
                     if "@" in u.email and not u.email.endswith("@local") and "sutra.sessions.manage" in user_permissions(u)})
        lines = "\n".join(f"  {fmt_ts(x.started, True)}  {x.protocol.upper():4} {x.host_name}  as {x.login or '-'}"
                          f"  from {x.client_ip or '-'}" for x in mine)
        title = f"{user_email} has {len(mine)} IlmAIS AccessHub sessions open at once"
        body = (f"EVENT: {title} (alert limit {limit})\nWHO: {user_email}\n"
                f"ACTION: Check the sessions; terminate them on the Sessions page if they are not expected.\n"
                f"LINK: {config.public_url}/sutra/sessions\n\nTime: {local_time(db)}\n\nOpen sessions (start, protocol, host, login, from):\n{lines}\n")
        if to:
            queue_email(db, f"WARNING: {title}", body, to=to, module="sutra")
        notify_perm(db, "sutra.sessions.manage", "warning", title, lines, "/sutra/sessions", module="sutra")
        audit(db, "system", "sutra.session.many", user_email, f"{len(mine)} sessions open (limit {limit})", module="sutra")
        db.commit()


def idle_limit(live: Live) -> int:
    """Minutes without input before the session closes: the console override, else Settings (0 = never)."""
    if live.idle_minutes is not None:
        return live.idle_minutes
    with SessionLocal() as db:
        return get_int(db, "sutra_idle_minutes", 15)


async def idle_watch(live: Live) -> None:
    """Close the session after N minutes without keyboard / mouse input, attached to a browser tab or not."""
    while live.id in LIVE:
        minutes = idle_limit(live)
        if minutes > 0 and time.time() - live.last_input > minutes * 60:
            live.request_close("idle", f"closed after {minutes} min without input")
            return
        await asyncio.sleep(min(15, max(5, minutes * 60 / 4)) if minutes > 0 else 15)


def mark_stale_ended() -> None:
    """At portal start nothing is live: close the books on sessions of the previous process."""
    with SessionLocal() as db:
        for s in db.query(SutraSession).filter(SutraSession.status == "active"):
            s.status, s.end_reason, s.ended_at = "ended", "portal restarted", utcnow()
        db.commit()
