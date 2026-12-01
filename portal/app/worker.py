"""Background worker: sends queued emails and marks silent hosts offline."""
from __future__ import annotations

import datetime as dt
import logging
import time

from sqlalchemy import select

from .core import get_int, process_outbox, queue_alert
from .config import config
from .db import SessionLocal
from .migrate import migrate
import json

from .models import Host, HostEvent, HostProfile, Profile, utcnow

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s worker: %(message)s")
log = logging.getLogger("baaknet.worker")


def check_offline(db) -> None:
    limit = utcnow() - dt.timedelta(minutes=max(1, get_int(db, "offline_minutes", 3)))
    for host in db.scalars(select(Host).where(Host.status == "online", Host.last_seen < limit)):
        host.status = "offline"
        msg = (f"Agent has not reported since {host.last_seen:%Y-%m-%d %H:%M:%S} UTC. "
               "The agent may be stopped/disabled or the host is unreachable.")
        ev = HostEvent(host=host, type="offline", severity="critical", message="Agent offline", details=msg)
        db.add(ev)
        queue_alert(db, host, [ev])
        log.warning("host %s offline", host.name)
    db.commit()


def auto_push(db) -> None:
    """Push edited profiles to every host using them once nobody touched them for N minutes."""
    minutes = get_int(db, "auto_push_minutes", 0)
    if minutes <= 0:
        return
    from .modules.ruddho.rules import profile_snapshot
    quiet = utcnow() - dt.timedelta(minutes=minutes)
    for p in db.scalars(select(Profile).where(Profile.updated_at <= quiet)):
        stale = [a for a in p.assignments if a.applied_version != p.version]
        if not stale or not p.rules:
            continue
        snap = json.dumps(profile_snapshot(p))
        for a in stale:
            a.snapshot_json, a.applied_version = snap, p.version
            a.applied_by, a.applied_at = f"{p.updated_by} (auto-push)", utcnow()
            a.host.desired_revision += 1
            a.host.last_change_by = f"{p.updated_by} (auto-push of {p.name} v{p.version})"
        log.info("auto-pushed %s v%d to %d host(s)", p.name, p.version, len(stale))
    db.commit()


def main() -> None:
    migrate()
    log.info("worker started")
    while True:
        try:
            with SessionLocal() as db:
                check_offline(db)
                auto_push(db)
                n = process_outbox(db)
                if n:
                    log.info("sent %d email(s)", n)
        except Exception:  # noqa: BLE001
            log.exception("worker cycle failed")
        time.sleep(20)


if __name__ == "__main__":
    main()
