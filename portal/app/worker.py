"""Background worker: sends queued emails and marks silent hosts offline."""
from __future__ import annotations

import datetime as dt
import logging
import time

from sqlalchemy import select

from .core import get_int, process_outbox, queue_email
from .config import config
from .db import Base, SessionLocal, engine
from .models import Host, HostEvent, utcnow

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s worker: %(message)s")
log = logging.getLogger("baaknet.worker")


def check_offline(db) -> None:
    limit = utcnow() - dt.timedelta(minutes=max(1, get_int(db, "offline_minutes", 3)))
    for host in db.scalars(select(Host).where(Host.status == "online", Host.last_seen < limit)):
        host.status = "offline"
        msg = (f"Agent has not reported since {host.last_seen:%Y-%m-%d %H:%M:%S} UTC. "
               "The agent may be stopped/disabled or the host is unreachable.")
        db.add(HostEvent(host=host, type="offline", severity="critical", message="Agent offline", details=msg))
        queue_email(db, f"CRITICAL: {host.name} - agent offline",
                    f"Host: {host.name} ({host.ip})\n{msg}\n\n{config.public_url}/ruddho/hosts/{host.id}")
        log.warning("host %s offline", host.name)
    db.commit()


def main() -> None:
    Base.metadata.create_all(bind=engine)
    log.info("worker started")
    while True:
        try:
            with SessionLocal() as db:
                check_offline(db)
                n = process_outbox(db)
                if n:
                    log.info("sent %d email(s)", n)
        except Exception:  # noqa: BLE001
            log.exception("worker cycle failed")
        time.sleep(20)


if __name__ == "__main__":
    main()
