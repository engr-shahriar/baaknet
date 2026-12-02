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
    from .models import User
    from .modules.ruddho.approvals import begin_change, record_change
    from .modules.ruddho.rules import profile_snapshot
    quiet = utcnow() - dt.timedelta(minutes=minutes)
    for p in db.scalars(select(Profile).where(Profile.updated_at <= quiet)):
        stale = [a for a in p.assignments if a.applied_version != p.version]
        if not stale or not p.rules:
            continue
        snap = json.dumps(profile_snapshot(p))
        editor = db.scalar(select(User).where(User.email == p.updated_by))
        for a in stale:
            begin_change(db, a.host, editor)  # held for approval when the editor's role needs it
            a.snapshot_json, a.applied_version = snap, p.version
            a.applied_by, a.applied_at = f"{p.updated_by} (auto-push)", utcnow()
            record_change(db, a.host, f"{p.updated_by} (auto-push)", f"auto-push v{p.version} of profile {p.name}")
        log.info("auto-pushed %s v%d to %d host(s)", p.name, p.version, len(stale))
    db.commit()


def auto_submit(db) -> None:
    from .modules.ruddho.approvals import auto_submit as _auto_submit
    n = _auto_submit(db)
    if n:
        log.info("submitted %d change request(s) for approval", n)


def auto_backup(db) -> None:
    """Every auto_backup_hours: full backup (with secrets) into /backups, keep the newest auto_backup_keep."""
    from . import backup as bk
    from .core import get_setting, set_setting
    hours = get_int(db, "auto_backup_hours", 0)
    if hours <= 0:
        return
    last = get_setting(db, "auto_backup_last")
    try:
        if last and utcnow() - dt.datetime.fromisoformat(last) < dt.timedelta(hours=hours):
            return
    except ValueError:
        pass
    name = bk.write_to_dir(bk.export(db, bk.SECTIONS, secrets=True, actor="worker (automatic)", event_days=30),
                           "baaksal-auto")
    set_setting(db, "auto_backup_last", utcnow().isoformat(timespec="seconds"))
    db.commit()
    if name:
        removed = bk.prune_dir("baaksal-auto", max(1, get_int(db, "auto_backup_keep", 14)))
        log.info("automatic backup %s written (%d old removed)", name, removed)
    else:
        log.warning("automatic backup failed: %s is not writable", bk.BACKUP_DIR)


_last_rotate = 0.0


def rotate_sutra_logs(db) -> None:
    """Baakkalap: delete old SSH session logs (Settings: keep days / keep count), once an hour."""
    global _last_rotate
    if time.time() - _last_rotate < 3600:
        return
    _last_rotate = time.time()
    from .modules.sutra import logs as sutra_logs
    n = sutra_logs.rotate(get_int(db, "sutra_log_keep_days", 90), get_int(db, "sutra_log_keep_count", 2000))
    if n:
        log.info("rotated %d old Baakkalap session log(s)", n)


def prune_notifications(db) -> None:
    """Bell: drop notifications older than 90 days (hourly together with log rotation)."""
    import datetime as dt

    from sqlalchemy import delete

    from .models import Notification, utcnow
    db.execute(delete(Notification).where(Notification.created_at < utcnow() - dt.timedelta(days=90)))
    db.commit()


_last_prune = 0.0


def generate_pools(db) -> None:
    """Baak Boraddo: create every number of the allowed prefixes as a Free row (200,000 per cycle)."""
    from .modules.boraddo.pool import generate_all
    n = generate_all(db, max_batches=10)
    if n:
        log.info("Baak Boraddo: generated %d number(s) as Free", n)


def main() -> None:
    migrate()
    log.info("worker started")
    while True:
        try:
            with SessionLocal() as db:
                if "ruddho" in config.modules:
                    check_offline(db)
                    auto_push(db)
                    auto_submit(db)
                if "sutra" in config.modules:
                    rotate_sutra_logs(db)
                if "boraddo" in config.modules:
                    generate_pools(db)
                auto_backup(db)
                global _last_prune
                if time.time() - _last_prune > 3600:
                    _last_prune = time.time()
                    prune_notifications(db)
                n = process_outbox(db)
                if n:
                    log.info("sent %d email(s)", n)
        except Exception:  # noqa: BLE001
            log.exception("worker cycle failed")
        time.sleep(20)


if __name__ == "__main__":
    main()
