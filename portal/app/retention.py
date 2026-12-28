"""Storage retention and rotation (3.51.0): what the portal stores, how long it keeps it, and the clean-up job.

Every kind of data that grows is one entry of categories(): a RowCat (rows of a table) or a FileCat (files in a
folder). Each entry names its settings ("keep N days", "keep N newest", "keep N MB"; 0 = keep forever), finds what is
past them, and deletes it. The preview and the clean-up use the same selection, so the preview shows exactly what a
clean-up would remove. A new module adds its data here: one more entry, nothing else.

The worker calls tick() every cycle; the clean-up runs in its own thread, so emails and offline detection never wait.
Rows go in small batches. MariaDB keeps the freed space inside the table's file and reuses it; compact() (OPTIMIZE
TABLE) gives it back to the disk. Things outside the containers (installer logs, whole-server backups, Docker logs
and images) are handled by install.sh / backup.sh with the numbers write_host_conf() puts in backups/retention.conf.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import shutil
import threading
import time

from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.orm import Session

from .config import config
from .core import audit, get_bool, get_setting, notify_perm, set_setting, to_local
from .db import SessionLocal, engine
from .models import (AuditLog, BoraddoRequest, BoraddoRequestItem, BoraddoRequestMessage, ChangeRequest, EmailOutbox,
                     GrantRequest, HostCommand, HostEvent, HostReport, Notification, ScriptRun, ShAttachment, ShChange,
                     ShTask, SutraSession, utcnow)
from .rbac import MODULES, module_enabled

log = logging.getLogger("baaknet.retention")
MAX_DAYS = 36500
BATCH = 1000


class Field:
    """One number an admin can change. minimum: smallest value besides 0 (0 = no limit), e.g. 30 days of audit log."""
    def __init__(self, key: str, unit: str, minimum: int = 1, zero: bool = True, hint: str = "", maximum: int = MAX_DAYS):
        self.key, self.unit, self.minimum, self.zero, self.hint, self.maximum = key, unit, minimum, zero, hint, maximum

    def clean(self, raw) -> int | None:
        """A typed value made valid (None = not a number: keep the old one)."""
        raw = str(raw or "").strip()
        if not raw.isdigit():
            return None
        n = min(int(raw[:12]), self.maximum)
        if n == 0 and self.zero:
            return 0
        return max(n, self.minimum)


class Cat:
    module = "admin"

    def __init__(self, key: str, title: str, what: str, fields: list[Field], module: str = "admin", note: str = ""):
        self.key, self.title, self.what, self.fields, self.module, self.note = key, title, what, fields, module, note

    def on(self) -> bool:
        """Data of a switched-off module is never touched (Settings -> Modules promises that)."""
        return module_enabled(self.module)

    def usage(self, db: Session, sizes: dict) -> dict: raise NotImplementedError
    def preview(self, db: Session, v: dict, now: dt.datetime, sizes: dict) -> dict: raise NotImplementedError
    def clean(self, db: Session, v: dict, now: dt.datetime) -> dict: raise NotImplementedError


class RowCat(Cat):
    """Rows of `model` older than the days in the first field. cond(): which rows at all (e.g. only sent emails).
    children: (model, column) deleted together with the parent row. size: column with the exact bytes of a row.
    old(cutoff): what "too old" means when it is not simply `when` < cutoff. guard(db, v, now): rows to keep anyway."""

    def __init__(self, key, title, what, field: Field, model, when, cond=None, children=(), batch: int = BATCH,
                 size=None, old=None, guard=None, **kw):
        super().__init__(key, title, what, [field], **kw)
        self.model, self.when, self.cond, self.children, self.batch = model, when, cond, children, batch
        self.size, self.too_old, self.guard = size, old or (lambda cutoff: when < cutoff), guard
        self.pk = model.__table__.primary_key.columns.values()[0]

    def _base(self, db):
        return list(self.cond(db)) if self.cond else []

    def _old(self, db, v, now):
        days = v[self.fields[0].key]
        if days <= 0:
            return None
        return [*self._base(db), self.too_old(now - dt.timedelta(days=days)), *(self.guard(db, v, now) if self.guard else [])]

    def _row_bytes(self, db, sizes) -> float | None:
        """Average bytes per row (table size / rows, incl. its child tables)."""
        total = 0.0
        for m in (self.model, *(c[0] for c in self.children)):
            t = sizes.get(m.__tablename__)
            if t is None:
                return None
            total += t["bytes"]
        rows = db.scalar(select(func.count()).select_from(self.model)) or 0
        return total / rows if rows else 0.0

    def _count(self, db, cond, sizes) -> tuple[int, int | None]:
        if self.size is not None:
            n, b = db.execute(select(func.count(), func.coalesce(func.sum(self.size), 0)).select_from(self.model).where(*cond)).one()
            return n, int(b)
        n, per = db.scalar(select(func.count()).select_from(self.model).where(*cond)) or 0, self._row_bytes(db, sizes)
        return n, None if per is None else int(per * n)

    def usage(self, db, sizes):
        base = self._base(db)
        n, size = self._count(db, base, sizes)
        oldest = db.scalar(select(func.min(self.when)).select_from(self.model).where(*base))
        return {"n": n, "bytes": size, "oldest": oldest, "approx": self.size is None}

    def preview(self, db, v, now, sizes):
        cond = self._old(db, v, now)
        if cond is None:
            return {"n": 0, "bytes": 0}
        n, size = self._count(db, cond, sizes)
        return {"n": n, "bytes": size}

    def clean(self, db, v, now):
        cond, n = self._old(db, v, now), 0
        while cond is not None:
            ids = db.scalars(select(self.pk).where(*cond).order_by(self.pk).limit(self.batch)).all()
            if not ids:
                break
            for m, col in self.children:
                db.execute(delete(m).where(col.in_(ids)).execution_options(synchronize_session=False))
            db.execute(delete(self.model).where(self.pk.in_(ids)).execution_options(synchronize_session=False))
            db.commit()
            n += len(ids)
            time.sleep(0.02)   # let the portal and the agents get their turn
        return {"n": n, "bytes": None}


class FileCat(Cat):
    """Files of one folder. files(): [(path, size, mtime)]; the fields' units decide: days, files (newest N), MB."""

    def __init__(self, key, title, what, fields, folder, match, skip=None, **kw):
        super().__init__(key, title, what, fields, **kw)
        self.folder, self.match, self.skip = folder, re.compile(match), skip

    def files(self) -> list[tuple[str, int, float]]:
        out = []
        try:
            with os.scandir(self.folder()) as it:
                for e in it:
                    if self.match.fullmatch(e.name) and e.is_file(follow_symlinks=False):
                        st = e.stat(follow_symlinks=False)
                        out.append((e.path, st.st_size, st.st_mtime))
        except OSError:
            return []
        return sorted(out, key=lambda f: (f[2], f[0]), reverse=True)   # newest first

    def victims(self, db, v, now) -> list[tuple[str, int, float]]:
        lim = {f.unit: v[f.key] for f in self.fields}
        cutoff = now.replace(tzinfo=dt.timezone.utc).timestamp() - lim["days"] * 86400 if lim.get("days") else None
        busy = self.skip(db) if self.skip else set()
        out, kept, size, full = [], 0, 0, False
        for f in self.files():
            if os.path.basename(f[0]) in busy:   # still being written
                kept, size = kept + 1, size + f[1]
                continue
            full = full or bool(lim.get("MB") and size + f[1] > lim["MB"] * 1024 ** 2)   # this one and everything older
            if full or (cutoff is not None and f[2] < cutoff) or (lim.get("files") and kept >= lim["files"]):
                out.append(f)
                continue
            kept, size = kept + 1, size + f[1]
        return out

    def usage(self, db, sizes):
        fs = self.files()
        return {"n": len(fs), "bytes": sum(f[1] for f in fs), "approx": False,
                "oldest": dt.datetime.fromtimestamp(fs[-1][2], dt.timezone.utc).replace(tzinfo=None) if fs else None}

    def preview(self, db, v, now, sizes):
        fs = self.victims(db, v, now)
        return {"n": len(fs), "bytes": sum(f[1] for f in fs)}

    def clean(self, db, v, now):
        n = size = failed = 0
        for path, b, _ in self.victims(db, v, now):
            try:
                os.remove(path)
                n, size = n + 1, size + b
            except FileNotFoundError:
                pass
            except OSError as exc:
                failed += 1
                err = str(exc)
        if failed:
            raise RuntimeError(f"{n} file(s) deleted, {failed} could not be deleted: {err}")
        return {"n": n, "bytes": size}


# ------------------------------------------------------------------ what is stored
def _backup_dir() -> str:
    from .backup import BACKUP_DIR
    return BACKUP_DIR


def _live_logs(db: Session) -> set[str]:
    return set(db.scalars(select(SutraSession.log_file).where(SutraSession.status == "active", SutraSession.log_file != "")))


def _with_log(db: Session, v: dict, now: dt.datetime) -> list:
    """Sessions whose log file stays: the history row is how a user finds (and may read) the log."""
    cat = next(c for c in CATEGORIES if c.key == "session_logs")
    stay = {os.path.basename(f[0]) for f in cat.files()} - {os.path.basename(f[0]) for f in cat.victims(db, v, now)}
    return [SutraSession.log_file.notin_(stay)] if stay else []


DECIDED = ("approved", "rejected", "cancelled")
BK = r"-\d{8}-\d{6}\.json\.gz"

CATEGORIES: list[Cat] = [
    RowCat("audit", "Audit log", "who did what in the portal", Field("keep_audit_days", "days", 30), AuditLog, AuditLog.ts,
           note="At least 30 days, so nobody can wipe recent traces by shortening this."),
    RowCat("notifications", "Bell notifications", "one row per user and event", Field("keep_notifications_days", "days"),
           Notification, Notification.created_at),
    RowCat("outbox_sent", "Sent emails", "subject, text and HTML of every email the portal sent",
           Field("keep_outbox_sent_days", "days"), EmailOutbox, EmailOutbox.created_at, lambda db: [EmailOutbox.status == "sent"]),
    RowCat("outbox_failed", "Failed emails", "with their attachments, for Retry failed",
           Field("keep_outbox_failed_days", "days"), EmailOutbox, EmailOutbox.created_at, lambda db: [EmailOutbox.status == "failed"],
           note="Emails still waiting to be sent are never deleted."),
    FileCat("backup_auto", "Automatic portal backups", "backups/baaksal-auto-*", [Field("auto_backup_keep", "files", 1, zero=False)],
            _backup_dir, "baaksal-auto" + BK, note="How often they are made: Settings → Backups."),
    FileCat("backup_restore", "Safety copies made before a restore", "backups/baaksal-pre-restore-*",
            [Field("keep_restore_backups", "files")], _backup_dir, "baaksal-pre-restore" + BK),
    FileCat("backup_manual", "Backups saved by hand", "backups/baaksal-manual-*", [Field("keep_manual_backups", "files")],
            _backup_dir, "baaksal-manual" + BK, note="Kept until you delete them, unless you set a number."),
    # --- IlmAIS Fortify
    RowCat("events_info", "Host events: information", "agent started, policy applied, ...", Field("keep_events_info_days", "days", 7),
           HostEvent, HostEvent.ts, lambda db: [HostEvent.severity == "info"], module="ruddho"),
    RowCat("events_alert", "Host events: warnings and critical", "changes outside the portal, agent offline, ...",
           Field("keep_events_alert_days", "days", 30), HostEvent, HostEvent.ts, lambda db: [HostEvent.severity != "info"],
           module="ruddho", note="At least 30 days: a fixed problem is matched to its alert that far back."),
    RowCat("commands", "Run command and preset script output", "the text the hosts sent back", Field("keep_host_commands_days", "days"),
           HostCommand, HostCommand.requested_at, lambda db: [or_(HostCommand.done_at.is_not(None), HostCommand.sent_at.is_not(None))],
           module="ruddho"),
    RowCat("script_runs", "Preset script runs", "the list of runs; same age as their output", Field("keep_host_commands_days", "days"),
           ScriptRun, ScriptRun.created_at, lambda db: [ScriptRun.finished_at.is_not(None)], module="ruddho"),
    RowCat("host_reports", "Host and hardening reports (CSV)", "the CSV files for download again", Field("keep_host_reports_days", "days"),
           HostReport, HostReport.created_at, lambda db: [HostReport.status != "queued"], module="ruddho"),
    RowCat("change_requests", "Decided firewall change requests", "approved, rejected, cancelled", Field("keep_change_requests_days", "days"),
           ChangeRequest, func.coalesce(ChangeRequest.decided_at, ChangeRequest.updated_at),
           lambda db: [ChangeRequest.status.in_(DECIDED)], module="ruddho", note="Open requests are never deleted."),
    RowCat("grant_requests", "Decided access grant requests", "same age as change requests", Field("keep_change_requests_days", "days"),
           GrantRequest, func.coalesce(GrantRequest.decided_at, GrantRequest.created_at),
           lambda db: [GrantRequest.status.in_(DECIDED)], module="ruddho"),
    # --- IlmAIS AccessHub
    FileCat("session_logs", "Session logs (SSH / Telnet)", "sutra-logs/*.log",
            [Field("sutra_log_keep_days", "days"), Field("sutra_log_keep_count", "files", maximum=10 ** 7),
             Field("sutra_log_keep_mb", "MB", maximum=10 ** 8)],
            lambda: config.sutra_log_dir, r"[A-Za-z0-9._-]+\.log", skip=_live_logs, module="sutra",
            note="Whichever limit is reached first; the oldest go first. Logs of open sessions are never deleted."),
    RowCat("sessions", "Session history", "who connected where and when", Field("keep_sutra_sessions_days", "days"),
           SutraSession, SutraSession.started_at, lambda db: [SutraSession.status != "active"], guard=_with_log, module="sutra", note="A session stays as long as its log file exists."),
    # --- IlmAIS TelcoCore
    RowCat("number_requests", "Decided number requests", "also the history shown on each number's page",
           Field("keep_boraddo_requests_days", "days", 30), BoraddoRequest, func.coalesce(BoraddoRequest.decided_at, BoraddoRequest.created_at),
           lambda db: [BoraddoRequest.status.in_(DECIDED)], batch=20, module="boraddo",
           children=((BoraddoRequestItem, BoraddoRequestItem.request_id), (BoraddoRequestMessage, BoraddoRequestMessage.request_id)),
           note="Kept forever by default: it is the booking record of every number."),
    # --- IlmAIS TeamFlow
    RowCat("task_files", "Files on finished tasks", "documents, images, screenshots attached to updates; days count from the task's completion",
           Field("keep_shutro_files_days", "days", 30), ShAttachment, ShAttachment.created_at, module="shutro", batch=20,
           size=ShAttachment.size, old=lambda cutoff: ShAttachment.task_id.in_(select(ShTask.id).where(ShTask.completed_at < cutoff)),
           note="Files of open tasks are never deleted. Kept forever by default; the largest file is set under IlmAIS TeamFlow → Emails & schedules."),
    RowCat("task_history", "History of finished tasks", "field changes (old → new), counted from the change",
           Field("keep_shutro_history_days", "days", 30), ShChange, ShChange.at,
           lambda db: [ShChange.task_id.in_(select(ShTask.id).where(ShTask.completed_at.is_not(None)))], module="shutro",
           note="Tasks and their updates are never deleted. Kept forever by default."),
]


def categories() -> list[Cat]:
    return [c for c in CATEGORIES if c.on()]


# Handled outside the containers by install.sh and backup.sh, which read backups/retention.conf: (field, name there, label, where)
HOST_FIELDS = [
    (Field("keep_server_backups", "files", maximum=10000), "SERVER_BACKUPS_KEEP", "Whole-server backups (backup.sh)",
     "/var/backups/baaknet/baaksal-server-*, and the same number of safety dumps made by restore.sh. 0 = the number given to backup.sh (--keep, 14 if none). Used at the next backup."),
    (Field("keep_install_logs", "files", maximum=10000), "INSTALL_LOGS_KEEP", "Installer logs",
     "baaknet-installation-*.log in your home folder. Used at the next install.sh run."),
    (Field("keep_image_versions", "versions", 1, maximum=1000), "IMAGE_VERSIONS_KEEP", "Portal image versions in Docker",
     "Every release leaves an image of several hundred MB. 2 = this version and the one before. Used at the next install.sh run."),
    (Field("docker_log_max_mb", "MB per file", 1, zero=False, maximum=100000), "DOCKER_LOG_MAX_MB", "Container logs: size of one file",
     "docker compose logs. Docker starts a new file at this size. Used at the next install.sh run."),
    (Field("docker_log_files", "files", 1, zero=False, maximum=1000), "DOCKER_LOG_FILES", "Container logs: files per container",
     "The oldest file is dropped. Used at the next install.sh run."),
]
COMPACT_FIELD = Field("db_compact_min_mb", "MB", 10, zero=False, maximum=10 ** 7)


def all_fields() -> list[Field]:
    out: dict[str, Field] = {}
    for c in categories():
        for f in c.fields:
            out.setdefault(f.key, f)
    for f, *_ in HOST_FIELDS:
        out[f.key] = f
    out[COMPACT_FIELD.key] = COMPACT_FIELD
    return list(out.values())


def values(db: Session, typed: dict | None = None) -> dict[str, int]:
    """Every number, from the settings or (preview) from what is typed on the page."""
    from .core import SETTING_DEFAULTS
    out = {}
    for f in [*(f for c in CATEGORIES for f in c.fields), *(h[0] for h in HOST_FIELDS), COMPACT_FIELD]:
        n = f.clean(typed.get(f.key)) if typed else None
        if n is None:
            n = f.clean(get_setting(db, f.key))
        out[f.key] = f.clean(SETTING_DEFAULTS.get(f.key, "0")) or 0 if n is None else n
    return out


# ------------------------------------------------------------------ sizes
def table_sizes(db: Session) -> dict[str, dict]:
    """{table: {"bytes": data + indexes, "free": unused space inside its file, "rows": about}}; {} on SQLite."""
    if engine.dialect.name not in ("mysql", "mariadb"):
        return {}
    rows = db.execute(text("SELECT table_name, data_length + index_length, data_free, table_rows FROM information_schema.tables "
                           "WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'"))
    return {r[0]: {"bytes": int(r[1] or 0), "free": int(r[2] or 0), "rows": int(r[3] or 0)} for r in rows}


def overview(db: Session) -> dict:
    """Everything the Storage page shows."""
    sizes = table_sizes(db)
    v, now = values(db), utcnow()
    cats = []
    for c in categories():
        cats.append({"c": c, "use": c.usage(db, sizes), "old": c.preview(db, v, now, sizes)})
    groups = [{"key": k, "title": "Common to all modules" if k == "admin" else MODULES[k]["title"], "icon": MODULES[k]["icon"],
               "items": [x for x in cats if x["c"].module == k]} for k in ("admin", "ruddho", "sutra", "boraddo", "shutro")]
    tables = sorted(({"name": n, **t} for n, t in sizes.items()), key=lambda t: -(t["bytes"] + t["free"]))
    disk = None
    try:
        d = shutil.disk_usage(_backup_dir() if os.path.isdir(_backup_dir()) else "/")
        disk = {"total": d.total, "used": d.used, "free": d.free, "pct": round(d.used * 100 / (d.used + d.free), 1)}
    except (OSError, ZeroDivisionError):
        pass
    return {"groups": [g for g in groups if g["items"]], "values": v, "tables": tables[:12], "n_tables": len(tables), "disk": disk,
            "db_bytes": sum(t["bytes"] + t["free"] for t in tables), "db_free": sum(t["free"] for t in tables),
            "logs_bytes": sum(x["use"]["bytes"] or 0 for x in cats if isinstance(x["c"], FileCat) and x["c"].module == "sutra"),
            "backups_bytes": sum(x["use"]["bytes"] or 0 for x in cats if isinstance(x["c"], FileCat) and x["c"].module == "admin")}


def preview(db: Session, typed: dict) -> dict:
    sizes, v, now = table_sizes(db), values(db, typed), utcnow()
    return {c.key: c.preview(db, v, now, sizes) for c in categories()}


# ------------------------------------------------------------------ host side
def write_host_conf(db: Session) -> bool:
    """backups/retention.conf: NAME=number lines for install.sh and backup.sh (they accept digits only)."""
    v = values(db)
    path = os.path.join(_backup_dir(), "retention.conf")
    body = "# Written by the portal (Administration -> Settings -> Storage & retention). Change it there.\n" + "".join(
        f"{name}={v[f.key]}\n" for f, name, *_ in HOST_FIELDS)
    try:
        with open(path + ".tmp", "w", encoding="ascii") as fh:
            fh.write(body)
        os.replace(path + ".tmp", path)
        return True
    except OSError as exc:
        log.warning("cannot write %s: %s", path, exc)
        return False


# ------------------------------------------------------------------ the job
def _load(db: Session, key: str, default):
    try:
        return json.loads(get_setting(db, key) or "null") or default
    except ValueError:
        return default


def history(db: Session) -> list[dict]:
    return _load(db, "retention_history", [])


def state(db: Session) -> dict:
    """{"request": {...} waiting for the worker, "running": {...} in progress}"""
    return {"request": _load(db, "retention_request", None), "running": _load(db, "retention_running", None)}


def request_run(db: Session, by: str, kind: str) -> bool:
    """Ask the worker for a clean-up ("clean") or for compacting the database ("compact"). False = one is waiting already."""
    st = state(db)
    if st["request"] or st["running"]:
        return False
    set_setting(db, "retention_request", json.dumps({"by": by, "kind": kind, "at": utcnow().isoformat(timespec="seconds")}))
    db.flush()
    return True


def compact(db: Session, min_bytes: int, progress=None) -> list[dict]:
    """OPTIMIZE TABLE for tables with at least min_bytes of unused space: InnoDB rebuilds the table next to the old one
    (reads and writes go on, except for a moment at the start and the end) and the disk space comes back. Skipped when
    the disk could not hold the copy."""
    out = []
    for name, t in sorted(table_sizes(db).items(), key=lambda kv: kv[1]["bytes"]):
        if t["free"] < min_bytes or not re.fullmatch(r"[A-Za-z0-9_]+", name):
            continue
        # "/" of this container is on Docker's disk, where the database volume lives too
        if shutil.disk_usage("/").free < t["bytes"] * 1.5 + 512 * 1024 ** 2:
            out.append({"table": name, "error": "not enough free disk space for the temporary copy"})
            continue
        if progress:
            progress(f"compacting {name}")
        try:
            with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                conn.execute(text("SET SESSION lock_wait_timeout = 10"))   # never make the portal queue behind us for long
                try:
                    bad = [r[3] for r in conn.execute(text(f"OPTIMIZE TABLE `{name}`")) if str(r[2]).lower() == "error"]
                finally:
                    conn.execute(text("SET SESSION lock_wait_timeout = DEFAULT"))
            out.append({"table": name, "error": bad[0]} if bad else {"table": name, "freed": t["free"]})
        except Exception as exc:  # noqa: BLE001 - busy table: next time
            out.append({"table": name, "error": str(getattr(exc, "orig", exc))[:200]})
    if engine.dialect.name in ("mysql", "mariadb"):
        db.rollback()   # a new snapshot, so the sizes are read again
        now = table_sizes(db)
        for o in out:
            if "freed" in o:
                o["freed"] = max(0, o["freed"] - now.get(o["table"], {}).get("free", 0))
    return out


def human(n: int | None) -> str:
    if n is None:
        return "?"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def run(kind: str, by: str, compact_min: int | None) -> dict:
    """One clean-up (own database session). compact_min: also compact tables with that much unused space."""
    started, res = time.time(), {}
    with SessionLocal() as db:
        def progress(step: str) -> None:
            set_setting(db, "retention_running", json.dumps({"by": by, "kind": kind, "step": step,
                                                             "at": dt.datetime.fromtimestamp(started, dt.timezone.utc).replace(tzinfo=None)
                                                             .isoformat(timespec="seconds")}))
            db.commit()

        entry = {"at": utcnow().isoformat(timespec="seconds"), "by": by, "kind": kind, "removed": {}, "errors": [], "tables": []}
        if kind != "compact":
            v, now = values(db), utcnow()
            for c in categories():
                try:
                    progress(c.title)
                    res = c.clean(db, v, now)
                    if res["n"]:
                        entry["removed"][c.title] = res
                        log.info("retention: %s: %d removed", c.title, res["n"])
                except Exception as exc:  # noqa: BLE001 - one bad category must not stop the others
                    db.rollback()
                    log.exception("retention: %s failed", c.title)
                    entry["errors"].append(f"{c.title}: {str(getattr(exc, 'orig', exc))[:300]}")
        if compact_min is not None:
            try:
                if entry["removed"] and engine.dialect.name != "sqlite":
                    progress("waiting for the database to free the deleted rows")
                    time.sleep(30)   # InnoDB purges in the background; only then the unused space shows
                entry["tables"] = compact(db, compact_min, progress)
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                log.exception("retention: compacting failed")
                entry["errors"].append(f"Compacting: {str(exc)[:300]}")
            set_setting(db, "retention_last_compact", utcnow().isoformat(timespec="seconds"))
        entry["errors"] += [f"Compacting {t['table']}: {t['error']}" for t in entry["tables"] if t.get("error")]
        entry["seconds"] = round(time.time() - started, 1)
        parts = [f"{t}: {r['n']:,}" + (f" ({human(r['bytes'])})" if r["bytes"] else "") for t, r in entry["removed"].items()]
        parts += [f"compacted {t['table']}: {human(t['freed'])} back" for t in entry["tables"] if "freed" in t]
        entry["text"] = "; ".join(parts) or ("nothing to compact" if kind == "compact" else "nothing to remove")
        if parts or entry["errors"] or by != SCHEDULE:
            audit(db, by, "retention.compact" if kind == "compact" else "retention.run", "storage",
                  entry["text"] + ("; ERRORS: " + "; ".join(entry["errors"]) if entry["errors"] else ""))
        if entry["errors"]:
            notify_perm(db, "settings.storage", "warning", "Storage clean-up finished with errors", "\n".join(entry["errors"])[:2000],
                        "/admin/settings/storage")
        entry["errors"] = [e[:300] for e in entry["errors"]][:10]
        set_setting(db, "retention_history", json.dumps([entry, *history(db)][:20]))
        set_setting(db, "retention_running", "")
        db.commit()
        write_host_conf(db)
    log.info("retention: %s by %s: %s (%.1f s)", kind, by, entry["text"], entry["seconds"])
    return entry


SCHEDULE = "schedule"
_thread: threading.Thread | None = None


def slot(db: Session, now: dt.datetime | None = None) -> str:
    """The latest daily clean-up time that has passed, in portal time ("2026-12-23T03:30")."""
    local, _ = to_local(now or utcnow(), get_setting(db, "email_timezone").strip() or "UTC")
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", get_setting(db, "retention_time").strip())
    h, mi = (int(m[1]), int(m[2])) if m else (3, 30)
    at = local.replace(hour=h, minute=mi, second=0, microsecond=0, tzinfo=None)
    if at > local.replace(tzinfo=None):
        at -= dt.timedelta(days=1)
    return at.isoformat(timespec="minutes")


def _compact_due(db: Session) -> bool:
    every = {"weekly": 7, "monthly": 30}.get(get_setting(db, "db_compact"))
    if not every:
        return False
    try:
        return utcnow() - dt.datetime.fromisoformat(get_setting(db, "retention_last_compact")) > dt.timedelta(days=every, hours=-1)
    except ValueError:
        return True


def tick(db: Session) -> None:
    """Worker, every cycle: start the daily clean-up when its time has come, or one asked for on the page. The first
    clean-up after an upgrade waits for the next daily time, so an admin can look at the preview first."""
    global _thread
    if _thread is not None and _thread.is_alive():
        return
    st = state(db)
    if st["running"]:   # the worker was restarted in the middle: what is left goes at the next run
        set_setting(db, "retention_running", "")
        db.commit()
    kind, by, compact_min = "", "", None
    if st["request"]:
        kind, by = st["request"].get("kind", "clean"), st["request"].get("by", "?")
        compact_min = COMPACT_FIELD.minimum * 1024 ** 2 if kind == "compact" else None
        set_setting(db, "retention_request", "")
        db.commit()
    else:
        now, last = slot(db), get_setting(db, "retention_last_slot")
        if not last:
            set_setting(db, "retention_last_slot", now)
            db.commit()
            write_host_conf(db)
            return
        if now <= last:
            return
        set_setting(db, "retention_last_slot", now)
        db.commit()
        if not get_bool(db, "retention_enabled"):
            return
        kind, by = "clean", SCHEDULE
        if _compact_due(db):
            compact_min = values(db)[COMPACT_FIELD.key] * 1024 ** 2
    _thread = threading.Thread(target=_guarded, args=(kind, by, compact_min), name="retention", daemon=True)
    _thread.start()


def _guarded(kind: str, by: str, compact_min: int | None) -> None:
    try:
        run(kind, by, compact_min)
    except Exception:  # noqa: BLE001 - e.g. database restarted; tick() clears the mark
        log.exception("retention run failed")
