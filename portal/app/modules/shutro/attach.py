"""Files attached to task updates (3.50.0): documents, images, screenshots. Stored in the database (sh_attachments)."""
from __future__ import annotations

import os

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ...core import get_setting
from ...models import ShAttachment, ShTask, ShUpdate

# extension -> mime. Images are shown inline, everything else is a download. No html / svg / scripts / executables.
IMAGES = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp", "bmp": "image/bmp"}
DOCS = {"pdf": "application/pdf", "txt": "text/plain", "log": "text/plain", "csv": "text/csv", "md": "text/plain",
        "json": "application/json", "xml": "application/xml", "rtf": "application/rtf",
        "doc": "application/msword", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls": "application/vnd.ms-excel", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt": "application/vnd.ms-powerpoint", "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt": "application/vnd.oasis.opendocument.text", "ods": "application/vnd.oasis.opendocument.spreadsheet",
        "odp": "application/vnd.oasis.opendocument.presentation", "zip": "application/zip", "pcap": "application/octet-stream",
        "eml": "message/rfc822", "msg": "application/octet-stream"}
TYPES = {**IMAGES, **DOCS}
MAGIC = {"png": b"\x89PNG", "jpg": b"\xff\xd8\xff", "jpeg": b"\xff\xd8\xff", "gif": b"GIF8", "pdf": b"%PDF", "bmp": b"BM",
         "zip": b"PK", "docx": b"PK", "xlsx": b"PK", "pptx": b"PK", "odt": b"PK", "ods": b"PK", "odp": b"PK"}
DEFAULT_MB, DEFAULT_FILES, DEFAULT_MAIL_MB = 10, 10, 5


def limits(db: Session) -> tuple[int, int]:
    """(largest file in MB, most files per save), settings shutro_att_mb / shutro_att_files."""
    def num(key, default, hi):
        try:
            return max(1, min(hi, int(get_setting(db, key) or default)))
        except (TypeError, ValueError):
            return default
    return num("shutro_att_mb", DEFAULT_MB, 90), num("shutro_att_files", DEFAULT_FILES, 50)


def clean_name(name: str) -> str:
    name = os.path.basename(str(name).replace("\\", "/")).strip().replace("\x00", "")
    name = "".join(c if c.isprintable() and c not in '<>:"|?*' else "_" for c in name)
    return (name or "file")[:200]


def ext_of(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def is_image(a: ShAttachment) -> bool:
    return ext_of(a.filename) in IMAGES


def save_files(db: Session, task: ShTask, upd: ShUpdate, files: list[tuple[str, bytes]], by: str) -> tuple[list[ShAttachment], list[str]]:
    """Store the uploaded files on the update. Returns (saved, problems); a file that fails a check is skipped."""
    mb, most = limits(db)
    saved: list[ShAttachment] = []
    bad: list[str] = []
    for fn, raw in files[:most]:
        name = clean_name(fn)
        ext = ext_of(name)
        if ext not in TYPES:
            bad.append(f"{name}: type '.{ext}' is not allowed")
        elif len(raw) > mb * 1024 * 1024:
            bad.append(f"{name}: larger than {mb} MB")
        elif ext in MAGIC and not raw.startswith(MAGIC[ext]):
            bad.append(f"{name}: the content is not a real .{ext} file")
        else:
            a = ShAttachment(task_id=task.id, update_id=upd.id, filename=name, mime=TYPES[ext], size=len(raw), data=raw, created_by=by)
            db.add(a)
            saved.append(a)
    if len(files) > most:
        bad.append(f"only the first {most} files are taken ({len(files) - most} skipped)")
    db.flush()
    return saved, bad


def by_update(db: Session, task_id: int) -> dict[int, list[ShAttachment]]:
    out: dict[int, list[ShAttachment]] = {}
    for a in db.scalars(select(ShAttachment).where(ShAttachment.task_id == task_id).order_by(ShAttachment.id)):
        out.setdefault(a.update_id or 0, []).append(a)
    return out


def drop_for_update(db: Session, uid: int) -> None:
    db.execute(delete(ShAttachment).where(ShAttachment.update_id == uid))


def drop_for_task(db: Session, tid: int) -> None:
    db.execute(delete(ShAttachment).where(ShAttachment.task_id == tid))


def names(db: Session, uid: int) -> list[str]:
    return [f"{a.filename} ({a.size // 1024 or 1} KB)" for a in db.scalars(select(ShAttachment).where(ShAttachment.update_id == uid).order_by(ShAttachment.id))]


def usage(db: Session) -> tuple[int, int]:
    n, total = db.execute(select(func.count(), func.coalesce(func.sum(ShAttachment.size), 0))).one()
    return int(n or 0), int(total or 0)


def for_email(db: Session, upd: ShUpdate, new: list[ShAttachment]) -> tuple[list[tuple[str, str, bytes]], list[str]]:
    """Files saved with this update/edit that go into the notification email: (attached [(name, mime, bytes)], names too big to attach).
    Total cap = setting shutro_att_mail_mb (default 5 MB, at most the per-file limit x files); smaller files first fit."""
    try:
        cap = max(0, min(30, int(get_setting(db, "shutro_att_mail_mb") or DEFAULT_MAIL_MB))) * 1024 * 1024
    except (TypeError, ValueError):
        cap = DEFAULT_MAIL_MB * 1024 * 1024
    out, linked, used = [], [], 0
    for a in sorted(new, key=lambda x: x.size):
        if used + (a.size or 0) <= cap:
            out.append((a.filename, a.mime or "application/octet-stream", bytes(a.data)))
            used += a.size or 0
        else:
            linked.append(a.filename)
    return out, linked


def delete_attachment(db: Session, a: ShAttachment) -> int:
    """Delete one attachment (the content is in the row, so nothing else to remove). Returns its size in bytes.
    Used by the update editor and by retention clean-up jobs."""
    size = a.size or 0
    db.delete(a)
    return size
