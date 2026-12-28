"""IlmAIS TelcoCore API sources: pull number data from another system on a schedule and update the numbers (3.7.0).

A source (setting `boraddo_api_sources`, JSON list) says where to fetch, how often, where the records are in the
answer and which source field fills which number field:

  {"id": "a1b2c3", "name": "Billing", "enabled": true, "url": "https://billing.example/api/numbers",
   "method": "GET", "headers": "Authorization: Bearer xyz", "body": "", "format": "json", "records": "data.items",
   "number": "msisdn", "map": {"client": "customer.name", "rate": "tariff.rate", ...}, "interval": 60,
   "mode": "direct" | "approval", "skip_empty": true, "verify_tls": true,
   "last_run": "...", "last_ok": true, "last_msg": "...", "last_changed": 12}

mode "direct": changed numbers are written at once and recorded as an approved request (source "api", visible in
each number's change history). mode "approval": the changes become change requests for the approvers, like a CSV
import. Numbers outside the allowed prefixes, numbers locked by a pending request and values that do not validate are
skipped and counted. The worker runs due sources (`run_due`); "Run now" on the page runs one at once.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
import logging
import secrets
import time
import types

from sqlalchemy.orm import Session

from ... import apiclient
from ...core import audit, get_int, get_setting, set_setting
from ...models import BoraddoNumber, BoraddoRequest, BoraddoRequestItem, utcnow
from .pool import FIELDS, PoolError, clean_value, fix_number, locked, prefix_of, prefixes, rows_for, today, values_of

log = logging.getLogger("baaknet.boraddo.api")
MAX_BYTES = 50 * 1024 * 1024
MAX_RECORDS = 500_000
MAPPABLE = FIELDS   # every number field can be filled from a source


# ------------------------------------------------------------------ store
def sources(db: Session) -> list[dict]:
    try:
        out = json.loads(get_setting(db, "boraddo_api_sources") or "[]")
        return [s for s in out if isinstance(s, dict) and s.get("id")]
    except ValueError:
        return []


def save_sources(db: Session, items: list[dict]) -> None:
    set_setting(db, "boraddo_api_sources", json.dumps(items))


def new_id() -> str:
    return secrets.token_hex(4)


def parse_headers(text: str) -> dict[str, str]:
    out = {}
    for line in (text or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip():
                out[k.strip()] = v.strip()
    return out


# ------------------------------------------------------------------ fetch + parse
_dig = apiclient.dig


def records_of(src: dict, data) -> list[dict]:
    rows = _dig(data, src.get("records", ""))
    if isinstance(rows, dict):   # {"0961...": {...}, ...}: the keys are the numbers
        rows = [{"__key__": k, **(v if isinstance(v, dict) else {"value": v})} for k, v in rows.items()]
    if not isinstance(rows, list):
        raise ValueError(f"no list of records at '{src.get('records') or '(top level)'}'")
    return [r for r in rows if isinstance(r, dict)]


def _paged(src: dict) -> bool:
    return bool(src.get("paginate")) and (src.get("format") or "json") == "json"


def fetch(src: dict, timeout: float = 60, meta: dict | None = None, max_pages: int = apiclient.MAX_PAGES) -> list[dict]:
    """Download the source and return its records (list of dicts); `meta` gets pages / total / more. Raises ValueError / OSError.

    Credentials, query filters, paging, retries and error handling: see app/apiclient.py (IPTSP API guide)."""
    url = str(src.get("url") or "").strip()
    apiclient.check_url(url)
    if not _paged(src):   # CSV, JSON in one answer, or "detect" from the Content-Type
        full = apiclient.with_params(url, apiclient.parse_lines(src.get("params", ""), "="))
        raw, ctype = apiclient.request(src, full, timeout)
        if src.get("format") == "csv" or (not src.get("format") and "csv" in ctype.lower()):
            text = raw.decode("utf-8-sig", errors="replace")
            rows = [r for r in csv.DictReader(io.StringIO(text)) if isinstance(r, dict)]
            info = {"pages": 1, "total": None}
        else:
            data = apiclient.parse_json(raw, ctype)
            rows = records_of(src, data)
            info = {"pages": 1, "total": _dig(data, "pagination.total") if isinstance(data, dict) else None}
    else:
        rows, info = apiclient.fetch_pages(src, lambda d: records_of(src, d), timeout, MAX_RECORDS, max_pages)
    if len(rows) > MAX_RECORDS:
        raise ValueError(f"{len(rows):,} records: at most {MAX_RECORDS:,} per run")
    if meta is not None:
        meta.update(info)
    return rows


def value_map(text: str) -> dict[str, str]:
    """"active=allotted" lines -> {"active": "allotted"} (keys lower case)."""
    return {k.lower(): v for k, v in apiclient.parse_lines(text, "=")}


def _number(pfx, raw) -> str:
    digits = "".join(ch for ch in str(raw or "") if ch.isdigit())
    num = fix_number(pfx, digits)
    if num and prefix_of(pfx, num) is None and digits.startswith("880"):   # +8809609... -> 09609...
        num = fix_number(pfx, "0" + digits[3:])
    return num


def mapped(src: dict, records: list[dict], db: Session, stats: dict | None = None) -> tuple[dict[str, dict], list[str]]:
    """records -> {number: {field: clean value}} using the source's mapping, plus problems.

    A number can come more than once (the IPTSP list joins client and rate rows). Values that agree are taken;
    a field whose values differ between the records is left unchanged for that number and reported."""
    pfx = prefixes(db)
    numf = src.get("number") or "number"
    fmap = {k: v for k, v in (src.get("map") or {}).items() if k in MAPPABLE and v}
    smap = value_map(src.get("status_map", ""))
    skip_empty = src.get("skip_empty", True)
    out: dict[str, dict] = {}
    seen: dict[str, int] = {}
    clash: dict[str, set] = {}
    problems: list[str] = []
    for i, rec in enumerate(records, 1):
        raw = _dig(rec, numf)
        num = _number(pfx, raw)
        if not num or prefix_of(pfx, num) is None:
            if len(problems) < 200:
                problems.append(f"record {i}: '{raw}' is not a number of an allowed prefix")
            continue
        seen[num] = seen.get(num, 0) + 1
        vals = {}
        for field, path in fmap.items():
            v = _dig(rec, path)
            if isinstance(v, (dict, list)):
                v = json.dumps(v, ensure_ascii=False)
            v = "" if v is None else str(v)
            if field == "status" and smap:
                key = v.strip().lower()
                if key in smap:
                    v = smap[key]
                    if v.strip() in ("", "-"):   # "pending=-": this source value never changes the status
                        continue
            if v.strip() == "" and skip_empty:
                continue
            try:
                vals[field] = clean_value(field, v)
            except PoolError as e:
                if len(problems) < 200:
                    problems.append(f"{num}: {e}")
        cur = out.setdefault(num, {})
        for f, v in vals.items():
            if f in clash.get(num, ()):
                continue
            if f in cur and cur[f] != v:
                clash.setdefault(num, set()).add(f)
                del cur[f]
                continue
            cur[f] = v
    for num, fields in clash.items():
        if len(problems) < 200:
            problems.append(f"{num}: comes {seen[num]} times with different {', '.join(sorted(fields))}: left unchanged")
    out = {n: v for n, v in out.items() if v}
    if stats is not None:
        stats["duplicates"] = sum(1 for c in seen.values() if c > 1)
        stats["conflicts"] = len(clash)
    return out, problems


# ------------------------------------------------------------------ run
# A run is a background job of the worker (3.27.1): it reads one page at a time, applies that page and saves its
# place (setting "boraddo_api_job:<id>") in the same commit, so a big source never blocks the portal, can be
# stopped, and continues from the next page after a restart. "Test" reads only the first TEST_PAGES pages.
TEST_PAGES = 5
TICK_SECONDS = 40       # worker time per tick for API jobs (the worker also sends reminders, pushes rules ...)
ACTIVE = ("queued", "running", "stopping")


def _job_key(sid: str) -> str:
    return f"boraddo_api_job:{sid}"


def job(db: Session, sid: str) -> dict:
    try:
        j = json.loads(get_setting(db, _job_key(sid)) or "{}")
        return j if isinstance(j, dict) else {}
    except ValueError:
        return {}


def save_job(db: Session, sid: str, j: dict) -> None:
    set_setting(db, _job_key(sid), json.dumps(j))


def jobs(db: Session) -> dict[str, dict]:
    return {s["id"]: job(db, s["id"]) for s in sources(db)}


def _blank_report() -> dict:
    return {"records": 0, "numbers": 0, "changed": 0, "unchanged": 0, "locked": 0, "problems": [], "requests": [],
            "sample": [], "pages": 1, "total": None, "duplicates": 0, "conflicts": 0}


def _changes(db: Session, per: dict, who: str, rep: dict) -> dict:
    """{number: (before, after)} for the numbers whose values would change; counts unchanged / locked in rep."""
    from .changes import compute_after
    nums = sorted(per)
    rows = rows_for(db, nums)
    held = locked(db, nums)
    on = today().isoformat()
    out = {}
    for n in nums:
        if n in held:
            rep["locked"] += 1
            continue
        before = values_of(rows.get(n))
        after = compute_after(before, per[n], who, on)
        if after == before:
            rep["unchanged"] += 1
            continue
        out[n] = (before, after)
    rep["changed"] += len(out)
    return out


def run(db: Session, src: dict, dry: bool = True, max_pages: int = TEST_PAGES) -> dict:
    """Test: fetch the first `max_pages` pages, map them and report what would change. Writes nothing."""
    rep = _blank_report()
    meta: dict = {}
    records = fetch(src, meta=meta, max_pages=max_pages)
    rep.update(records=len(records), pages=meta.get("pages", 1), total=meta.get("total"), more=meta.get("more", False),
               total_pages=meta.get("total_pages"))
    per, rep["problems"] = mapped(src, records, db, rep)
    rep["numbers"] = len(per)
    changes = _changes(db, per, f"api:{src.get('name') or src['id']}", rep)
    for n in list(changes)[:20]:
        b, a = changes[n]
        rep["sample"].append((n, b, a, [k for k in FIELDS if b.get(k) != a.get(k)]))
    db.rollback()
    return rep


def _apply_direct(db: Session, src: dict, j: dict, per: dict, changes: dict, who: str) -> None:
    """Write one page of changes into the run's approved request (one request per run, items added page by page)."""
    from .changes import apply_values
    if not changes:
        return
    pfx = prefixes(db)
    keys = sorted(changes)
    req = db.get(BoraddoRequest, j["req_id"]) if j.get("req_id") else None
    if req is None:
        req = BoraddoRequest(requested_by=who, source="api", status="approved", note=f"API source {src.get('name')}",
                             fields_json="{}", requested_fields_json="{}", count=0, first_number=keys[0],
                             last_number=keys[-1], decided_by=who, decided_at=utcnow(),
                             decision_note="applied directly (API source in direct mode)")
        db.add(req)
        db.flush()
        j["req_id"] = req.id
        j.setdefault("requests", []).append(req.id)
    rows = rows_for(db, keys)
    for n in keys:
        before, after = changes[n]
        row = rows.get(n)
        if row is None:
            p = prefix_of(pfx, n)
            row = BoraddoNumber(number=n, prefix=p.prefix if p else n[:5])
            db.add(row)
        apply_values(row, after, who)
        req.items.append(BoraddoRequestItem(number=n, values_json=json.dumps(per[n]), before_json=json.dumps(before),
                                            after_json=json.dumps(after)))
    req.count = (req.count or 0) + len(keys)
    req.first_number = min(req.first_number or keys[0], keys[0])
    req.last_number = max(req.last_number or keys[-1], keys[-1])


def _flush_approval(db: Session, src: dict, j: dict, who: str, final: bool) -> None:
    """Approval mode: changed numbers wait in the job until a full request (boraddo_max_request) or the end."""
    from .changes import RequestError, create
    limit = max(1, get_int(db, "boraddo_max_request", 10000))
    pend = j.get("pending") or {}
    while pend and (len(pend) >= limit or final):
        part = sorted(pend)[:limit]
        try:
            req = create(db, types.SimpleNamespace(email=who), part, {}, f"From API source {src.get('name')}",
                         source="api", per_number={n: pend[n] for n in part})
            j.setdefault("requests", []).append(req.id)
        except RequestError as e:
            j["problem_count"] = j.get("problem_count", 0) + 1
            j.setdefault("problems", []).append(str(e)[:300])
        for n in part:
            pend.pop(n, None)
    j["pending"] = pend


def start(db: Session, src: dict, by: str, resume: bool = False) -> dict:
    """Queue a run for the worker. resume=True continues a stopped / failed run from its next page."""
    old = job(db, src["id"])
    if old.get("state") in ACTIVE:
        return old
    if resume and old.get("state") in ("stopped", "failed") and old.get("page", 1) > 1:
        j = dict(old, state="queued", by=by, error="", recorded=False)
    else:
        j = {"state": "queued", "page": 1, "by": by, "started": utcnow().isoformat(timespec="seconds"), "records": 0,
             "numbers": 0, "changed": 0, "unchanged": 0, "locked": 0, "duplicates": 0, "conflicts": 0,
             "problem_count": 0, "problems": [], "requests": [], "pending": {}, "req_id": None}
    save_job(db, src["id"], j)
    db.commit()
    return j


def stop(db: Session, sid: str) -> dict:
    j = job(db, sid)
    if j.get("state") == "queued":
        j["state"] = "stopped"
    elif j.get("state") == "running":
        j["state"] = "stopping"
    save_job(db, sid, j)
    db.commit()
    return j


def _summary(j: dict) -> str:
    msg = (f"{j.get('records', 0):,} records, {max(0, j.get('page', 1) - 1):,} pages, {j.get('numbers', 0):,} numbers, "
           f"{j.get('changed', 0):,} changed, {j.get('unchanged', 0):,} unchanged, {j.get('locked', 0):,} locked, "
           f"{j.get('problem_count', 0):,} problems")
    if j.get("duplicates"):
        msg += f", {j['duplicates']:,} repeated numbers"
    if j.get("requests"):
        msg += " · request " + ", ".join(f"#{r}" for r in j["requests"][:5])
    return msg


def step(db: Session, src: dict, deadline: float) -> dict:
    """Worker: continue the source's job page by page until it ends or `deadline` (time.monotonic) passes."""
    sid = src["id"]
    j = job(db, sid)
    who = f"api:{src.get('name') or sid}"
    while j.get("state") in ("queued", "running"):
        if time.monotonic() > deadline:
            return j
        page = int(j.get("page") or 1)
        j["state"] = "running"
        try:
            if _paged(src):
                records, last, info = apiclient.fetch_page(src, page, lambda d: records_of(src, d))
            else:
                meta: dict = {}
                records, last, info = fetch(src, meta=meta), True, {"total": meta.get("total"), "total_pages": 1}
        except Exception as e:  # noqa: BLE001 - the run stops here and can continue from this page
            db.rollback()
            j = job(db, sid)
            j.update(state="failed", error=str(e)[:300])
            save_job(db, sid, j)
            db.commit()
            log.warning("API source %s page %d: %s", src.get("name"), page, e)
            record(db, sid, False, f"stopped at page {page}: {e}"[:500], j.get("changed", 0))
            return j
        stats: dict = {}
        per, problems = mapped(src, records, db, stats)
        rep = {"changed": 0, "unchanged": 0, "locked": 0}
        changes = _changes(db, per, who, rep)
        if src.get("mode") == "approval":
            pend = j.setdefault("pending", {})
            for n in changes:
                pend[n] = per[n]
            _flush_approval(db, src, j, who, final=last)
        else:
            _apply_direct(db, src, j, per, changes, who)
        for k in ("changed", "unchanged", "locked"):
            j[k] = j.get(k, 0) + rep[k]
        j["records"] = j.get("records", 0) + len(records)
        j["numbers"] = j.get("numbers", 0) + len(per)
        j["duplicates"] = j.get("duplicates", 0) + stats.get("duplicates", 0)
        j["conflicts"] = j.get("conflicts", 0) + stats.get("conflicts", 0)
        j["problem_count"] = j.get("problem_count", 0) + len(problems)
        j["problems"] = (j.get("problems", []) + problems)[:50]
        j["page"], j["total_pages"], j["total"] = page + 1, info.get("total_pages"), info.get("total")
        fresh = job(db, sid)   # the Stop button may have been pressed meanwhile
        if fresh.get("state") == "stopping":
            j["state"] = "stopping"
        if last:
            j["state"] = "done"
        elif j["state"] == "stopping":
            if src.get("mode") == "approval":
                _flush_approval(db, src, j, who, final=True)
            j["state"] = "stopped"
        j["updated"] = utcnow().isoformat(timespec="seconds")
        save_job(db, sid, j)
        db.commit()
    if j.get("state") == "stopping":   # stopped before a page was read
        j["state"] = "stopped"
        save_job(db, sid, j)
        db.commit()
    if j.get("state") in ("done", "stopped") and not j.get("recorded"):
        if j.get("req_id"):
            audit(db, who, "boraddo.api.apply", f"#{j['req_id']}", f"{j.get('changed', 0)} number(s) from {src.get('url')}",
                  module="boraddo")
        j["recorded"] = True
        save_job(db, sid, j)
        record(db, sid, True, ("stopped at page %d: " % j.get("page", 1) if j["state"] == "stopped" else "") + _summary(j),
               j.get("changed", 0))
    return j


def record(db: Session, sid: str, ok: bool, msg: str, changed: int = 0) -> None:
    items = sources(db)
    for s in items:
        if s["id"] == sid:
            s.update(last_run=utcnow().isoformat(timespec="seconds"), last_ok=ok, last_msg=msg[:500], last_changed=changed)
    save_sources(db, items)
    db.commit()


def _mark_sched(db: Session, sid: str, day: str) -> None:
    items = sources(db)
    for s in items:
        if s["id"] == sid:
            s["last_sched"] = day
    save_sources(db, items)


def run_due(db: Session, budget: float = TICK_SECONDS) -> int:
    """Worker: continue running jobs, and queue enabled sources whose interval has passed. Returns the sources worked on."""
    n = 0
    now = utcnow()
    deadline = time.monotonic() + budget
    for src in sources(db):
        j = job(db, src["id"])
        if j.get("state") not in ACTIVE:
            if not src.get("enabled") or not src.get("url"):
                continue
            if src.get("sched") == "days":   # every X days at HH:MM (portal time zone)
                local = apiclient.now_local()
                if not apiclient.days_due(src, local):
                    continue
                _mark_sched(db, src["id"], local.date().isoformat())
            else:
                every = max(1, int(src.get("interval") or 60))
                last = src.get("last_run")
                try:
                    due = not last or now - dt.datetime.fromisoformat(last) >= dt.timedelta(minutes=every)
                except ValueError:
                    due = True
                if not due:
                    continue
            start(db, src, "schedule")
        if time.monotonic() > deadline:
            break
        step(db, src, deadline)
        n += 1
    return n
