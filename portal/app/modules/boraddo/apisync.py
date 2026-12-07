"""Baak Boraddo API sources: pull number data from another system on a schedule and update the numbers (3.7.0).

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


def fetch(src: dict, timeout: float = 60, meta: dict | None = None) -> list[dict]:
    """Download the source and return its records (list of dicts); `meta` gets pages / total. Raises ValueError / OSError.

    Credentials, query filters, paging, retries and error handling: see app/apiclient.py (IPTSP API guide)."""
    url = str(src.get("url") or "").strip()
    apiclient.check_url(url)

    def records_of(data):
        rows = _dig(data, src.get("records", ""))
        if isinstance(rows, dict):   # {"0961...": {...}, ...}: the keys are the numbers
            rows = [{"__key__": k, **(v if isinstance(v, dict) else {"value": v})} for k, v in rows.items()]
        if not isinstance(rows, list):
            raise ValueError(f"no list of records at '{src.get('records') or '(top level)'}'")
        return [r for r in rows if isinstance(r, dict)]

    fmt = src.get("format") or ""
    if fmt == "csv" or (not fmt and not src.get("paginate")):   # CSV, or "detect" from the Content-Type
        full = apiclient.with_params(url, apiclient.parse_lines(src.get("params", ""), "="))
        raw, ctype = apiclient.request(src, full, timeout)
        if fmt == "csv" or "csv" in ctype.lower():
            text = raw.decode("utf-8-sig", errors="replace")
            rows = [r for r in csv.DictReader(io.StringIO(text)) if isinstance(r, dict)]
            info = {"pages": 1, "total": None}
        else:
            data = apiclient.parse_json(raw, ctype)
            rows = records_of(data)
            info = {"pages": 1, "total": _dig(data, "pagination.total") if isinstance(data, dict) else None}
    else:
        rows, info = apiclient.fetch_pages(src, records_of, timeout, MAX_RECORDS)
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
def run(db: Session, src: dict, dry: bool = False) -> dict:
    """Fetch, map and apply one source. Returns a report; with dry=True nothing is written."""
    from .changes import RequestError, apply_values, compute_after, create
    rep = {"records": 0, "numbers": 0, "changed": 0, "unchanged": 0, "locked": 0, "problems": [], "requests": [],
           "sample": [], "pages": 1, "total": None, "duplicates": 0, "conflicts": 0}
    meta: dict = {}
    records = fetch(src, meta=meta)
    rep["records"], rep["pages"], rep["total"] = len(records), meta.get("pages", 1), meta.get("total")
    per, rep["problems"] = mapped(src, records, db, rep)
    rep["numbers"] = len(per)
    nums = sorted(per)
    rows = rows_for(db, nums)
    held = locked(db, nums)
    who = f"api:{src.get('name') or src['id']}"
    on = today().isoformat()
    changes = {}
    for n in nums:
        if n in held:
            rep["locked"] += 1
            continue
        before = values_of(rows.get(n))
        after = compute_after(before, per[n], who, on)
        if after == before:
            rep["unchanged"] += 1
            continue
        changes[n] = (before, after)
    rep["changed"] = len(changes)
    for n in list(changes)[:20]:
        b, a = changes[n]
        rep["sample"].append((n, b, a, [k for k in FIELDS if b.get(k) != a.get(k)]))
    if dry or not changes:
        return rep

    if src.get("mode") == "approval":
        limit = max(1, get_int(db, "boraddo_max_request", 10000))
        keys = list(changes)
        actor = types.SimpleNamespace(email=who)
        for i in range(0, len(keys), limit):
            part = keys[i:i + limit]
            try:
                req = create(db, actor, part, {}, f"From API source {src.get('name')}", source="api",
                             per_number={n: per[n] for n in part})
                rep["requests"].append(req.id)
            except RequestError as e:
                rep["problems"].append(str(e))
        db.commit()
        return rep

    pfx = prefixes(db)
    keys = sorted(changes)
    req = BoraddoRequest(requested_by=who, source="api", status="approved", note=f"API source {src.get('name')}",
                         fields_json="{}", requested_fields_json="{}", count=len(keys), first_number=keys[0],
                         last_number=keys[-1], decided_by=who, decided_at=utcnow(),
                         decision_note="applied directly (API source in direct mode)")
    db.add(req)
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
    db.flush()
    rep["requests"].append(req.id)
    audit(db, who, "boraddo.api.apply", f"#{req.id}", f"{len(keys)} number(s) from {src.get('url')}", module="boraddo")
    db.commit()
    return rep


def record(db: Session, sid: str, ok: bool, msg: str, changed: int = 0) -> None:
    items = sources(db)
    for s in items:
        if s["id"] == sid:
            s.update(last_run=utcnow().isoformat(timespec="seconds"), last_ok=ok, last_msg=msg[:500], last_changed=changed)
    save_sources(db, items)
    db.commit()


def run_and_record(db: Session, src: dict) -> dict | None:
    try:
        rep = run(db, src)
    except Exception as e:  # noqa: BLE001 - any failure is shown on the page
        db.rollback()
        log.warning("API source %s: %s", src.get("name"), e)
        record(db, src["id"], False, f"{type(e).__name__}: {e}")
        return None
    msg = (f"{rep['records']:,} records" + (f" ({rep['pages']} pages)" if rep.get("pages", 1) > 1 else "")
           + (f", {rep['duplicates']:,} repeated numbers" if rep.get("duplicates") else "") + f", {rep['numbers']:,} numbers, {rep['changed']:,} changed, "
           f"{rep['unchanged']:,} unchanged, {rep['locked']:,} locked, {len(rep['problems']):,} problems")
    if rep["requests"]:
        msg += " · request " + ", ".join(f"#{r}" for r in rep["requests"][:5])
    record(db, src["id"], True, msg, rep["changed"])
    return rep


def run_due(db: Session) -> int:
    """Worker: run every enabled source whose interval has passed."""
    n = 0
    now = utcnow()
    for src in sources(db):
        if not src.get("enabled") or not src.get("url"):
            continue
        every = max(1, int(src.get("interval") or 60))
        last = src.get("last_run")
        try:
            due = not last or now - dt.datetime.fromisoformat(last) >= dt.timedelta(minutes=every)
        except ValueError:
            due = True
        if due:
            run_and_record(db, src)
            n += 1
    return n
