"""CSV export of numbers and CSV import (which becomes a change request)."""
from __future__ import annotations

import csv
import io
import re

from sqlalchemy.orm import Session

from ...core import get_int
from ...models import number_category
from .pool import (EXTRA, EXTRA_KEYS, FIELDS, STATUS_LABELS, PoolError, clean_number, clean_value, fix_number, locked, prefix_of, prefixes,
                   rows_for, values_of)

HEADER = ["number", "status", "channel", "client", "category", "by", "on", "shortcode", "cdr_name", "rate", "date", "address", "credit_limit",
          "history", "remarks"]
_COLUMN = {"shortcode": "shortcode", "short code": "shortcode", "sc": "shortcode", "channel": "channel", "ch": "channel", "channel no": "channel", "channel number": "channel", "number": "number", "subscriber number": "number", "msisdn": "number", "status": "status",
           "client": "client", "client name": "client", "by": "status_by", "status by": "status_by", "user": "status_by",
           "on": "status_on", "updated on": "status_on", "updated_on": "status_on", "status date": "status_on", "status_on": "status_on", "date of status": "status_on",
           **{name: e[0] for e in EXTRA for name in e[5]},   # 3.7.0: "date" is now the Date field (status date = "on")
           "remarks": "remarks", "remark": "remarks", "note": "remarks"}
CLEAR = "-"   # a cell with only "-" empties that field; an empty cell keeps it


def export_rows(rows) -> str:
    """rows: iterable of (number, BoraddoNumber | None)."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(HEADER + ["updated_by"])
    for num, r in rows:
        v = values_of(r)
        w.writerow([num, STATUS_LABELS.get(v["status"], v["status"]), v["channel"], v["client"], v["category"] or number_category(num[5:]), v["status_by"], v["status_on"], v["shortcode"],
                    *[v[k] for k in EXTRA_KEYS if k != "category"], v["remarks"], r.updated_by if r is not None else ""])
    return "﻿" + buf.getvalue()   # BOM: Excel opens UTF-8 (Bangla client names) correctly


def template() -> str:
    return "\ufeff" + ",".join(HEADER) + (
        "\n09609000100,Allotted,1,Example Ltd,Generic,,2026-12-03,16234,EXAMPLE_LTD,0.45,2026-12-01,\"House 1, Road 2, Dhaka\",5000,,contract 42\n"
        "9609000200-9609000209,Prebooked,,Example Ltd,,,,,,,,,,,reserved for project X\n")


def parse_import(db: Session, raw: bytes, unlimited: bool = False) -> dict:
    """-> {"per_number": {number: {field: value}}, "errors": [..], "unchanged": n, "locked": {..}, "columns": [..]}"""
    text = raw.decode("utf-8-sig", errors="replace")
    sample = text[:4096]
    delim = ";" if sample.count(";") > sample.count(",") else ","
    reader = csv.reader(io.StringIO(text), delimiter=delim)
    rows = list(reader)
    out = {"per_number": {}, "errors": [], "unchanged": 0, "locked": {}, "columns": []}
    if not rows:
        out["errors"].append("The file is empty.")
        return out
    head = [re.sub(r"\s+", " ", h.strip().lower()) for h in rows[0]]
    cols = {i: _COLUMN[h] for i, h in enumerate(head) if h in _COLUMN}
    if not prefixes(db):
        out["errors"].append("No number prefix is set on this server yet: add it under IlmAIS TelcoCore → Prefixes & "
                             "approvers (e.g. prefix 09609, number length 11), then import again.")
        return out
    if "number" not in cols.values():
        out["errors"].append("The first line must be a header with a 'number' column, e.g. "
                             "number,status,channel,client,by,on,shortcode,remarks (download the template).")
        return out
    out["columns"] = [f for f in FIELDS if f in cols.values()]
    unknown = [rows[0][i] for i, h in enumerate(head) if h and h not in _COLUMN and h != "updated_by"]
    if unknown:
        out["errors"].append(f"Ignored unknown column(s): {', '.join(unknown)}")
    pfx = prefixes(db)
    limit = 10 ** 9 if unlimited else max(1, get_int(db, "boraddo_max_request", 10000))
    wanted: dict[str, dict] = {}
    for ln, row in enumerate(rows[1:], start=2):
        if not any(c.strip() for c in row):
            continue
        cells = {f: (row[i] if i < len(row) else "") for i, f in cols.items()}
        raw_num = cells.pop("number", "").strip()
        try:
            nums = _expand(raw_num, pfx, 10 ** 8 if unlimited else 100000)
            vals = {}
            for f, v in cells.items():
                v = v.strip()
                if v == "":
                    continue
                vals[f] = "" if v == CLEAR and f != "status" else clean_value(f, v)
        except PoolError as e:
            out["errors"].append(f"line {ln}: {e}")
            continue
        if not vals:
            out["errors"].append(f"line {ln}: {raw_num}: no value to change")
            continue
        for n in nums:
            if n in wanted:
                out["errors"].append(f"line {ln}: {n} is listed twice (first value kept)")
                continue
            wanted[n] = vals
        if len(wanted) > limit:
            out["errors"].append(f"More than {limit:,} numbers: split the file (IlmAIS TelcoCore settings → most numbers "
                                 f"per request).")
            return out
    current = rows_for(db, list(wanted))
    for n, vals in wanted.items():
        cur = values_of(current.get(n))
        if all(cur.get(k) == v for k, v in vals.items()):
            out["unchanged"] += 1
            continue
        out["per_number"][n] = vals
    out["locked"] = locked(db, list(out["per_number"]))
    return out


def _expand(raw: str, pfx, max_range: int = 100000) -> list[str]:
    """'09609000100', '9609000100' (leading 0 missing) or a range '09609000100-09609000199' / '09609000100 - 199'."""
    m = re.match(r"^\s*(\d[\d\s]*?)\s*(?:-|–|to)\s*(\d[\d\s]*)\s*$", raw)
    if m:
        a = fix_number(pfx, m.group(1))
        b = clean_number(m.group(2))
        if len(b) < len(a):
            b = a[:len(a) - len(b)] + b
        else:
            b = fix_number(pfx, b)
        p = prefix_of(pfx, a)
        if p is None or not p.owns(b):
            raise PoolError(f"{raw}: not a range inside one allowed prefix ({_allowed(pfx)})")
        lo, hi = sorted((int(a[len(p.prefix):]), int(b[len(p.prefix):])))
        if hi - lo >= max_range:
            raise PoolError(f"{raw}: ranges up to {max_range:,} numbers per line")
        return [p.number(n) for n in range(lo, hi + 1)]
    n = fix_number(pfx, raw)
    if not n:
        raise PoolError("no number")
    if prefix_of(pfx, n) is None:
        raise PoolError(f"{raw} ({len(n)} digits) is not a number of an allowed prefix ({_allowed(pfx)})")
    return [n]


def _allowed(pfx) -> str:
    if not pfx:
        return "no prefix is set on this server: add one under IlmAIS TelcoCore → Prefixes & approvers"
    return "allowed: " + ", ".join(f"{p.prefix}{'X' * p.suffix_len} = {p.length} digits" for p in pfx)
