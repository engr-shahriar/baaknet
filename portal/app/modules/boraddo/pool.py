"""Number pool: prefixes, number / value checks and the search.

Only numbers somebody has set have a row (`boraddo_numbers`); every other number of a prefix is Free. A search
therefore walks the virtual pool (a range or the numbers containing some digits) and merges the stored rows in.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from decimal import Decimal, InvalidOperation
from collections import OrderedDict
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ...core import get_setting, set_setting, to_local
from ...models import BoraddoNumber, BoraddoRequest, BoraddoRequestItem, number_category, utcnow

# 3.44.0: the status list is a setting (superadmin, IlmAIS TelcoCore settings). These three objects are changed IN PLACE by
# load_statuses(), so every module that imported them sees the current list. "free" is built in and cannot be removed.
DEFAULT_STATUSES = [("free", "Free", "success"), ("prebooked", "Prebooked", "warning"), ("reserved", "Reserved", "info"),
                    ("allotted", "Allotted", "primary"), ("discontinued", "Discontinued", "secondary")]
BADGE_CHOICES = ("success", "warning", "info", "primary", "secondary", "danger", "dark")
STATUSES: list = [k for k, _, _ in DEFAULT_STATUSES]
STATUS_LABELS: dict = {k: lbl for k, lbl, _ in DEFAULT_STATUSES}
STATUS_BADGES: dict = {k: f"text-bg-{c}" for k, _, c in DEFAULT_STATUSES}
_STATUS_ALIASES = {"pre-booked": "prebooked", "pre booked": "prebooked", "prebook": "prebooked", "pre-book": "prebooked",
                   "booked": "prebooked", "alloted": "allotted", "allot": "allotted", "allocated": "allotted",
                   "discontinue": "discontinued", "disconnected": "discontinued", "available": "free",
                   "reserve": "reserved"}
_STATUS_CACHE = {"at": 0.0, "raw": None}


def status_items(db: Session) -> list[tuple[str, str, str]]:
    """The configured statuses [(key, label, colour)] (setting boraddo_statuses; default list when empty or broken)."""
    try:
        raw = json.loads(get_setting(db, "boraddo_statuses") or "[]")
    except ValueError:
        raw = []
    out, seen = [], set()
    for r in raw if isinstance(raw, list) else []:
        try:
            k = re.sub(r"[^a-z0-9_]+", "_", str(r["key"]).lower()).strip("_")[:16]
            lbl = re.sub(r"\s+", " ", str(r.get("label") or k)).strip()[:32]
            c = r.get("color") if r.get("color") in BADGE_CHOICES else "secondary"
        except (KeyError, TypeError, AttributeError):
            continue
        if k and k not in seen and lbl:
            seen.add(k)
            out.append((k, lbl, c))
    if not out:
        return list(DEFAULT_STATUSES)
    if "free" not in seen:
        out.insert(0, ("free", "Free", "success"))
    return out


def load_statuses(db: Session, force: bool = False) -> None:
    """Refresh STATUSES / STATUS_LABELS / STATUS_BADGES in place (at most every 5 s per process)."""
    import time
    if not force and time.time() - _STATUS_CACHE["at"] < 5:
        return
    items = status_items(db)
    _STATUS_CACHE["at"] = time.time()
    STATUSES[:] = [k for k, _, _ in items]
    STATUS_LABELS.clear()
    STATUS_LABELS.update({k: lbl for k, lbl, _ in items})
    STATUS_BADGES.clear()
    STATUS_BADGES.update({k: f"text-bg-{c}" for k, _, c in items})


def save_statuses(db: Session, items: list[tuple[str, str, str]]) -> None:
    set_setting(db, "boraddo_statuses", json.dumps([{"key": k, "label": lbl, "color": c} for k, lbl, c in items]))
    load_statuses(db, force=True)


# 3.7.0 fields, handled generically: (key, label, kind, max length, search filter key, CSV header names)
EXTRA = (
    ("category", "Category", "text", 32, "fcg", ("category", "cat")),   # 3.41.0: Generic (default) / Special / Prime / own text
    ("cdr_name", "CDR name", "text", 128, "fcd", ("cdr name", "cdr_name", "cdr")),
    ("rate", "Rate", "decimal", 32, "fra", ("rate",)),
    ("rec_date", "Act. Date", "date", 10, "fdt", ("date", "act. date", "act date", "activation date", "activation_date", "rec_date")),
    ("address", "Address", "text", 255, "fad", ("address", "addr")),
    ("credit_limit", "Credit limit", "decimal", 32, "fcl", ("credit limit", "credit_limit", "creditlimit", "credit")),
    ("history", "History", "text", 4000, "fhi", ("history",)),
)
EXTRA_KEYS = tuple(e[0] for e in EXTRA)
EXTRA_KIND = {e[0]: e[2] for e in EXTRA}
EXTRA_FILTER = {e[4]: e[0] for e in EXTRA}
FIELDS = ("status", "channel", "client", "category", "status_by", "status_on", "shortcode") + tuple(k for k in EXTRA_KEYS if k != "category") + ("remarks",)
FIELD_LABELS = {"status": "Status", "channel": "Channel", "client": "Client name", "status_by": "By", "status_on": "Updated On", "shortcode": "Shortcode",
                **{e[0]: e[1] for e in EXTRA}, "remarks": "Remarks"}
FIELD_MAX = {"channel": 32, "shortcode": 32, "client": 255, "status_by": 128, "remarks": 2000, **{e[0]: e[3] for e in EXTRA}}
MAX_SUFFIX = 7          # digits after the prefix: at most 10 million numbers per prefix
PER_PAGE = (50, 100, 250, 500)


class PoolError(ValueError):
    pass


@dataclass(frozen=True)
class Prefix:
    prefix: str
    length: int
    name: str = ""

    @property
    def suffix_len(self) -> int:
        return self.length - len(self.prefix)

    @property
    def size(self) -> int:
        return 10 ** self.suffix_len

    def number(self, n: int) -> str:
        return f"{self.prefix}{n:0{self.suffix_len}d}"

    @property
    def first(self) -> str:
        return self.number(0)

    @property
    def last(self) -> str:
        return self.number(self.size - 1)

    def owns(self, number: str) -> bool:
        return len(number) == self.length and number.isdigit() and number.startswith(self.prefix)

    def label(self) -> str:
        return f"{self.prefix}{'X' * self.suffix_len}" + (f" ({self.name})" if self.name else "")


# ------------------------------------------------------------------ prefixes (Settings)
def prefixes(db: Session) -> list[Prefix]:
    load_statuses(db)   # 3.44.0: every IlmAIS TelcoCore path reads the prefixes, so the status list is refreshed here
    try:
        raw = json.loads(get_setting(db, "boraddo_prefixes") or "[]")
    except ValueError:
        raw = []
    out = []
    for r in raw if isinstance(raw, list) else []:
        try:
            p = Prefix(str(r["prefix"]), int(r["length"]), str(r.get("name", "")))
        except (KeyError, TypeError, ValueError):
            continue
        if p.prefix.isdigit() and 0 < p.suffix_len <= MAX_SUFFIX:
            out.append(p)
    return sorted(out, key=lambda p: (p.prefix, p.length))


def save_prefixes(db: Session, items: list[Prefix]) -> None:
    set_setting(db, "boraddo_prefixes", json.dumps([{"prefix": p.prefix, "length": p.length, "name": p.name}
                                                    for p in sorted(items, key=lambda p: (p.prefix, p.length))]))


def check_prefix(prefix: str, length: str | int, existing: list[Prefix]) -> Prefix:
    prefix = re.sub(r"\s", "", str(prefix or ""))
    if not prefix.isdigit():
        raise PoolError("The prefix must be digits only, e.g. 09609.")
    try:
        length = int(length)
    except (TypeError, ValueError):
        raise PoolError("The number length must be a whole number, e.g. 11.") from None
    suffix = length - len(prefix)
    if suffix < 1:
        raise PoolError(f"A number of {length} digits leaves no subscriber digits after the prefix {prefix}.")
    if suffix > MAX_SUFFIX:
        raise PoolError(f"At most {MAX_SUFFIX} subscriber digits after the prefix ({10 ** MAX_SUFFIX:,} numbers). "
                        f"Use a longer prefix, e.g. {prefix}0 … {prefix}9 as separate prefixes.")
    for p in existing:
        if p.length == length and (p.prefix.startswith(prefix) or prefix.startswith(p.prefix)):
            raise PoolError(f"{prefix} overlaps the existing prefix {p.prefix} (same length {length}).")
    return Prefix(prefix, length)


def prefix_of(pfx: list[Prefix], number: str) -> Prefix | None:
    best = None
    for p in pfx:
        if p.owns(number) and (best is None or len(p.prefix) > len(best.prefix)):
            best = p
    return best


def clean_number(v: str) -> str:
    return re.sub(r"[\s\-./()]", "", str(v or "")).lstrip("+")


def fix_number(pfx: list[Prefix], v: str) -> str:
    """Clean a number and put back a missing leading 0 (9609000100 -> 09609000100) when that makes it valid."""
    n = clean_number(v)
    if n and prefix_of(pfx, n) is None and prefix_of(pfx, "0" + n) is not None:
        return "0" + n
    return n


# ------------------------------------------------------------------ values
def parse_status(v: str) -> str | None:
    v = re.sub(r"\s+", " ", str(v or "").strip().lower())
    v = _STATUS_ALIASES.get(v, v)
    if v in STATUSES:
        return v
    return next((k for k, lbl in STATUS_LABELS.items() if lbl.lower() == v), None)


def parse_date(v) -> dt.date | None:
    """'' -> None; 2026-12-03, 03/12/2026, 03-12-2026, 03.12.2026, 2026/12/03 -> date; else PoolError."""
    if isinstance(v, dt.date):
        return v
    v = str(v or "").strip()
    if not v:
        return None
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%d.%m.%Y", "%Y/%m/%d", "%d-%b-%Y", "%d %b %Y"):
        try:
            return dt.datetime.strptime(v, fmt).date()
        except ValueError:
            pass
    raise PoolError(f"'{v}' is not a date (use YYYY-MM-DD or DD/MM/YYYY)")


def today() -> dt.date:
    return to_local(utcnow())[0].date()


def username(email: str) -> str:
    return (email or "").split("@", 1)[0]


def clean_value(field: str, v) -> str:
    """Normalise one field value as stored in a request ('' allowed = empty). Raises PoolError."""
    if field == "status":
        s = parse_status(v)
        if s is None:
            raise PoolError(f"unknown status '{v}' ({', '.join(STATUS_LABELS.values())})")
        return s
    if field in ("channel", "shortcode"):
        v = re.sub(r"\s", "", str(v or ""))
        if v and not v.isdigit():
            raise PoolError(f"{FIELD_LABELS[field].lower()} '{v}' must be a number (digits only)")
        return v[:32]
    if field == "status_on" or EXTRA_KIND.get(field) == "date":
        d = parse_date(v)
        return d.isoformat() if d else ""
    if EXTRA_KIND.get(field) == "decimal":
        s = re.sub(r"[\s,]", "", str(v or ""))
        if not s:
            return ""
        try:
            d = Decimal(s)
        except InvalidOperation:
            raise PoolError(f"{FIELD_LABELS[field].lower()} '{v}' must be a number (e.g. 0.45 or 5000)") from None
        if not d.is_finite():
            raise PoolError(f"{FIELD_LABELS[field].lower()} '{v}' must be a number")
        out = format(d.normalize(), "f")
        return out[:32]
    if field == "history":
        return re.sub(r"\r\n?", "\n", str(v or "")).strip()[:FIELD_MAX["history"]]
    return re.sub(r"[\r\n\t]+", " ", str(v or "")).strip()[:FIELD_MAX.get(field, 255)]


def values_of(row: BoraddoNumber | None) -> dict:
    if row is None:
        return {"status": "free", "channel": "", "client": "", "status_by": "", "status_on": "", "shortcode": "",
                **{k: "" for k in EXTRA_KEYS}, "remarks": ""}
    return {"status": row.status, "channel": row.channel or "", "client": row.client or "", "status_by": row.status_by or "",
            "status_on": row.status_on.isoformat() if row.status_on else "", "shortcode": row.shortcode or "",
            **{k: extra_value(row, k) for k in EXTRA_KEYS}, "remarks": row.remarks or ""}


def extra_value(row: BoraddoNumber, key: str) -> str:
    v = getattr(row, key, None)
    if isinstance(v, (dt.date, dt.datetime)):
        return v.isoformat()[:10]
    return v or ""


def set_extra(row: BoraddoNumber, values: dict) -> None:
    """Store the 3.7.0 fields of `values` (already cleaned strings) on a number row."""
    for k in EXTRA_KEYS:
        if k not in values:
            continue
        v = values[k]
        if EXTRA_KIND[k] == "date":
            setattr(row, k, dt.date.fromisoformat(v) if v else None)
        elif k == "category":
            row.category = v or number_category((row.number or "")[len(row.prefix or ""):] if (row.number or "").startswith(row.prefix or "\0") else "")
        else:
            setattr(row, k, v or "")


def rows_for(db: Session, numbers: list[str]) -> dict[str, BoraddoNumber]:
    out: dict[str, BoraddoNumber] = {}
    for i in range(0, len(numbers), 500):
        for r in db.scalars(select(BoraddoNumber).where(BoraddoNumber.number.in_(numbers[i:i + 500]))):
            out[r.number] = r
    return out


def locked(db: Session, numbers: list[str]) -> dict[str, int]:
    """number -> id of the pending request that holds it."""
    out: dict[str, int] = {}
    for i in range(0, len(numbers), 500):
        q = (select(BoraddoRequestItem.number, BoraddoRequestItem.request_id)
             .join(BoraddoRequest, BoraddoRequest.id == BoraddoRequestItem.request_id)
             .where(BoraddoRequest.status == "pending", BoraddoRequestItem.number.in_(numbers[i:i + 500])))
        for num, rid in db.execute(q):
            out[num] = rid
    return out


# ------------------------------------------------------------------ search
SORTABLE = ("number",) + FIELDS
DATE_FIELDS = ("status_on",) + tuple(k for k in EXTRA_KEYS if EXTRA_KIND.get(k) == "date")
NUMERIC_FIELDS = ("channel", "shortcode") + tuple(k for k in EXTRA_KEYS if EXTRA_KIND.get(k) == "decimal")
FILTER_KEYS = ("fn", "fs", "fch", "fc", "fb", "fo", "fsc", "fr") + tuple(EXTRA_FILTER)   # number, status, channel, client, by, on, shortcode, remarks + 3.7.0 fields


@dataclass
class Search:
    prefix: Prefix
    f1: str = ""
    f2: str = ""
    filters: dict | None = None

    shared: bool = False
    sort: str = "number"     # 3.27.3: sort column (number or any field) and direction
    desc: bool = False

    def __post_init__(self):
        self.filters = {k: str((self.filters or {}).get(k, "") or "").strip() for k in FILTER_KEYS}
        if self.sort not in SORTABLE:
            self.sort = "number"
        self.crit = self._criterion()

    # --- sorting (3.27.3): empty values always last, numbers as numbers, status in workflow order
    def _order(self) -> list:
        from sqlalchemy import Numeric, case, cast, func
        N = BoraddoNumber
        if self.sort == "number":
            return [N.number.desc() if self.desc else N.number]
        col = getattr(N, self.sort)
        if self.sort == "status":
            key = case(*[(col == st, i) for i, st in enumerate(STATUSES)], else_=len(STATUSES))
            empty = None
        elif self.sort in DATE_FIELDS:
            key, empty = col, col.is_(None)
        elif self.sort in NUMERIC_FIELDS:
            key, empty = cast(func.nullif(col, ""), Numeric(38, 6)), (col.is_(None) | (col == ""))
        else:
            key, empty = func.lower(col), (col.is_(None) | (col == ""))
        out = [case((empty, 1), else_=0)] if empty is not None else []
        return out + [key.desc() if self.desc else key, N.number]

    def _py_key(self, rows: dict):
        """Sort key for the not-yet-generated pool (virtual Free numbers have empty values)."""
        f, desc = self.sort, self.desc

        def key(n):
            r = rows.get(n)
            if f == "status":
                v = STATUSES.index(r.status) if r is not None and r.status in STATUSES else 0
                return (0, -v if desc else v, n)
            if r is None:
                v = ""
            elif f in DATE_FIELDS:
                d = getattr(r, f)
                v = d.isoformat() if d else ""
            else:
                v = extra_value(r, f) if f in EXTRA_KEYS else (getattr(r, f) or "")
            if v == "":
                return (1, 0, n)
            if f in NUMERIC_FIELDS:
                try:
                    x = float(v)
                except ValueError:
                    x = 0.0
                return (0, -x if desc else x, n)
            v = v.lower()
            return (0, "".join(chr(0x10FFFF - ord(c)) for c in v) + "\U0010FFFF" if desc else v, n)
        return key

    # --- what the two fields mean
    def _norm(self, v: str) -> str:
        d = re.sub(r"\D", "", v or "")
        p = self.prefix
        if len(d) == p.length and d.startswith(p.prefix):
            return d[len(p.prefix):]
        if p.prefix.startswith("0") and len(d) == p.length - 1 and ("0" + d).startswith(p.prefix):
            return d[len(p.prefix) - 1:]   # typed without the leading 0 (9609111000)
        return d

    def _criterion(self) -> tuple:
        p = self.prefix
        if re.search(r"[^\d\s\-./()+]", (self.f1 or "") + (self.f2 or "")):
            raise PoolError("Search fields take digits only.")
        a, b = self._norm(self.f1), self._norm(self.f2)
        if a and b:
            if len(a) > p.suffix_len or len(b) > p.suffix_len:
                raise PoolError(f"For a range give the {p.suffix_len} subscriber digits after {p.prefix} "
                                f"(or full {p.length}-digit numbers) in both fields.")
            lo, hi = sorted((int(a), int(b)))
            return ("range", lo, hi)
        s = a or b
        if not s:
            return ("range", 0, p.size - 1)
        if len(s) > p.length:
            raise PoolError(f"Numbers of this prefix have {p.length} digits.")
        if len(s) > p.suffix_len:
            return ("full", s)
        return ("contains", s)

    def describe(self) -> str:
        p, c = self.prefix, self.crit
        if c[0] == "range":
            if c[1] == 0 and c[2] == p.size - 1:
                return f"whole pool {p.first} – {p.last}"
            return f"range {p.number(c[1])} – {p.number(c[2])}"
        if c[0] == "contains":
            return f"numbers with {c[1]} after {p.prefix}"
        return f"numbers containing {c[1]}"

    def matches(self, number: str) -> bool:
        p, c = self.prefix, self.crit
        if not p.owns(number):
            return False
        if c[0] == "range":
            return c[1] <= int(number[len(p.prefix):]) <= c[2]
        if c[0] == "contains":
            return c[1] in number[len(p.prefix):]
        return c[1] in number

    def candidates(self):
        """Sorted subscriber parts (ints) of the virtual pool part (range object or cached list)."""
        p, c = self.prefix, self.crit
        if c[0] == "range":
            return range(c[1], c[2] + 1)
        key = (p.prefix, p.length, c)
        hit = _CACHE.get(key)
        if hit is not None:
            _CACHE.move_to_end(key)
            return hit
        fmt = f"{{:0{p.suffix_len}d}}".format
        s = c[1]
        if c[0] == "contains":
            out = [n for n in range(p.size) if s in fmt(n)]
        else:
            pre = p.prefix
            out = [n for n in range(p.size) if s in pre + fmt(n)]
        _CACHE[key] = out
        while len(_CACHE) > 8:
            _CACHE.popitem(last=False)
        return out

    def stored(self, db: Session) -> dict[int, BoraddoNumber]:
        p, c = self.prefix, self.crit
        q = select(BoraddoNumber).where(BoraddoNumber.prefix == p.prefix)
        if c[0] == "range":
            q = q.where(BoraddoNumber.number >= p.number(c[1]), BoraddoNumber.number <= p.number(c[2]))
        else:
            q = q.where(BoraddoNumber.number.like(f"%{c[1]}%"))
        cut = len(p.prefix)
        return {int(r.number[cut:]): r for r in db.scalars(q) if self.matches(r.number)}

    # --- column filters
    @property
    def free_can_pass(self) -> bool:
        f = self.filters
        return f["fs"] in ("", "free") and not any(f[k] for k in FILTER_KEYS if k not in ("fn", "fs"))

    def row_passes(self, row: BoraddoNumber) -> bool:
        f = self.filters
        if f["fs"] == "booked":
            if row.status == "free":
                return False
        elif f["fs"] and row.status != f["fs"]:
            return False
        for key, val in (("fch", row.channel), ("fc", row.client), ("fb", row.status_by), ("fsc", row.shortcode),
                         ("fr", row.remarks)):
            if f[key] and f[key].lower() not in (val or "").lower():
                return False
        if f["fo"] and f["fo"] not in (row.status_on.isoformat() if row.status_on else ""):
            return False
        for key, field in EXTRA_FILTER.items():
            if f[key] and f[key].lower() not in extra_value(row, field).lower():
                return False
        return True

    def result(self, db: Session):
        """(sorted sequence of subscriber ints, stored rows by int)."""
        seq, rows = self._result(db)
        if self.sort != "number":
            seq = sorted(seq, key=self._py_key(rows))
        elif self.desc:
            seq = list(reversed(seq))
        return seq, rows

    def _result(self, db: Session):
        rows = self.stored(db)
        fn = re.sub(r"\D", "", self.filters["fn"])
        p = self.prefix
        if self.free_can_pass:
            cand = self.candidates()
            if not fn and not self.filters["fs"]:
                return cand, rows
            out = []
            for n in cand:
                r = rows.get(n)
                if r is not None:
                    if not self.row_passes(r):
                        continue
                if fn and fn not in p.number(n):
                    continue
                out.append(n)
            return out, rows
        out = sorted(n for n, r in rows.items() if self.row_passes(r) and (not fn or fn in r.number))
        return out, rows

    # --- generated pools: everything is a row, so the database does the work
    def _where(self, with_filters: bool = True) -> list:
        from sqlalchemy import func
        p, c, f = self.prefix, self.crit, self.filters
        N = BoraddoNumber
        lo, hi = (p.number(c[1]), p.number(c[2])) if c[0] == "range" else (p.first, p.last)
        w = [N.number >= lo, N.number <= hi]   # an index range on `number` (it implies the prefix)
        if self.shared:   # the same prefix also exists with another length
            w.append(func.length(N.number) == p.length)
        if c[0] == "contains":
            w.append(N.number.like(f"{p.prefix}%{c[1]}%"))
        elif c[0] == "full":
            w.append(N.number.like(f"%{c[1]}%"))
        if not with_filters:
            return w
        fn = re.sub(r"\D", "", f["fn"])
        if fn:
            w.append(N.number.like(f"%{fn}%"))
        if f["fs"] == "booked":
            w.append(N.status != "free")
        elif f["fs"]:
            w.append(N.status == f["fs"])
        for key, col in (("fch", N.channel), ("fc", N.client), ("fb", N.status_by), ("fsc", N.shortcode),
                         ("fr", N.remarks)):
            if f[key]:
                w.append(func.lower(col).like("%" + f[key].lower().replace("%", "").replace("_", "") + "%"))
        if f["fo"]:
            lo, hi = _date_span(f["fo"])
            w += [N.status_on >= lo, N.status_on <= hi] if lo else [N.status_on.is_(None), N.status_on.isnot(None)]
        for key, field in EXTRA_FILTER.items():
            if not f[key]:
                continue
            col = getattr(N, field)
            if EXTRA_KIND[field] == "date":
                lo, hi = _date_span(f[key])
                w += [col >= lo, col <= hi] if lo else [col.is_(None), col.isnot(None)]
            else:
                w.append(func.lower(col).like("%" + f[key].lower().replace("%", "").replace("_", "") + "%"))
        return w

    def _page_sql(self, db: Session, page: int, per: int) -> dict:
        from sqlalchemy import func
        N = BoraddoNumber
        w = self._where()
        total = db.scalar(select(func.count()).select_from(N).where(*w)) or 0
        pages = max(1, -(-total // per))
        page = min(max(1, page), pages)
        rows = db.scalars(select(N).where(*w).order_by(*self._order()).offset((page - 1) * per).limit(per)).all()
        items = [(r.number, r) for r in rows]
        lock = locked(db, [n for n, _ in items]) if items else {}
        counts = {s: 0 for s in STATUSES}
        pool = 0
        for st, n in db.execute(select(N.status, func.count()).where(*self._where(False)).group_by(N.status)):
            counts[st if st in counts else "free"] += n
            pool += n
        return {"total": total, "page": page, "pages": pages, "per": per, "items": items, "locked": lock,
                "counts": counts, "pool": pool}

    def page(self, db: Session, page: int = 1, per: int = 100) -> dict:
        if is_generated(db, self.prefix):
            return self._page_sql(db, page, per)
        seq, rows = self.result(db)
        total = len(seq)
        pages = max(1, -(-total // per))
        page = min(max(1, page), pages)
        part = seq[(page - 1) * per: page * per]
        p = self.prefix
        items = [(p.number(n), rows.get(n)) for n in part]
        nums = [n for n, _ in items]
        lock = locked(db, nums) if nums else {}
        # status counts for the searched part of the pool (before the column filters)
        counts = {s: 0 for s in STATUSES}
        for r in rows.values():
            counts[r.status if r.status in counts else "free"] += 1
        counts["free"] += len(self.candidates()) - len(rows)
        return {"total": total, "page": page, "pages": pages, "per": per, "items": items, "locked": lock,
                "counts": counts, "pool": len(self.candidates())}

    def numbers(self, db: Session, limit: int) -> tuple[list[str], int]:
        """Every number of the result (at most `limit`) and the full count."""
        if is_generated(db, self.prefix):
            from sqlalchemy import func
            N = BoraddoNumber
            w = self._where()
            total = db.scalar(select(func.count()).select_from(N).where(*w)) or 0
            return list(db.scalars(select(N.number).where(*w).order_by(N.number).limit(limit))), total
        seq, _ = self.result(db)
        p = self.prefix
        return [p.number(n) for n in seq[:limit]], len(seq)

    def iter_rows(self, db: Session, limit: int):
        if is_generated(db, self.prefix):
            N = BoraddoNumber
            q = select(N).where(*self._where()).order_by(*self._order()).limit(limit).execution_options(yield_per=5000)
            for r in db.scalars(q):
                yield r.number, r
            return
        seq, rows = self.result(db)
        p = self.prefix
        for n in seq[:limit]:
            yield p.number(n), rows.get(n)


_CACHE: "OrderedDict[tuple, list[int]]" = OrderedDict()


def _date_span(v: str):
    """'2026' / '2026-12' / '2026-12-03' (or 03/12/2026) -> (first day, last day); (None, None) when not a date."""
    import calendar
    v = v.strip()
    m = re.fullmatch(r"(\d{4})(?:-(\d{1,2}))?", v)
    try:
        if m and not m.group(2):
            y = int(m.group(1))
            return dt.date(y, 1, 1), dt.date(y, 12, 31)
        if m:
            y, mo = int(m.group(1)), int(m.group(2))
            return dt.date(y, mo, 1), dt.date(y, mo, calendar.monthrange(y, mo)[1])
        d = parse_date(v)
        return d, d
    except (ValueError, PoolError):
        return None, None


# ------------------------------------------------------------------ generation (every number as a Free row)
def _key(p: Prefix) -> str:
    return f"{p.prefix}/{p.length}"


def generated_keys(db: Session) -> set[str]:
    try:
        return set(json.loads(get_setting(db, "boraddo_generated") or "[]"))
    except ValueError:
        return set()


def is_generated(db: Session, p: Prefix) -> bool:
    return _key(p) in generated_keys(db)


def set_generated(db: Session, p: Prefix, done: bool) -> None:
    keys = generated_keys(db)
    (keys.add if done else keys.discard)(_key(p))
    set_setting(db, "boraddo_generated", json.dumps(sorted(keys)))


def stored_count(db: Session, p: Prefix) -> int:
    from sqlalchemy import func
    return db.scalar(select(func.count()).select_from(BoraddoNumber).where(
        BoraddoNumber.prefix == p.prefix, func.length(BoraddoNumber.number) == p.length)) or 0


def generate(db: Session, p: Prefix, batch: int = 20000, max_batches: int | None = None) -> int:
    """Create the missing numbers of a prefix as Free rows, batch by batch (each batch committed).
    Returns how many were added; marks the prefix generated when it is complete."""
    from sqlalchemy import insert
    added = 0
    done_batches = 0
    for lo in range(0, p.size, batch):
        hi = min(p.size, lo + batch) - 1
        have = set(db.scalars(select(BoraddoNumber.number).where(
            BoraddoNumber.number >= p.number(lo), BoraddoNumber.number <= p.number(hi),
            BoraddoNumber.prefix == p.prefix)))
        if len(have) >= hi - lo + 1:
            continue
        now = utcnow()
        rows = [{"number": p.number(n), "prefix": p.prefix, "status": "free", "client": "", "status_by": "",
                 "remarks": "", "channel": "", "shortcode": "", "updated_at": now, "updated_by": "generated"}
                for n in range(lo, hi + 1) if p.number(n) not in have]
        try:
            db.execute(insert(BoraddoNumber), rows)
            db.commit()
        except IntegrityError:   # the worker and the portal wrote the same batch at once: the other one has it
            db.rollback()
            continue
        added += len(rows)
        done_batches += 1
        if max_batches and done_batches >= max_batches:
            return added
    if stored_count(db, p) >= p.size:
        set_generated(db, p, True)
        db.commit()
    return added


_GEN_LOCK = __import__("threading").Lock()
_GEN_AGAIN = __import__("threading").Event()


def generate_in_background() -> None:
    """Start generating at once in the portal (the worker would also do it within a few cycles)."""
    import threading

    _GEN_AGAIN.set()

    def run():
        if not _GEN_LOCK.acquire(blocking=False):
            return   # a generation is running: it sees _GEN_AGAIN and goes round once more
        try:
            from ...db import SessionLocal
            while _GEN_AGAIN.is_set():
                _GEN_AGAIN.clear()
                with SessionLocal() as db:
                    generate_all(db)
        except Exception:  # noqa: BLE001 - the worker retries
            import logging
            logging.getLogger("baaknet").exception("IlmAIS TelcoCore: generating numbers failed")
        finally:
            _GEN_LOCK.release()
    threading.Thread(target=run, daemon=True, name="boraddo-generate").start()


def _category_candidates(n: int):
    """Every variable part of n digits that is Special or Prime (n even, >= 4): a few thousand at most."""
    h = n // 2
    for i in range(10 ** h):
        a = str(i).zfill(h)
        yield a + a                                   # XYZXYZ
    for i in range(10):
        for j in range(10):
            yield str(i) * h + str(j) * h             # XXXYYY
    if n >= 6:
        for i in range(10):
            for j in range(10):
                yield str(i) * (n - 2) + str(j) * 2   # XXXXYY
                yield str(j) * 2 + str(i) * (n - 2)   # YYXXXX
    if n >= 4:
        for i in range(10 ** h):
            yield "".join(c * 2 for c in str(i).zfill(h))   # XXYYZZ


def backfill_categories(db: Session) -> int:
    """3.41.0 (rules widened in 3.41.1), once: mark the Special / Prime numbers that already have a row (own category text is kept)."""
    from sqlalchemy import update
    if get_setting(db, "boraddo_category_v3411") == "true":
        return 0
    done = 0
    for p in prefixes(db):
        n = p.suffix_len
        if n < 4 or n % 2:
            continue
        cands = sorted({c for c in _category_candidates(n) if number_category(c) != "Generic"})
        for i in range(0, len(cands), 500):
            part = cands[i:i + 500]
            for cat in ("Prime", "Special"):
                nums = [p.prefix + c for c in part if number_category(c) == cat and len(p.prefix + c) == p.length]
                if nums:
                    done += db.execute(update(BoraddoNumber).where(BoraddoNumber.number.in_(nums),
                                                                   BoraddoNumber.category.in_(("Generic", "Special")))
                                       .values(category=cat)).rowcount or 0
        db.commit()
    set_setting(db, "boraddo_category_v3411", "true")
    db.commit()
    return done


def generate_all(db: Session, max_batches: int | None = None) -> int:
    backfill_categories(db)
    n = 0
    done = generated_keys(db)
    for p in prefixes(db):
        if _key(p) not in done:
            n += generate(db, p, max_batches=max_batches)
    return n


def pool_counts(db: Session, p: Prefix) -> dict:
    """Status counts of a whole prefix (dashboard)."""
    from sqlalchemy import func
    counts = {s: 0 for s in STATUSES}
    stored = 0
    for status, n in db.execute(select(BoraddoNumber.status, func.count()).where(
            BoraddoNumber.prefix == p.prefix, func.length(BoraddoNumber.number) == p.length).group_by(BoraddoNumber.status)):
        counts[status if status in counts else "free"] += n
        stored += n
    counts["free"] += p.size - stored
    return counts
