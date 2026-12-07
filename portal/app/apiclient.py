"""Shared HTTP client for API sources: Boraddo number sources and Shutro stakeholder sources (3.27.0).

Written to the "IPTSP API Integration Guide" (iptsp.entrysystembd.com) and usable for any similar JSON API:

* Credentials have their own fields: Basic-auth user + password and an API key sent in a header (default
  ``X-API-Key``). The password and the key are sealed with AES-256-GCM under a key derived from the portal secret
  (``src["secret"]``), are never shown again on a page, never written to a log or the audit trail and never put in
  the URL. A URL with ``user:pass@`` in it is refused.
* Query filters (``params``: one ``name=value`` per line) are URL-encoded (``+`` becomes ``%2B``); empty values
  are left out, because the API treats an empty filter as invalid.
* Paging (``paginate``): page=1,2,... with per_page (IPTSP max 200) until ``pagination.total_pages`` or an
  empty / short page. The answer has no snapshot cursor, so a run reads pages one after another.
* Errors: the HTTP status and ``{"success": false, "message": ...}`` are checked; HTML error pages (a 403 from a
  web firewall) are recognised; 401/403/404/405/409/422/500/503 get a plain explanation.
* Retries: only network failures and 5xx answers are retried, ``retries`` times with 1, 2, 4 ... s backoff.
  401/403/404/405/409/422 are never retried.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .config import config

log = logging.getLogger("baaknet.apiclient")
MAX_BYTES = 50 * 1024 * 1024
BACKOFF = 1.0        # seconds before the first retry (doubled each time); tests set it to 0
MAX_PAGES = 100_000
USER_AGENT = "BaakSHOILI-API/1"

IPTSP_BASE = "https://iptsp.entrysystembd.com/api"
# Preset for the IPTSP numbers API. Fields that only exist for one module are added by that module.
IPTSP_PRESET = {
    "url": IPTSP_BASE + "/numbers.php", "health_url": IPTSP_BASE + "/health.php", "method": "GET", "format": "json",
    "records": "data", "key_header": "X-API-Key", "paginate": True, "page_param": "page", "per_page_param": "per_page",
    "per_page": 200, "pages_path": "pagination.total_pages", "retries": 3, "verify_tls": True, "body": "",
}

_MESSAGES = {
    400: "bad request",
    401: "401 Unauthorized: the API key (or user / password) is missing or wrong",
    403: "403 Forbidden: the server refused this request (user / password not accepted, or this server's IP is "
         "blocked by the API's firewall)",
    404: "404 Not found: wrong URL, or the exact number does not exist",
    405: "405 Method not allowed: this API accepts GET only",
    409: "409 Conflict: several records match the exact number; refine the filter (no record is picked)",
    422: "422 Invalid filter value",
    429: "429 Too many requests",
    500: "500 Server error at the API",
    502: "502 Bad gateway at the API",
    503: "503 Service unavailable: the API (or its database) is down for now",
    504: "504 Gateway timeout at the API",
}


class ApiError(ValueError):
    def __init__(self, msg: str, status: int = 0):
        super().__init__(msg)
        self.status = status


# ------------------------------------------------------------------ secrets
def _aes():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"baakshoili-api-sources-v1",
               info=b"api-source-credentials").derive(config.secret_key.encode())
    return AESGCM(key)


def seal(values: dict) -> str:
    values = {k: v for k, v in values.items() if v}
    if not values:
        return ""
    nonce = os.urandom(12)
    return base64.b64encode(nonce + _aes().encrypt(nonce, json.dumps(values).encode(), b"api-source")).decode()


def unseal(blob: str) -> dict:
    if not blob:
        return {}
    try:
        raw = base64.b64decode(blob)
        return json.loads(_aes().decrypt(raw[:12], raw[12:], b"api-source"))
    except Exception:  # noqa: BLE001 - portal secret changed: the person types them again
        log.warning("saved API credentials cannot be opened (portal secret changed?)")
        return {}


def has_secret(src: dict, name: str) -> bool:
    return bool(unseal(src.get("secret", "")).get(name))


# ------------------------------------------------------------------ form
def conn_from_form(data: dict, src: dict, old: dict | None) -> dict:
    """Fill the connection fields of `src` from a posted form. Blank password / key = keep the saved one."""
    def num(name, default, lo, hi):
        v = str(data.get(name, "")).strip()
        return max(lo, min(hi, int(v))) if v.isdigit() else default
    src.update(
        auth_user=str(data.get("auth_user", "")).strip()[:200],
        key_header=str(data.get("key_header", "")).strip()[:64] or "X-API-Key",
        params=str(data.get("params", "")).replace("\r", "").strip()[:2000],
        paginate=data.get("paginate") == "on",
        page_param=str(data.get("page_param", "")).strip()[:40] or "page",
        per_page_param=str(data.get("per_page_param", "")).strip()[:40] or "per_page",
        per_page=num("per_page", 200, 1, 10000),
        pages_path=str(data.get("pages_path", "")).strip()[:100],
        retries=num("retries", 3, 0, 5),
        health_url=str(data.get("health_url", "")).strip()[:2000],
    )
    # "sealed" = the form's hidden copy (still encrypted) of what was typed before a Test / Check on the same form
    blob = str(data.get("sealed", "")) or (old or {}).get("secret", "")
    saved = {} if data.get("clear_secret") == "on" else unseal(blob)
    for name, field in (("password", "auth_pass"), ("api_key", "api_key")):
        v = str(data.get(field, ""))
        if v.strip():
            saved[name] = v.strip()[:1000]
    src["secret"] = seal(saved)
    return src


def check_url(url: str) -> None:
    p = urllib.parse.urlsplit(url or "")
    if p.scheme not in ("http", "https") or not p.netloc:
        raise ApiError("the URL must start with http:// or https://")
    if "@" in p.netloc:
        raise ApiError("do not put a user or password in the URL: use the credential fields")
    low = {k.lower() for k in urllib.parse.parse_qs(p.query)}
    if low & {"api_key", "apikey", "key", "password", "pass", "token"}:
        raise ApiError("do not put the API key or password in the URL: use the credential fields")


# ------------------------------------------------------------------ request
def parse_lines(text: str, sep: str) -> list[tuple[str, str]]:
    out = []
    for line in (text or "").splitlines():
        if sep in line:
            k, v = line.split(sep, 1)
            if k.strip():
                out.append((k.strip(), v.strip()))
    return out


def headers_of(src: dict) -> dict[str, str]:
    h = {"Accept": "application/json, text/csv;q=0.9, */*;q=0.5", "User-Agent": USER_AGENT}
    h.update(dict(parse_lines(src.get("headers", ""), ":")))
    sec = unseal(src.get("secret", ""))
    user = str(src.get("auth_user") or "")
    if user or sec.get("password"):
        h["Authorization"] = "Basic " + base64.b64encode(f"{user}:{sec.get('password', '')}".encode()).decode()
    if sec.get("api_key"):
        h[src.get("key_header") or "X-API-Key"] = sec["api_key"]
    return h


def with_params(url: str, params: list[tuple[str, str]]) -> str:
    params = [(k, v) for k, v in params if str(v) != ""]   # an empty filter is invalid for the API
    if not params:
        return url
    p = urllib.parse.urlsplit(url)
    q = [(k, v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True) if k not in {a for a, _ in params}]
    return urllib.parse.urlunsplit(p._replace(query=urllib.parse.urlencode(q + params)))


def _explain(status: int, body: bytes, ctype: str) -> str:
    base = _MESSAGES.get(status, f"HTTP {status}")
    text = body[:65536].decode("utf-8", errors="replace").strip()
    server = ""
    if "html" in ctype.lower() or text[:15].lower().startswith(("<!doctype", "<html")):
        server = "the server answered with an HTML page"
    else:
        try:
            server = str((json.loads(text) or {}).get("message") or "")
        except (ValueError, AttributeError):
            server = text[:120]
    return base + (f" ({server[:200]})" if server else "")


def request(src: dict, url: str, timeout: float = 60) -> tuple[bytes, str]:
    """One HTTP request with the source's method, headers and credentials. Retries network errors and 5xx."""
    check_url(url)
    method = "POST" if str(src.get("method", "GET")).upper() == "POST" else "GET"
    body = str(src.get("body") or "").encode() if method == "POST" else None
    headers = headers_of(src)
    if body and not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = "application/json"
    ctx = ssl.create_default_context()
    if not src.get("verify_tls", True):
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    tries = 1 + max(0, min(5, int(src.get("retries", 0) or 0)))
    last: Exception | None = None
    for attempt in range(tries):
        if attempt:
            time.sleep(BACKOFF * 2 ** (attempt - 1))
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310 - admin-configured URL
                raw = r.read(MAX_BYTES + 1)
                ctype = r.headers.get("Content-Type", "")
            if len(raw) > MAX_BYTES:
                raise ApiError(f"the answer is larger than {MAX_BYTES // 1024 // 1024} MB")
            return raw, ctype
        except urllib.error.HTTPError as e:
            err = ApiError(_explain(e.code, e.read(65536) if e.fp else b"", e.headers.get("Content-Type", "") if e.headers else ""), e.code)
            if e.code < 500:
                raise err from None   # credential / validation errors are never retried
            last = err
        except ssl.SSLCertVerificationError as e:
            raise ApiError(f"the HTTPS certificate is not trusted ({e.reason})") from None
        except (urllib.error.URLError, socket.timeout, ConnectionError, TimeoutError) as e:
            reason = getattr(e, "reason", e)
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise ApiError(f"the HTTPS certificate is not trusted ({reason.reason})") from None
            last = ApiError(f"cannot reach the API: {reason}")
        log.info("API %s: attempt %d/%d failed: %s", urllib.parse.urlsplit(url).netloc, attempt + 1, tries, last)
    raise last or ApiError("request failed")


def get_json(src: dict, url: str, timeout: float = 60):
    return parse_json(*request(src, url, timeout))


def parse_json(raw: bytes, ctype: str):
    text = raw.decode("utf-8-sig", errors="replace")
    if "html" in ctype.lower() or text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        raise ApiError("the API answered with an HTML page instead of JSON (a login or firewall page?)")
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ApiError(f"the answer is not JSON ({e}); choose CSV if the source sends CSV") from None
    if isinstance(data, dict) and data.get("success") is False:
        raise ApiError("the API reported a failure: " + str(data.get("message") or "no message")[:200])
    return data


def health(src: dict, timeout: float = 20) -> str:
    """Call the source's health URL (IPTSP: /health.php). Returns the API's message; raises ApiError."""
    url = (src.get("health_url") or "").strip()
    if not url:
        raise ApiError("no health check URL set")
    data = get_json(dict(src, method="GET", retries=0), url, timeout)
    return str(data.get("message") or "reachable") if isinstance(data, dict) else "reachable"


def dig(obj, path: str):
    """Value at a dot path ("data.items", "customer.name", "items.0.id"); the object itself for an empty path."""
    for part in [p for p in (path or "").split(".") if p != ""]:
        if isinstance(obj, dict):
            obj = obj.get(part)
        elif isinstance(obj, list) and part.isdigit() and int(part) < len(obj):
            obj = obj[int(part)]
        else:
            return None
    return obj


def _tp(v):
    return int(v) if isinstance(v, (int, float)) or str(v or "").isdigit() else None


def fetch_page(src: dict, page: int, records_of, timeout: float = 60) -> tuple[list, bool, dict]:
    """One page of a JSON source -> (records, last page?, {"total_pages", "total"}). Without paging: the whole answer."""
    base = with_params(str(src.get("url") or "").strip(), parse_lines(src.get("params", ""), "="))
    if not src.get("paginate"):
        data = get_json(src, base, timeout)
        return records_of(data), True, {"total_pages": 1, "total": dig(data, "pagination.total") if isinstance(data, dict) else None}
    per = int(src.get("per_page") or 200)
    pp, ppp = src.get("page_param") or "page", src.get("per_page_param") or "per_page"
    data = get_json(src, with_params(base, [(pp, str(page)), (ppp, str(per))]), timeout)
    part = records_of(data)
    tp = _tp(dig(data, src.get("pages_path") or "pagination.total_pages"))
    last = not part or (tp is not None and page >= tp) or (tp is None and len(part) < per) or page >= MAX_PAGES
    return part, last, {"total_pages": tp, "total": dig(data, "pagination.total")}


def fetch_pages(src: dict, records_of, timeout: float = 60, max_records: int = 500_000,
                max_pages: int = MAX_PAGES) -> tuple[list, dict]:
    """JSON source -> (records, meta). Follows pages when src["paginate"], at most max_pages (meta "more": stopped early)."""
    rows: list = []
    page, info = 1, {}
    while True:
        part, last, info = fetch_page(src, page, records_of, timeout)
        rows.extend(part)
        if len(rows) > max_records:
            raise ApiError(f"more than {max_records:,} records: at most {max_records:,} per run")
        if last or page >= max_pages:
            break
        page += 1
    return rows, {"pages": page, "total": info.get("total"), "total_pages": info.get("total_pages"), "more": not last}


# ------------------------------------------------------------------ schedule "every X days at HH:MM" (3.27.2)
def now_local() -> dt.datetime:
    """Now in the portal's display time zone (Settings -> Time zone, e.g. Asia/Dhaka), naive."""
    from .core import to_local
    return to_local(dt.datetime.now(dt.timezone.utc).replace(tzinfo=None))[0].replace(tzinfo=None)


def _hhmm(v: str) -> str:
    m = re.fullmatch(r"\s*(\d{1,2})[:.](\d{2})\s*", v or "")
    return f"{int(m.group(1)):02d}:{m.group(2)}" if m and int(m.group(1)) < 24 and int(m.group(2)) < 60 else "02:00"


def sched_from_form(data: dict, src: dict, old: dict | None) -> dict:
    """Schedule fields: sched "minutes" (every N minutes, the module's own field) or "days" (every_days at at_time).
    A new or changed day schedule gets an anchor date so the first run is at the next at_time."""
    src["sched"] = "days" if data.get("sched") == "days" else "minutes"
    d = str(data.get("every_days", "")).strip()
    src["every_days"] = max(1, min(365, int(d))) if d.isdigit() else 1
    src["at_time"] = _hhmm(str(data.get("at_time", "")))
    o = old or {}
    if src["sched"] == "days" and (o.get("sched") != "days" or o.get("every_days") != src["every_days"]
                                   or o.get("at_time") != src["at_time"] or not o.get("last_sched")):
        src["last_sched"] = anchor(src["every_days"], src["at_time"], now_local())
    return src


def anchor(every_days: int, at: str, now: dt.datetime) -> str:
    """The 'last run' date that makes the next run the next time `at` comes (today if still ahead, else tomorrow)."""
    h, m = map(int, at.split(":"))
    first = now.date() if now.time() < dt.time(h, m) else now.date() + dt.timedelta(days=1)
    return (first - dt.timedelta(days=every_days)).isoformat()


def days_due(src: dict, now: dt.datetime) -> bool:
    """Day schedule: due when at_time has passed today and every_days have passed since the last scheduled run."""
    h, m = map(int, _hhmm(src.get("at_time", "")).split(":"))
    try:
        last = dt.date.fromisoformat(src.get("last_sched") or "")
    except ValueError:
        return False
    return now.time() >= dt.time(h, m) and (now.date() - last).days >= int(src.get("every_days") or 1)


def sched_label(src: dict, minutes: int) -> str:
    if src.get("sched") == "days":
        n = int(src.get("every_days") or 1)
        return ("daily" if n == 1 else f"every {n} days") + f" at {_hhmm(src.get('at_time', ''))}"
    return f"every {minutes} min" if minutes else "by hand"
