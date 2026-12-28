"""3.61.0: names, login page texts, links and logos of this portal (Administration -> Settings -> Branding).

How names work: every template, guide, message and email in the code is written with the DEFAULT names below
("ilmGRID", "IlmAIS Fortify", ...). A customized name replaces its default when the text leaves the portal:
  * templates: BrandExtension (literal text) and finalize (values), both hooked into Jinja in web.py
  * emails: core.smtp_send; bell notifications: core.notify; agent installer: ruddho/agent_api.py
New code only has to write the default name. Keys, addresses, permissions, the service NirBAAK-agent and iptables comments
are not names and never change.

Customized values count only while branding is unlocked ON THIS SERVER (branding_routes.py): the unlock record is signed
with BAAKNET_SECRET_KEY, so copying the database to another server does not unlock it there.
"""
from __future__ import annotations

import hmac
import json
import re
import time
from hashlib import sha256

from jinja2 import pass_context
from jinja2.ext import Extension
from jinja2.lexer import Token
from markupsafe import Markup, escape

from .config import config

TAGLINE = "System Hardening, Orchestration, Inventory & Lifecycle Integration"

# key -> (label, default). Order = order on the settings page.
NAMES: dict[str, tuple[str, str]] = {
    "app": ("Product name", "ilmGRID"),
    "tagline": ("Product tagline (login page, About, email footer)", TAGLINE),
    "ruddho": ("Module 1", "IlmAIS Fortify"),
    "ruddho_sub": ("Module 1: line below the name", "Securing Remote Host"),
    "sutra": ("Module 2", "IlmAIS AccessHub"),
    "sutra_sub": ("Module 2: line below the name", "Accessing Remote Host"),
    "boraddo": ("Module 3", "IlmAIS TelcoCore"),
    "boraddo_sub": ("Module 3: line below the name", "Search, Book, Allot"),
    "shutro": ("Module 4", "IlmAIS TeamFlow"),
    "shutro_sub": ("Module 4: line below the name", "Agile Task, Ticket & Workflow Tracker"),
    "agent": ("Host agent", "IlmAgent"),
}

# key -> (label, default, kind). {app} and {tagline} are filled in; **bold** and [text](https://...) work in "rich" ones.
TEXTS: dict[str, tuple[str, str, str]] = {
    "login_eyebrow": ("Small line above the heading", "UNIFIED PORTAL", "text"),
    "login_heading": ("Heading", "Sign in to {app}", "text"),
    "login_sub": ("Subheading", "Role-based access sends you to **SuperAdmin**, **Network Operator** or **Viewer** workspaces.", "rich"),
    "login_button": ("Sign-in button", "Sign in & open my workspace", "text"),
    "login_land_title": ("Heading of the three boxes at the bottom", "WHERE YOU WILL LAND", "text"),
    "login_lands": ("The boxes, one per line: label | title | line below",
                    "Viewer • RO | Live status | → /ruddho/hosts\n"
                    "Operator • NET-OPS | Hosts & profiles | → /ruddho/profiles\n"
                    "SuperAdmin • SUP | Administration | → /admin", "lines"),
    "login_quote": ("Quote under the logo", "“Every port guarded, every change accountable.”", "rich"),
    "login_chips": ("Feature line", "• [Centralized FW](https://github.com/engr-shahriar/baaknet) • Agent watchdog • IPAM • Cron • Script "
                                    "• Subscriber Management", "rich"),
    "login_project": ("Project / company line", "A Project of BUSINESS ADVANCED AUTOMATION KEYHOLDERS (BAAK)", "rich"),
    "login_footer": ("Footer", "{app} · {tagline} · Authorized users only ·", "rich"),
    "links_by": ("Word before the author links", "by", "text"),
}
HIDE = "-"   # a text that is just "-" is left out of the page

LINK_ICONS = {"github": "GitHub", "linkedin": "LinkedIn", "globe": "Website", "envelope": "Email", "telephone": "Phone",
              "facebook": "Facebook", "youtube": "YouTube", "twitter-x": "X", "whatsapp": "WhatsApp", "telegram": "Telegram"}
LINKS = [{"icon": "github", "label": "/engr-shahriar", "url": "https://github.com/engr-shahriar"},
         {"icon": "linkedin", "label": "/engrshahriar", "url": "https://www.linkedin.com/in/engrshahriar"},
         {"icon": "globe", "label": "engr.shahriar.pro", "url": "https://engr.shahriar.pro"}]
MAX_LINKS = 6

# key -> (label, where and which size, largest file in KB, file types)
ASSETS: dict[str, tuple[str, str, int, tuple]] = {
    "login": ("Login page logo", "Shown about 360 px wide in the black box, height follows the picture (at most 260 px). Best: 1400 × 360 px (the built-in logo is "
              "700 × 180, drawn twice as large for sharp screens), transparent or black background.", 3072,
              ("svg", "png", "gif", "webp", "jpg")),
    "nav": ("Menu bar logo", "Shown 32 px high at the top left and in About, at most 220 px wide. Best: 440 × 64 px, transparent or "
            "black background.", 1024, ("svg", "png", "gif", "webp", "jpg")),
    "favicon": ("Browser tab icon (favicon)", "Square. Best: 64 × 64 px or SVG; 180 × 180 px also looks sharp as a phone home-screen icon. "
                "Animated GIF / WebP / PNG icons move in Chrome and Edge; other browsers show the first picture.", 512,
                ("svg", "png", "ico", "gif", "webp")),
}
MIMES = {"svg": "image/svg+xml", "png": "image/png", "gif": "image/gif", "webp": "image/webp", "jpg": "image/jpeg", "ico": "image/x-icon"}


# ------------------------------------------------------------------ unlock record
def _sign(at: str, email: str) -> str:
    return hmac.new(config.secret_key.encode(), f"branding-unlock|{at}|{email}".encode(), sha256).hexdigest()


def unlock_record(email: str) -> str:
    at = str(int(time.time()))
    return json.dumps({"at": at, "email": email, "sig": _sign(at, email)})


def _valid(record: str) -> bool:
    try:
        r = json.loads(record or "{}")
        return hmac.compare_digest(str(r["sig"]), _sign(str(r["at"]), str(r["email"])))
    except (ValueError, KeyError, TypeError):
        return False


# ------------------------------------------------------------------ current values, cached 5 s (portal and worker)
def _build(saved: dict, assets: dict, unlocked: bool) -> dict:
    names = {k: (saved.get("names") or {}).get(k) or d for k, (_, d) in NAMES.items()}
    texts = {k: (saved.get("texts") or {}).get(k) or d for k, (_, d, _) in TEXTS.items()}
    links = saved["links"] if isinstance(saved.get("links"), list) else LINKS
    renames = {d: names[k] for k, (_, d) in NAMES.items() if names[k] not in (d, HIDE)}
    rx = None
    if renames:   # customized names map to themselves, so text that was already renamed is never renamed twice
        keep = {names[k]: names[k] for k in NAMES if names[k] not in renames}
        renames = {**keep, **renames}
        rx = _regex(renames)
    return {"unlocked": unlocked, "names": names, "texts": texts, "links": links, "assets": assets, "renames": renames, "rx": rx}


def _regex(words) -> re.Pattern:
    # \\u003e: a tag's ">" inside JSON made by |tojson (the animated guides)
    return re.compile(r"(?:(?<![\w@/])|(?<=\\u003e))(?:" + "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)) + r")(?!\w)")


_cache: tuple[float, dict | None] = (0.0, None)


def forget() -> None:
    global _cache
    _cache = (0.0, None)


def state() -> dict:
    global _cache
    at, val = _cache
    if val is not None and time.time() - at < 5:
        return val
    saved, assets, unlocked = {}, {}, False
    try:
        from sqlalchemy import select
        from .db import SessionLocal
        from .models import BrandAsset, Setting
        with SessionLocal() as db:
            row = db.get(Setting, "branding_unlock")
            unlocked = _valid(row.value if row else "")
            if unlocked:
                row = db.get(Setting, "branding")
                saved = json.loads(row.value or "{}") if row else {}
                assets = {k: sha for k, sha in db.execute(select(BrandAsset.key, BrandAsset.sha))}
    except Exception:  # noqa: BLE001 - database not ready: keep what we had, else the built-in names
        if val is not None:
            _cache = (time.time(), val)
            return val
    val = _build(saved, assets, unlocked)
    _cache = (time.time(), val)
    return val


def name(key: str) -> str:
    v = state()["names"][key]
    return NAMES[key][1] if v == HIDE else v   # a hidden tagline is hidden on the login page only


class Raw(str):
    """Text shown exactly as it is, e.g. a default name on the Branding page."""


def text(value):
    """Default names in a string -> this portal's names (anything that is not a string is returned unchanged)."""
    if not isinstance(value, str) or isinstance(value, Raw):
        return value
    st = state()
    if st["rx"] is None:
        return value
    m = st["renames"]
    if isinstance(value, Markup):   # already HTML: '&' of a default arrives escaped
        esc = {str(escape(k)): str(escape(v)) for k, v in m.items()}
        return Markup(_regex(esc).sub(lambda x: esc[x.group(0)], str(value)))
    return st["rx"].sub(lambda x: m[x.group(0)], value)


# ------------------------------------------------------------------ login page
def fill(value: str) -> str:
    return value.replace("{app}", name("app")).replace("{tagline}", "" if state()["names"]["tagline"] == HIDE else name("tagline"))


def rich(value: str) -> Markup:
    s = str(escape(value))
    s = re.sub(r"\[([^\]]+)\]\((https?://[^\s)\"'<>]+)\)", r'<a href="\2" target="_blank" rel="noopener noreferrer">\1</a>', s)
    return Markup(re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s))


def login_text(key: str):
    """One text of the login page ready to print; "" = leave it out."""
    v = state()["texts"][key].strip()
    if v == HIDE:
        return ""
    v = fill(v)
    return rich(v) if TEXTS[key][2] == "rich" else v


def lands() -> list[list[str]]:
    v = login_text("login_lands")
    return [([p.strip() for p in ln.split("|", 2)] + ["", ""])[:3] for ln in str(v).splitlines() if ln.strip()][:3]


def asset_url(key: str) -> str:
    sha = state()["assets"].get(key)
    return f"/branding/{key}?v={sha[:12]}" if sha else ""


def tagline_html() -> Markup:
    """The tagline with the first letter of each word highlighted, as on the original logo."""
    v = state()["names"]["tagline"]
    return "" if v == HIDE else Markup(" ").join(
        Markup("<i>&amp;</i>") if w == "&" else Markup("<b>{}</b>{}").format(w[:1], w[1:]) for w in v.split())


# ------------------------------------------------------------------ Jinja hooks (web.py)
_DEFAULT_KEYS = {d: k for k, (_, d) in NAMES.items()} | {str(escape(d)): k for k, (_, d) in NAMES.items()}
_DEFAULT_RX = _regex(_DEFAULT_KEYS)


class BrandExtension(Extension):
    """Default names in the literal text of a template become {{ brand_name("key") }} when it is compiled."""

    def filter_stream(self, stream):
        for tok in stream:
            if tok.type != "data" or not _DEFAULT_RX.search(tok.value):
                yield tok
                continue
            pos, ln = 0, tok.lineno
            for m in _DEFAULT_RX.finditer(tok.value):
                if m.start() > pos:
                    yield Token(ln, "data", tok.value[pos:m.start()])
                yield Token(ln, "variable_begin", "{{")
                yield Token(ln, "name", "brand_name")
                yield Token(ln, "lparen", "(")
                yield Token(ln, "string", _DEFAULT_KEYS[m.group(0)])
                yield Token(ln, "rparen", ")")
                yield Token(ln, "variable_end", "}}")
                pos = m.end()
            if pos < len(tok.value):
                yield Token(ln, "data", tok.value[pos:])


@pass_context   # keeps Jinja from calling it on constants once, at compile time
def finalize(_ctx, value):
    return text(value)


def install(env) -> None:
    env.add_extension(BrandExtension)
    env.finalize = finalize
    env.globals.update(brand_name=name, brand_state=state, brand_text=login_text, brand_lands=lands, brand_asset=asset_url,
                       brand_tagline=tagline_html)


# ------------------------------------------------------------------ checks for the settings page
def check_name(key: str, value: str) -> str:
    """'' = fine, else what is wrong."""
    long_ = key == "tagline" or key.endswith("_sub")
    if len(value) > (120 if long_ else 40):
        return f"at most {120 if long_ else 40} characters"
    if re.search(r"[<>\"'`\\{}\x00-\x1f]", value):
        return "no quotes, brackets < > { } or backslashes"
    if not long_ and re.search(r"[&,;:@/]", value):
        return "only letters, digits, spaces, dots and hyphens (it is also the sender name of emails)"
    other = _DEFAULT_KEYS.get(value)
    if other and other != key:
        return f"'{value}' is the built-in name of something else"
    return ""


def check_url(url: str) -> bool:
    return bool(re.fullmatch(r"(https?://[^\s\"'<>]+|mailto:[^\s\"'<>]+@[^\s\"'<>]+|tel:[+\d() -]+)", url))


def sniff(data: bytes) -> str:
    """File type by content, never by name: svg | png | gif | webp | jpg | ico | ''."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[:3] == b"\xff\xd8\xff":
        return "jpg"
    if data[:4] == b"\x00\x00\x01\x00":
        return "ico"
    head = data[:4096].decode("utf-8", "ignore").lstrip("\ufeff \t\r\n")
    if head.startswith("<") and re.search(r"<svg[\s>]", head, re.I) and "<html" not in head.lower():
        return "svg"
    return ""
