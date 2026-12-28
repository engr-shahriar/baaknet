"""Settings -> Branding (3.61.0): change names, login texts, links and logos; unlock them with a code.

Locked by default. A superadmin asks for the unlock in a pop-up (name, email, message); the portal emails the request with
a 6-digit code to the product owner (config.branding_unlock_email), who answers the requester and passes the code on.
The right code unlocks branding on this server for good. The code itself is never stored (only an HMAC), logged or shown,
and it is sent directly, not through the outbox that Settings -> Email lists.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import branding
from .config import config
from .core import audit, get_setting, mail_from, set_setting, smtp_configured, smtp_send
from .db import SessionLocal, get_db
from .models import BrandAsset, User, utcnow
from .settings_routes import BY_SLUG, URL, _ctx, back
from .web import client_ip, flash, form_data, form_with_files, render, require

router = APIRouter()
PAGE = URL + "/branding"
CODE_DAYS = 14          # the owner and the requester may talk about it first
MAX_TRIES = 10          # wrong codes before every open code is cancelled
MAX_REQUESTS = 5        # requests per 24 hours
EMAIL_RE = re.compile(r"[^@\s<>\",;]+@[^@\s<>\",;]+\.[^@\s<>\",;]+")


# ------------------------------------------------------------------ pictures (public: the login page shows them)
@router.get("/branding/{key}", include_in_schema=False)
def asset(key: str, db: Session = Depends(get_db)):
    row = db.get(BrandAsset, key) if key in branding.state()["assets"] else None
    if row is None:
        raise HTTPException(404)
    # an uploaded SVG opened directly must not run scripts or load anything on the portal's address
    return Response(row.data, media_type=row.mime, headers={
        "Cache-Control": "public, max-age=31536000, immutable", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; sandbox"})


# ------------------------------------------------------------------ requests waiting for their code
def _hash(rid: str, code: str) -> str:
    return hmac.new(config.secret_key.encode(), f"branding-code|{rid}|{code}".encode(), hashlib.sha256).hexdigest()


def _requests(db: Session) -> dict:
    try:
        d = json.loads(get_setting(db, "branding_requests") or "{}")
    except ValueError:
        d = {}
    now = time.time()
    return {"tries": int(d.get("tries", 0)), "sent": [t for t in d.get("sent", []) if now - t < 86400],
            "open": [r for r in d.get("open", []) if r.get("exp", 0) > now]}


def _message(user: User) -> str:
    return (f"Hello,\n\nplease unlock the branding options (names, logos and login page) of our {config.app_name} portal "
            f"{config.public_url}.\n\nWe would like to use our own company name and logo.\n\nThank you\n{'' if user.email.endswith('@local') else user.name or ''}").strip()


def _send(subject: str, body: str, reply_to: str) -> None:
    with SessionLocal() as db:
        smtp_send(db, [config.branding_unlock_email], subject, body, sender=mail_from(db, "core"), reply_to=reply_to)


# ------------------------------------------------------------------ page
@router.get(PAGE)
def page(request: Request, user: User = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    st = branding.state()
    req = _requests(db)
    return render(request, "settings/branding.html", {
        **_ctx(BY_SLUG["branding"]), "st": st, "names": [(k, lb, branding.Raw(d), "" if st["names"][k] == d else branding.Raw(st["names"][k]))
                                                         for k, (lb, d) in branding.NAMES.items()],
        "texts": [(k, lb, branding.Raw(d), kind, "" if st["texts"][k] == d else branding.Raw(st["texts"][k])) for k, (lb, d, kind) in branding.TEXTS.items()],
        "links": st["links"] + [{"icon": "globe", "label": "", "url": ""}] * (branding.MAX_LINKS - len(st["links"])),
        "link_icons": branding.LINK_ICONS, "assets": branding.ASSETS, "smtp_ok": smtp_configured(db), "waiting": req["open"][-1] if req["open"] else None,
        "code_days": CODE_DAYS, "req_message": _message(user), "default_heading": branding.Raw(branding.TEXTS["login_heading"][1])})


@router.get(PAGE + "/preview")
def preview(request: Request, user: User = Depends(require("settings.manage"))):
    """The login page as visitors see it (shown in a frame on the Branding page)."""
    return render(request, "login.html", {"google_enabled": config.google_enabled, "preview": True})


def _may(request: Request, user: User) -> bool:
    if user.is_superadmin:
        return True
    flash(request, "Only a superadmin can change or unlock branding.", "danger")
    return False


# ------------------------------------------------------------------ unlock
@router.post(PAGE + "/request")
async def ask(request: Request, user: User = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    data = await form_data(request)
    if not _may(request, user) or branding.state()["unlocked"]:
        return back(PAGE)
    who = " ".join(str(data.get("name", "")).split())[:100]
    email = str(data.get("email", "")).strip()[:200]
    message = str(data.get("message", "")).replace("\r\n", "\n").strip()[:3000]
    if not who or not EMAIL_RE.fullmatch(email) or not message:
        flash(request, "Fill in your name, a valid email address and the message.", "danger")
        return back(PAGE + "?ask=1")
    if not smtp_configured(db):
        flash(request, "The portal cannot send email yet. Set up Settings → Email (SMTP) first.", "danger")
        return back(PAGE)
    req = _requests(db)
    if len(req["sent"]) >= MAX_REQUESTS:
        flash(request, f"{MAX_REQUESTS} requests were sent in the last 24 hours. The codes already sent still work; try again tomorrow.", "warning")
        return back(PAGE)
    rid, code = secrets.token_hex(8), f"{secrets.randbelow(10**6):06d}"
    body = (f"EVENT: Request to unlock branding\nWHO: {who} <{email}>\n"
            f"ACTION: Reply to this email to answer {who}. Share the code only if you agree.\n\n"
            f"Unlock code :  {code}\n\n"
            f"Portal      : {config.public_url}\nVersion     : {config.version}\n"
            f"Signed in as: {user.email}\nValid for   : {CODE_DAYS} days, this server only, unlocks it permanently\n\n"
            f"Message:\n{message}\n")
    try:
        await run_in_threadpool(_send, f"[{config.app_name}] Branding unlock request from {who}", body, email)
    except Exception as exc:  # noqa: BLE001
        flash(request, "The request could not be sent: " + str(exc).replace(config.branding_unlock_email, "the product owner")
              + ". Check Settings → Email (SMTP).", "danger")
        return back(PAGE)
    now = int(time.time())
    # earlier codes stay valid (at most the last three): the answer may still be about the first request
    set_setting(db, "branding_requests", json.dumps({
        "tries": req["tries"], "sent": req["sent"] + [now],
        "open": (req["open"] + [{"id": rid, "h": _hash(rid, code), "name": who, "email": email, "at": now, "exp": now + CODE_DAYS * 86400}])[-3:]}))
    audit(db, user.email, "branding.request", "branding", f"unlock requested by {who} <{email}>", ip=client_ip(request))
    db.commit()
    flash(request, f"Request sent. The product owner answers to {email}; enter the 6-digit code from the answer here.")
    return back(PAGE)


@router.post(PAGE + "/unlock")
async def unlock(request: Request, user: User = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    data = await form_data(request)
    if not _may(request, user) or branding.state()["unlocked"]:
        return back(PAGE)
    req = _requests(db)
    code = re.sub(r"\D", "", str(data.get("code", "")))
    if not req["open"]:
        flash(request, "There is no open request. Send an unlock request first.", "warning")
        return back(PAGE)
    hit = next((r for r in req["open"] if hmac.compare_digest(r["h"], _hash(r["id"], code))), None)
    if hit is None:
        req["tries"] += 1
        left = MAX_TRIES - req["tries"]
        if left <= 0:
            req.update(tries=0, open=[])
        set_setting(db, "branding_requests", json.dumps(req))
        audit(db, user.email, "branding.unlock.bad", "branding", "wrong code", ip=client_ip(request))
        db.commit()
        flash(request, f"Wrong code. {left} tries left." if left > 0 else
              "Too many wrong codes: the codes sent so far are cancelled. Send a new request.", "danger")
        return back(PAGE)
    set_setting(db, "branding_unlock", branding.unlock_record(hit["email"]))
    set_setting(db, "branding_requests", "{}")
    audit(db, user.email, "branding.unlock", "branding", f"unlocked with the code requested by {hit['name']} <{hit['email']}>", ip=client_ip(request))
    db.commit()
    branding.forget()
    flash(request, "Branding is unlocked on this server, permanently.")
    return back(PAGE)


# ------------------------------------------------------------------ save
@router.post(PAGE)
async def save(request: Request, user: User = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    data, files = await form_with_files(request)
    if not _may(request, user):
        return back(PAGE)
    st = branding.state()
    if not st["unlocked"]:
        flash(request, "Branding is locked on this server. Send an unlock request first.", "danger")
        return back(PAGE)
    if data.get("action") == "reset":
        set_setting(db, "branding", "{}")
        for row in db.scalars(select(BrandAsset)):
            db.delete(row)
        audit(db, user.email, "branding.reset", "branding", "built-in names, texts, links and logos", ip=client_ip(request))
        db.commit()
        branding.forget()
        flash(request, "The built-in branding is back.")
        return back(PAGE)
    bad, changes, new = [], [], {"names": {}, "texts": {}, "links": []}
    for k, (label, default) in branding.NAMES.items():
        v = " ".join(str(data.get(f"n_{k}", st["names"][k])).split()) or default
        why = "" if v == default or (k == "tagline" and v == branding.HIDE) else branding.check_name(k, v)
        if why:
            bad.append(f"{label}: {why}")
            v = st["names"][k]
        if v != st["names"][k]:
            changes.append(f"{label}: {st['names'][k]} → {v}")
        if v != default:
            new["names"][k] = v
    for k, (label, default, kind) in branding.TEXTS.items():
        v = str(data.get(f"t_{k}", st["texts"][k])).replace("\r\n", "\n").strip()[:1000] or default
        if kind != "lines":
            v = " ".join(v.split())
        if v != st["texts"][k]:
            changes.append(f"{label} changed")
        if v != default:
            new["texts"][k] = v
    if "l_url_0" in data:
        for i in range(branding.MAX_LINKS):
            label, url = str(data.get(f"l_label_{i}", "")).strip()[:60], str(data.get(f"l_url_{i}", "")).strip()[:300]
            icon = str(data.get(f"l_icon_{i}", ""))
            if not label and not url:
                continue
            if not branding.check_url(url):
                bad.append(f"Link {i + 1}: the address must start with https://, http://, mailto: or tel:")
                continue
            new["links"].append({"icon": icon if icon in branding.LINK_ICONS else "globe", "label": label or url, "url": url})
        if bad:   # a mistyped address must not drop the link that is there now
            new["links"] = st["links"]
    else:
        new["links"] = st["links"]
    if new["links"] != st["links"]:
        changes.append("author links changed")
    if new["links"] == branding.LINKS:
        del new["links"]
    for k, (label, _, kb, exts) in branding.ASSETS.items():
        if data.get(f"del_{k}") == "on" and k not in files:
            row = db.get(BrandAsset, k)
            if row is not None:
                db.delete(row)
                changes.append(f"{label}: built-in")
        elif k in files:
            fname, raw = files[k]
            ext = branding.sniff(raw)
            if ext not in exts:
                bad.append(f"{label}: '{fname}' is not a {' / '.join(e.upper() for e in exts)} picture")
            elif len(raw) > kb * 1024:
                bad.append(f"{label}: '{fname}' is larger than {kb} KB")
            else:
                db.merge(BrandAsset(key=k, mime=branding.MIMES[ext], sha=hashlib.sha256(raw).hexdigest(), data=raw,
                                    updated_at=utcnow(), updated_by=user.email))
                changes.append(f"{label}: {fname} ({len(raw) // 1024} KB)")
    if changes:
        set_setting(db, "branding", json.dumps(new, ensure_ascii=False))
        audit(db, user.email, "branding.update", "branding", "; ".join(changes)[:4000], ip=client_ip(request))
    db.commit()
    branding.forget()
    for b in bad:
        flash(request, b + ". Kept as it was.", "danger")
    flash(request, "Branding saved. The background worker (emails) follows within a few seconds." if changes else "Nothing changed.",
          "success" if changes else "info")
    return back(PAGE)
