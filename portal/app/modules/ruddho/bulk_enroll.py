"""Bulk enrollment (3.8.0): enrollment tokens for many hosts at once, for the Windows bulk installer.

  GET  /ruddho/bulk-enroll   pick hosts (default: every host you manage that is awaiting its agent)
  POST /ruddho/bulk-enroll   new 24 h token for each picked host -> CSV download
                                   (name, ip, token, expires_utc, ssh_port, ssh_user)

The CSV feeds tools/ruddho-bulk-agent/baak-bulk-agent.py, which SSHes into each host from the admin's workstation,
installs the agent and enrolls it. A token is the same one-time token the host page's one-line command uses;
a host keeps its current agent until a new one enrolls with the token.
"""
from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ...config import config
from ...db import get_db
from ...models import User, utcnow
from ...web import PermissionDenied, current_user, flash, form_data, render
from .access import Access
from .routes import ENROLL_TTL_HOURS, back, log, new_enroll_token

router = APIRouter(prefix="/ruddho")


def _manageable(acc: Access):
    return [h for h in acc.visible_hosts() if acc.can_manage_host(h)]


@router.get("/bulk-enroll")
def bulk_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = Access(user, db)
    hosts = _manageable(acc)
    if not hosts and not acc.can_see_module():
        raise PermissionDenied("Missing permission: ruddho.hosts.manage (or a scoped manage grant)")
    return render(request, "ruddho/bulk_enroll.html", {
        "hosts": hosts, "ttl": ENROLL_TTL_HOURS, "public_url": config.public_url,
        "awaiting": sum(1 for h in hosts if h.status == "pending")})


@router.post("/bulk-enroll")
async def bulk_tokens(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    ids = data.get("ids[]", [])
    ids = {int(i) for i in ([ids] if isinstance(ids, str) else ids) if str(i).isdigit()}
    acc = Access(user, db)
    hosts = [h for h in _manageable(acc) if h.id in ids]
    if not hosts:
        flash(request, "Tick at least one host.", "warning")
        return back("/ruddho/bulk-enroll")
    buf = io.StringIO()
    now = utcnow()
    buf.write(f"# Baak Songjom enrollment tokens - SECRET, one-time, valid {ENROLL_TTL_HOURS} h. Generated "
              f"{now:%Y-%m-%d %H:%M} UTC by {user.email} on {config.public_url}\n")
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["name", "ip", "token", "expires_utc", "ssh_port", "ssh_user"])
    for h in hosts:
        token = new_enroll_token(h)
        w.writerow([h.name, h.ip, token, h.enroll_expires.isoformat(timespec="seconds"), "", ""])
    names = ", ".join(h.name for h in hosts)
    log(db, request, user, "host.enroll_token_bulk", f"{len(hosts)} host(s)",
        f"bulk enrollment CSV; previous agent keys revoked on enroll: {names}"[:1000])
    db.commit()
    return Response(buf.getvalue().encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition":
                             f'attachment; filename="baak-ruddho-enrollment-{now:%Y%m%d-%H%M}.csv"',
                             "Cache-Control": "no-store"})
