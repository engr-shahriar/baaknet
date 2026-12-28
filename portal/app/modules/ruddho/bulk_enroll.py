"""Bulk enrollment (3.8.0): enrollment tokens for many hosts at once, for the Windows bulk installer.

  GET  /ruddho/bulk-enroll   pick hosts (default: every host you manage that is awaiting its agent)
  POST /ruddho/bulk-enroll   new 24 h token for each picked host -> CSV download
                                   (name, ip, token, expires_utc, ssh_port, ssh_user)
                              3.58.0, button "ready-to-run kit": .zip with the installer, the CSV, kit.json (portal
                              address and CSV name) and the fallback scripts attached on the page
  GET  /ruddho/bulk-enroll/tool   the bulk installer itself as .zip (no secrets in it)

The CSV feeds tools/ruddho-bulk-agent/baak-bulk-agent.py, which SSHes into each host from the admin's workstation,
installs the agent and enrolls it. A token is the same one-time token the host page's one-line command uses;
a host keeps its current agent until a new one enrolls with the token.
"""
from __future__ import annotations

import configparser
import csv
import io
import json
import os
import re
import zipfile

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ...config import config
from ...db import get_db
from ...models import User, utcnow
from ...web import PermissionDenied, current_user, flash, form_with_files, render
from .access import Access
from .routes import ENROLL_TTL_HOURS, back, log, new_enroll_token

router = APIRouter(prefix="/ruddho")

TOOL_DIR = "ruddho-bulk-agent"     # folder name inside the .zip
# only these files are ever put in a download (a used tool folder also holds logs, tokens and certificates)
TOOL_FILES = ("baak-bulk-agent.py", "fwexport.py", "remote-setup.sh", "requirements.txt", "run-windows.bat", "hosts-example.csv",
              "fallback/fallback.ini", "fallback/centos7-packages.sh")
FAIL_ON = {"any": "Any failure", "packages": "Packages could not be installed (old OS)", "systemd": "No systemd on the host",
           "prepare": "Preparing the host failed", "enroll": "Enrolling failed", "service": "Agent service does not start",
           "unreachable": "Host cannot reach the portal"}   # keys = ALL_STAGES in baak-bulk-agent.py
MAX_SCRIPT = 1024 * 1024
MAX_SCRIPTS = 20


def _manageable(acc: Access):
    return [h for h in acc.visible_hosts() if acc.can_manage_host(h)]


def tool_folder() -> str:
    """The installer's files: /srv/bulk-tool in the image, tools/ruddho-bulk-agent in a repository checkout."""
    base = os.path.dirname(os.path.abspath(config.agent_dir))
    for path in (os.path.join(base, "bulk-tool"), os.path.join(base, "tools", TOOL_DIR)):
        if os.path.isfile(os.path.join(path, TOOL_FILES[0])):
            return path
    return ""


def tool_zip(extra: dict[str, bytes] | None = None) -> bytes:
    """The installer as .zip; extra = more files, or other contents for its own files."""
    folder, files = tool_folder(), {}
    for name in TOOL_FILES:
        with open(os.path.join(folder, name), "rb") as fh:
            data = fh.read().replace(b"\r\n", b"\n")
        files[name] = data.replace(b"\n", b"\r\n") if name.endswith(".bat") else data
    files.update(extra or {})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(f"{TOOL_DIR}/{name}", data)
    return buf.getvalue()


def attached_scripts(data: dict, files: dict) -> tuple[dict[str, bytes], str]:
    """Fallback scripts attached on the page (fields fb_file__N, fb_on__N, fb_os__N, fb_hosts__N) ->
    ({path in the kit: contents}, sections for fallback.ini). ValueError when one cannot be used."""
    out: dict[str, bytes] = {}
    ini = configparser.ConfigParser(interpolation=None)
    rows = sorted((k for k in files if re.fullmatch(r"fb_file__\d{1,4}", k)), key=lambda k: int(k[9:]))
    if len(rows) > MAX_SCRIPTS:
        raise ValueError(f"At most {MAX_SCRIPTS} fallback scripts.")
    for key in rows:
        n = key[9:]
        filename, body = files[key]
        name = re.sub(r"[^A-Za-z0-9._-]+", "-", os.path.basename(filename.replace("\\", "/"))).strip("-.") or "script.sh"
        if len(body) > MAX_SCRIPT or b"\0" in body:
            raise ValueError(f"Fallback script {name}: must be a text file of at most 1 MB.")
        stages = data.get(f"fb_on__{n}[]") or ["any"]
        if any(s not in FAIL_ON for s in stages):
            raise ValueError(f"Fallback script {name}: unknown condition.")
        stem, ext = os.path.splitext(name)
        i = 1
        while f"fallback/{name}".lower() in {x.lower() for x in (*out, *TOOL_FILES)}:
            i += 1
            name = f"{stem}-{i}{ext}"
        out[f"fallback/{name}"] = body
        # one line each: a line break would end the value and could start another section
        ini[name] = {"script": name, "on": ", ".join(stages),
                     **{f: " ".join(str(data.get(f"fb_{f}__{n}", "")).split())[:500] for f in ("os", "hosts")}}
    text = io.StringIO()
    ini.write(text)
    return out, text.getvalue()


@router.get("/bulk-enroll/tool")
def download_tool(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = Access(user, db)
    if not _manageable(acc) and not acc.can_see_module():
        raise PermissionDenied("Missing permission: ruddho.hosts.manage (or a scoped manage grant)")
    if not tool_folder():
        flash(request, "The bulk installer is not in this portal's image. Run sudo ./install.sh again.", "danger")
        return back("/ruddho/bulk-enroll")
    return Response(tool_zip(), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="nirbaak-bulk-installer-{config.version}.zip"'})


@router.get("/bulk-enroll")
def bulk_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = Access(user, db)
    hosts = _manageable(acc)
    if not hosts and not acc.can_see_module():
        raise PermissionDenied("Missing permission: ruddho.hosts.manage (or a scoped manage grant)")
    return render(request, "ruddho/bulk_enroll.html", {
        "hosts": hosts, "ttl": ENROLL_TTL_HOURS, "public_url": config.public_url, "fail_on": FAIL_ON,
        "awaiting": sum(1 for h in hosts if h.status == "pending")})


@router.post("/bulk-enroll")
async def bulk_tokens(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data, files = await form_with_files(request)
    ids = data.get("ids[]", [])
    ids = {int(i) for i in ([ids] if isinstance(ids, str) else ids) if str(i).isdigit()}
    acc = Access(user, db)
    hosts = [h for h in _manageable(acc) if h.id in ids]
    if not hosts:
        flash(request, "Tick at least one host.", "warning")
        return back("/ruddho/bulk-enroll")
    kit = data.get("what") == "kit"
    scripts: dict[str, bytes] = {}
    rules = ""
    if kit:   # everything that can go wrong comes before the new tokens
        if not tool_folder():
            flash(request, "The bulk installer is not in this portal's image. Run sudo ./install.sh again.", "danger")
            return back("/ruddho/bulk-enroll")
        try:
            scripts, rules = attached_scripts(data, files)
        except ValueError as exc:
            flash(request, str(exc), "danger")
            return back("/ruddho/bulk-enroll")
    buf = io.StringIO()
    now = utcnow()
    buf.write(f"# IlmAIS Fortify enrollment tokens - SECRET, one-time, valid {ENROLL_TTL_HOURS} h. Generated "
              f"{now:%Y-%m-%d %H:%M} UTC by {user.email} on {config.public_url}\n")
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["name", "ip", "token", "expires_utc", "ssh_port", "ssh_user"])
    for h in hosts:
        token = new_enroll_token(h)
        w.writerow([h.name, h.ip, token, h.enroll_expires.isoformat(timespec="seconds"), "", ""])
    names = ", ".join(h.name for h in hosts)
    log(db, request, user, "host.enroll_token_bulk", f"{len(hosts)} host(s)",
        ("bulk enrollment kit" + (f" with fallback script(s) {', '.join(x[9:] for x in scripts)}" if scripts else "")
         if kit else "bulk enrollment CSV") + f"; previous agent keys revoked on enroll: {names}"[:700])
    db.commit()
    if kit:
        csv_name = f"nirbaak-enrollment-{now:%Y%m%d-%H%M}.csv"
        extra = {csv_name: buf.getvalue().encode("utf-8"), **scripts,
                 "kit.json": json.dumps({"portal": config.public_url, "tokens": csv_name}, indent=1).encode()}
        if rules:   # the attached scripts come before the ones the tool brings along
            with open(os.path.join(tool_folder(), "fallback", "fallback.ini"), encoding="utf-8") as fh:
                extra["fallback/fallback.ini"] = ("# attached in the portal\n" + rules + fh.read()).encode("utf-8")
        return Response(tool_zip(extra), media_type="application/zip", headers={
            "Content-Disposition": f'attachment; filename="nirbaak-bulk-kit-{now:%Y%m%d-%H%M}.zip"',
            "Cache-Control": "no-store"})
    return Response(buf.getvalue().encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition":
                             f'attachment; filename="nirbaak-enrollment-{now:%Y%m%d-%H%M}.csv"',
                             "Cache-Control": "no-store"})
