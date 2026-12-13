"""Host report (3.43.0): a CSV with one host per line and the columns the user picks, emailed by the worker.

  GET  /ruddho/reports              pick hosts (online / offline / pending, host groups, single hosts), columns, emails
  POST /ruddho/reports              queue a report (hosts are fixed now: only hosts the requester may see)
  GET  /ruddho/reports/{id}.csv     download a finished report (its creator, or ruddho.hosts.view holders)

The worker (worker.py -> run_reports) builds the CSV from what the portal already knows (agent status of the last
sync, baseline, applied policies, ...), stores it in br_host_reports.csv_text, emails it as an attachment to the
given addresses and rings the requester's bell. Reports older than REPORT_KEEP_DAYS are deleted.
To add a column: add one entry to COLUMNS (key, label, group, function(host, ctx) -> text).
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
import re

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ...db import get_db
from ...models import Host, HostEvent, HostGroup, HostReport, User, utcnow
from ...web import PermissionDenied, current_user, flash, form_data, render
from . import baseline as bl
from .access import Access
from .routes import back, log

router = APIRouter(prefix="/ruddho")
REPORT_KEEP_DAYS = 30
STATUSES = ("online", "offline", "pending")
EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


# ------------------------------------------------------------------ helpers for the columns
def _size(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def _pct(used, total) -> str:
    try:
        return f"{100.0 * float(used) / float(total):.1f} %" if float(total) else ""
    except (TypeError, ValueError):
        return ""


def _yes(v) -> str:
    return "yes" if v else "no"


def _sys(c) -> dict:
    s = c["status"].get("system")
    return s if isinstance(s, dict) else {}


def _disks(c) -> list:
    return [d for d in _sys(c).get("disks") or [] if isinstance(d, dict)]


def _ifaces(c) -> list:
    return [i for i in c["status"].get("interfaces") or [] if isinstance(i, dict)]


def _chain(c, chain: str) -> str:
    return " | ".join(("" if r.get("on") else "[off] ") + ("[global] " if r.get("kind") == "global" else "") + bl.text(r)
                      for r in c["base"].get(chain, []))


def _policies(c, outdated_only=False) -> str:
    out = []
    for a in c["host"].assignments:
        if outdated_only and a.applied_version >= a.profile.version:
            continue
        out.append(f"{a.profile.name} v{a.applied_version}" + ("" if a.enabled else " (disabled)")
                   + (f" (v{a.profile.version} available)" if a.applied_version < a.profile.version and not outdated_only else ""))
    return "; ".join(out)


def _ts(v) -> str:
    from ...core import fmt_ts
    return fmt_ts(v) if v else ""


def file_name(rep: HostReport) -> str:
    from ...core import to_local
    return f"songjom-host-report-{rep.id}-{to_local(rep.created_at)[0]:%Y%m%d-%H%M}.csv"


def _sync(h) -> str:
    if h.status == "pending":
        return "-"
    return f"in sync r{h.applied_revision}" if h.applied_revision == h.desired_revision else \
        f"pending r{h.desired_revision} (has r{h.applied_revision})"


def _drop(c) -> str:
    st = c["status"]
    if "has_input_drop" not in st:
        return ""
    return "yes" + (f" (in {st['drop_chain']})" if st.get("drop_chain") else "") if st["has_input_drop"] else "NO"


def _end_in(h) -> str:
    return {"off": "off (no default DROP)", "always": "on: always DROP last"}.get(h.baseline_drop, "on: auto")


# key, label, group, value
COLUMNS: list[tuple[str, str, str, object]] = [
    ("name", "Host", "Host", lambda h, c: h.name),
    ("ip", "IP", "Host", lambda h, c: h.ip),
    ("description", "Description", "Host", lambda h, c: h.description),
    ("status", "Status", "Host", lambda h, c: h.status),
    ("groups", "Host groups", "Host", lambda h, c: "; ".join(g.name for g in h.groups)),
    ("last_seen", "Last seen", "Host", lambda h, c: _ts(h.last_seen)),
    ("enrolled_at", "Enrolled", "Host", lambda h, c: _ts(h.enrolled_at)),
    ("created", "Added (by)", "Host", lambda h, c: f"{_ts(h.created_at)} ({h.created_by})" if h.created_by else _ts(h.created_at)),
    ("muted", "Muted", "Host", lambda h, c: c["muted"]),
    ("open_alerts", "Open alerts", "Host", lambda h, c: str(c["open_alerts"])),
    ("hostname", "Hostname", "Agent", lambda h, c: h.hostname),
    ("os", "OS", "Agent", lambda h, c: h.os_info),
    ("agent_version", "Agent version", "Agent", lambda h, c: h.agent_version),
    ("agent_update", "Newer agent", "Agent", lambda h, c: c["agent_new"]),
    ("rules_state", "Rules state", "Agent", lambda h, c: _sync(h)),
    ("held", "Held for approval", "Agent", lambda h, c: _yes(h.held_desired_json)),
    ("input_policy", "INPUT policy", "Firewall", lambda h, c: c["status"].get("input_policy", "")),
    ("input_drop", "INPUT has DROP", "Firewall", lambda h, c: _drop(c)),
    ("managed_ok", "Managed chains", "Firewall",
     lambda h, c: "" if "managed_ok" not in c["status"] else ("intact" if c["status"]["managed_ok"] else "modified outside portal")),
    ("total_rules", "Total rules", "Firewall", lambda h, c: str(c["status"].get("total_rules", ""))),
    ("last_good", "Last good snapshot", "Firewall", lambda h, c: str(c["status"].get("last_good_at") or "")),
    ("last_change_by", "Last change by", "Firewall", lambda h, c: h.last_change_by),
    ("policies", "Applied whitelist policies", "Policies", lambda h, c: _policies(c)),
    ("policy_count", "Policy count", "Policies", lambda h, c: str(len(h.assignments))),
    ("policies_old", "Policies with a newer version", "Policies", lambda h, c: _policies(c, True)),
    ("iface_count", "Interfaces (count)", "System", lambda h, c: str(len(_ifaces(c))) if "interfaces" in c["status"] else ""),
    ("interfaces", "Interfaces", "System",
     lambda h, c: "; ".join(f"{i.get('name')}" + (f" ({i.get('state')})" if i.get("state") not in ("up", "unknown") else "")
                            + "".join(f" {ip}" for ip in i.get("ips") or []) for i in _ifaces(c))),
    ("cpu", "CPU cores", "System", lambda h, c: str(_sys(c).get("cpus", ""))),
    ("cpu_pct", "CPU use", "System", lambda h, c: f"{_sys(c)['cpu_pct']:.1f} %" if isinstance(_sys(c).get("cpu_pct"), (int, float)) else ""),
    ("load", "Load", "System", lambda h, c: " / ".join(str(x) for x in _sys(c).get("load") or [])),
    ("mem_total", "Memory", "System", lambda h, c: _size(_sys(c).get("mem_total")) if _sys(c) else ""),
    ("mem_pct", "Memory used", "System", lambda h, c: _pct(_sys(c).get("mem_used"), _sys(c).get("mem_total"))),
    ("swap", "Swap (used)", "System",
     lambda h, c: f"{_size(_sys(c)['swap_total'])} ({_pct(_sys(c).get('swap_used'), _sys(c)['swap_total'])})" if _sys(c).get("swap_total") else ""),
    ("storage", "Storage", "System", lambda h, c: _size(sum(d.get("size") or 0 for d in _disks(c))) if _disks(c) else ""),
    ("storage_pct", "Storage used", "System",
     lambda h, c: _pct(sum(d.get("used") or 0 for d in _disks(c)), sum(d.get("size") or 0 for d in _disks(c))) if _disks(c) else ""),
    ("disks", "Disks", "System",
     lambda h, c: "; ".join(f"{d.get('mount')} {_size(d.get('size'))} ({_pct(d.get('used'), d.get('size'))})" for d in _disks(c))),
    ("base_top", "BR_BASE_TOP_IN", "Baseline for filter",
     lambda h, c: ("on: " if h.base_top else "off: ") + _chain(c, "top")),
    ("base_end", "BR_BASE_END_IN", "Baseline for filter",
     lambda h, c: _end_in(h) + (": " + _chain(c, "end") if c["base"].get("end") else "")),
    ("base_out", "BR_BASE_TOP_OUT", "Baseline for filter", lambda h, c: _chain(c, "out")),
    ("base_switches", "Baseline switches", "Baseline for filter",
     lambda h, c: f"portal {_yes(h.base_portal)}, loopback {_yes(h.base_loopback)}, established {_yes(h.base_established)}, "
                  f"ICMP {_yes(h.base_icmp)}"),
    ("base_docker", "BR_BASE_DOCKER (Docker guard)", "Baseline for filter",
     lambda h, c: ("on" + (f", open: {h.base_docker_open}" if h.base_docker_open else "")) if h.base_docker else "off"),
]
COL = {k: (label, group, fn) for k, label, group, fn in COLUMNS}
DEFAULT_COLUMNS = ["name", "ip", "status", "hostname", "os", "agent_version", "input_policy", "input_drop", "total_rules",
                   "last_seen", "policies"]


def column_groups() -> list[tuple[str, list[tuple[str, str]]]]:
    out: dict[str, list] = {}
    for k, label, group, _ in COLUMNS:
        out.setdefault(group, []).append((k, label))
    return list(out.items())


# ------------------------------------------------------------------ build (worker)
def build_csv(db: Session, rep: HostReport) -> tuple[str, int]:
    from .agent_api import agent_outdated
    from .mutes import active, describe
    ids = set(json.loads(rep.host_ids_json or "[]"))
    statuses = set((rep.statuses or "").split(","))
    cols = [k for k in json.loads(rep.columns_json or "[]") if k in COL] or DEFAULT_COLUMNS
    hosts = [h for h in db.scalars(select(Host).order_by(Host.name)) if h.id in ids and h.status in statuses]
    glob = bl.load_global(db)
    since = utcnow() - dt.timedelta(days=30)
    open_alerts: dict[int, int] = {}
    for hid, in db.execute(select(HostEvent.host_id).where(HostEvent.alert_ref != "", HostEvent.resolved_at.is_(None),
                                                            HostEvent.ts >= since)):
        open_alerts[hid] = open_alerts.get(hid, 0) + 1
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow([COL[k][0] for k in cols])
    for h in hosts:
        ctx = {"host": h, "status": h.last_status if isinstance(h.last_status, dict) else {},
               "base": bl.load(h, glob), "open_alerts": open_alerts.get(h.id, 0),
               "agent_new": agent_outdated(h) if h.agent_version else "",
               "muted": "; ".join(describe(m) for m in active(db, h.id)) if "muted" in cols else ""}
        row = []
        for k in cols:
            try:
                v = COL[k][2](h, ctx)
            except Exception:  # noqa: BLE001 - one odd status value must not stop the report
                v = ""
            row.append("" if v is None else str(v))
        w.writerow(row)
    return buf.getvalue(), len(hosts)


def run_reports(db: Session) -> None:
    """Worker: build and email queued reports; delete old ones."""
    from ...config import config
    from ...core import notify, queue_email
    for rep in db.scalars(select(HostReport).where(HostReport.status == "queued").order_by(HostReport.id).limit(5)).all():
        try:
            text, n = build_csv(db, rep)
            rep.csv_text, rep.host_count, rep.status, rep.finished_at = text, n, "done", utcnow()
            stamp = _ts(rep.created_at)
            name = file_name(rep)
            cols = [COL[k][0] for k in json.loads(rep.columns_json or "[]") if k in COL]
            link = f"{config.public_url}/ruddho/reports/{rep.id}.csv"
            body = (f"EVENT    : Host report #{rep.id}: {n} host(s)\nWHO      : {rep.created_by}\n"
                    f"ACTION   : Open the attached CSV ({name}) in Excel or LibreOffice.\nLINK     : {link}\n\n"
                    f"Hosts    : {rep.scope_text}\nStatus   : {rep.statuses.replace(',', ', ')}\n"
                    f"Columns  : {', '.join(cols)}\nRequested: {stamp}\n\nOne host per line. The values are what the "
                    f"agents reported at their last sync.")
            emails = [e for e in (rep.emails or "").split(",") if e]
            if emails:
                queue_email(db, f"Host report #{rep.id}: {n} host(s)", body, to=emails, module="ruddho", attach=(name, text))
            notify(db, [rep.created_by], "success", f"Host report #{rep.id} is ready ({n} host(s))",
                   ("Emailed to " + ", ".join(emails)) if emails else "", f"/ruddho/reports#r{rep.id}", module="ruddho")
        except Exception as exc:  # noqa: BLE001
            rep.status, rep.error, rep.finished_at = "failed", str(exc)[:2000], utcnow()
            notify(db, [rep.created_by], "warning", f"Host report #{rep.id} failed", str(exc)[:500], "/ruddho/reports",
                   module="ruddho")
        db.commit()
    db.execute(delete(HostReport).where(HostReport.created_at < utcnow() - dt.timedelta(days=REPORT_KEEP_DAYS)))
    db.commit()


# ------------------------------------------------------------------ pages
def _acc(user, db) -> Access:
    acc = Access(user, db)
    if not ("ruddho.hosts.view" in acc.perms or acc.has_grants):
        raise PermissionDenied("Missing permission: ruddho.hosts.view (or a scoped grant on some hosts)")
    return acc


def _ids(v) -> set[int]:
    v = v if isinstance(v, list) else ([v] if v else [])
    return {int(x) for x in v if str(x).isdigit()}


@router.get("/reports")
def reports_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = _acc(user, db)
    hosts = acc.visible_hosts()
    hidset = {h.id for h in hosts}
    groups = [g for g in db.scalars(select(HostGroup).order_by(HostGroup.name)) if any(h.id in hidset for h in g.hosts)]
    q = select(HostReport).order_by(HostReport.id.desc()).limit(50)
    if "ruddho.hosts.view" not in acc.perms:
        q = q.where(HostReport.created_by == user.email)
    reports = db.scalars(q).all()
    last = next((r for r in reports if r.created_by == user.email), None)
    counts = {s: sum(1 for h in hosts if h.status == s) for s in STATUSES}
    return render(request, "ruddho/reports.html", {
        "hosts": hosts, "groups": groups, "counts": counts, "col_groups": column_groups(), "reports": reports,
        "chosen": json.loads(last.columns_json) if last else DEFAULT_COLUMNS,
        "emails": last.emails.replace(",", ", ") if last and last.emails else user.email,
        "default_cols": DEFAULT_COLUMNS, "keep_days": REPORT_KEEP_DAYS,
        "col_names": lambda r: [COL[k][0] for k in json.loads(r.columns_json or "[]") if k in COL]})


@router.post("/reports")
async def reports_queue(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    acc = _acc(user, db)
    visible = acc.visible_hosts()
    statuses = [s for s in STATUSES if data.get(f"st_{s}")]
    cols = [k for k in (data.get("cols[]") or []) if k in COL] if isinstance(data.get("cols[]"), list) else \
        [k for k in [data.get("cols[]")] if k in COL]
    emails = [e.strip() for e in re.split(r"[,;\s]+", str(data.get("emails") or "")) if e.strip()]
    bad = [e for e in emails if not EMAIL_RE.match(e)]
    errors = []
    if not statuses:
        errors.append("Tick at least one of online / offline / pending.")
    if not cols:
        errors.append("Tick at least one column.")
    if not emails:
        errors.append("Type at least one email address.")
    if bad:
        errors.append("Not an email address: " + ", ".join(bad))
    gids, hids = _ids(data.get("group_ids[]")), _ids(data.get("host_ids[]"))
    if gids or hids:
        picked = set(hids)
        names = []
        for g in db.scalars(select(HostGroup).where(HostGroup.id.in_(gids))) if gids else []:
            picked |= {h.id for h in g.hosts}
            names.append(f"group {g.name}")
        chosen = [h for h in visible if h.id in picked]
        names += [h.name for h in chosen if h.id in hids]
        scope = ", ".join(names)
    else:
        chosen, scope = visible, "all hosts"
    if not chosen:
        errors.append("None of the picked hosts is visible to you.")
    if errors:
        flash(request, " ".join(errors), "danger")
        return back("/ruddho/reports")
    rep = HostReport(created_by=user.email, scope_text=scope[:1000], host_ids_json=json.dumps([h.id for h in chosen]),
                     statuses=",".join(statuses), columns_json=json.dumps(cols), emails=",".join(emails)[:4000])
    db.add(rep)
    db.flush()
    log(db, request, user, "host.report", f"report #{rep.id}",
        f"{scope[:300]}; status {','.join(statuses)}; {len(cols)} column(s); to {', '.join(emails)}"[:1000])
    db.commit()
    flash(request, f"Host report #{rep.id} is being made. It is emailed to {', '.join(emails)} within a minute; "
                   f"it also appears below to download.", "success")
    return back(f"/ruddho/reports#r{rep.id}")


@router.get("/reports/{rid:int}.csv")
def report_download(rid: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    acc = _acc(user, db)
    rep = db.get(HostReport, rid)
    if not rep or rep.status != "done" or (rep.created_by != user.email and "ruddho.hosts.view" not in acc.perms):
        raise PermissionDenied("This report does not exist, is not ready yet, or is not yours.")
    return Response(("﻿" + (rep.csv_text or "")).encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition":
                             f'attachment; filename="{file_name(rep)}"',
                             "Cache-Control": "no-store"})
