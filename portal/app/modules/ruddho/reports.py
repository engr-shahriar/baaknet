"""Host report (3.43.0): a CSV with one host per line and the columns the user picks, emailed by the worker.
Hardening report (3.53.0): checks with suggestions, user accounts and last logins (hardening.py), same delivery.

  GET  /ruddho/reports              pick hosts (online / offline / pending, host groups, single hosts), columns, emails
  POST /ruddho/reports              queue a report (hosts are fixed now: only hosts the requester may see)
  GET  /ruddho/reports/{id}.csv     download a finished report (its creator, or ruddho.hosts.view holders)
  GET  /ruddho/hardening            the same for the hardening report; POST queues it and asks the agents for fresh facts
  GET  /ruddho/hardening/{id}       read a finished hardening report in the portal
  GET  /ruddho/hardening/{id}/{part}.csv   download one of its files

The worker (worker.py -> run_reports) builds the CSV from what the portal already knows (agent status of the last
sync, baseline, applied policies, ...), stores it in br_host_reports.csv_text, emails it as an attachment to the
given addresses and rings the requester's bell. Old reports are deleted by retention.py (keep_host_reports_days).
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
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core import get_int
from ...db import get_db
from ...models import Host, HostEvent, HostGroup, HostReport, User, utcnow
from ...web import PermissionDenied, current_user, flash, form_data, render
from . import baseline as bl
from . import hardening as hd
from .access import Access
from .agent_api import agent_supports_security
from .fwbackend import effective as fw_effective
from .routes import back, log

router = APIRouter(prefix="/ruddho")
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
    ("fw_type", "Firewall type", "Firewall", lambda h, c: fw_effective(h)),   # 3.62.0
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
    """Worker: build and email queued reports."""
    from ...config import config
    from ...core import notify, queue_email
    for rep in db.scalars(select(HostReport).where(HostReport.status == "queued").order_by(HostReport.id).limit(50)).all():
        try:
            if rep.kind == "hardening":
                if _waiting(db, rep):
                    continue
                _finish_hardening(db, rep)
                db.commit()
                continue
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
            hard = rep.kind == "hardening"
            notify(db, [rep.created_by], "warning", f"{'Hardening' if hard else 'Host'} report #{rep.id} failed", str(exc)[:500],
                   "/ruddho/hardening" if hard else "/ruddho/reports", module="ruddho")
        db.commit()


HARDENING_WAIT = dt.timedelta(minutes=6)   # hosts that did not answer by then are reported with what is known


def _waiting(db: Session, rep: HostReport) -> bool:
    """True while an online host still has to send the facts this report asked for."""
    if utcnow() - rep.created_at > HARDENING_WAIT:
        return False
    ids, statuses = json.loads(rep.host_ids_json or "[]"), (rep.statuses or "").split(",")
    return any(h.status == "online" and "online" in statuses and agent_supports_security(h)
               and (h.security_at is None or h.security_at < rep.created_at)
               for h in db.scalars(select(Host).where(Host.id.in_(ids))))


def hardening_file(rep: HostReport, part: str) -> str:
    from ...core import to_local
    return f"songjom-{hd.PARTS[part][1]}-{rep.id}-{to_local(rep.created_at)[0]:%Y%m%d-%H%M}.csv"


def _finish_hardening(db: Session, rep: HostReport) -> None:
    from ...config import config
    from ...core import notify, queue_email
    files, t = hd.build(db, rep)
    rep.files_json, rep.host_count, rep.status, rep.finished_at = json.dumps(files), t["hosts"], "done", utcnow()
    found = f"{t['high']} high, {t['medium']} medium, {t['low']} low" if "checks" in files else ""
    rep.summary = "; ".join(x for x in (found, f"{t['no_data']} host(s) without data" if t["no_data"] else "") if x)
    link = f"{config.public_url}/ruddho/hardening/{rep.id}"
    lines = [f"EVENT    : Hardening report #{rep.id}: {t['hosts']} host(s)" + (f", findings: {found}" if found else ""),
             f"WHO      : {rep.created_by}",
             "ACTION   : " + ("Start with the high findings; each line of the hardening-checks CSV says what to do." if t["high"]
                              else "Read the report, or open the attached CSV files in Excel or LibreOffice."),
             f"LINK     : {link}", "", f"Hosts    : {rep.scope_text}", f"Status   : {rep.statuses.replace(',', ', ')}",
             f"Requested: {_ts(rep.created_at)}", "", "Attached files"]
    lines += [f"  {hardening_file(rep, p)}: {hd.PARTS[p][2]}" for p in files]
    if "checks" in files:
        if t["top"]:
            lines += ["", f"High findings ({len(t['top'])})"]
            lines += [f"  {name}: {c.title}. {c.finding}" for name, c in t["top"][:40]]
            if len(t["top"]) > 40:
                lines.append(f"  ... and {len(t['top']) - 40} more in the CSV")
        lines += ["", "Findings per host (high / medium / low)"]
        lines += [f"  {name}: {n['high']} / {n['medium']} / {n['low']}" + (f"  ({why})" if why else "") for name, n, why in t["per_host"][:100]]
        if len(t["per_host"]) > 100:
            lines.append(f"  ... and {len(t['per_host']) - 100} more hosts")
    lines += ["", "The agents only read; nothing was changed on any host. This report names accounts and weak points: pass it on with care."]
    emails = [e for e in (rep.emails or "").split(",") if e]
    if emails:
        queue_email(db, f"Hardening report #{rep.id}: {t['hosts']} host(s)", "\n".join(lines), to=emails, module="ruddho",
                    files=[(hardening_file(rep, p), "text/csv", ("\ufeff" + text).encode("utf-8")) for p, text in files.items()])
    notify(db, [rep.created_by], "warning" if t["high"] else "success", f"Hardening report #{rep.id} is ready ({t['hosts']} host(s))",
           "; ".join(x for x in (f"Findings: {found}" if found else "", "Emailed to " + ", ".join(emails) if emails else "") if x),
           f"/ruddho/hardening/{rep.id}", module="ruddho")


# ------------------------------------------------------------------ pages
def _acc(user, db) -> Access:
    acc = Access(user, db)
    if not ("ruddho.hosts.view" in acc.perms or acc.has_grants):
        raise PermissionDenied("Missing permission: ruddho.hosts.view (or a scoped grant on some hosts)")
    return acc


def _ids(v) -> set[int]:
    v = v if isinstance(v, list) else ([v] if v else [])
    return {int(x) for x in v if str(x).isdigit()}


def _page_ctx(db: Session, user: User, acc: Access, kind: str) -> dict:
    """What both report pages show: hosts to pick, recent reports of this kind, the user's last one."""
    hosts = acc.visible_hosts()
    hidset = {h.id for h in hosts}
    groups = [g for g in db.scalars(select(HostGroup).order_by(HostGroup.name)) if any(h.id in hidset for h in g.hosts)]
    q = select(HostReport).where(HostReport.kind == kind).order_by(HostReport.id.desc()).limit(50)
    if "ruddho.hosts.view" not in acc.perms:
        q = q.where(HostReport.created_by == user.email)
    reports = db.scalars(q).all()
    last = next((r for r in reports if r.created_by == user.email), None)
    return {"hosts": hosts, "groups": groups, "counts": {s: sum(1 for h in hosts if h.status == s) for s in STATUSES},
            "reports": reports, "last": last, "emails": last.emails.replace(",", ", ") if last and last.emails else
            user.email if EMAIL_RE.match(user.email) else "",   # the local admin@local has no mailbox
            "keep_days": get_int(db, "keep_host_reports_days", 30)}


@router.get("/reports")
def reports_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ctx = _page_ctx(db, user, _acc(user, db), "host")
    return render(request, "ruddho/reports.html", {
        **ctx, "col_groups": column_groups(), "default_cols": DEFAULT_COLUMNS,
        "chosen": json.loads(ctx["last"].columns_json) if ctx["last"] else DEFAULT_COLUMNS,
        "col_names": lambda r: [COL[k][0] for k in json.loads(r.columns_json or "[]") if k in COL]})


def _picked(db: Session, acc: Access, data: dict, errors: list[str]) -> tuple[list[Host], str, list[str], list[str]]:
    """Hosts, their description in words, statuses and email addresses of a posted report form; problems go to errors."""
    visible = acc.visible_hosts()
    statuses = [s for s in STATUSES if data.get(f"st_{s}")]
    emails = [e.strip() for e in re.split(r"[,;\s]+", str(data.get("emails") or "")) if e.strip()]
    bad = [e for e in emails if not EMAIL_RE.match(e)]
    if not statuses:
        errors.append("Tick at least one of online / offline / pending.")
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
    return chosen, scope, statuses, emails


@router.post("/reports")
async def reports_queue(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    acc = _acc(user, db)
    cols = [k for k in (data.get("cols[]") or []) if k in COL] if isinstance(data.get("cols[]"), list) else \
        [k for k in [data.get("cols[]")] if k in COL]
    errors: list[str] = []
    chosen, scope, statuses, emails = _picked(db, acc, data, errors)
    if not cols:
        errors.append("Tick at least one column.")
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
    if not rep or rep.kind != "host" or rep.status != "done" or (rep.created_by != user.email and "ruddho.hosts.view" not in acc.perms):
        raise PermissionDenied("This report does not exist, is not ready yet, or is not yours.")
    return Response(("﻿" + (rep.csv_text or "")).encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition":
                             f'attachment; filename="{file_name(rep)}"',
                             "Cache-Control": "no-store"})


# ------------------------------------------------------------------ hardening report (3.53.0)
@router.get("/hardening")
def hardening_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ctx = _page_ctx(db, user, _acc(user, db), "hardening")
    last = ctx["last"]
    return render(request, "ruddho/hardening.html", {
        **ctx, "parts": hd.PARTS, "chosen": json.loads(last.columns_json) if last else list(hd.PARTS),
        "only_warn": bool(last and json.loads(last.options_json or "{}").get("only_warn")),
        "need_version": ".".join(map(str, hd.SECURITY_AGENT_MIN)),
        "old": [h for h in ctx["hosts"] if h.status != "pending" and not agent_supports_security(h)],
        "part_names": lambda r: [hd.PARTS[p][0] for p in json.loads(r.columns_json or "[]") if p in hd.PARTS],
        "part_keys": lambda r: [p for p in json.loads(r.columns_json or "[]") if p in hd.PARTS]})


@router.post("/hardening")
async def hardening_queue(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    acc = _acc(user, db)
    errors: list[str] = []
    chosen, scope, statuses, emails = _picked(db, acc, data, errors)
    parts = [p for p in hd.PARTS if data.get(f"part_{p}")]
    if not parts:
        errors.append("Tick at least one part of the report.")
    if errors:
        flash(request, " ".join(errors), "danger")
        return back("/ruddho/hardening")
    now = utcnow().replace(microsecond=0)   # the database keeps whole seconds: "answered after this" must stay true
    rep = HostReport(kind="hardening", created_at=now, created_by=user.email, scope_text=scope[:1000],
                     host_ids_json=json.dumps([h.id for h in chosen]), statuses=",".join(statuses), columns_json=json.dumps(parts),
                     options_json=json.dumps({"only_warn": bool(data.get("only_warn"))}), emails=",".join(emails)[:4000])
    db.add(rep)
    asked = [h for h in chosen if h.status == "online" and "online" in statuses and agent_supports_security(h)]
    for h in asked:
        h.security_wanted_at = now
    db.flush()
    log(db, request, user, "host.hardening_report", f"report #{rep.id}",
        f"{scope[:300]}; status {','.join(statuses)}; {', '.join(parts)}; {len(asked)} host(s) asked; to {', '.join(emails)}"[:1000])
    db.commit()
    flash(request, f"Hardening report #{rep.id} is being made: {len(asked)} host(s) are being checked now. It is emailed to "
                   f"{', '.join(emails)}, usually within 2 minutes (at most about 6 when a host does not answer), and appears below.", "success")
    return back(f"/ruddho/hardening#r{rep.id}")


def _hardening_report(rid: int, user: User, db: Session) -> tuple[HostReport, dict[str, str]]:
    acc = _acc(user, db)
    rep = db.get(HostReport, rid)
    if not rep or rep.kind != "hardening" or rep.status != "done" or \
            (rep.created_by != user.email and "ruddho.hosts.view" not in acc.perms):
        raise PermissionDenied("This report does not exist, is not ready yet, or is not yours.")
    return rep, json.loads(rep.files_json or "{}")


VIEW_ROWS = 3000   # lines per table on the page; the CSV has them all


@router.get("/hardening/{rid:int}")
def hardening_view(request: Request, rid: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    rep, files = _hardening_report(rid, user, db)
    tables = {}
    for p, text in files.items():
        if p in hd.PARTS:
            rows = list(csv.reader(io.StringIO(text)))
            tables[p] = {"head": rows[0], "rows": rows[1:VIEW_ROWS + 1], "more": max(0, len(rows) - 1 - VIEW_ROWS)}
    return render(request, "ruddho/hardening_view.html", {"rep": rep, "tables": tables, "parts": hd.PARTS})


@router.get("/hardening/{rid:int}/{part}.csv")
def hardening_download(rid: int, part: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    rep, files = _hardening_report(rid, user, db)
    if part not in hd.PARTS or part not in files:
        raise PermissionDenied("This file is not part of the report.")
    return Response(("\ufeff" + files[part]).encode("utf-8"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{hardening_file(rep, part)}"', "Cache-Control": "no-store"})
