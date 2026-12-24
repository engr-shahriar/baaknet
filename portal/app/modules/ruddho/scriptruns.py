"""Preset scripts run on several hosts (3.19.0): the worker closes a run when every host has answered (or the
command expired / got lost) and emails the results: one section per host, one email per host, or (3.22.0) one
comparison email with a table, a row per script and a column per host."""
from __future__ import annotations

import csv
import datetime as dt
import io
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import config
from ...core import local_time, notify, queue_email
from ...models import HostCommand, ScriptRun, utcnow
from .agent_api import command_state
from .hardening import cell as cell_text   # no Excel formulas from host output

GIVE_UP_HOURS = 3          # a run still not finished after this is closed with what it has
OUTPUT_PER_HOST = 60000    # characters of output per host x script in the email
OUTPUT_PER_CELL = 4000     # characters per cell of the comparison table (the results page has everything)
STATE_TEXT = {"expired": "NOT RUN (agent did not pick it up)", "lost": "NO ANSWER", "waiting": "NOT RUN yet",
              "running": "STILL RUNNING"}


def compare_grid(cmds, states):
    """(scripts, hosts, {(script, host_id): HostCommand}) in the order they were queued."""
    scripts, hosts, cell = [], [], {}
    for c in cmds:
        if c.script_name not in scripts:
            scripts.append(c.script_name)
        if c.host not in hosts:
            hosts.append(c.host)
        cell[(c.script_name, c.host_id)] = c
    return scripts, hosts, cell


def _cell_text(c, st) -> tuple[str, str]:
    """(status line, output) of one table cell."""
    if c is None:
        return "-", ""
    if st != "done":
        return STATE_TEXT.get(st, st), ""
    out = (c.output or "").rstrip() or "(no output)"
    if len(out) > OUTPUT_PER_CELL:
        out = out[:OUTPUT_PER_CELL] + f"\n… (cut: {len(c.output):,} characters, see the results page)"
    return f"exit code {c.exit_code}", out


def compare_email(run, cmds, states, summary: str, link: str) -> tuple[str, str]:
    """Text and HTML of the comparison email: rows = scripts, columns = hosts, cell = exit code + output."""
    import html as h
    scripts, hosts, cell = compare_grid(cmds, states)
    text = [summary, "Comparison: one block per script, the hosts side by side.", ""]
    for sn in scripts:
        text.append(f"########## Script: {sn}")
        for ho in hosts:
            c = cell.get((sn, ho.id))
            head, out = _cell_text(c, states.get(c.id) if c else None)
            text.append(f"----- {ho.name} ({ho.ip}) · {head}")
            if out:
                text.append(out)
        text.append("")
    th = "padding:6px 8px;border:1px solid #d5dae1;background:#0f3d4c;color:#fff;text-align:left;vertical-align:top"
    td = "padding:6px 8px;border:1px solid #d5dae1;vertical-align:top;font-size:12px"
    out = ["<!doctype html><html><body style=\"margin:0;padding:16px;background:#f4f6f8;font:14px Arial,sans-serif\">",
           "<div style=\"background:#fff;border:1px solid #e3e6ea;border-radius:8px;overflow:auto\">",
           "<div style=\"padding:10px 16px;background:#070b18;color:#fff;font-weight:600\">"
           "<span style=\"color:#e5262f;font-weight:800\">&#2476;&#2494;&#2453;</span> SHOILI &middot; "
           f"Script run #{run.id}: comparison</div>",
           "<div style=\"padding:12px 16px;white-space:pre-wrap\">" + h.escape(summary).replace(
               h.escape(link), f'<a href="{h.escape(link)}">{h.escape(link)}</a>') + "</div>",
           "<table style=\"border-collapse:collapse;margin:0 16px 16px\"><tr>"
           f"<th style=\"{th}\">Script</th>" + "".join(
               f"<th style=\"{th}\">{h.escape(ho.name)}<div style=\"font-weight:400;font-size:11px\">{h.escape(ho.ip)}</div></th>"
               for ho in hosts) + "</tr>"]
    for sn in scripts:
        row = [f"<td style=\"{td};font-weight:700;background:#f1f4f7\">{h.escape(sn)}</td>"]
        for ho in hosts:
            c = cell.get((sn, ho.id))
            st = states.get(c.id) if c else None
            head, body = _cell_text(c, st)
            good = st == "done" and c.exit_code == 0
            color = "#166534" if good else "#991b1b"
            row.append(f"<td style=\"{td}\"><div style=\"color:{color};font-weight:600\">{h.escape(head)}</div>"
                       + (f"<pre style=\"margin:4px 0 0;font:11px/1.35 Consolas,Menlo,monospace;white-space:pre-wrap;"
                          f"min-width:26em;max-width:60em\">{h.escape(body)}</pre>" if body else "") + "</td>")
        out.append("<tr>" + "".join(row) + "</tr>")
    out.append("</table></div></body></html>")
    return "\n".join(text), "".join(out)


CSV_CELL = 32000   # Excel holds at most 32,767 characters per cell: longer output goes on in the next row
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _parts(text: str) -> list[str]:
    """Output as CSV cells: colour codes and control characters out, in pieces that fit an Excel cell."""
    text = ANSI_RE.sub("", text or "").replace("\r\n", "\n").replace("\r", "\n").rstrip()
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    return [text[i:i + CSV_CELL] for i in range(0, len(text), CSV_CELL)] or [""]


def list_csv(cmds, states, fmt) -> str:
    """3.54.0: the List view: one row per host and script (more rows, numbered in Part, when the output is very long)."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["Host", "IP", "Script", "State", "Exit code", "Finished", "Part", "Output"])
    for c in cmds:
        parts = _parts(c.output)
        for i, part in enumerate(parts, 1):
            w.writerow([cell_text(x) for x in (c.host.name, c.host.ip, c.script_name, states[c.id])]
                       + ["" if c.exit_code is None else c.exit_code, fmt(c.done_at) if c.done_at else "",
                          f"{i} of {len(parts)}" if len(parts) > 1 else "", cell_text(part)])
    return buf.getvalue()


def compare_csv(cmds, states) -> str:
    """3.54.0: the Compare view: a row per script, a column per host; cell = exit code (or why there is none) + output."""
    scripts, hosts, grid = compare_grid(cmds, states)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["Script"] + [cell_text(f"{h.name} ({h.ip})") for h in hosts])
    for sn in scripts:
        cols = []
        for h in hosts:
            c = grid.get((sn, h.id))
            if c is None:
                cols.append(["-"])
                continue
            st = states[c.id]
            head = f"exit code {c.exit_code}" if st == "done" else STATE_TEXT.get(st, st)
            parts = _parts(c.output)
            cols.append([head + ("\n" + parts[0] if parts[0] else "")] + parts[1:])
        for i in range(max(len(x) for x in cols)):
            w.writerow([cell_text(sn) + (f" (continued {i + 1})" if i else "")]
                       + [x[i] if i == 0 else cell_text(x[i]) if i < len(x) else "" for x in cols])
    return buf.getvalue()


def _block(c: HostCommand, st: str, fmt) -> str:
    head = f"===== {c.host.name} ({c.host.ip}) · script '{c.script_name}' · "
    if st == "done":
        head += f"exit code {c.exit_code} · finished {fmt(c.done_at)} ====="
        out = c.output or "(no output)"
        if len(out) > OUTPUT_PER_HOST:
            out = out[:OUTPUT_PER_HOST] + f"\n… (cut: {len(c.output):,} characters in all, see the results page)"
    else:
        head += {"expired": "NOT RUN: the agent did not pick it up (offline?)",
                 "lost": "NO ANSWER: picked up but no result came back",
                 "waiting": "NOT RUN yet (run closed)", "running": "STILL RUNNING (run closed)"}.get(st, st) + " ====="
        out = ""
    return head + ("\n" + out.rstrip() if out else "") + "\n"


def finish_runs(db: Session) -> int:
    n = 0
    for run in db.scalars(select(ScriptRun).where(ScriptRun.finished_at.is_(None))):
        cmds = db.scalars(select(HostCommand).where(HostCommand.run_id == run.id).order_by(HostCommand.id)).all()
        states = {c.id: command_state(c) for c in cmds}
        busy = any(v in ("waiting", "running") for v in states.values())
        if busy and utcnow() - run.created_at < dt.timedelta(hours=GIVE_UP_HOURS):
            continue
        run.finished_at = utcnow()
        link = f"{config.public_url}/ruddho/scripts/runs/{run.id}"
        ok = sum(1 for c in cmds if states[c.id] == "done" and c.exit_code == 0)
        summary = (f"Script run #{run.id}: {run.scripts} on {run.host_count} host(s), started by {run.created_by} "
                   f"at {local_time(db, run.created_at)}.\n{ok} of {len(cmds)} finished with exit code 0.\nResults page: {link}\n")
        to = [a for a in (run.email_to or "").split(",") if a]
        fmt = lambda when: local_time(db, when) if when else "-"  # noqa: E731
        if to:
            by_host: dict[int, list] = {}
            for c in cmds:
                by_host.setdefault(c.host_id, []).append(c)
            if (run.email_mode or "") == "compare":
                text, html = compare_email(run, cmds, states, summary, link)
                queue_email(db, f"Script run #{run.id} comparison: {run.scripts} on {run.host_count} host(s) "
                                f"({ok}/{len(cmds)} OK)", text, to=to, html=html, module="ruddho")
            elif run.per_host:
                for cs in by_host.values():
                    h = cs[0].host
                    bad = sum(1 for c in cs if not (states[c.id] == "done" and c.exit_code == 0))
                    queue_email(db, f"Script run #{run.id} on {h.name}: {run.scripts}" + (f" ({bad} failed)" if bad else ""),
                                summary + "\n" + "\n".join(_block(c, states[c.id], fmt) for c in cs), to=to, module="ruddho")
            else:
                body = summary + "\nHosts: " + ", ".join(cs[0].host.name for cs in by_host.values()) + "\n\n"
                body += "\n".join(_block(c, states[c.id], fmt) for cs in by_host.values() for c in cs)
                queue_email(db, f"Script run #{run.id}: {run.scripts} on {run.host_count} host(s) ({ok}/{len(cmds)} OK)",
                            body, to=to, module="ruddho")
        notify(db, [run.created_by], "success" if ok == len(cmds) else "warning",
               f"Script run #{run.id} finished: {ok}/{len(cmds)} OK", f"{run.scripts} on {run.host_count} host(s)",
               f"/ruddho/scripts/runs/{run.id}", module="ruddho")
        n += 1
    db.commit()
    return n
