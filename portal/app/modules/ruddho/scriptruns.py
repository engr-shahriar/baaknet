"""Preset scripts run on several hosts (3.19.0): the worker closes a run when every host has answered (or the
command expired / got lost) and emails the results, one section per host or one email per host."""
from __future__ import annotations

import datetime as dt

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import config
from ...core import local_time, notify, queue_email
from ...models import HostCommand, ScriptRun, utcnow
from .agent_api import command_state

GIVE_UP_HOURS = 3          # a run still not finished after this is closed with what it has
OUTPUT_PER_HOST = 60000    # characters of output per host x script in the email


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
            if run.per_host:
                for cs in by_host.values():
                    h = cs[0].host
                    bad = sum(1 for c in cs if not (states[c.id] == "done" and c.exit_code == 0))
                    queue_email(db, f"Script run #{run.id} on {h.name}: {run.scripts}" + (f" ({bad} failed)" if bad else ""),
                                summary + "\n" + "\n".join(_block(c, states[c.id], fmt) for c in cs), to=to)
            else:
                body = summary + "\nHosts: " + ", ".join(cs[0].host.name for cs in by_host.values()) + "\n\n"
                body += "\n".join(_block(c, states[c.id], fmt) for cs in by_host.values() for c in cs)
                queue_email(db, f"Script run #{run.id}: {run.scripts} on {run.host_count} host(s) ({ok}/{len(cmds)} OK)",
                            body, to=to)
        notify(db, [run.created_by], "success" if ok == len(cmds) else "warning",
               f"Script run #{run.id} finished: {ok}/{len(cmds)} OK", f"{run.scripts} on {run.host_count} host(s)",
               f"/ruddho/scripts/runs/{run.id}", module="ruddho")
        n += 1
    db.commit()
    return n
