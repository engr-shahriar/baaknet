"""Resolved alerts (3.40.0).

When an alert email reports a problem that a later event can show to be fixed (agent offline -> back online, no
DROP -> DROP back, a failed apply -> apply ok, ...), the problem events keep alert_ref = "a<first event id>".
When the fixing event arrives, resolve() marks them resolved_at / resolved_by, sends a RESOLVED email with the
SAME subject as the alert (the subject is "{prefix} {severity}: {host}", so it goes with the original severity) to
the same people, and turns the alert's bell notifications green (Notification.ref == alert_ref).
Setting notify_resolved (default on) switches the email off; the bell turns green anyway.
"""
from __future__ import annotations

import datetime as dt

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models import HostEvent, Notification, utcnow

# problem event type -> event types that show it is fixed
FIXED_BY: dict[str, tuple[str, ...]] = {
    "offline": ("online",),
    "agent_stopped": ("agent_started", "online"),
    "agent_disabled": ("agent_started",),
    "no_drop": ("drop_back", "baseline_drop_added", "auto_restored", "apply_ok"),
    "flushed": ("auto_restored", "managed_restored", "managed_enforced", "apply_ok"),
    "managed_tampered": ("managed_restored", "managed_enforced", "auto_restored", "apply_ok"),
    "apply_failed": ("apply_ok",),
    "raw_rule_refused": ("raw_rules_ok",),   # 3.48.0
    "fw_conflict": ("fw_conflict_gone",),    # 3.62.0
    "auto_restore_failed": ("auto_restored", "drop_back", "apply_ok"),
    "restore_unavailable": ("auto_restored", "drop_back", "apply_ok"),
    "agent_upgrade_failed": ("agent_upgraded",),
    "agent_rename_failed": ("agent_renamed",),
}
FIXES: dict[str, set[str]] = {}
for _problem, _fixers in FIXED_BY.items():
    for _f in _fixers:
        FIXES.setdefault(_f, set()).add(_problem)
LOOK_BACK_DAYS = 30
RANK = {"critical": 2, "warning": 1}


def mark_alerted(db: Session, events: list) -> str:
    """Called by core.queue_alert for the events of one alert email. Problem events get an alert_ref. Returns the
    ref for the bell notifications: only when every warning / critical event of the alert can be fixed (else a
    green bell would hide a problem that stays)."""
    problems = [e for e in events if e.type in FIXED_BY and e.severity in RANK]
    if not problems:
        return ""
    db.flush()
    ref = f"a{min(e.id for e in problems)}"
    for e in problems:
        e.alert_ref = ref
    serious = [e for e in events if e.severity in RANK]
    return ref if all(e.type in FIXED_BY for e in serious) else ""


def _ago(a: dt.datetime, b: dt.datetime) -> str:
    s = max(0, int((b - a).total_seconds()))
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return " ".join(x for x in (f"{d}d" if d else "", f"{h}h" if h else "", f"{m}m" if m else "", f"{s}s") if x) if (d or h or m or s) else "0s"


def resolve(db: Session, host, new_events: list) -> set:
    """Mark the host's open problems that these new events fix; email RESOLVED and turn their bells green.
    Returns the fixing events of severity info that fixed something (the caller leaves them out of its own
    INFO email: the RESOLVED email already tells it)."""
    from ...core import fmt_ts, get_bool, queue_host_mail
    fixers = [e for e in new_events if e.type in FIXES]
    if not fixers:
        return set()
    db.flush()
    since = utcnow() - dt.timedelta(days=LOOK_BACK_DAYS)
    open_ = db.scalars(select(HostEvent).where(HostEvent.host_id == host.id, HostEvent.alert_ref != "",
                                               HostEvent.resolved_at.is_(None), HostEvent.ts >= since)
                       .order_by(HostEvent.id)).all()
    if not open_:
        return set()
    done: list[tuple[HostEvent, HostEvent]] = []
    used = set()
    for f in fixers:
        for p in open_:
            if p.resolved_at is None and p.type in FIXES[f.type] and p.id < (f.id or 10**12):
                p.resolved_at = f.ts or utcnow()
                p.resolved_by = f"{f.type}: {f.message}"[:255]
                done.append((p, f))
                used.add(f)
    if not done:
        return set()
    db.flush()   # the session has autoflush off: the "still open" query below must see resolved_at
    # green bells: every problem of that alert is fixed now
    for ref in {p.alert_ref for p, _ in done}:
        if db.scalar(select(HostEvent.id).where(HostEvent.alert_ref == ref, HostEvent.resolved_at.is_(None)).limit(1)):
            continue
        for n in db.scalars(select(Notification).where(Notification.ref == ref)):
            n.severity = "success"
            if not n.title.startswith("RESOLVED"):
                n.title = ("RESOLVED · " + n.title)[:255]
            fixed = "; ".join(sorted({f"{f.type}: {f.message}" for p, f in done if p.alert_ref == ref}))
            n.body = (f"Resolved {fmt_ts(utcnow())} by {fixed}\n\n" + (n.body or ""))[:4000]
    # one RESOLVED email per original severity, so it lands in the same thread as the alert
    if get_bool(db, "notify_resolved"):
        for sev in sorted({p.severity for p, _ in done}, key=lambda s: -RANK.get(s, 0)):
            items = [(p, f) for p, f in done if p.severity == sev]
            title = "RESOLVED: " + "; ".join(dict.fromkeys(f"{p.type.upper()}: {p.message}" for p, _ in items))
            lines = []
            for p, f in items:
                lines += [f"[RESOLVED] {p.type}: {p.message}",
                          f"  Raised  : {fmt_ts(p.ts)}",
                          f"  Fixed   : {fmt_ts(p.resolved_at)} (after {_ago(p.ts, p.resolved_at)})",
                          f"  Fixed by: {f.type}: {f.message}" + (f" ({f.actor})" if f.actor else ""), ""]
            queue_host_mail(db, host, sev, title[:240], actor=next((f.actor for _, f in items if f.actor), "-"),
                            action="None. The problem reported earlier in this thread is fixed.",
                            events="\n".join(lines), bell_rules=False)
    return {f for f in used if f.severity == "info"}
