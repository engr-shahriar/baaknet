"""Global baseline rules (3.30.0): IlmAIS Fortify -> Global baseline (/ruddho/baseline).

Rules added here go into BR_BASE_TOP_IN (filter / INPUT) or BR_BASE_TOP_OUT (filter / OUTPUT) of EVERY host:
the hosts there now, and every host added later (baseline.load merges them in). An edit reaches every host at
once (new desired revision; the agent applies it on its next poll). On a host page, users with the permission
ruddho.baseline.override may switch a global rule off or move it for that host only; "Enforce on all hosts"
takes those host changes back. Managing the global list needs ruddho.baseline.global.

Hosts held for approval keep their approved rules, but the global change is put into those approved rules too
(held_desired_json), so a global rule is enforced even there. No agent change: the agent gets a global rule as an
ordinary own baseline rule (agent 1.20.0+, as for own rules).
"""
from __future__ import annotations

import json
import types

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core import audit, get_bool, queue_email
from ...db import get_db
from ...models import Host, HostEvent, User
from ...rbac import user_permissions
from ...web import PermissionDenied, client_ip, current_user, flash, form_data, render
from . import baseline as bl
from .approvals import open_request
from .rules import RuleError, _base_rules, agent_supports_raw

router = APIRouter(prefix="/ruddho")
PAGE = "/ruddho/baseline"
MOVES = ("up", "down", "top", "bottom", "move")


def _back(anchor: str = "") -> RedirectResponse:
    return RedirectResponse(PAGE + anchor, 303)


def _can_view(user: User) -> bool:
    p = user_permissions(user)
    return bool({"ruddho.baseline.global", "ruddho.hosts.view", "ruddho.baseline.override"} & p)


def _need_manage(user: User) -> None:
    if "ruddho.baseline.global" not in user_permissions(user):
        raise PermissionDenied("Missing permission: ruddho.baseline.global")


def _agent_ok(host) -> bool:
    try:
        return tuple(int(x) for x in (host.agent_version or "0").split(".")[:3]) >= bl.BASE_RULES_AGENT_MIN
    except ValueError:
        return False


def overrides(db: Session, glob: dict) -> dict:
    """gid -> [(host, "off" | "moved" | "off, moved")] for the page."""
    out: dict[str, list] = {}
    for host in db.scalars(select(Host).order_by(Host.name)):
        data = bl.load(host, glob)
        for c in bl.GLOBAL_CHAINS:
            for r in data[c]:
                if r["kind"] == "global" and (not r["on"] or r.get("pinned")):
                    what = ", ".join(w for w, x in (("off", not r["on"]), ("moved", r.get("pinned"))) if x)
                    out.setdefault(r["gid"], []).append((host, what))
    return out


def _patch_held(host: Host, req, glob: dict) -> None:
    """A host held for approval keeps getting its approved state: put the new global rules into it as well."""
    try:
        desired = json.loads(host.held_desired_json or "null")
        before = json.loads(req.before_json or "{}").get("baseline") or {}
    except ValueError:
        return
    if not isinstance(desired, dict) or not isinstance(desired.get("baseline"), dict):
        return
    old = types.SimpleNamespace(base_rules_json=before.get("base_rules_json", host.base_rules_json),
                                base_loopback=before.get("base_loopback", host.base_loopback),
                                base_established=before.get("base_established", host.base_established),
                                base_icmp=before.get("base_icmp", host.base_icmp))
    desired["baseline"].update(_base_rules(host, bl.load(old, glob), desired.get("backend") or "iptables"))
    host.held_desired_json = json.dumps(desired)


def push_all(db: Session, user: User, text: str, request: Request | None = None) -> int:
    """Every host gets the changed global baseline on its next agent poll."""
    db.flush()
    glob = bl.load_global(db)
    hosts = db.scalars(select(Host)).all()
    for host in hosts:
        req = open_request(db, host)
        if req is not None and host.held_desired_json:
            _patch_held(host, req, glob)
        host.desired_revision += 1
        host.last_change_by = user.email
        db.add(HostEvent(host=host, type="baseline", severity="info", actor=user.email,
                         message=f"Global baseline: {text}"[:512]))
    audit(db, user.email, "baseline.global", "all hosts", f"{text} ({len(hosts)} hosts)", module="ruddho",
          ip=client_ip(request) if request is not None else "")
    if get_bool(db, "notify_portal_changes"):
        queue_email(db, f"CHANGE: global baseline {text}",
                    f"Change made in the portal (IlmAIS Fortify -> Global baseline):\n  {text}\n  by {user.email}\n\n"
                    f"It goes to every host ({len(hosts)}); each agent applies it on its next poll (about 15 s).",
                    module="ruddho")
    return len(hosts)


@router.get("/baseline")
def global_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not _can_view(user):
        raise PermissionDenied("Missing permission: ruddho.baseline.global or ruddho.hosts.view")
    glob = bl.load_global(db)
    hosts = db.scalars(select(Host).order_by(Host.name)).all()
    return render(request, "ruddho/baseline_global.html", {
        "glob": glob, "chains": bl.CHAINS, "base_text": bl.text, "raw_command": bl.raw_command, "ov": overrides(db, glob),
        "can_manage": "ruddho.baseline.global" in user_permissions(user),
        "raw_draft": request.session.pop("raw_draft_g", None),   # 3.48.0
        "raw_old": [h for h in hosts if not agent_supports_raw(h)] if any(r.get("raw") for c in glob.values() for r in c) else [],
        "host_count": len(hosts), "old_agents": [h for h in hosts if not _agent_ok(h)],
    })


def _find(glob: dict, gid: str):
    for c in bl.GLOBAL_CHAINS:
        for r in glob[c]:
            if r["id"] == gid:
                return c, r
    return None, None


@router.post("/baseline/rules")
async def global_rule_save(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _need_manage(user)
    data = await form_data(request)
    glob = bl.load_global(db)
    gid = str(data.get("id") or "")
    chain, old = _find(glob, gid) if gid else (None, None)
    if gid and old is None:
        return _back()
    if old is None:
        chain = data.get("chain") if data.get("chain") in bl.GLOBAL_CHAINS else "top"
    try:
        rule = bl.validate_custom(data, chain)
    except RuleError as e:
        flash(request, str(e), "danger")
        return _back()
    if bl.is_catch_all(rule):
        flash(request, f"A rule that drops everything cannot go in {bl.CHAINS[chain]}: it would stop every policy below "
              "it on every host. Use the default DROP (BR_BASE_END_IN) on the hosts for that.", "danger")
        return _back()
    rule.pop("kind", None)
    if old is not None:
        old.update(rule)
        what, r = "edit", old
    else:
        r = dict(rule, id=bl._new_id(), on=True)
        glob[chain].append(r)
        what = "add"
    bl.save_global(db, glob)
    text = f"{what} rule in {bl.CHAINS[chain]}: {bl.text(dict(r, kind='custom'))}"
    n = push_all(db, user, text, request)
    db.commit()
    flash(request, f"Global rule {'added to' if what == 'add' else 'changed in'} {bl.CHAINS[chain]} on all {n} hosts. "
          "Each agent applies it on its next poll (agent 1.20.0+).")
    return _back(f"#chain-{chain}")


@router.post("/baseline/raw")
async def global_raw_save(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """3.48.0: rules typed as iptables commands, for every host."""
    from .routes import _raw_at, _raw_draft
    _need_manage(user)
    data = await form_data(request)
    glob = bl.load_global(db)
    gid = str(data.get("id") or "")
    chain, old = _find(glob, gid) if gid else (None, None)
    if gid and (old is None or not old.get("raw")):
        return _back()
    try:
        chain, parsed = bl.parse_raw(data.get("commands", ""), chain or data.get("chain"), old is not None, _raw_at(data))
        if chain not in bl.GLOBAL_CHAINS:
            raise RuleError("BR_BASE_END_IN has no global rules: use BR_BASE_TOP_IN here, or the host's own page.")
    except RuleError as exc:
        flash(request, str(exc), "danger")
        _raw_draft(request, "raw_draft_g", data)
        return _back("#rawForm")
    rules = [bl.raw_rule(x, data.get("comment", "")) for x in parsed]
    if old is not None:
        old.update(rules[0])
        what, place = "edit raw", ""
    else:
        for r in rules:
            r.update(id=bl._new_id(), on=True)
        what, place = "add raw", f" at position {bl.insert_raw(glob[chain], rules, parsed, 0, _raw_at(data))}"
    bl.save_global(db, glob)
    text = f"{what} rule in {bl.CHAINS[chain]}{place}: " + "; ".join(bl.text(r) for r in rules)
    n = push_all(db, user, text, request)
    db.commit()
    flash(request, f"{'Raw rule changed in' if old is not None else 'Raw rule(s) added to'} {bl.CHAINS[chain]}{place} on all "
          f"{n} hosts. Each agent applies it on its next poll (agent 1.22.0+).")
    return _back(f"#chain-{chain}")


@router.post("/baseline/rules/{gid}/{action}")
async def global_rule_action(gid: str, action: str, request: Request, user: User = Depends(current_user),
                             db: Session = Depends(get_db)):
    _need_manage(user)
    data = await form_data(request)
    glob = bl.load_global(db)
    chain, r = _find(glob, gid)
    if r is None or action not in ("toggle", "delete", "enforce") + MOVES:
        return _back()
    lst = glob[chain]
    name = bl.CHAINS[chain]
    rtext = bl.text(dict(r, kind="custom"))
    if action in MOVES:
        i = lst.index(r)
        lst.pop(i)
        j = {"up": max(0, i - 1), "down": min(len(lst), i + 1), "top": 0, "bottom": len(lst)}.get(action)
        if j is None:
            try:
                j = min(max(int(str(data.get("to")).strip()) - 1, 0), len(lst))
            except (TypeError, ValueError):
                j = i
        lst.insert(j, r)
        if j == i:
            return _back(f"#chain-{chain}")
        what = f"move global rule to position {j + 1} in {name}"
    elif action == "toggle":
        r["on"] = not r.get("on", True)
        what = f"{'enable' if r['on'] else 'disable'} global rule in {name}"
    elif action == "delete":
        lst.remove(r)
        what = f"delete global rule from {name}"
    else:   # enforce: take back every host's own off / move of this rule
        n = 0
        for host in db.scalars(select(Host)):
            try:
                raw = json.loads(host.base_rules_json or "null")
            except ValueError:
                continue
            if not isinstance(raw, dict):
                continue
            items = raw.get(chain) or []
            keep = [x for x in items if not (isinstance(x, dict) and x.get("kind") == "global" and x.get("gid") == gid)]
            if len(keep) != len(items):
                raw[chain] = keep
                host.base_rules_json = json.dumps(raw, separators=(",", ":"))
                n += 1
        if not n:
            flash(request, "Every host already has this rule on, in the global position.")
            return _back(f"#chain-{chain}")
        what = f"enforce global rule in {name} on all hosts again ({n} host(s) had changed it)"
    bl.save_global(db, glob)
    n = push_all(db, user, f"{what}: {rtext}", request)
    db.commit()
    flash(request, f"{what[0].upper() + what[1:]}. Sent to all {n} hosts.")
    return _back(f"#chain-{chain}")
