"""Used by ha.sh and install.sh inside the ha container: python -m app.ha.cli status|join|env|switch|promote|recopy|leave|pause"""
from __future__ import annotations

import json
import os
import re
import sys
import time

import httpx

from . import HA_DIR
from .service_token import local_token

BASE = os.environ.get("BAAKNET_HA_URL", "http://127.0.0.1:8090")


def call(method: str, path: str, body: dict | None = None, timeout: float = 960) -> dict:
    try:
        r = httpx.request(method, f"{BASE}/local/{path}", json=body if method == "POST" else None, timeout=timeout, trust_env=False,
                          headers={"X-HA-Local": local_token()})
    except httpx.HTTPError as exc:
        sys.exit(f"ERROR: the ha service does not answer ({exc}). Check: docker compose logs --tail=50 ha")
    if r.status_code != 200:
        try:
            sys.exit("ERROR: " + str(r.json().get("detail", r.text)))
        except ValueError:
            sys.exit(f"ERROR: HTTP {r.status_code}")
    return r.json()


def quoted(v: str) -> str:
    """For .env, which docker compose and bash (install.sh) both read."""
    if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]*", v):
        return v
    if "'" not in v:
        return f"'{v}'"
    return '"' + re.sub(r'([\\"$`])', r"\\\1", v) + '"'


def write_env(env: dict) -> None:
    path = os.path.join(HA_DIR, "join.env")
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
        for k, v in env.items():
            if "\n" not in str(v):
                fh.write(f"{k}={quoted(str(v))}\n")


def show(i: dict) -> None:
    if not i["paired"]:
        print("No second server. This portal works alone.")
        return
    p, ps = i["peer"], i["peer_status"]
    print(f"This server   : {i['url']}  role {i['role']}{'' if i['active'] or i['role'] == 'standby' else '  WAITING (' + i['hold'] + ')'}  takeover number {i['term']}")
    print(f"Other server  : {p.get('url')}  " + (f"role {ps.get('role')}, answers" if i["link"] else f"NOT REACHABLE ({i['out_error'] or 'no contact'})"))
    if i.get("removed"):
        print("The primary removed this server from the pair. It keeps its data but does nothing. To use it alone: sudo ./ha.sh leave")
        return
    if i["role"] == "standby":
        print("Live copy     : " + (i["busy"] + ": " + i["copy_note"] if i["busy"] == "copying" else "in step" if i["in_step"] and i["link"] else
                                    "STOPPED, this server has changes of its own" if i["diverged"] else f"not in step (last: {i['step_at'] or 'never'}) {i['copy_note']}"))
    else:
        print("Live copy     : " + ("in step" if ps.get("in_step") and i["link"] else "NOT in step"))
    print(f"Takeover      : {'automatic' if i['auto'] else 'by button only'}, {i['voters']} agents can confirm (needs {i['min_voters']} or more)")
    for e in i["log"][:8]:
        print(f"  {e['at']}  {e['text']}")


def main() -> None:
    cmd, args = (sys.argv[1] if len(sys.argv) > 1 else "status"), sys.argv[2:]
    who = os.environ.get("HA_WHO", "ha.sh")
    if cmd == "status":
        i = call("GET", "info")
        print(json.dumps(i)) if "--json" in args else show(i)
    elif cmd == "role":
        i = call("GET", "info")
        print(i["role"] if i["paired"] else "alone")
    elif cmd == "join":
        write_env(call("POST", "join", {"code": sys.stdin.readline().strip()}))
        print("The primary accepted this server.")
    elif cmd == "wait-copy":
        last = ""
        while True:
            i = call("GET", "info")
            if i["seeded"]:
                print("The first copy is complete.")
                return
            text = i["copy_note"] or i["out_error"] or "waiting for the primary"
            if text.startswith("failed"):
                text += " (trying again within a minute)"
            if text != last:
                print("  " + text, flush=True)
                last = text
            time.sleep(1)
    elif cmd == "env":
        write_env(call("POST", "env"))
    elif cmd in ("switch", "promote", "recopy", "leave"):
        print(call("POST", cmd, {"who": who, "force": "--force" in args}).get("message"))
    elif cmd == "pause":
        call("POST", "pause", {"minutes": float(args[0]) if args else 20}, timeout=20)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
