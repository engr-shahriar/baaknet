"""High availability (3.63.0): a second portal server that keeps a live copy of this one and can take over.

  service.py  the "ha" container: decides this server's role, talks to the other server, carries the database
              replication through the web port, switches roles (state machine, see its docstring)
  dbctl.py    everything it does to MariaDB: replication, read-only, first copy, comparison
  portal.py   the portal's side: what a standby answers, status page, Settings -> High availability
  cli.py      used by ha.sh on the server

This file is what the portal and the worker ask: may I work? The answer comes from two small files the ha container
writes into ./ha: state.json (role, survives restarts) and live.json (rewritten every few seconds).
"""
from __future__ import annotations

import json
import os
import time

HA_DIR = os.environ.get("BAAKNET_HA_DIR", "/ha")
STATE_FILE = os.path.join(HA_DIR, "state.json")
LIVE_FILE = os.path.join(HA_DIR, "live.json")
HA_AGENT_MIN = (1, 25, 0)   # agents that know both servers and tell the standby how long the primary is away
LEASE_SECONDS = 60          # automatic takeover on: without a live ha container this server stops working after this
_cache: dict = {}


def _read(path: str) -> dict:
    try:
        st = os.stat(path)
        key = (st.st_mtime_ns, st.st_ino)
        hit = _cache.get(path)
        if hit and hit[0] == key:
            return hit[1]
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        _cache[path] = (key, data)
        return data
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return _cache.get(path, (None, {"paired": True, "active": False}))[1]


def state() -> dict:
    return _read(STATE_FILE)


def live() -> dict:
    return _read(LIVE_FILE)


def live_age() -> float:
    try:
        return time.time() - os.stat(LIVE_FILE).st_mtime
    except OSError:
        return 1e9


def paired() -> bool:
    return bool(state().get("paired"))


def active() -> bool:
    """True when this server may change data and answer users and agents: no second server, or it is the primary."""
    st = state()
    if not st.get("paired"):
        return True
    if not st.get("active"):
        return False
    return not st.get("auto") or live_age() < LEASE_SECONDS


def write_json(path: str, data: dict, mode: int = 0o600) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
