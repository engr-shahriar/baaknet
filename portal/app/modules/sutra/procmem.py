"""Server memory used by one remote session, for the console tabs.

RDP / VNC / WinBox: guacd starts one process per connection. The guacd container shares the portal's process
namespace (docker-compose.yml: `pid: "service:portal"`), so the portal sees those processes in /proc and reads
their resident memory. After each new guacd connection the newest unclaimed guacd child process is taken as
that session's process. SSH sessions run inside the portal process itself: their share is estimated from their
buffers. WinBox adds the gateway's desktop (Xvfb + WinBox + x11vnc), which the gateway reports.
"""
from __future__ import annotations

import os

CLAIMED: set[int] = set()
SSH_BASE = 2 * 1024 * 1024  # asyncssh connection, channel, terminal state: measured about 1.5-2.5 MB


def _stat(pid: int) -> tuple[str, int, int] | None:
    """(comm, ppid, starttime) of a process, None when it is gone."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            data = f.read()
    except OSError:
        return None
    comm = data[data.index("(") + 1:data.rindex(")")]
    rest = data[data.rindex(")") + 2:].split()
    return comm, int(rest[1]), int(rest[19])


def rss(pid: int | None) -> int:
    if not pid:
        return 0
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def guacd_children() -> list[tuple[int, int]]:
    """(pid, starttime) of guacd connection processes (guacd processes whose parent is guacd)."""
    procs = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            st = _stat(int(d))
            if st and st[0] == "guacd":
                procs[int(d)] = st
    return [(pid, st[2]) for pid, st in procs.items() if st[1] in procs]


def claim_guacd() -> int | None:
    """The newest guacd connection process nobody has claimed yet (call right after guacd answered "ready")."""
    try:
        kids = guacd_children()
    except OSError:
        return None
    alive = {p for p, _ in kids}
    CLAIMED.intersection_update(alive)
    free = [(t, p) for p, t in kids if p not in CLAIMED]
    if not free:
        return None
    pid = max(free)[1]
    CLAIMED.add(pid)
    return pid


def release(pid: int | None) -> None:
    CLAIMED.discard(pid or 0)
