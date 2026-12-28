#!/usr/bin/env python3
"""Baak SHOILI agent (module 1, Baak Songjom) - runs as root on each target host (Python 3.6+ standard library only).

* Pulls its desired whitelist profiles from the Baak SHOILI portal and applies them as
  sub-chains (BR_<PROFILE>_<IN|OUT|FWD|PRE|POST>) jumped to from the built-in chains.
* Watches iptables continuously and reports to the portal when anyone flushes, disables
  or modifies rules (the portal emails the admins).
* If the filter INPUT chain has had no DROP (rule or policy) for longer than the grace
  period (default 10 min), restores the last known good filter table and re-applies the
  managed chains, then reports it.

Usage:
  nirbaak-agent.py enroll --url https://portal:8443 --token TOKEN [--ca FILE | --insecure]
  nirbaak-agent.py run          # service loop (systemd)
  nirbaak-agent.py status       # print local inspection as JSON
  nirbaak-agent.py security     # print what a hardening report collects (read-only)
  nirbaak-agent.py version      # print the agent version

Self-upgrade (1.9.0+): every sync tells the agent which agent version the portal serves and its
sha256. When it is newer (and auto-upgrade is on in the portal settings) the agent downloads it,
checks the hash, test-runs it ("version"), keeps the old file as <file>.prev, replaces itself and
restarts in place. If the new version keeps failing it puts the .prev file back.
"""
import argparse
import datetime
import difflib
import glob
import hashlib
import ipaddress
import json
import logging
import os
import platform
import pwd
import re
import shlex
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.25.0"
# 1.25.0: High availability: the firewall rules for the portal cover every address the portal announced (both servers), an
#         answer 500 / 502 / 503 / 504 counts as "not working" and the other server is tried, and each sync says how long ago
#         the last good answer was ("ha"), which is what an automatic takeover is decided on.
# 1.24.0: desired "backend": the managed rules can live in nftables (own tables BR_FILTER, BR_NAT, ...) or ufw instead of
#         iptables; the agent reports what the host has and suggests a type (fw_detect), the portal decides.
# 1.23.0: security facts (accounts, logins, sshd, open ports, updates ...) for the portal's hardening report, collected
#         read-only and only when a report asks for them (want_security): security_facts()
# 1.22.0: raw rules ("raw": the match / action part of an iptables command) in policies and baseline. Each one is
#         checked (raw_args), tried on this host first (try_raw) and left out with a warning when iptables refuses it.
# 1.21.0: baseline "docker": chain BR_BASE_DOCKER first in DOCKER-USER - Docker-published ports are reached only by
#         the sources the INPUT policies / BR_BASE_TOP_IN own rules allow, plus the ports open to everyone.
# 1.20.0: rule action "target" ACCEPT / DROP / REJECT / RETURN in policies and baseline; own rules in BR_BASE_TOP_OUT.
# 1.19.0: baseline "top_rules" / "end_rules": order, on / off and own rules of BR_BASE_TOP_IN / BR_BASE_END_IN.
# 1.18.0: baseline "top": false = no BR_BASE_TOP_IN; the portal is then accepted in BR_BASE_END_IN before its DROP.
# 1.17.0: the agent is "NirBAAK-agent" (service), /opt/nirbaak, /etc/nirbaak, /var/lib/nirbaak. A copy still running
# from the old place (/opt/baakruddho, service baakruddho-agent) uses the old paths and moves itself (rename_service).
LEGACY_APP_DIR, APP_DIR = "/opt/baakruddho", "/opt/nirbaak"
LEGACY = os.path.dirname(os.path.realpath(os.path.abspath(__file__))) == LEGACY_APP_DIR
SERVICE = "baakruddho-agent" if LEGACY else "NirBAAK-agent"
OLD_SERVICE, NEW_SERVICE = "baakruddho-agent", "NirBAAK-agent"
CONF_DIR = "/etc/baakruddho" if LEGACY else "/etc/nirbaak"
CONF_FILE = os.path.join(CONF_DIR, "agent.conf")
STATE_DIR = "/var/lib/baakruddho" if LEGACY else "/var/lib/nirbaak"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
LAST_GOOD = os.path.join(STATE_DIR, "last_good.rules")
LAST_SEEN = os.path.join(STATE_DIR, "last_seen.rules")
PREFIX = "BR_"
TABLE_CHAINS = {
    "filter": ["INPUT", "FORWARD", "OUTPUT"],
    "nat": ["PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"],
    "mangle": ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
    "raw": ["PREROUTING", "OUTPUT"],
}
CHAIN_NAME_RE = re.compile(r"^BR_[A-Z0-9_]{1,25}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}\+?$")
IN_CHAINS = ("INPUT", "FORWARD", "PREROUTING")
OUT_CHAINS = ("OUTPUT", "FORWARD", "POSTROUTING")
PORT_RE = re.compile(r"^\d{1,5}(:\d{1,5})?(,\d{1,5}(:\d{1,5})?){0,14}$")
COMMENT_BAD = re.compile(r"[\"'\\`$\x00-\x1f\x7f]")
DEFAULT_SETTINGS = {"poll_seconds": 15, "drop_grace_seconds": 600, "auto_restore": True,
                    "enforce_managed": False, "ignore_chain_regex": r"^(DOCKER|DOCKER-.*|KUBE-.*|CNI-.*|f2b-.*)$"}

AGENT_PATH = os.path.realpath(os.path.abspath(__file__))
PREV_PATH = AGENT_PATH + ".prev"
UPGRADE_RETRY_SECONDS = 6 * 3600   # do not retry a failed upgrade to the same file for this long
UPGRADE_MAX_STARTS = 3             # a new version that does not reach the portal after this many starts is rolled back
UPGRADE_MAX_ERRORS = 3             # ... or that fails this many check cycles in a row

WATCH_SECONDS = 3          # local iptables check interval; urgent events are sent at once
URGENT_EVENTS = {"flushed", "ruleset_changed", "managed_tampered", "no_drop", "agent_disabled"}
AUDIT_KEY = "nirbaak"
OLD_AUDIT_KEY = "baakruddho"
AUDIT_BINARIES = ["iptables", "iptables-restore", "iptables-legacy", "iptables-nft", "iptables-legacy-restore",
                  "iptables-nft-restore", "ip6tables", "nft", "firewall-cmd", "ufw", "systemctl", "service"]
ACTOR_WORDS = re.compile(r"iptables|xtables|ip6tables|nft|firewall|ufw|systemctl|service|nirbaak|baakruddho|kill")

log = logging.getLogger("nirbaak")


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ helpers
def run(cmd, data=None, check=True):
    p = subprocess.run(cmd, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       universal_newlines=True, timeout=60)
    if check and p.returncode != 0:
        raise RuntimeError("%s failed: %s" % (" ".join(cmd), p.stderr.strip() or p.stdout.strip()))
    return p


_WAIT = None


def ipt_wait():
    """The lock-wait option this host's iptables accepts: '-w 5' (1.6+), '-w' (1.4.20-1.4.21, e.g. CentOS 7)
    or nothing (older, e.g. CentOS 6). Probed once, then cached."""
    global _WAIT
    if _WAIT is None:
        _WAIT = []
        for opt in (["-w", "5"], ["-w"]):
            try:
                if run(["iptables"] + opt + ["-t", "filter", "-S", "INPUT"], check=False).returncode == 0:
                    _WAIT = opt
                    break
            except Exception:
                pass
    return list(_WAIT)


def ipt(table, *args, check=True):
    return run(["iptables"] + ipt_wait() + ["-t", table] + list(args), check=check)


def read_json(path, default):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_file(path, text, mode=0o600):
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def version_tuple(v):
    out = []
    for part in str(v or "0").split(".")[:3]:
        m = re.match(r"\d+", part)
        out.append(int(m.group()) if m else 0)
    return tuple(out + [0] * (3 - len(out)))


def restart_self():
    """Replace this process with the agent file on disk (same PID: systemd sees no stop)."""
    logging.shutdown()
    os.execv(sys.executable, [sys.executable, AGENT_PATH, "run"])


def rollback_upgrade(state, reason):
    """Put the previous agent file back and restart into it."""
    up = state.pop("upgrade", None) or {}
    state["upgrade_failed"] = {"version": VERSION, "sha256": up.get("sha256", ""), "at": time.time()}
    state.setdefault("events", []).append({
        "ts": now_iso(), "type": "agent_upgrade_failed", "severity": "warning",
        "message": "Agent %s did not work here; rolled back to %s" % (VERSION, up.get("from", "the previous version")),
        "details": reason[:4000], "actor": ""})
    write_file(STATE_FILE, json.dumps(state, indent=1))
    os.replace(PREV_PATH, AGENT_PATH)
    log.error("upgrade to %s failed (%s); rolled back", VERSION, reason)
    restart_self()


def upgrade_guard():
    """First thing on every 'run': count starts of a fresh upgrade and roll back one that keeps failing."""
    state = read_json(STATE_FILE, None)
    if not state or not state.get("upgrade"):
        return
    up = state["upgrade"]
    if up.get("to") != VERSION:      # e.g. replaced by hand meanwhile: nothing to watch
        state.pop("upgrade")
        write_file(STATE_FILE, json.dumps(state, indent=1))
        return
    up["starts"] = int(up.get("starts", 0)) + 1
    if up["starts"] > UPGRADE_MAX_STARTS and os.path.isfile(PREV_PATH):
        rollback_upgrade(state, "started %d times without reaching the portal" % (up["starts"] - 1))
    write_file(STATE_FILE, json.dumps(state, indent=1))


def os_info():
    info = {}
    try:
        with open("/etc/os-release") as fh:
            for line in fh:
                if "=" in line:
                    k, v = line.rstrip().split("=", 1)
                    info[k] = v.strip('"')
    except OSError:
        pass
    return info.get("PRETTY_NAME") or platform.platform()


# --------------------------------------------------------------- inspection
def iptables_save():
    return run(["iptables-save"]).stdout


def iptables_listing():
    """'iptables -nvL --line-numbers' for every table that has rules (filter always), for the portal's
    readable view. Asked for by the portal on demand (want_listing)."""
    out = []
    for table in ("filter", "nat", "mangle", "raw"):
        p = run(["iptables"] + ipt_wait() + ["-t", table, "-nvL", "--line-numbers"], check=False)
        if p.returncode != 0:
            continue
        text = p.stdout.rstrip()
        if table != "filter" and not re.search(r"^\d+\s", text, re.M):
            continue
        out.append("# table %s  (iptables -t %s -nvL --line-numbers)\n%s" % (table, table, text))
    return "\n\n".join(out)


DIAG_COMMANDS = {   # on-demand network views for the portal's host page (agent 1.11.0); first command found is used
    "ifconfig": [["ifconfig", "-a"], ["ip", "addr", "show"]],
    "route": [["route", "-n"], ["ip", "route", "show"], ["netstat", "-rn"]],
}


def net_interfaces():
    """Network interfaces of the host except loopback (1.13.0): name, state, virtual or not, IPv4 addresses.
    Reported with every sync; the portal's Hosts list shows the count."""
    out = []
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return out
    addrs = {}
    try:
        ipcmd = shutil.which("ip") or next((p for p in ("/sbin/ip", "/usr/sbin/ip", "/bin/ip") if os.path.exists(p)), None)
        if ipcmd:
            for line in run([ipcmd, "-o", "-4", "addr", "show"], check=False).stdout.splitlines():
                f = line.split()
                if len(f) >= 4 and f[2] == "inet":
                    addrs.setdefault(f[1].split("@")[0], []).append(f[3])
    except (OSError, subprocess.SubprocessError):
        pass
    for name in names:
        if name == "lo":
            continue
        try:
            with open("/sys/class/net/%s/operstate" % name) as fh:
                state = fh.read().strip()
        except OSError:
            state = "unknown"
        out.append({"name": name, "state": state, "ips": addrs.get(name, []),
                    "virtual": os.path.exists("/sys/devices/virtual/net/%s" % name)})
    return out


_CPU_PREV = []   # last /proc/stat sample (total, idle) for the CPU usage between two syncs
REAL_FS = ("ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "jfs", "reiserfs", "f2fs", "vfat", "ntfs", "ntfs3", "exfat")


def _cpu_sample():
    with open("/proc/stat") as fh:
        f = [int(x) for x in fh.readline().split()[1:]]
    idle = f[3] + (f[4] if len(f) > 4 else 0)   # idle + iowait
    return sum(f[:8]), idle


def system_resources():
    """CPU, memory and storage of the host (1.14.0): cores, CPU use % since the last sync, load, memory and swap
    totals / used, and every real file system (by device, once) with size / used. Shown on the portal's host page."""
    out = {}
    try:
        out["cpus"] = os.cpu_count() or 0
        total, idle = _cpu_sample()
        if _CPU_PREV and total > _CPU_PREV[0]:
            out["cpu_pct"] = round(100.0 * (1 - float(idle - _CPU_PREV[1]) / (total - _CPU_PREV[0])), 1)
        _CPU_PREV[:] = [total, idle]
        out["load"] = [round(x, 2) for x in os.getloadavg()]
    except (OSError, ValueError, IndexError):
        pass
    try:
        mem = {}
        with open("/proc/meminfo") as fh:
            for line in fh:
                k, _, v = line.partition(":")
                mem[k] = int(v.split()[0]) * 1024
        avail = mem.get("MemAvailable", mem.get("MemFree", 0) + mem.get("Buffers", 0) + mem.get("Cached", 0))
        out["mem_total"], out["mem_used"] = mem.get("MemTotal", 0), mem.get("MemTotal", 0) - avail
        out["swap_total"], out["swap_used"] = mem.get("SwapTotal", 0), mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)
    except (OSError, ValueError):
        pass
    disks, seen = [], set()
    try:
        with open("/proc/mounts") as fh:
            mounts = [line.split() for line in fh]
        for m in mounts:
            if len(m) < 3 or m[2] not in REAL_FS or m[0] in seen:
                continue
            seen.add(m[0])
            try:
                st = os.statvfs(m[1])
            except OSError:
                continue
            size = st.f_blocks * st.f_frsize
            if size <= 0:
                continue
            disks.append({"mount": m[1], "dev": m[0], "fs": m[2], "size": size,
                          "used": (st.f_blocks - st.f_bfree) * st.f_frsize})
    except OSError:
        pass
    out["disks"] = disks[:20]
    return out


COMMAND_MAX_OUTPUT = 512 * 1024
COMMAND_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def run_command(command, timeout):
    """Run a command the portal pushed (Run command on the host page) with /bin/sh as root.
    Returns (exit code, output with stderr merged). The whole process group is killed on timeout."""
    env = dict(os.environ, PATH=COMMAND_PATH, LANG="C", LC_ALL="C")
    p = subprocess.Popen(["/bin/sh", "-c", command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, cwd="/", env=env, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=timeout)
        rc = p.returncode
        note = ""
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            p.kill()
        out, _ = p.communicate()
        rc, note = -9, "\n# stopped after %d s (timeout)" % timeout
    text = (out or b"")[:COMMAND_MAX_OUTPUT].decode("utf-8", "replace")
    if out and len(out) > COMMAND_MAX_OUTPUT:
        note = "\n# output cut at %d KB" % (COMMAND_MAX_OUTPUT // 1024) + note
    return rc, text + note


def diag_output(name):
    """Output of one network view (want_diag), with the command line on top."""
    for cmd in DIAG_COMMANDS.get(name, []):
        exe = shutil.which(cmd[0]) or next((p for p in ("/sbin/" + cmd[0], "/usr/sbin/" + cmd[0], "/bin/" + cmd[0])
                                             if os.path.exists(p)), None)
        if not exe:
            continue
        p = run([exe] + cmd[1:], check=False)
        text = (p.stdout or "") + (("\n" + p.stderr) if p.stderr and p.returncode != 0 else "")
        return "# %s\n%s" % (" ".join(cmd), text.rstrip())
    return "# none of these commands is installed: %s" % ", ".join(" ".join(c) for c in DIAG_COMMANDS.get(name, []))


# ------------------------------------------------------------------ security facts (1.23.0)
# Read-only. The agent only collects facts; the portal judges them (portal/app/modules/ruddho/hardening.py), so a check
# can change without a new agent. Password hashes, keys and file contents are never read into the payload.
WW_DIRS = ("/etc", "/boot", "/bin", "/sbin", "/lib/systemd", "/usr/bin", "/usr/sbin", "/usr/lib/systemd", "/usr/libexec",
           "/usr/local", "/opt", "/srv", "/var/www", "/var/spool/cron")   # where a file anyone can change is dangerous
WW_MAX_FILES, WW_SECONDS, WW_LIST = 400000, 60, 50   # the search stops at these; it then says so
LOGIN_DAYS = 7                   # failed logins are counted over this many days
SYSCTLS = ("net.ipv4.tcp_syncookies", "net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.all.send_redirects",
           "net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.all.rp_filter", "net.ipv4.ip_forward",
           "kernel.randomize_va_space", "fs.protected_hardlinks", "fs.protected_symlinks")
SSHD_KEYS = ("port", "permitrootlogin", "passwordauthentication", "permitemptypasswords", "maxauthtries", "x11forwarding",
             "clientaliveinterval", "protocol", "allowusers", "allowgroups", "kbdinteractiveauthentication",
             "challengeresponseauthentication")
WATCHED_PROCS = ("fail2ban-server", "sshguard", "crowdsec", "auditd", "rsyslogd", "syslog-ng", "chronyd", "ntpd",
                 "systemd-timesyn", "openntpd", "dockerd")


def _out(cmd, timeout=30):
    """(return code, stdout) of a read-only command in English; (-1, "") when it cannot run."""
    exe = shutil.which(cmd[0], path=COMMAND_PATH)
    if not exe:
        return -1, ""
    try:
        p = subprocess.run([exe] + cmd[1:], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout, env=dict(os.environ, PATH=COMMAND_PATH, LANG="C", LC_ALL="C"))
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def _lines(path):
    try:
        with open(path, errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return []


def _iso(ts):
    try:
        return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return ""


# utmp / lastlog records: 32-bit times on x86, ARM 32, ppc64; 64-bit times on aarch64 and other newer 64-bit ports
_WIDE = struct.calcsize("P") == 8 and platform.machine() not in ("x86_64", "ppc64", "ppc64le", "mips64", "sparc64", "i686", "s390x")
UTMP = struct.Struct("=hxxi32s4s32s256shhqqq4i20s4x" if _WIDE else "=hxxi32s4s32s256shhiii4i20s")
LASTLOG = struct.Struct("=q32s256s" if _WIDE else "=i32s256s")


def _cstr(b):
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")


def utmp_records(path, tail=8 * 1024 * 1024):
    """(type, user, tty, from, time) of the newest records of a wtmp / btmp file, and True when older ones were skipped."""
    out, cut = [], False
    try:
        with open(path, "rb") as fh:
            size = fh.seek(0, 2)
            size -= size % UTMP.size
            start = max(0, size - tail // UTMP.size * UTMP.size)
            cut = start > 0
            fh.seek(start)
            data = fh.read(size - start)
    except OSError:
        return out, cut
    for off in range(0, len(data), UTMP.size):
        f = UTMP.unpack_from(data, off)
        out.append((f[0], _cstr(f[4]), _cstr(f[2]), _cstr(f[5]), f[9]))
    return out, cut


def _sqlite(paths, sql):
    """Rows of the login databases of newer systems (lastlog2, wtmpdb); [] when there are none."""
    for path in paths:
        if not os.path.exists(path):
            continue
        try:
            import sqlite3
            con = sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=3)
            try:
                return con.execute(sql).fetchall()
            finally:
                con.close()
        except Exception:  # noqa: BLE001 - no sqlite3 module, another table layout, ...
            continue
    return []


def login_facts(users):
    """Newest logins, the last login of each account in users ({name: uid}), failed logins of the last days."""
    now, recent, last = time.time(), [], {}

    def seen(name, ts, src, tty):
        if name in users and ts > last.get(name, (0,))[0]:
            last[name] = (ts, src, tty)

    known = False
    for path in ("/var/log/wtmp.1", "/var/log/wtmp"):
        known = known or os.path.exists(path)
        for typ, user, tty, src, ts in utmp_records(path)[0]:
            if typ == 7 and user and 0 < ts <= now + 86400:
                recent.append((ts, user, src, tty))
                seen(user, ts, src, tty)
    for user, usec, tty, src in _sqlite(("/var/lib/wtmpdb/wtmp.db",), "SELECT User, Login, TTY, RemoteHost FROM wtmp "
                                        "WHERE Type = 3 ORDER BY Login DESC LIMIT 500"):
        known = True
        recent.append((int(usec or 0) // 1000000, user or "", src or "", tty or ""))
        seen(user, int(usec or 0) // 1000000, src or "", tty or "")
    try:
        with open("/var/log/lastlog", "rb") as fh:
            known = True
            for name, uid in users.items():
                fh.seek(uid * LASTLOG.size)
                rec = fh.read(LASTLOG.size)
                if len(rec) == LASTLOG.size:
                    ts, tty, src = LASTLOG.unpack(rec)
                    if 0 < ts <= now + 86400:
                        seen(name, ts, _cstr(src), _cstr(tty))
    except OSError:
        pass
    for user, ts, tty, src in _sqlite(("/var/lib/lastlog/lastlog2.db",), "SELECT Name, Time, TTY, RemoteHost FROM Lastlog2"):
        known = True
        seen(user, int(ts or 0), src or "", tty or "")
    recent = sorted(set(recent), reverse=True)[:30]
    out = {"known": known, "recent": [{"at": _iso(t), "user": u[:64], "from": s[:128], "tty": y[:32]} for t, u, s, y in recent],
           "now": _logged_in()[:30]}
    if os.path.exists("/var/log/btmp"):
        since, n, src_n, user_n, cut = now - LOGIN_DAYS * 86400, 0, {}, {}, False
        for path in ("/var/log/btmp.1", "/var/log/btmp"):
            recs, c = utmp_records(path)
            cut = cut or bool(c and recs and recs[0][4] > since)
            for _t, user, _tty, src, ts in recs:
                if since <= ts <= now + 86400:
                    n += 1
                    src_n[src or "local"] = src_n.get(src or "local", 0) + 1
                    user_n[user or "?"] = user_n.get(user or "?", 0) + 1
        top = lambda d: [[k[:128], v] for k, v in sorted(d.items(), key=lambda x: -x[1])[:5]]  # noqa: E731
        user_n = {k: v for k, v in user_n.items() if v > 2 or k in users}   # a password typed as user name stays here
        out["failed"] = {"days": LOGIN_DAYS, "count": n, "more": cut, "sources": len(src_n), "top_from": top(src_n), "top_user": top(user_n)}
    return out, {k: {"at": _iso(v[0]), "from": v[1][:128], "tty": v[2][:32]} for k, v in last.items()}


def account_facts():
    """People's accounts (not system ones), who may use sudo, other uid 0 accounts, accounts with an empty password."""
    uid_min, max_days = 1000, None
    for line in _lines("/etc/login.defs"):
        f = line.split()
        if len(f) >= 2 and f[1].isdigit():
            if f[0] == "UID_MIN":
                uid_min = int(f[1])
            elif f[0] == "PASS_MAX_DAYS":
                max_days = int(f[1])
    shadow = {}
    for line in _lines("/etc/shadow"):
        f = line.split(":")
        if len(f) > 4:
            pw = "empty" if f[1] == "" else "locked" if f[1][:1] in "!*" else "set"
            if pw == "set" and (f[1].startswith("$1$") or not f[1].startswith(("$", "_"))):
                pw = "weak"   # MD5 or DES: quickly guessed when the file leaks. Only this word is reported, never the hash
            shadow[f[0]] = (pw, int(f[2]) if f[2].isdigit() else None, int(f[4]) if f[4].isdigit() else None)
    groups, gids = {}, {}
    for line in _lines("/etc/group"):
        f = line.split(":")
        if len(f) > 3:
            gids[f[2]] = f[0]
            for u in f[3].split(","):
                if u.strip():
                    groups.setdefault(u.strip(), set()).add(f[0])
    sudo_users, sudo_groups, nopasswd, aliases, rules = set(), set(), [], {}, []
    for path in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        if path.endswith("~") or "." in os.path.basename(path):
            continue   # sudo skips these too
        for line in "\n".join(_lines(path)).replace("\\\n", " ").splitlines():
            line = re.sub(r"\s*,\s*", ",", line.split("#", 1)[0].strip())
            if line.startswith("User_Alias"):
                for part in line[10:].split(":"):
                    k, _, v = part.partition("=")
                    aliases[k.strip()] = v.strip().split(",")
                continue
            m = re.match(r"^(%?[^\s=]+)\s+[^=]+=(.*)$", line)
            if m and not m.group(1).startswith(("Defaults", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "Cmd_Alias")):
                rules.append((m.group(1).split(","), "NOPASSWD" in m.group(2)))
    for whos, nopw in rules:
        for who in [x for w in whos for x in aliases.get(w, [w])]:
            if who.startswith("!") or not who:
                continue
            (sudo_groups if who.startswith("%") else sudo_users).add(who.lstrip("%"))
            if nopw and who not in nopasswd:
                nopasswd.append(who)
    users, uid0, empty, weak, noshell = [], [], [], [], ("nologin", "false", "sync", "shutdown", "halt")
    for line in _lines("/etc/passwd"):
        f = line.split(":")
        if len(f) < 7 or not f[2].isdigit():
            continue
        name, uid, shell = f[0], int(f[2]), f[6]
        login = os.path.basename(shell) not in noshell
        pw, changed, expires = shadow.get(name, ("unknown", None, None))
        if uid == 0 and name != "root":
            uid0.append(name)
        if pw == "empty" and login:
            empty.append(name)
        if pw == "weak":
            weak.append(name)
        if name != "root" and (uid < uid_min or uid >= 65534):
            continue
        mine = groups.get(name, set()) | ({gids[f[3]]} if f[3] in gids else set())
        users.append({"name": name, "uid": uid, "comment": f[4].split(",")[0][:80], "shell": shell[:64], "login": login,
                      "password": pw, "password_changed": _iso(changed * 86400)[:10] if changed else "",
                      "password_max_days": expires, "sudo": name == "root" or name in sudo_users or bool(mine & sudo_groups),
                      "docker": "docker" in mine})
    return {"uid_min": uid_min, "pass_max_days": max_days, "users": users[:300], "user_count": len(users), "uid0": uid0,
            "empty_password": empty, "weak_password": weak[:50], "shadow": bool(shadow), "nopasswd": nopasswd[:50]}


def sshd_facts():
    """Effective sshd options (sshd -T), else what sshd_config says; None when no SSH server is installed."""
    if not (shutil.which("sshd", path=COMMAND_PATH) or os.path.exists("/etc/ssh/sshd_config")):
        return None
    for cmd in (["sshd", "-T"], ["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"]):
        rc, text = _out(cmd, 15)
        if rc == 0 and text:
            break
    else:
        rows, seen = [], set()

        def read(path, depth=0):
            for line in _lines(path):
                f = line.split("#", 1)[0].replace("=", " ", 1).split(None, 1)
                if len(f) < 2:
                    continue
                if f[0].lower() == "match":
                    return
                if f[0].lower() == "include" and depth < 3:
                    for pat in f[1].split():
                        for sub in sorted(glob.glob(pat if pat.startswith("/") else "/etc/ssh/" + pat)):
                            read(sub, depth + 1)
                elif f[0].lower() not in seen or f[0].lower() == "port":
                    seen.add(f[0].lower())
                    rows.append("%s %s" % (f[0].lower(), f[1].strip().strip('"')))
        read("/etc/ssh/sshd_config")
        text, rc = "\n".join(rows), -1
    out = {"source": "sshd -T" if rc == 0 else "sshd_config"}
    for line in text.splitlines():
        k, _, v = line.strip().partition(" ")
        k = k.lower()
        if k in SSHD_KEYS:
            out[k] = (out[k] + " " + v if k in out and k in ("port", "allowusers", "allowgroups") else v)[:300]
    return out


def _addr(hexaddr):
    ip, port = hexaddr.split(":")
    raw = b"".join(struct.pack("=I", int(ip[i:i + 8], 16)) for i in range(0, len(ip), 8))
    addr = ipaddress.ip_address(raw)
    return (getattr(addr, "ipv4_mapped", None) or addr), int(port, 16)


def listening_facts():
    """TCP / UDP ports open on an address other hosts can reach: [{proto, port, addr, process}]."""
    found, inodes = {}, {}
    for proto, state in (("tcp", "0A"), ("tcp6", "0A"), ("udp", "07"), ("udp6", "07")):
        for line in _lines("/proc/net/" + proto)[1:]:
            f = line.split()
            try:
                if f[3] != state or int(f[2].split(":")[1], 16):   # listening, no peer
                    continue
                addr, port = _addr(f[1])
            except (IndexError, ValueError):
                continue
            if addr.is_loopback:
                continue
            key = (proto[:3], port, "*" if addr.is_unspecified else str(addr))
            found.setdefault(key, set()).add(f[9])
    want = set().union(*found.values()) if found else set()
    for d in glob.glob("/proc/[0-9]*"):
        try:
            fds = os.listdir(d + "/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                t = os.readlink("%s/fd/%s" % (d, fd))
            except OSError:
                continue
            if t.startswith("socket:[") and t[8:-1] in want and t[8:-1] not in inodes:
                inodes[t[8:-1]] = (_lines(d + "/comm") or ["?"])[0]
    out = [{"proto": p, "port": n, "addr": a, "process": ", ".join(sorted({inodes[i] for i in ino if i in inodes}))[:60]}
           for (p, n, a), ino in sorted(found.items(), key=lambda x: (x[0][1], x[0][0], x[0][2]))]
    return out[:200]


def update_facts():
    """Pending package updates as far as the package lists on this host know (nothing is downloaded or installed)."""
    out = {"manager": "", "total": None, "security": None}
    if shutil.which("apt-get", path=COMMAND_PATH):
        out["manager"] = "apt"
        rc, text = _out(["apt-get", "-s", "-q", "-o", "Debug::NoLocking=1", "dist-upgrade"], 120)
        if rc == 0:
            inst = [x for x in text.splitlines() if x.startswith("Inst ")]
            out["total"], out["security"] = len(inst), sum(1 for x in inst if re.search(r"-security|Debian-Security", x))
        times = []
        for path in ["/var/lib/apt/periodic/update-success-stamp"] + glob.glob("/var/lib/apt/lists/*Release"):
            try:
                times.append(os.path.getmtime(path))
            except OSError:
                pass
        out["lists_at"] = _iso(max(times)) if times else ""
        conf = "\n".join(x for p in glob.glob("/etc/apt/apt.conf.d/*") for x in _lines(p) if not x.strip().startswith(("//", "#")))
        val = re.findall(r'APT::Periodic::Unattended-Upgrade\s+"(\w+)"', conf)
        out["auto"] = bool(val and val[-1] not in ("0", "")) and bool(shutil.which("unattended-upgrade", path=COMMAND_PATH))
    else:
        tool = next((t for t in ("dnf", "yum") if shutil.which(t, path=COMMAND_PATH)), None)
        if tool:
            out["manager"] = tool
            rc, text = _out([tool, "-q", "-C", "check-update"], 120)
            if rc in (0, 100):
                body = text.split("\nObsoleting", 1)[0]
                out["total"] = len(re.findall(r"^\S+\.(?:noarch|x86_64|i[3-6]86|aarch64|ppc64le|s390x)\s+\S+\s+\S+", body, re.M)) if rc == 100 else 0
                rc2, sec = _out([tool, "-q", "-C", "updateinfo", "list", "security"], 120)
                pk = set(re.findall(r"\s(\S+-\S+\.(?:noarch|x86_64|i[3-6]86|aarch64|ppc64le|s390x))\s*$", sec, re.M))
                if out["total"] == 0 or (rc2 == 0 and pk):   # CentOS repositories carry no security marks: then unknown
                    out["security"] = min(len(pk), out["total"])
            out["auto"] = any(_out(["systemctl", "is-enabled", u], 10)[1].strip() == "enabled" for u in
                              ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer", "yum-cron.service"))
    return out


def reboot_needed():
    """'' or why this host should be rebooted."""
    if os.path.exists("/run/reboot-required"):
        pkgs = sorted(set(_lines("/run/reboot-required.pkgs")))
        return "updated: " + ", ".join(pkgs)[:200] if pkgs else "an update asks for it"
    rc, text = _out(["rpm", "-q", "--last", "kernel-core"], 20)
    if rc != 0:
        rc, text = _out(["rpm", "-q", "--last", "kernel"], 20)
    if rc == 0 and text.strip():
        newest = re.sub(r"^kernel(-core)?-", "", text.split()[0])
        if newest != platform.release() and platform.release().rsplit(".", 1)[0] in text:
            return "kernel %s is installed, %s is running" % (newest, platform.release())
    return ""


def file_facts():
    """Mode and owner of the files that matter most."""
    out = []
    for path in ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/crontab"] \
            + sorted(glob.glob("/etc/ssh/ssh_host_*_key")):
        try:
            st = os.stat(path)
        except OSError:
            continue
        out.append({"path": path, "mode": "%04o" % (st.st_mode & 0o7777), "uid": st.st_uid, "group": gids_name(st.st_gid)})
    return out


def gids_name(gid):
    try:
        import grp
        return grp.getgrgid(gid).gr_name
    except (KeyError, ImportError):
        return str(gid)


def writable_facts():
    """Files and folders any user may change (o+w, not sticky folders) under WW_DIRS. Looks at modes only, stays on
    the file system of each folder, follows no links and pauses often, so a busy server does not notice."""
    found, n, looked, cut, end, seen = [], 0, 0, False, time.time() + WW_SECONDS, set()
    for top in WW_DIRS:
        real = os.path.realpath(top)
        if not os.path.isdir(real) or any(real == s or real.startswith(s + "/") for s in seen):
            continue
        seen.add(real)
        dev, stack = os.stat(real).st_dev, [real]
        while stack and not cut:
            d = stack.pop()
            try:
                names = os.listdir(d)
            except OSError:
                continue
            for name in names:
                path = os.path.join(d, name)
                looked += 1
                if looked % 500 == 0:
                    time.sleep(0.01)
                    if looked >= WW_MAX_FILES or time.time() > end:
                        cut = True
                        break
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                isdir = stat.S_ISDIR(st.st_mode)
                if (isdir or stat.S_ISREG(st.st_mode)) and st.st_mode & 0o002 and not (isdir and st.st_mode & 0o1000):
                    n += 1
                    if len(found) < WW_LIST:
                        found.append(path.encode("utf-8", "replace").decode("utf-8")[:300] + ("/" if isdir else ""))
                if isdir and st.st_dev == dev:
                    stack.append(path)
    return {"count": n, "list": found, "looked": looked, "cut": cut}


def ipv6_facts():
    """Public IPv6 addresses and whether ip6tables stops new connections (Baak Songjom rules are IPv4 only)."""
    pub = []
    for line in _lines("/proc/net/if_inet6"):
        f = line.split()
        if len(f) >= 6 and f[3] == "00" and f[5] != "lo":
            a = ipaddress.ip_address(bytes(bytearray(int(f[0][i:i + 2], 16) for i in range(0, 32, 2))))
            if a.is_global:
                pub.append(str(a))
    out = {"public": pub[:10]}
    if pub:
        rc, text = _out(["ip6tables", "-S"], 20)
        if rc == 0:
            out["filtered"] = bool(re.search(r"^-P INPUT DROP", text, re.M) or re.search(CATCHALL_RE.pattern, text, re.M))
            if not out["filtered"]:   # nftables / firewalld: only tables that see IPv6 count
                fam, chain_in = "", False
                for line in _out(["nft", "list", "ruleset"], 20)[1].splitlines():
                    if line.startswith("table "):
                        fam, chain_in = line.split()[1], False
                    elif line.strip().startswith("chain "):
                        chain_in = False
                    if "hook input" in line:
                        chain_in = True
                    if fam in ("inet", "ip6") and chain_in and (
                            "policy drop" in line or re.match(r"^\s*(counter packets \d+ bytes \d+ )?(drop|reject)\b", line)):
                        out["filtered"] = True
    return out


def security_facts(updates=None):
    """Everything for the portal's hardening report. A part that fails is left out; it never stops the others."""
    out = {"v": 1, "at": now_iso(), "kernel": platform.release()}

    def part(key, fn):
        try:
            out[key] = fn()
        except Exception as exc:  # noqa: BLE001 - an odd host must not stop the agent
            log.warning("security facts: %s failed: %r", key, exc)
            out.setdefault("failed_parts", []).append(key)

    rel = {}
    for line in _lines("/etc/os-release"):
        k, eq, v = line.partition("=")
        if eq and k in ("ID", "VERSION_ID", "PRETTY_NAME", "ID_LIKE", "NAME"):
            rel[k.lower()] = v.strip().strip('"')
    if not rel:   # CentOS 6
        rel = {"pretty_name": (_lines("/etc/redhat-release") or [""])[0]}
        m = re.search(r"release (\d+)", rel["pretty_name"])
        if m:
            rel.update(id="centos", version_id=m.group(1))
    out["os"] = rel
    part("accounts", account_facts)

    def logins():
        users = {u["name"]: u["uid"] for u in (out.get("accounts") or {}).get("users", [])}
        res, last = login_facts(users)
        for u in (out.get("accounts") or {}).get("users", []):
            u["last_login"] = last.get(u["name"])
        return res
    part("logins", logins)
    part("sshd", sshd_facts)
    part("listening", listening_facts)
    part("files", file_facts)
    part("writable", writable_facts)
    part("ipv6", ipv6_facts)
    part("reboot", reboot_needed)
    out["updates"] = updates
    out["sysctl"] = {k: v[0].strip() for k in SYSCTLS for v in [_lines("/proc/sys/" + k.replace(".", "/"))] if v}
    procs = {(_lines(p) or [""])[0] for p in glob.glob("/proc/[0-9]*/comm")}
    out["procs"] = [p for p in WATCHED_PROCS if p in procs]

    def mac():
        if os.path.exists("/sys/fs/selinux/enforce"):
            return {"selinux": "enforcing" if (_lines("/sys/fs/selinux/enforce") or ["0"])[0].strip() == "1" else "permissive"}
        if (_lines("/sys/module/apparmor/parameters/enabled") or ["N"])[0].strip() == "Y":
            return {"apparmor": "on"}
        return {}
    part("mac", mac)

    def timesync():
        rc, text = _out(["timedatectl"], 15)
        m = re.search(r"(?:NTP|System clock) synchronized:\s*(yes|no)", text)
        return m.group(1) if rc == 0 and m else ""
    part("timesync", timesync)
    return out


def iptables_version():
    out = run(["iptables", "--version"], check=False).stdout.strip()  # iptables v1.8.10 (nf_tables)
    m = re.search(r"v([\d.]+)\s*(?:\((\w+)\))?", out)
    return (m.group(1), m.group(2) or "legacy") if m else ("?", "?")


def normalize(text, ignore_re=None):
    """Drop comments/counters (and ignored chains) so hashes only change on real rule changes."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"\[\d+:\d+\]", "[0:0]", line)
        if ignore_re is not None:
            chain = None
            if line.startswith(":"):
                chain = line[1:].split()[0]
            elif line.startswith("-A "):
                chain = line.split()[1]
            if chain and ignore_re.match(chain):
                continue
            m = re.search(r"\s-[jg]\s+(\S+)", line)
            if m and ignore_re.match(m.group(1)):
                continue
        out.append(line)
    return "\n".join(out) + "\n"


def parse(text):
    """-> {table: {"policies": {chain: policy}, "rules": [(chain, line)]}}"""
    tables, cur = {}, None
    for line in text.splitlines():
        if line.startswith("*"):
            cur = line[1:].strip()
            tables[cur] = {"policies": {}, "rules": []}
        elif cur and line.startswith(":"):
            parts = line[1:].split()
            tables[cur]["policies"][parts[0]] = parts[1] if len(parts) > 1 else "-"
        elif cur and line.startswith("-A "):
            tables[cur]["rules"].append((line.split()[1], line))
    return tables


# A catch-all drop: no match conditions except an optional comment, e.g. "-A INPUT -j DROP"
CATCHALL_RE = re.compile(r'^-A \S+( -m comment --comment ("[^"]*"|\S+))? -j (DROP|REJECT)( --reject-with \S+)?\s*$')
JUMP_RE = re.compile(r"\s-[jg]\s+(\S+)")


def input_drop_chain(filt, skip_prefix=None):
    """Name of the chain where traffic entering INPUT can hit a DROP/REJECT rule, or None.

    Follows jumps from INPUT into user chains (e.g. Issabel's ISSABEL_INPUT, ufw-*,
    fail2ban), so a firewall whose catch-all DROP lives in a sub-chain counts as protected.
    """
    by_chain = {}
    for chain, line in filt["rules"]:
        by_chain.setdefault(chain, []).append(line)
    seen, stack = set(), ["INPUT"]
    while stack:
        chain = stack.pop()
        if chain in seen or (skip_prefix and chain.startswith(skip_prefix)):
            continue
        seen.add(chain)
        for line in by_chain.get(chain, []):
            if CATCHALL_RE.match(line.strip()):
                return chain
            m = JUMP_RE.search(line)
            if m and m.group(1) in filt["policies"] and m.group(1) not in seen:
                stack.append(m.group(1))
    return None


def managed_lines(text):
    out, cur = [], None
    for line in normalize(text).splitlines():
        if line.startswith("*"):
            cur = line
            continue
        chain = line[1:].split()[0] if line.startswith(":") else (line.split()[1] if line.startswith("-A ") else "")
        if chain.startswith(PREFIX) or re.search(r"\s-[jg]\s+" + PREFIX, line):
            out.append("%s %s" % (cur, line))
    return "\n".join(out)


def inspect(settings):
    if FW["backend"] != "iptables":   # 1.24.0
        return fw_inspect(settings)
    raw = iptables_save()
    try:
        ignore = re.compile(settings.get("ignore_chain_regex") or r"^$")
    except re.error:
        ignore = None
    tables = parse(raw)
    filt = tables.get("filter", {"policies": {}, "rules": []})
    input_policy = filt["policies"].get("INPUT", "ACCEPT")
    input_rules = [l for c, l in filt["rules"] if c == "INPUT"]
    drop_chain = input_drop_chain(filt)
    has_drop = input_policy == "DROP" or drop_chain is not None
    total = sum(len(t["rules"]) for t in tables.values())
    non_accept_policy = any(p in ("DROP", "REJECT") for t in tables.values() for p in t["policies"].values())
    version, backend = iptables_version()
    norm = normalize(raw, ignore)
    return {
        "raw": raw, "norm": norm, "ruleset_hash": sha(norm), "managed_hash": sha(managed_lines(raw)), "managed": managed_lines(raw),
        "has_input_drop": has_drop, "drop_chain": "policy" if input_policy == "DROP" else drop_chain,
        "input_policy": input_policy, "input_rules": len(input_rules),
        "total_rules": total, "flushed": total == 0 and not non_accept_policy,
        "iptables_version": version, "backend": backend,
    }


def list_managed_chains(raw):
    found, cur = set(), None
    for line in raw.splitlines():
        if line.startswith("*"):
            cur = line[1:].strip()
        elif cur and line.startswith(":" + PREFIX):
            found.add((cur, line[1:].split()[0]))
    return found


# ------------------------------------------------------------------- apply
def validate_desired(desired):
    """Re-validate everything from the portal; never pass free text to iptables."""
    chains, backend = [], desired_backend(desired)
    for c in (desired or {}).get("chains", []):
        table, parent, name = c.get("table"), c.get("parent"), c.get("name", "")
        if table not in TABLE_CHAINS or parent not in TABLE_CHAINS[table] or not CHAIN_NAME_RE.match(name):
            raise ValueError("invalid chain spec: %r" % ({k: c.get(k) for k in ("table", "parent", "name")},))
        rules = []
        for r in c.get("rules", []):
            # 1.15.0 GeoIP: "src_geo" = country codes; one rule per country with -m set --match-set brgeo_<cc> src
            geo = [x for x in str(r.get("src_geo") or "").upper().replace(" ", "").split(",") if x]
            for cc in geo:
                if not GEO_CC_RE.match(cc):
                    raise ValueError("bad country code %r" % cc)
            for cc in (geo or [None]):
                rules.append(rule_args(r, parent, cc))
        chains.append({"table": table, "parent": parent, "name": name, "rules": rules})
    base = (desired or {}).get("baseline") or {}
    if backend == "ufw":   # loopback, RELATED,ESTABLISHED and ping are always accepted by ufw's own before.rules
        base = dict(base, docker=None, top_rules=[r for r in base.get("top_rules") or [] if r.get("kind") == "custom"])
    chains.extend(baseline_chains(base))
    dk = docker_chain(base, chains)
    if dk:
        chains.append(dk)
    return chains


GEO_CC_RE = re.compile(r"^[A-Z]{2}$")
GEO_PREFIX = "brgeo_"


def geo_codes(desired):
    out = set()
    for c in (desired or {}).get("chains", []):
        for r in c.get("rules", []):
            out.update(x for x in str(r.get("src_geo") or "").upper().replace(" ", "").split(",") if GEO_CC_RE.match(x))
    return sorted(out)


def ipset_cmd():
    p = shutil.which("ipset") or next((x for x in ("/usr/sbin/ipset", "/sbin/ipset") if os.path.exists(x)), None)
    if not p:
        raise RuntimeError("GeoIP rules need the 'ipset' program: install it (apt install ipset / yum install ipset)")
    return p


def geo_ensure(codes):
    """Create the country sets the rules use (empty until the list arrives), so iptables-restore can refer to them."""
    if not codes:
        return
    ips = ipset_cmd()
    for cc in codes:
        run([ips, "create", GEO_PREFIX + cc.lower(), "hash:net", "family", "inet", "maxelem", "1048576", "-exist"])


def geo_load(cc, cidrs):
    """Replace a country set's content atomically (temporary set + swap)."""
    if FW["backend"] == "nftables":
        return geo_load_nft(cc, cidrs)
    ips = ipset_cmd()
    name, tmp = GEO_PREFIX + cc.lower(), GEO_PREFIX + cc.lower() + "_new"
    lines = ["create %s hash:net family inet maxelem 1048576 -exist" % name,
             "create %s hash:net family inet maxelem 1048576 -exist" % tmp, "flush %s" % tmp]
    for n in cidrs:
        try:
            net = ipaddress.ip_network(str(n), strict=False)
        except ValueError:
            continue
        if net.version == 4:
            lines.append("add %s %s -exist" % (tmp, net))
    lines += ["swap %s %s" % (tmp, name), "destroy %s" % tmp]
    run([ips, "restore"], data="\n".join(lines) + "\n")


def geo_cleanup(keep):
    """Destroy country sets no rule uses any more (a set still referenced cannot be destroyed: ignored)."""
    try:
        ips = ipset_cmd()
        names = run([ips, "list", "-n"], check=False).stdout.split()
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return
    for n in names:
        if n.startswith(GEO_PREFIX) and n[len(GEO_PREFIX):].upper() not in keep and not n.endswith("_new"):
            run([ips, "destroy", n], check=False)


# Raw rules (1.22.0): the same lists as portal/app/modules/ruddho/rawrule.py
RAW_SHORT = ("-p", "-s", "-d", "-i", "-o", "-m", "-j", "-g", "-f")
RAW_FORBIDDEN = ("append", "delete", "check", "insert", "replace", "list", "list-rules", "flush", "zero", "new-chain",
                 "delete-chain", "rename-chain", "policy", "source", "destination", "protocol", "in-interface", "jump",
                 "table", "match", "numeric", "out-interface", "verbose", "wait", "wait-interval", "exact", "fragments",
                 "version", "help", "line-numbers", "modprobe", "goto", "ipv4", "ipv6", "set-counters")
RAW_MODULE_OPTIONS = {"--set": "recent", "--pol": "policy", "--proto": "policy"}
RAW_BAD = re.compile(r"[^\x20-\x7e]|[\"'\\`$]")
RAW_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,27}$")
RAW_TEST = "BR_RAWTEST"      # scratch chain of try_raw(); a leftover is removed by the next apply
RAW_REFUSED = []             # (chain, rule, error) of the last apply_chains()


class RawRule(list):
    """The iptables arguments of a raw rule; try_raw() finds these among the other rules."""


def raw_args(r):
    """A raw rule from the portal -> RawRule. Only match and action options pass: nothing that changes other
    rules, chains or tables, loads a program (--modprobe) or a file by path (-m ../x)."""
    args, mods, target, i = shlex.split(str(r["raw"])), [], "", 0
    if len(r["raw"]) > 1000:
        raise ValueError("raw rule too long")
    while i < len(args):
        a = args[i]
        if not a or RAW_BAD.search(a):
            raise ValueError("bad character in raw rule argument %r" % a)
        if a.startswith("--"):
            name = a.partition("=")[0]
            if RAW_MODULE_OPTIONS.get(name) not in mods and (
                    len(name) < 3 or any(f.startswith(name[2:]) for f in RAW_FORBIDDEN)):
                raise ValueError("option %s not allowed in a raw rule" % name)
        elif a.startswith("-"):
            if a not in RAW_SHORT:
                raise ValueError("option %s not allowed in a raw rule" % a)
            if a != "-f":
                v = args[i + 1] if i + 1 < len(args) else ""
                if not v or v.startswith("-") or RAW_BAD.search(v):
                    raise ValueError("bad value for %s in a raw rule" % a)
                if a in ("-s", "-d"):
                    for part in v.split(","):
                        if ipaddress.ip_network(part, strict=False).version != 4:
                            raise ValueError("IPv6 not supported: %s" % part)
                elif a in ("-i", "-o"):
                    if not IFACE_RE.match(v):
                        raise ValueError("bad interface %r" % v)
                elif not RAW_NAME.match(v):
                    raise ValueError("bad value for %s in a raw rule" % a)
                if a == "-m":
                    mods.append(v)
                if a in ("-j", "-g"):
                    if target or v.startswith(PREFIX):
                        raise ValueError("bad action in a raw rule")
                    target = v
                i += 1
        i += 1
    if not target:
        raise ValueError("raw rule without action")
    comment = COMMENT_BAD.sub(" ", str(r.get("comment", "")))[:250].strip()
    if comment and "--comment" not in args:
        at = next(k for k, a in enumerate(args) if a in ("-j", "-g"))
        args[at:at] = ["-m", "comment", "--comment", comment]
    return RawRule(args)


def raw_text(args):
    return " ".join(restore_quote(a) for a in args)


def _raw_probe(table, parent, rules):
    """Put rules in a scratch chain reached from parent by no real packet (source and destination both
    255.255.255.255), so iptables and the kernel check them as in the real place. -> '' or the error.
    iptables-restore commits all or nothing, so a refused rule leaves nothing behind."""
    never = ["-s", "255.255.255.255/32", "-d", "255.255.255.255/32", "-j", RAW_TEST]
    payload = ["*" + table, ":%s - [0:0]" % RAW_TEST]
    payload += ["-A %s %s" % (RAW_TEST, raw_text(a)) for a in rules]
    payload += ["-I %s 1 %s" % (parent, " ".join(never)), "COMMIT"]
    try:
        p = run(["iptables-restore", "--noflush"], data="\n".join(payload) + "\n", check=False)
        return "" if p.returncode == 0 else (p.stderr.strip() or p.stdout.strip() or "iptables-restore failed")
    finally:
        ipt(table, "-D", parent, *never, check=False)
        ipt(table, "-F", RAW_TEST, check=False)
        ipt(table, "-X", RAW_TEST, check=False)


def try_raw(chains):
    """Try every raw rule before the real apply; leave out (and remember in RAW_REFUSED) those this host refuses,
    so one of them cannot stop all the other rules of the host."""
    del RAW_REFUSED[:]
    for c in chains:
        raws = [a for a in c["rules"] if isinstance(a, RawRule)]
        if not raws or not _raw_probe(c["table"], c["parent"], raws):
            continue
        bad = []
        for a in raws:
            err = _raw_probe(c["table"], c["parent"], [a])
            if err:
                bad.append(a)
                err = " ".join(x for x in err.splitlines() if "--help" not in x and "Error occurred" not in x) or err
                RAW_REFUSED.append((c["name"], raw_text(a), err[:500]))
                log.warning("raw rule left out of %s: %s (%s)", c["name"], raw_text(a), err)
        c["rules"] = [a for a in c["rules"] if not any(a is b for b in bad)]


def rule_args(r, parent, cc=None):
    """iptables arguments of one validated rule (cc = a GeoIP country code, 1.15.0)."""
    if r.get("raw"):
        return raw_args(r)
    if r.get("raw_nft"):   # 1.24.0
        return nft_raw(r)
    args = []
    for key, flag in (("src", "-s"), ("dst", "-d")):
        if r.get(key):
            net = ipaddress.ip_network(r[key], strict=False)
            if net.version != 4:
                raise ValueError("IPv6 not supported: %s" % r[key])
            args += [flag, str(net)]
    for key, flag, ok in (("in_iface", "-i", IN_CHAINS), ("out_iface", "-o", OUT_CHAINS)):
        v = r.get(key) or ""
        if not v:
            continue
        if not IFACE_RE.match(v) or parent not in ok:
            raise ValueError("bad %s %r for %s" % (key, v, parent))
        args += [flag, v]
    proto = r.get("protocol", "all")
    if proto not in ("tcp", "udp", "icmp", "all"):
        raise ValueError("bad protocol %r" % proto)
    if proto != "all":
        args += ["-p", proto]
    for key, single, multi in (("sport", "--sport", "--sports"), ("dport", "--dport", "--dports")):
        v = r.get(key) or ""
        if not v:
            continue
        if proto not in ("tcp", "udp") or not PORT_RE.match(v):
            raise ValueError("bad port %r" % v)
        args += (["-m", "multiport", multi, v] if "," in v else [single, v])
    if cc:
        args += ["-m", "set", "--match-set", GEO_PREFIX + cc.lower(), "src"]
    comment = COMMENT_BAD.sub(" ", str(r.get("comment", "")))[:250].strip()
    if comment:
        args += ["-m", "comment", "--comment", (comment + " [" + cc + "]")[:250] if cc else comment]
    target = r.get("target") or "ACCEPT"   # 1.20.0
    if target not in RULE_TARGETS:
        raise ValueError("bad action %r" % target)
    args += ["-j", target]
    return args


RULE_TARGETS = ("ACCEPT", "DROP", "REJECT", "RETURN")


BASE_TOP, BASE_END, BASE_TOP_OUT = "BR_BASE_TOP_IN", "BR_BASE_END_IN", "BR_BASE_TOP_OUT"
BASE_DOCKER, DOCKER_USER = "BR_BASE_DOCKER", "DOCKER-USER"
PORTAL = {"host": "", "port": 443, "all": [], "cached": {}}


def set_portal(url, others=()):
    """url = the address in use, others = every address the portal announced (1.25.0: two servers)."""
    found = []
    for u in [url] + [o for o in others or [] if o]:
        p = urllib.parse.urlsplit(u)
        item = (p.hostname or "", p.port or (443 if p.scheme == "https" else 80))
        if item[0] and item not in found:
            found.append(item)
    PORTAL["host"], PORTAL["port"] = found[0] if found else ("", 443)
    PORTAL["all"] = sorted(found)   # not "in use first": moving to the other server must not change the rules


def resolve_host(host, port):
    """IPv4 addresses of one portal host (honours /etc/hosts), sorted; [] if unresolvable."""
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        ips = sorted({i[4][0] for i in infos})
    except (OSError, UnicodeError):
        ips = []
    ips = [ip for ip in ips if not ipaddress.ip_address(ip).is_loopback]
    if ips:
        PORTAL["cached"][host] = ips
    else:
        # DNS down or blocked (e.g. OUTPUT DROP without udp/53): keep the last known portal IPs open
        ips = list(PORTAL["cached"].get(host) or [])
    return ips


def portal_addresses():
    """[[ip, port, host], ...] of every portal address: these stay reachable whatever the policies say."""
    out = []
    for host, port in PORTAL["all"]:
        for ip in resolve_host(host, port):
            if not any(x[0] == ip and x[1] == port for x in out):
                out.append([ip, port, host])
    return out


def portal_sources(addresses):
    """[(ip, host)]: each address once, for the rules that do not look at the port."""
    seen = {}
    for ip, _, host in addresses:
        seen.setdefault(ip, host)
    return sorted(seen.items(), key=lambda x: [a[0] for a in addresses].index(x[0]))


def baseline_chains(b):
    """Managed filter/INPUT baseline:
    BR_BASE_TOP_IN (first in INPUT): accept loopback / RELATED,ESTABLISHED / ICMP
    BR_BASE_END_IN (last in INPUT):  default DROP - mode 'always', or 'auto' = only when
                                     no other DROP/REJECT is reachable from INPUT
    1.18.0: "top": false switches BR_BASE_TOP_IN off; the portal is then accepted inside
    BR_BASE_END_IN just before its DROP, so the agent keeps reaching the portal. When no
    BR_BASE_END_IN is placed, BR_BASE_TOP_IN stays with the portal rule only.
    """
    out = []
    top = []
    top_on = b.get("top", True) is not False
    portal_in = []
    tag = ["-m", "comment", "--comment", "Baak Songjom baseline"]
    portal = portal_addresses()   # always: the agent must be able to reach the portal (older portals sent allow_portal=false)
    for ip, host in portal_sources(portal):
        portal_in.append(["-s", ip, "-m", "comment", "--comment", "Baak SHOILI portal %s" % host, "-j", "ACCEPT"])
    builtin = {"loopback": ["-i", "lo"] + tag + ["-j", "ACCEPT"],
               "established": ["-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED"] + tag + ["-j", "ACCEPT"],
               "icmp": ["-p", "icmp"] + tag + ["-j", "ACCEPT"]}
    top_rules = b.get("top_rules")
    if not isinstance(top_rules, list):   # portal before 3.23.2: fixed order from the flags
        top_rules = [{"kind": k} for k in ("loopback", "established", "icmp") if b.get(k)]
    end_rules = b.get("end_rules") if isinstance(b.get("end_rules"), list) else []
    if top_on:
        top.extend(portal_in)   # the portal is always the first rule
        top.extend(base_rule_args(r, builtin) for r in top_rules)
    if top:
        out.append({"table": "filter", "parent": "INPUT", "name": BASE_TOP, "rules": top, "position": "top"})
    elif not top_on and portal_in:
        # top off: used only when no BR_BASE_END_IN is placed (drop off, or 'auto' with INPUT dropping by itself),
        # so the replies from the portal still get in and the agent can never lock itself out
        out.append({"table": "filter", "parent": "INPUT", "name": BASE_TOP, "rules": portal_in, "position": "top",
                    "fallback": True})
    out_rules = b.get("out_rules") if isinstance(b.get("out_rules"), list) else []
    if portal or out_rules:  # keep agent -> portal traffic open even if someone sets OUTPUT to DROP
        out.append({"table": "filter", "parent": "OUTPUT", "name": BASE_TOP_OUT, "position": "top",
                    "rules": [["-d", ip, "-p", "tcp", "--dport", str(port), "-m", "comment", "--comment",
                               "Baak SHOILI portal %s" % host, "-j", "ACCEPT"] for ip, port, host in portal]
                    + [base_rule_args(r, {}, "OUTPUT") for r in out_rules]})
    mode = b.get("drop_mode", "off")
    if mode in ("auto", "always"):
        out.append({"table": "filter", "parent": "INPUT", "name": BASE_END, "position": "end",
                    "conditional": mode == "auto",
                    "rules": ([] if top_on else portal_in) + [base_rule_args(r, builtin) for r in end_rules]
                    + [["-m", "comment", "--comment", "Baak Songjom default DROP", "-j", "DROP"]]})
    return out


def docker_chain(b, chains):
    """1.21.0: Docker publishes container ports through nat PREROUTING + filter FORWARD, so INPUT (and so every
    policy) never sees them and a published port is open to the world. BR_BASE_DOCKER, first in DOCKER-USER,
    lets through only: replies, traffic that was not DNAT-ed to a container (routing, container to container),
    traffic coming out of the Docker bridges, the portal, the ports open to everyone (original host port before
    DNAT) and whatever the BR_BASE_TOP_IN own rules or the INPUT policy chains accept; everything else that was
    DNAT-ed to a container is dropped. Policy rules with a destination port match the CONTAINER port."""
    d = b.get("docker")
    if not isinstance(d, dict) or not d.get("on"):
        return None
    tag = ["-m", "comment", "--comment", "Baak Songjom Docker guard"]
    rules = [["-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED"] + tag + ["-j", "RETURN"],
             ["-m", "conntrack", "!", "--ctstate", "DNAT"] + tag + ["-j", "RETURN"],
             ["-i", "docker0"] + tag + ["-j", "RETURN"],
             ["-i", "br-+"] + tag + ["-j", "RETURN"]]
    for item in d.get("open") or []:
        proto, port = str(item.get("protocol", "tcp")), str(item.get("port", ""))
        if proto not in ("tcp", "udp") or not re.match(r"^\d{1,5}(:\d{1,5})?$", port):
            raise ValueError("bad open Docker port %r" % (item,))
        rules.append(["-p", proto, "-m", "conntrack", "--ctorigdstport", port, "-m", "comment", "--comment",
                      "Baak Songjom Docker port open to everyone", "-j", "ACCEPT"])
    for ip, host in portal_sources(portal_addresses()):
        rules.append(["-s", ip, "-m", "comment", "--comment", "Baak SHOILI portal %s" % host, "-j", "ACCEPT"])
    top_rules = b.get("top_rules") if isinstance(b.get("top_rules"), list) else []
    rules.extend(base_rule_args(r, {}, "FORWARD") for r in top_rules if r.get("kind") == "custom")
    rules.extend(["-j", c["name"]] for c in chains if c["table"] == "filter" and c["parent"] == "INPUT"
                 and c.get("position") not in ("top", "end"))
    rules.append(["-m", "comment", "--comment", "Baak Songjom Docker default DROP", "-j", "DROP"])
    return {"table": "filter", "parent": DOCKER_USER, "name": BASE_DOCKER, "rules": rules, "position": "top"}


def base_rule_args(r, builtin, parent="INPUT"):
    """1.19.0: one baseline rule from the portal: a built-in kind, or an own rule validated like a policy rule."""
    kind = r.get("kind")
    if kind in builtin:
        return list(builtin[kind])
    if kind != "custom":
        raise ValueError("bad baseline rule kind %r" % kind)
    return rule_args(dict(r, comment=r.get("comment") or "Baak Songjom baseline"), parent)


def restore_quote(arg):
    return '"%s"' % arg if re.search(r"[\s#]", arg) else arg


def remove_jumps(table, name):
    for parent in TABLE_CHAINS[table] + ([DOCKER_USER] if table == "filter" else []):
        out = ipt(table, "-S", parent, check=False).stdout
        for line in out.splitlines():
            if re.search(r"\s-[jg]\s+%s(\s|$)" % re.escape(name), line):
                args = shlex.split(line)
                args[0] = "-D"
                ipt(table, *args, check=False)


def chain_rules(table):
    """{chain: ['-A CHAIN ...', ...]} for one table, from iptables -S."""
    out = {}
    for line in ipt(table, "-S").stdout.splitlines():
        if line.startswith("-A "):
            out.setdefault(line.split()[1], []).append(line.strip())
    return out


def stops_traffic(rules, chain, seen=None):
    """True if a catch-all DROP/REJECT is reachable inside a (non-managed) user chain."""
    seen = seen or set()
    if chain in seen or chain.startswith("BR_"):
        return False
    seen.add(chain)
    for line in rules.get(chain, []):
        if CATCHALL_RE.match(line):
            return True
        m = JUMP_RE.search(line)
        if m and m.group(1) in rules and stops_traffic(rules, m.group(1), seen):
            return True
    return False


def drop_point(rules, parent):
    """1-based position of the first rule in parent that stops traffic, or None."""
    for i, line in enumerate(rules.get(parent, []), 1):
        if CATCHALL_RE.match(line):
            return i
        m = JUMP_RE.search(line)
        if m and (m.group(1) == BASE_END or (m.group(1) in rules and stops_traffic(rules, m.group(1)))):
            return i
    return None


def place_jump(table, parent, name):
    """Ensure exactly one '-j name' in parent, appended but above the parent's drop point."""
    rules = chain_rules(table)
    jump = "-A %s -j %s" % (parent, name)
    lines = rules.get(parent, [])
    pos = [i for i, l in enumerate(lines, 1) if l == jump]
    dp = drop_point(rules, parent)
    if len(pos) == 1 and (dp is None or pos[0] < dp):
        return
    for _ in pos:
        ipt(table, "-D", parent, "-j", name, check=False)
    dp = drop_point(chain_rules(table), parent)
    if dp:
        ipt(table, "-I", parent, str(dp), "-j", name)
    else:
        ipt(table, "-A", parent, "-j", name)


def order_jumps(table, parent, names):
    """Make the jumps to the managed chains `names` in parent appear exactly once each and in this order
    (the order of the policies on the host page), all above the parent's drop point. Rules that are not
    ours stay where they are; ours come after them. A jump that must move is first added at its new place
    and only then removed from the old one, so there is no moment without it."""
    jump = {n: "-A %s -j %s" % (parent, n) for n in names}
    lines = chain_rules(table).get(parent, [])
    dp = drop_point(chain_rules(table), parent)
    seen = [(i, n) for i, l in enumerate(lines, 1) for n in names if l == jump[n]]
    if [n for _, n in seen] == list(names) and (dp is None or all(i < dp for i, _ in seen)):
        return False
    for n in names:
        dp = drop_point(chain_rules(table), parent)
        if dp:
            ipt(table, "-I", parent, str(dp), "-j", n)
            new = dp
        else:
            ipt(table, "-A", parent, "-j", n)
            new = len(chain_rules(table).get(parent, []))
        old = [i for i, l in enumerate(chain_rules(table).get(parent, []), 1) if l == jump[n] and i != new]
        for i in sorted(old, reverse=True):
            ipt(table, "-D", parent, str(i))
    log.info("%s/%s: policy jumps put in host page order: %s", table, parent, ", ".join(names))
    return True


def apply_chains(chains):
    """Create/flush+fill managed chains atomically per table, ensure jumps, delete stale chains."""
    filt = parse(iptables_save()).get("filter", {"policies": {}, "rules": []})
    direct_drop = any(c == "INPUT" and CATCHALL_RE.match(l.strip()) for c, l in filt["rules"])
    if filt["policies"].get("INPUT") == "DROP" or direct_drop:
        # INPUT itself already drops (policy or its own DROP rule): 'auto' default DROP not needed.
        # DROPs inside other chains (e.g. ISSABEL_INPUT) are ignored on purpose: those chains can be
        # unhooked by their owner at any time.
        chains = [c for c in chains if not c.get("conditional")]
    if any(c["name"] == BASE_END for c in chains):   # 1.18.0: the portal is accepted in BR_BASE_END_IN instead
        chains = [c for c in chains if not c.get("fallback")]
    if any(c["parent"] == DOCKER_USER for c in chains):
        # 1.21.0: Docker keeps an existing DOCKER-USER (and hooks it into FORWARD when it starts), so creating it
        # here is safe also before Docker runs
        ipt("filter", "-N", DOCKER_USER, check=False)
    try_raw(chains)   # 1.22.0
    by_table = {}
    for c in chains:
        by_table.setdefault(c["table"], []).append(c)
    payload = []
    for table, cs in by_table.items():
        payload.append("*%s" % table)
        for c in cs:
            payload.append(":%s - [0:0]" % c["name"])
        for c in cs:
            payload.append("-F %s" % c["name"])
            for args in c["rules"]:
                payload.append("-A %s %s" % (c["name"], " ".join(restore_quote(a) for a in args)))
        payload.append("COMMIT")
    if payload:
        run(["iptables-restore", "--noflush"], data="\n".join(payload) + "\n")
    # jumps: profiles are APPENDED to the parent chain in portal order (a newly added profile
    # lands after the existing ones), but always above the first point where the parent stops
    # traffic (its own catch-all DROP/REJECT, the baseline default DROP, or a jump into a chain
    # that ends in DROP such as a hooked ISSABEL_INPUT) - a jump below that would never be hit.
    # Baseline top goes above everything; baseline default DROP stays the very last INPUT rule.
    normal = [c for c in chains if c.get("position") not in ("top", "end")]
    parents = {}
    for c in normal:   # chains come in host page order (policy position): B before A means B is jumped to first
        parents.setdefault((c["table"], c["parent"]), []).append(c["name"])
    for (table, parent), names in parents.items():
        order_jumps(table, parent, names)
    for c in chains:
        if c.get("position") == "top" and ipt(c["table"], "-C", c["parent"], "-j", c["name"], check=False).returncode != 0:
            ipt(c["table"], "-I", c["parent"], "1", "-j", c["name"])
    for c in chains:
        if c.get("position") == "end":
            rules = [l for l in ipt("filter", "-S", "INPUT").stdout.splitlines() if l.startswith("-A ")]
            if not rules or rules[-1].strip() != "-A INPUT -j %s" % c["name"]:
                while ipt("filter", "-C", "INPUT", "-j", c["name"], check=False).returncode == 0:
                    ipt("filter", "-D", "INPUT", "-j", c["name"])
                ipt("filter", "-A", "INPUT", "-j", c["name"])
    wanted = {(c["table"], c["name"]) for c in chains}
    for table, name in sorted(list_managed_chains(iptables_save()) - wanted):
        remove_jumps(table, name)
        ipt(table, "-F", name, check=False)
        ipt(table, "-X", name, check=False)
        log.info("removed stale chain %s/%s", table, name)


def restore_filter_table(rules_text):
    """Replace only the filter table (Docker's nat rules etc. stay untouched)."""
    section, keep = [], False
    for line in rules_text.splitlines():
        if line.startswith("*"):
            keep = line.strip() == "*filter"
        if keep:
            section.append(line)
            if line.strip() == "COMMIT":
                break
    if not section:
        raise RuntimeError("snapshot has no filter table")
    run(["iptables-restore"], data="\n".join(section) + "\n")



# ------------------------------------------------------------------ nftables and ufw (1.24.0)
# The portal says which firewall program holds this host's rules (desired "backend": iptables when missing). The rules
# are validated once (validate_desired -> iptables arguments); to_nft() / to_ufw() write the same rule for the others.
BACKENDS = ("iptables", "nftables", "ufw")
FW = {"backend": "iptables"}         # the one in use now (state "backend")
NFT_TABLES = {"filter": "BR_FILTER", "nat": "BR_NAT", "mangle": "BR_MANGLE", "raw": "BR_RAW"}
NFT_PRIORITY = {"filter": 0, "mangle": -150, "raw": -300}
NFT_NAT_PRIORITY = {"PREROUTING": -100, "OUTPUT": -100, "INPUT": 100, "POSTROUTING": 100}
NFT_COMMENT_MAX = 128                # bytes; nft refuses longer comments
END_DROP = "Baak Songjom default DROP"
GEO_DIR = os.path.join(STATE_DIR, "geo")
UFW_DIR, UFW_DEFAULT = "/etc/ufw", "/etc/default/ufw"
# nft raw rules: the same checks as portal/app/modules/ruddho/fwbackend.py
NFT_RAW_OK = re.compile(r'^(?:[A-Za-z0-9 _.,:/{}=!<>&|^@*()+-]|"[A-Za-z0-9 _.,:/@*()+-]{0,64}")+$')
NFT_RAW_BAD_WORDS = re.compile(r"\b(jump|goto|include|define|table|chain|flush|delete|destroy|ruleset)\b")
NFT_RAW_ACTION = re.compile(r"\b(accept|drop|reject|return|queue|log|counter|masquerade|dnat|snat|redirect|notrack|set)\b")


def which(name):
    return shutil.which(name, path=COMMAND_PATH)


class NftRaw(str):
    """A raw rule typed as an nft statement; left out (RAW_REFUSED) when this host's nft refuses it."""


def nft_raw(r):
    text = " ".join(str(r["raw_nft"]).split())
    bare = re.sub(r'"[^"]*"', '""', text)
    if len(text) > 1000 or not NFT_RAW_OK.match(text) or NFT_RAW_BAD_WORDS.search(bare) or not NFT_RAW_ACTION.search(bare):
        raise ValueError("bad raw nftables rule %r" % text[:200])
    comment = nft_comment(r.get("comment", ""))
    if comment and not re.search(r"\bcomment\b", bare):
        text += ' comment "%s"' % comment
    return NftRaw(text)


def nft_comment(text):
    text = COMMENT_BAD.sub(" ", str(text)).strip()
    return text.encode()[:NFT_COMMENT_MAX].decode("utf-8", "ignore").strip()


def port_list(value):
    """'443,80,1000:2000' -> [(80, 80), (443, 443), (1000, 2000)], sorted, overlaps joined (nft refuses them)."""
    out = []
    for lo, hi in sorted((int(p.split(":")[0]), int(p.split(":")[-1])) for p in value.split(",")):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(hi, out[-1][1]))
        else:
            out.append((lo, hi))
    return out


def nft_ports(value):
    items = ["%d" % a if a == b else "%d-%d" % (a, b) for a, b in port_list(value)]
    return items[0] if len(items) == 1 else "{ %s }" % ", ".join(items)


def rule_fields(args):
    """The arguments made by rule_args() / baseline_chains() / docker_chain() as a dict (never a raw rule)."""
    f, i, neg = {}, 0, False
    names = {"-s": "src", "-d": "dst", "-i": "in", "-o": "out", "-p": "proto", "--sport": "sport", "--sports": "sport",
             "--dport": "dport", "--dports": "dport", "--comment": "comment", "--ctstate": "state",
             "--ctorigdstport": "origport", "-j": "target"}
    while i < len(args):
        a = args[i]
        if a == "!":
            neg, i = True, i + 1
            continue
        if a == "--match-set":
            f["set"], i = args[i + 1], i + 3
        elif a == "-m":
            i += 2
        elif a in names:
            f["not_" + names[a] if neg else names[a]] = args[i + 1]
            i += 2
        else:
            raise ValueError("cannot translate %r" % a)
        neg = False
    return f


def to_nft(args):
    """One rule in nft's own words, written the way 'nft list' prints it."""
    if isinstance(args, NftRaw):
        return str(args)
    f, out = rule_fields(args), []
    for key, word in (("in", "iifname"), ("out", "oifname")):
        if f.get(key):
            out.append('%s "%s"' % (word, re.sub(r"\+$", "*", f[key])))
    for key, word in (("src", "saddr"), ("dst", "daddr")):
        if f.get(key) and not f[key].endswith("/0"):
            out.append("ip %s %s" % (word, re.sub(r"/32$", "", f[key])))
    if f.get("set"):
        out.append("ip saddr @" + f["set"])
    if f.get("origport"):
        out.append("meta l4proto %s ct original proto-dst %s" % (f["proto"], f["origport"].replace(":", "-")))
    elif f.get("sport") or f.get("dport"):
        out += ["%s %s %s" % (f["proto"], k, nft_ports(f[k])) for k in ("sport", "dport") if f.get(k)]
    elif f.get("proto"):
        out.append("ip protocol " + f["proto"])
    if f.get("state"):
        out.append("ct state established,related")
    if f.get("not_state"):   # ! --ctstate DNAT
        out.append("ct status and dnat == 0")
    out.append("counter")
    t = f["target"]
    out.append(t.lower() if t in RULE_TARGETS else "jump " + t)
    comment = nft_comment(f.get("comment", ""))
    if comment:
        out.append('comment "%s"' % comment)
    return " ".join(out)


_NFT_LIST = None


def nft_list():
    """The whole nftables ruleset without counters and, where nft can, without the content of sets."""
    global _NFT_LIST
    if not which("nft"):
        return ""
    for opt in ([_NFT_LIST] if _NFT_LIST is not None else [["-s", "-t"], ["-s"], []]):
        p = run([which("nft")] + opt + ["list", "ruleset"], check=False)
        if p.returncode == 0:
            _NFT_LIST = opt
            return p.stdout
    raise RuntimeError("nft list ruleset failed: " + (p.stderr.strip() or p.stdout.strip())[:500])


def nft_parse(text):
    """[(family, table, {chain: {"head": "type filter hook ...", "rules": [...]}})]"""
    out, chains, chain, skip = [], None, None, False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^table (\w+) (\S+) \{$", s)
        if m and not line[0].isspace():
            chains, chain, skip = {}, None, False
            out.append((m.group(1), m.group(2), chains))
        elif s == "}" and skip and line.startswith("\t}"):
            skip = False
        elif skip:
            continue
        elif s == "}":
            chain = None
        elif chain is None and re.match(r"^chain (\S+) \{$", s):
            chain = chains.setdefault(s.split()[1], {"head": "", "rules": []})
        elif chain is None:
            skip = s.endswith("{")   # set / map / counter ... block
        elif re.match(r"^type \w+ hook ", s):
            chain["head"] = s
        else:
            chain["rules"].append(re.sub(r"counter packets \d+ bytes \d+", "counter", s))
    return out


def nft_is_ours(family, table):
    return family == "ip" and table in NFT_TABLES.values()


def nft_is_iptables(chains):
    """A table made by iptables-nft: its built-in chains have the iptables names."""
    return any(c in chains for c in ("INPUT", "FORWARD", "OUTPUT", "PREROUTING", "POSTROUTING"))


def nft_catch_all(rule):
    r = re.sub(r'comment "[^"]*"|log( (prefix "[^"]*"|level \w+|flags \w+))*|counter', "", rule).strip()
    return r == "drop" or re.match(r"^reject( with .*)?$", r) is not None


def nft_drops(tables, ours):
    """Input base chains that stop everything not accepted: ['inet filter input', ...]."""
    out = []
    for fam, table, chains in tables:
        if fam not in ("ip", "inet") or nft_is_ours(fam, table) != ours:
            continue
        for name, c in chains.items():
            if not re.match(r"^type filter hook input ", c["head"]):
                continue
            seen, stack = set(), [name]
            hit = "policy drop" in c["head"]
            while stack and not hit:
                cur = stack.pop()
                if cur in seen or cur.startswith(PREFIX) and not ours:
                    continue
                seen.add(cur)
                for r in chains.get(cur, {"rules": []})["rules"]:
                    hit = hit or nft_catch_all(r)
                    m = re.search(r"\b(?:jump|goto) (\S+)", r)
                    if m:
                        stack.append(m.group(1))
            if hit:
                out.append("%s %s %s" % (fam, table, name))
    return out


def geo_file(cc):
    return os.path.join(GEO_DIR, cc.upper() + ".txt")


def geo_cached(cc):
    try:
        with open(geo_file(cc)) as fh:
            return fh.read().split()
    except OSError:
        return []


def geo_store(cc, cidrs):
    nets = []
    for n in cidrs:
        try:
            net = ipaddress.ip_network(str(n), strict=False)
        except ValueError:
            continue
        if net.version == 4:
            nets.append(net)
    os.makedirs(GEO_DIR, exist_ok=True)
    write_file(geo_file(cc), "\n".join(str(n) for n in ipaddress.collapse_addresses(nets)) + "\n")


def geo_load_nft(cc, cidrs):
    """Fill the country set of the filter / mangle / raw tables that have it (and keep the list for the next apply)."""
    geo_store(cc, cidrs)
    nets, name, lines = geo_cached(cc), GEO_PREFIX + cc.lower(), []
    for table in NFT_TABLES.values():
        if run([which("nft"), "list", "set", "ip", table, name], check=False).returncode == 0:
            lines.append("flush set ip %s %s" % (table, name))
            if nets:
                lines.append("add element ip %s %s { %s }" % (table, name, ", ".join(nets)))
    if lines:
        nft_load("\n".join(lines) + "\n")


def nft_load(text, check_only=False):
    """nft reads the file as one transaction: all of it is in place or nothing changes."""
    p = run([which("nft")] + (["-c"] if check_only else []) + ["-f", "-"], data=text, check=False)
    if p.returncode != 0:
        raise RuntimeError("nft: " + (p.stderr.strip() or p.stdout.strip() or "failed")[:2000])


def nft_try_raw(chains):
    """Leave out (RAW_REFUSED) the raw rules this host's nft or kernel refuses, like try_raw()."""
    del RAW_REFUSED[:]
    for c in chains:
        keep = []
        for a in c["rules"]:
            if isinstance(a, NftRaw):
                table = NFT_TABLES[c["table"]] + "_TEST"
                parent = "FORWARD" if c["parent"] == DOCKER_USER else c["parent"]
                try:   # -c: nft and the kernel check it, nothing is added
                    nft_load("table ip %s {\n%s}\nadd rule ip %s %s %s\n" % (
                        table, nft_base_chain(c["table"], parent, []), table, parent, a), check_only=True)
                except RuntimeError as exc:
                    why = re.findall(r"Error: (.+)", str(exc))
                    RAW_REFUSED.append((c["name"], str(a), ("nft: " + why[0] if why else str(exc))[:500]))
                    log.warning("raw rule left out of %s: %s (%s)", c["name"], a, exc)
                    continue
            keep.append(a)
        c["rules"] = keep


def nft_base_chain(table, parent, jumps):
    kind = "nat" if table == "nat" else ("route" if (table, parent) == ("mangle", "OUTPUT") else "filter")
    prio = NFT_NAT_PRIORITY[parent] if table == "nat" else NFT_PRIORITY[table]
    body = ["\t\ttype %s hook %s priority %d; policy accept;" % (kind, parent.lower(), prio)]
    return "\tchain %s {\n%s\n\t}\n" % (parent, "\n".join(body + ["\t\tjump " + j for j in jumps]))


def nft_text(chains):
    """The managed tables as an nft file: BR_FILTER / BR_NAT / BR_MANGLE / BR_RAW, each with base chains named like the
    iptables ones, and in them the jumps in the same order as the iptables backend: top, policies, end."""
    out = []
    for table, name in NFT_TABLES.items():
        out.append("table ip %s\ndelete table ip %s\n" % (name, name))   # creating it first: delete never fails
        cs = [c for c in chains if c["table"] == table]
        if not cs:
            continue
        cs.sort(key=lambda c: c["name"] == BASE_DOCKER)   # it jumps to the policy chains: they must be there already
        body = []
        codes = sorted({f["set"] for c in cs for a in c["rules"] if not isinstance(a, NftRaw)
                        for f in [rule_fields(a)] if f.get("set")})
        for s in codes:
            nets = geo_cached(s[len(GEO_PREFIX):])
            body.append("\tset %s {\n\t\ttype ipv4_addr\n\t\tflags interval\n%s\t}\n" % (
                s, "\t\telements = { %s }\n" % ", ".join(nets) if nets else ""))
        for c in cs:
            body.append("\tchain %s {\n%s\t}\n" % (c["name"], "".join("\t\t%s\n" % to_nft(a) for a in c["rules"])))
        for parent in TABLE_CHAINS[table]:
            mine = [c for c in cs if ("FORWARD" if c["parent"] == DOCKER_USER else c["parent"]) == parent]
            rank = {"top": 0, "end": 2}
            jumps = [c["name"] for c in sorted(mine, key=lambda c: rank.get(c.get("position"), 1))]
            if jumps:
                body.append(nft_base_chain(table, parent, jumps))
        out.append("table ip %s {\n%s}\n" % (name, "".join(body)))
    return "".join(out)


def nft_apply(chains):
    if not which("nft"):
        raise RuntimeError("this host has no 'nft' program: install nftables (apt install nftables / yum install nftables)")
    if any(c.get("conditional") for c in chains) and nft_foreign_drops():
        chains = [c for c in chains if not c.get("conditional")]   # 'auto': something else on the host already drops
    if any(c["name"] == BASE_END for c in chains):
        chains = [c for c in chains if not c.get("fallback")]
    nft_try_raw(chains)
    nft_load(nft_text(chains))
    return chains


def nft_release():
    if which("nft"):
        nft_load("".join("table ip %s\ndelete table ip %s\n" % (t, t) for t in NFT_TABLES.values()))


def legacy_drop():
    """'iptables INPUT' when the iptables INPUT chain (not counting Baak Songjom's own chains) drops the rest."""
    try:
        filt = parse(iptables_save()).get("filter", {"policies": {}, "rules": []})
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return []
    drop = filt["policies"].get("INPUT") == "DROP" or input_drop_chain(filt, PREFIX)
    return ["iptables INPUT"] if drop else []


def nft_foreign_drops():
    """Everything besides our own nftables tables that drops incoming traffic. In nftables a packet must be accepted
    by EVERY table, so what our policies accept is still stopped by these."""
    native = [t for t in nft_parse(nft_list()) if not nft_is_iptables(t[2])]
    return nft_drops(native, False) + legacy_drop()


# ---- ufw: every rule is a normal ufw rule ("ufw status" shows it); the chain it belongs to starts its comment
def outside(script, timeout=900):
    """Run a shell script where /etc is writable: the service sandbox (ProtectSystem=full) makes it read-only here, so
    enter the mount namespace of PID 1 for ufw's own files. Returns (exit code, output)."""
    cmd = ["/bin/sh", "-s"]
    if not os.access(UFW_DIR, os.W_OK):
        cmd = [which("nsenter") or "nsenter", "-t", "1", "-m", "--"] + cmd
    p = subprocess.run(cmd, input=script, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
                       timeout=timeout, cwd="/", env=dict(os.environ, PATH=COMMAND_PATH, LANG="C", LC_ALL="C"))
    return p.returncode, p.stdout


def ufw_ports(value):
    return ",".join("%d" % a if a == b else "%d:%d" % (a, b) for a, b in port_list(value)) if value else "any"


def ufw_rule(route, action, proto, dport, dst, sport, src, in_if, out_if, direction, comment, log_=""):
    return {"route": route, "action": action, "proto": proto, "dport": dport, "dst": dst, "sport": sport, "src": src,
            "in": in_if, "out": out_if, "dir": direction, "comment": comment, "log": log_}


def ufw_match(r):
    """ufw keeps one rule per match: the same match with another action or comment replaces the first."""
    return tuple(r[k] for k in ("route", "proto", "dport", "dst", "sport", "src", "in", "out", "dir"))


def ufw_same(a, b):
    return ufw_match(a) == ufw_match(b) and all(a[k] == b[k] for k in ("action", "comment", "log"))


def ufw_managed(r):
    return r["comment"].startswith(PREFIX)


def to_ufw(args, parent, chain):
    f = rule_fields(args)
    if parent not in ("INPUT", "OUTPUT", "FORWARD") or f.get("set") or f.get("state") or f.get("origport") \
            or f["target"] not in ("ACCEPT", "DROP", "REJECT") or f.get("proto") == "icmp":
        raise ValueError("ufw cannot hold this rule of %s: %s" % (chain, " ".join(args)))
    addr = lambda v: re.sub(r"/32$", "", v or "0.0.0.0/0")  # noqa: E731
    comment = "%s: %s" % (chain, f.get("comment", ""))
    return ufw_rule(parent == "FORWARD", {"ACCEPT": "allow", "DROP": "deny", "REJECT": "reject"}[f["target"]],
                    f.get("proto", "any"), ufw_ports(f.get("dport")), addr(f.get("dst")), ufw_ports(f.get("sport")),
                    addr(f.get("src")), f.get("in", ""), f.get("out", ""), "out" if parent == "OUTPUT" else "in",
                    comment.strip()[:250])


def ufw_words(r, comment=True):
    """'allow in on eth0 from 10.0.0.0/8 to 0.0.0.0/0 port 22 proto tcp comment '...''"""
    out = [r["action"]]
    if r["route"]:
        out += (["in", "on", r["in"]] if r["in"] else []) + (["out", "on", r["out"]] if r["out"] else [])
    else:
        iface = r["in"] or r["out"]
        out += [r["dir"]] + (["on", iface] if iface else [])
    out += [r["log"]] if r["log"] else []
    for word, addr, port in (("from", "src", "sport"), ("to", "dst", "dport")):
        out += [word, r[addr]] + (["port", r[port]] if r[port] != "any" else [])
    out += ["proto", r["proto"]] if r["proto"] != "any" else []
    out += ["comment", "'%s'" % r["comment"].replace("'", "")] if comment and r["comment"] else []
    return " ".join(out)


def ufw_text(r):
    return "ufw %s%s" % ("route " if r["route"] else "", ufw_words(r))


def ufw_rules():
    """The IPv4 rules ufw keeps, in order, from user.rules (what 'ufw status numbered' reads)."""
    out = []
    for line in _lines(os.path.join(UFW_DIR, "user.rules")) or _lines("/lib/ufw/user.rules"):
        if not line.startswith("### tuple ### "):
            continue
        w = line[len("### tuple ### "):].split()
        comment = ""
        if w[-1].startswith("comment="):
            comment = bytes.fromhex(w.pop()[8:]).decode("utf-8", "replace")
        if len(w) < 7:
            continue
        route = w[0].startswith("route:")
        action, _, logged = w[0].replace("route:", "").partition("_")
        in_if = out_if = ""
        for part in w[-1].split("!"):
            d, _, iface = part.partition("_")
            in_if, out_if = (iface, out_if) if d == "in" else (in_if, iface)
        out.append(ufw_rule(route, action, w[1], ufw_ports("" if w[2] == "any" else w[2]), w[3],
                            ufw_ports("" if w[4] == "any" else w[4]), w[5], in_if, out_if,
                            "out" if w[-1].startswith("out") else "in", comment, logged))
    return out


def ufw_config():
    """(enabled, default incoming policy DROP / REJECT / ACCEPT)"""
    on = any(re.match(r"^ENABLED=[\"']?yes", x, re.I) for x in _lines(os.path.join(UFW_DIR, "ufw.conf")))
    pol = next((x.split("=", 1)[1].strip("\"' ").upper() for x in _lines(UFW_DEFAULT)
                if x.startswith("DEFAULT_INPUT_POLICY=")), "DROP")
    return on, pol


def ufw_plan(have, want_top, want_end):
    """Commands that turn the list `have` into: want_top, the host's own ufw rules, want_end. Rules already in place
    are not touched, so an unchanged rule never disappears for a moment. -> (commands, own rules taken over)"""
    ours, taken = {ufw_match(r) for r in want_top + want_end}, []
    own = [r for r in have if not ufw_managed(r)]
    taken = [r for r in own if ufw_match(r) in ours]   # ufw cannot keep the same match twice: ours replaces it
    target = want_top + [r for r in own if ufw_match(r) not in ours] + want_end
    cur, cmds, wanted = list(have), [], {ufw_match(r) for r in target}

    def delete(r):
        cmds.append("ufw %sdelete %s" % ("route " if r["route"] else "", ufw_words(r, comment=False)))
        cur.remove(r)
    for i, t in enumerate(target):
        while i < len(cur) and not ufw_same(cur[i], t) and (
                ufw_match(cur[i]) not in wanted or (ufw_managed(cur[i]) and not ufw_managed(t))):
            delete(cur[i])
        if i < len(cur) and ufw_same(cur[i], t):
            continue
        for old in [r for r in cur if ufw_match(r) == ufw_match(t)]:
            delete(old)
        at = "insert %d " % (i + 1) if i < len(cur) else ""
        cmds.append("ufw %s%s%s" % ("route " if t["route"] else "", at, ufw_words(t)))
        cur.insert(i, t)
    for r in cur[len(target):]:
        delete(r)
    return cmds, taken


def ufw_run(cmds):
    if not cmds:
        return
    script = "".join("%s || { echo \"failed: %s\"; exit 1; }\n" % (c, re.sub(r"[\"\\$`]", "", c)) for c in cmds)
    rc, out = outside(script)
    if rc != 0:
        raise RuntimeError("ufw: " + out.strip()[-1500:])


def ufw_backup():
    return {p: "\n".join(_lines(p)) + "\n" for p in (os.path.join(UFW_DIR, "user.rules"), os.path.join(UFW_DIR, "user6.rules"),
                                                     UFW_DEFAULT) if os.path.exists(p)}


def ufw_restore(files, enabled):
    script = "".join("cat > %s <<'BR_EOF'\n%sBR_EOF\n" % (p, text) for p, text in files.items())
    outside(script + ("ufw --force enable\nufw reload\n" if enabled else "ufw --force disable\n"))


def ufw_split(chains):
    """Managed chains -> (rules for the top of the list, rules for its end). The order is the one of the iptables
    backend: baseline top, policies, baseline end. The default DROP is ufw's default policy, not a rule."""
    top, end, seen = [], [], set()
    rank = {"top": 0, "end": 2}
    for c in sorted(chains, key=lambda c: rank.get(c.get("position"), 1)):
        if c["table"] != "filter" or c["name"] == BASE_DOCKER:
            raise ValueError("ufw has no %s table / Docker guard (chain %s)" % (c["table"], c["name"]))
        for a in c["rules"]:
            if a[-1] == "DROP" and END_DROP in a:
                continue
            r = to_ufw(a, c["parent"], c["name"])
            if ufw_match(r) in seen:   # the first rule with this match decides; a later one would never be reached
                continue
            seen.add(ufw_match(r))
            (end if c.get("position") == "end" else top).append(r)
    return top, end


def ufw_apply(chains, drop_mode, mem):
    if not which("ufw"):
        raise RuntimeError("this host has no 'ufw' program: install it (apt install ufw)")
    enabled, policy = ufw_config()
    if not mem.get("taken"):
        mem.update(taken=True, was_enabled=enabled, was_policy=policy, replaced=[])
    if any(c["name"] == BASE_END for c in chains):
        chains = [c for c in chains if not c.get("fallback")]
    top, end = ufw_split(chains)
    del RAW_REFUSED[:]
    files = ufw_backup()
    have = ufw_rules()
    wanted = {ufw_match(r) for r in top + end}
    # an own rule of the host that one of ours replaced comes back when ours is gone
    back = [r for r in mem.get("replaced", []) if ufw_match(r) not in wanted and ufw_match(r) not in
            {ufw_match(x) for x in have if not ufw_managed(x)}]
    gone = [r for r in have if ufw_managed(r) and ufw_match(r) in {ufw_match(b) for b in back}]
    cmds = ["ufw %sdelete %s" % ("route " if r["route"] else "", ufw_words(r, comment=False)) for r in gone]
    cmds += [ufw_text(r) for r in back]
    more, taken = ufw_plan([r for r in have if r not in gone] + back, top, end)
    cmds += more
    want = policy
    if drop_mode in ("auto", "always"):
        want = policy if policy in ("DROP", "REJECT") else "DROP"
    elif mem.get("set_policy"):
        want = mem["was_policy"]
    if want != policy:
        cmds.append("ufw default %s incoming" % {"DROP": "deny", "REJECT": "reject", "ACCEPT": "allow"}[want])
    if not enabled:
        cmds.append("ufw --force enable")
    try:
        ufw_run(cmds)
        now = [r for r in ufw_rules() if ufw_managed(r)]
        if len(now) != len(top + end) or not all(ufw_same(a, b) for a, b in zip(now, top + end)):
            raise RuntimeError("ufw did not take every rule:\n" + "\n".join(ufw_text(r) for r in now))
    except Exception:
        ufw_restore(files, enabled)
        raise
    mem["set_policy"] = want != mem["was_policy"]
    mem["replaced"] = [r for r in mem.get("replaced", []) if ufw_match(r) in wanted] + taken


def ufw_release(mem):
    """Give ufw back as it was: our rules out, replaced rules back, its default policy and on / off as before."""
    if not mem.get("taken") or not which("ufw"):
        return
    cmds = ["ufw %sdelete %s" % ("route " if r["route"] else "", ufw_words(r, comment=False))
            for r in ufw_rules() if ufw_managed(r)] + [ufw_text(r) for r in mem.get("replaced", [])]
    if mem.get("set_policy"):
        cmds.append("ufw default %s incoming" % {"DROP": "deny", "REJECT": "reject"}.get(mem["was_policy"], "allow"))
    if not mem.get("was_enabled"):
        cmds.insert(0, "ufw --force disable")
    ufw_run(cmds)
    mem.clear()


# ufw does not put its jumps back while its (emptied) chains still exist, so they are deleted between off and on
UFW_REBUILD = """ufw --force disable
for t in filter nat mangle raw; do
  c=$(iptables -t $t -S 2>/dev/null | awk '$1 == "-N" && $2 ~ /^ufw-/ {print $2}')
  for x in $c; do iptables -t $t -F $x; done
  for x in $c; do iptables -t $t -X $x; done
done
ufw --force enable
"""


def ufw_hooked(raw):
    return "-A INPUT -j ufw-before-input" in raw


# ---- one entry for all three
def desired_backend(desired):
    b = (desired or {}).get("backend") or "iptables"
    if b not in BACKENDS:
        raise ValueError("unknown firewall type %r" % b)
    return b


def put_firewall(state, desired):
    """Bring the host's firewall to the desired state with the program the portal chose. When that program changed,
    the new rules are in place before the old ones are taken away."""
    backend, chains = desired_backend(desired), validate_desired(desired)
    used = state.setdefault("fw_used", ["iptables"])
    if backend not in used:
        used.append(backend)
    mode = (desired.get("baseline") or {}).get("drop_mode", "off")

    def put():
        if backend == "nftables":
            nft_apply(validate_desired(desired))
        elif backend == "ufw":
            ufw_apply(validate_desired(desired), mode, state.setdefault("ufw", {}))
        else:
            geo_ensure(geo_codes(desired))
            apply_chains(validate_desired(desired))
    put()
    FW["backend"] = state["backend"] = backend
    if len(used) > 1:
        if backend != "iptables" and "iptables" in used:
            if list_managed_chains(iptables_save()):
                apply_chains([])
            geo_cleanup(set())
        if backend != "nftables" and "nftables" in used:
            nft_release()
        if backend != "ufw" and "ufw" in used:
            ufw_release(state.setdefault("ufw", {}))
        state["fw_used"] = [backend]
        if mode == "auto":   # 'auto' looked at a DROP of the old firewall that is gone now
            put()
    return chains


def fw_detect():
    """What this host has, and which firewall type fits it: a hint on the portal's host page, never acted on."""
    have_nft, have_ufw = which("nft"), which("ufw")
    ufw_on = bool(have_ufw) and ufw_config()[0]
    native = []
    if have_nft:
        native = ["%s %s" % (f, t) for f, t, chains in nft_parse(nft_list())
                  if not nft_is_ours(f, t) and not nft_is_iptables(chains) and any(c["rules"] for c in chains.values())
                  and not re.match(r"^(docker|kube|cni|f2b|libvirt|netavark|firewalld)", t)]
    nft_on = bool(have_nft) and _out(["systemctl", "is-active", "nftables"])[1].strip() == "active"
    if ufw_on:
        hint, why = "ufw", "ufw is active on this host"
    elif native:
        hint, why = "nftables", "this host has its own nftables rules (%s)" % ", ".join(native[:3])
    elif nft_on:
        hint, why = "nftables", "the nftables service is active on this host"
    else:
        hint, why = "iptables", "neither ufw nor its own nftables rules are in use"
    ver = lambda c: (re.search(r"v?(\d[\d.]*)", _out(c)[1]) or [None, "?"])[1]  # noqa: E731
    return {"iptables": bool(which("iptables")), "nftables": ver(["nft", "--version"]) if have_nft else "",
            "ufw": ("active" if ufw_on else "inactive") if have_ufw else "", "suggest": hint, "why": why[:200],
            "firewalld": _out(["systemctl", "is-active", "firewalld"])[1].strip() == "active"}


def fw_conflicts():
    """Other firewalls on this host that drop incoming traffic whatever Baak Songjom accepts."""
    if FW["backend"] == "nftables":
        return nft_foreign_drops()
    if not which("nft"):
        return []
    return nft_drops([t for t in nft_parse(nft_list()) if not nft_is_iptables(t[2])], False)


def fw_inspect(settings):
    """inspect() for a host on nftables or ufw: the same facts, from that firewall."""
    try:
        ignore = re.compile(settings.get("ignore_chain_regex") or r"^$")
    except re.error:
        ignore = None
    try:
        ipt_raw = iptables_save()
        version, _ = iptables_version()
    except (OSError, RuntimeError):
        ipt_raw, version = "", "?"
    ipt_tables = parse(ipt_raw)
    ipt_rules = sum(len(t["rules"]) for t in ipt_tables.values())
    filt = ipt_tables.get("filter", {"policies": {}, "rules": []})
    if FW["backend"] == "ufw":
        enabled, policy = ufw_config()
        rules = ufw_rules()
        managed = "\n".join(ufw_text(r) for r in rules if ufw_managed(r))
        text = "\n".join(ufw_text(r) for r in rules)
        head = "# ufw %s, default incoming: %s" % ("active" if enabled else "INACTIVE", policy)
        pol, chain = filt["policies"].get("INPUT", "ACCEPT"), input_drop_chain(filt)
        norm = head + "\n" + text + "\n" + normalize(ipt_raw, ignore)
        return {"raw": "# backend: ufw\n%s\n%s\n\n%s" % (head, text, ipt_raw), "norm": norm, "ruleset_hash": sha(norm),
                "managed": managed, "managed_hash": sha(head + "\n" + managed), "has_input_drop": pol == "DROP" or chain is not None,
                "drop_chain": "ufw default policy" if pol == "DROP" else chain, "input_policy": pol,
                "input_rules": sum(1 for r in rules if r["dir"] == "in" and not r["route"]), "total_rules": len(rules),
                "flushed": not enabled, "iptables_version": version, "backend": "ufw", "ufw_broken": enabled and not ufw_hooked(ipt_raw)}
    text = nft_list()
    tables = nft_parse(text)
    native = [t for t in tables if not nft_is_iptables(t[2]) or nft_is_ours(*t[:2])]
    lines, managed = [], []
    for fam, table, chains in native:
        for name, c in chains.items():
            if ignore is not None and (ignore.match(name) or ignore.match(table)):
                continue
            block = ["%s %s %s: %s" % (fam, table, name, x) for x in ([c["head"]] if c["head"] else []) + c["rules"]]
            lines += block or ["%s %s %s:" % (fam, table, name)]
            if nft_is_ours(fam, table):
                managed += block
    norm = "\n".join(lines) + "\n" + normalize(ipt_raw, ignore)
    ours, foreign = nft_drops(native, True), nft_drops(native, False) + legacy_drop()
    total = sum(len(c["rules"]) for t in native for c in t[2].values()) + ipt_rules
    own_input = next((t[2]["INPUT"]["rules"] for t in tables if nft_is_ours(*t[:2]) and "INPUT" in t[2]
                      and t[1] == NFT_TABLES["filter"]), [])
    return {"raw": "# backend: nftables\n" + text + (("\n" + ipt_raw) if ipt_rules else ""), "norm": norm, "ruleset_hash": sha(norm),
            "managed": "\n".join(managed), "managed_hash": sha("\n".join(managed)), "has_input_drop": bool(ours or foreign),
            "drop_chain": BASE_END if ours else (foreign[0] if foreign else None), "input_policy": "ACCEPT",
            "input_rules": len(own_input), "total_rules": total, "flushed": total == 0, "iptables_version": version,
            "backend": "nftables", "conflicts": foreign}


def fw_listing():
    """The readable view with packet counters (want_listing) for nftables / ufw."""
    if FW["backend"] == "ufw":
        return "# ufw status numbered\n%s\n\n%s" % (_out(["ufw", "status", "numbered"])[1].strip(), iptables_listing())
    out, skip = [], False
    for line in _out(["nft", "list", "ruleset"], timeout=60)[1].splitlines():
        if not skip and re.match(r"^\s+elements = \{", line):   # country lists: thousands of lines
            out.append("\t\telements = { ... }")
            skip = "}" not in line
        elif skip:
            skip = "}" not in line
        else:
            out.append(line)
    return "# nft list ruleset\n" + "\n".join(out)


# ------------------------------------------------------- who changed it?
def setup_audit():
    """Ask auditd to record who (login uid, even after sudo/su) runs iptables/systemctl.
    Only interactive sessions are recorded (auid set), so the agent's own calls are not."""
    if not shutil.which("auditctl"):
        return "auditd not installed: who-did-it comes from sudo logs and logged-in users only"
    paths = set()
    for b in AUDIT_BINARIES:
        w = shutil.which(b)
        if w:
            paths.add(os.path.realpath(w))
    try:
        have = run(["auditctl", "-l"], check=False).stdout
        if "key=" + OLD_AUDIT_KEY in have:   # 1.17.0: rules of the old name (until reboot) would log twice
            for path in sorted(paths):
                run(["auditctl", "-d", "always,exit", "-F", "path=%s" % path, "-F", "perm=x",
                     "-F", "auid!=4294967295", "-k", OLD_AUDIT_KEY], check=False)
        for path in sorted(paths):
            if "path=%s " % path in have and AUDIT_KEY in have:
                continue
            run(["auditctl", "-a", "always,exit", "-F", "path=%s" % path, "-F", "perm=x",
                 "-F", "auid!=4294967295", "-k", AUDIT_KEY], check=False)
        return "auditd watching %d binaries" % len(paths)
    except (OSError, subprocess.SubprocessError) as exc:
        return "auditd setup failed: %s" % exc


def _user(uid):
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError):
        return str(uid)


def _audit_actors(since):
    if not shutil.which("ausearch"):
        return []
    try:
        raw = run(["ausearch", "-k", AUDIT_KEY, "-ts", "recent", "--raw"], check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    recs = {}
    for line in raw.splitlines():
        m = re.search(r"msg=audit\((\d+)\.\d+:(\d+)\)", line)
        if not m or float(m.group(1)) < since:
            continue
        r = recs.setdefault(m.group(2), {"ts": int(m.group(1))})
        if line.startswith("type=SYSCALL"):
            for k in ("auid", "uid", "tty", "ses"):
                mm = re.search(r"\b%s=(\S+)" % k, line)
                if mm:
                    r[k] = mm.group(1)
        elif line.startswith("type=PROCTITLE"):
            v = line.split("proctitle=", 1)[1].strip()
            if v.startswith('"'):
                r["cmd"] = v.strip('"')
            else:
                try:
                    r["cmd"] = bytes.fromhex(v).replace(b"\x00", b" ").decode(errors="replace")
                except ValueError:
                    r["cmd"] = v
    out = []
    for r in sorted(recs.values(), key=lambda x: x["ts"]):
        if "auid" not in r or r.get("auid") in ("4294967295", "-1"):
            continue
        who, as_ = _user(r["auid"]), _user(r.get("uid", "0"))
        out.append("%s%s on %s: %s" % (who, "" if who == as_ else " (as %s)" % as_, r.get("tty", "?"),
                                       r.get("cmd", "?")[:200]))
    return out


def _sudo_actors(since):
    """sudo log lines for firewall/service commands since 'since' (journal or syslog files)."""
    lines = []
    if shutil.which("journalctl"):
        try:
            lines = run(["journalctl", "-q", "--no-pager", "-o", "short-unix", "--since", "@%d" % int(since),
                         "_COMM=sudo"], check=False).stdout.splitlines()
            lines = [l for l in lines if "COMMAND=" in l]
        except (OSError, subprocess.SubprocessError):
            lines = []
    if not lines:
        for f in ("/var/log/secure", "/var/log/auth.log"):
            try:
                with open(f, errors="replace") as fh:
                    tail = fh.readlines()[-400:]
            except OSError:
                continue
            year = time.localtime().tm_year
            for l in tail:
                try:
                    ts = time.mktime(time.strptime("%d %s" % (year, l[:15]), "%Y %b %d %H:%M:%S"))
                except ValueError:
                    continue
                if ts >= since - 5 and "COMMAND=" in l:
                    lines.append(l)
    out = []
    for l in lines:
        m = re.search(r"sudo(?:\[\d+\])?:\s+(\S+)\s*:.*?USER=(\S+)\s*;\s*COMMAND=(.*)$", l)
        if m and ACTOR_WORDS.search(m.group(3)):
            tty = re.search(r"TTY=([^\s;]+)", l)
            out.append("%s (sudo as %s) on %s: %s" % (m.group(1), m.group(2), tty.group(1) if tty else "?",
                                                    m.group(3).strip()[:200]))
    return out


def _logged_in():
    try:
        return [" ".join(l.split()[:2]) + (" " + l.split()[-1] if "(" in l else "")
                for l in run(["who"], check=False).stdout.splitlines() if l.strip()]
    except (OSError, subprocess.SubprocessError):
        return []


def who_changed(since):
    """(short actor text, details block) for a change that happened after 'since' (epoch)."""
    since = since - 5
    audit = _audit_actors(since)
    sudo = _sudo_actors(since)
    users = _logged_in()
    if audit:
        short = audit[-1]
    elif sudo:
        short = sudo[-1]
    elif shutil.which("ausearch"):
        short = "no interactive user ran a firewall command (a service, cron job or script did it)"
        if users:
            short += "; logged in: " + ", ".join(users)
    elif users:
        short = "unknown (no sudo record); logged in: " + ", ".join(users)
    else:
        short = "unknown (no sudo record, nobody logged in: a service, cron job or script)"
    details = ["Evidence (who changed it):"]
    details += ["  audit: " + a for a in audit[-10:]] or ["  audit: no record"]
    details += ["  sudo:  " + a for a in sudo[-10:]] or ["  sudo:  no record"]
    details += ["  logged in: " + (", ".join(users) or "nobody")]
    return short[:250], "\n".join(details)


def system_stopping():
    try:
        state = run(["systemctl", "is-system-running"], check=False).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return False
    return state == "stopping"


class StopAgent(Exception):
    pass

RENAME_SCRIPT = r"""#!/bin/sh
# One-off move of the agent from baakruddho-agent to NirBAAK-agent (agent 1.17.0). Started by the agent with
# systemd-run, so it runs outside the service's sandbox. Log: /var/lib/nirbaak/rename.log
OLD_APP=/opt/baakruddho; OLD_ETC=/etc/baakruddho; OLD_VAR=/var/lib/baakruddho
NEW_APP=/opt/nirbaak; NEW_ETC=/etc/nirbaak; NEW_VAR=/var/lib/nirbaak
UNIT=/etc/systemd/system/NirBAAK-agent.service; OLD_UNIT=/etc/systemd/system/baakruddho-agent.service
WORK=$OLD_VAR/rename; LOG=$WORK/rename.log
exec >>"$LOG" 2>&1
echo "$(date '+%F %T') rename start"
fail() {
  echo "$(date '+%F %T') FAILED: $*; putting baakruddho-agent back"
  systemctl disable NirBAAK-agent >/dev/null 2>&1; systemctl stop NirBAAK-agent >/dev/null 2>&1
  rm -f "$UNIT"; systemctl daemon-reload
  [ -n "$CREATED" ] && rm -rf "$NEW_APP" "$NEW_ETC" "$NEW_VAR"
  rm -f "$OLD_VAR/renaming"; date +%s > "$OLD_VAR/rename-failed"
  systemctl enable baakruddho-agent >/dev/null 2>&1; systemctl start baakruddho-agent
  exit 1
}
CREATED=""
[ -e "$NEW_ETC/agent.conf" ] && { echo "$NEW_ETC/agent.conf exists already: not touching it"; rm -f "$OLD_VAR/renaming"; date +%s > "$OLD_VAR/rename-failed"; exit 1; }
[ -e "$NEW_APP" ] || [ -e "$NEW_VAR" ] || [ -e "$NEW_ETC" ] || CREATED=1
[ -n "$CREATED" ] || { echo "$NEW_APP, $NEW_ETC or $NEW_VAR exists already: not touching them"; rm -f "$OLD_VAR/renaming"; date +%s > "$OLD_VAR/rename-failed"; exit 1; }
mkdir -p "$NEW_APP" "$NEW_ETC" "$NEW_VAR" && chmod 700 "$NEW_ETC" "$NEW_VAR" || fail "mkdir"
cp -a "$OLD_ETC/." "$NEW_ETC/" || fail "copy $OLD_ETC"
sed -i "s#$OLD_ETC/#$NEW_ETC/#g" "$NEW_ETC/agent.conf" || fail "agent.conf"
install -m 755 "$OLD_APP/baakruddho-agent.py" "$NEW_APP/nirbaak-agent.py" || fail "copy agent"
install -m 755 "$WORK/uninstall.sh" "$NEW_APP/uninstall.sh" || fail "copy uninstall.sh"
install -m 644 "$WORK/NirBAAK-agent.service" "$UNIT" || fail "install unit"
systemctl daemon-reload
systemctl stop baakruddho-agent          # the agent sees $OLD_VAR/renaming: reports "moving", not "stopped"
for f in "$OLD_VAR"/*; do
  case "$(basename "$f")" in rename|renaming|rename-failed|*.new) ;; *) cp -a "$f" "$NEW_VAR/" || fail "copy $f";; esac
done
echo "$(date '+%F %T') baakruddho-agent" > "$NEW_VAR/renamed-from"
cp "$LOG" "$NEW_VAR/rename.log" 2>/dev/null
systemctl enable NirBAAK-agent >/dev/null 2>&1 || fail "enable NirBAAK-agent"
systemctl start NirBAAK-agent || fail "start NirBAAK-agent"
n=0
while [ -e "$NEW_VAR/renamed-from" ] && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done
[ -e "$NEW_VAR/renamed-from" ] && fail "NirBAAK-agent did not start within 60 s"
sleep 5
systemctl is-active --quiet NirBAAK-agent || fail "NirBAAK-agent is not running"
systemctl disable baakruddho-agent >/dev/null 2>&1
rm -f "$OLD_UNIT"; systemctl daemon-reload; systemctl reset-failed baakruddho-agent >/dev/null 2>&1
echo "$(date '+%F %T') done: NirBAAK-agent runs; removing $OLD_APP $OLD_ETC $OLD_VAR"
cp "$LOG" "$NEW_VAR/rename.log" 2>/dev/null
rm -rf "$OLD_APP" "$OLD_ETC" "$OLD_VAR"
"""


class RestartAgent(Exception):
    """Raised after a successful self-upgrade: the loop exits and execs the new file."""


def _on_signal(signum, frame):
    raise StopAgent(signum)


# -------------------------------------------------------------------- agent
class Agent:
    def __init__(self, conf):
        self.conf = conf
        set_portal(conf["url"], conf.get("urls"))
        self.state = read_json(STATE_FILE, {})
        self.state.setdefault("revision", 0)
        self.state.setdefault("events", [])
        self.settings = dict(DEFAULT_SETTINGS, **self.state.get("settings", {}))
        FW["backend"] = self.state.get("backend") or "iptables"   # 1.24.0
        self.detected, self.detected_at = {}, 0.0
        self.ruleset_dirty = True
        self.synced = False
        self.last_check = time.time()
        self._actor = None
        self.want_desired = True   # ask for the full desired state once after every start / upgrade
        self.geo_loaded, self.geo_failed = {}, {}   # GeoIP sets are (re)loaded after every start
        self.last_sync = 0.0
        self.last_enabled_check = 0.0
        self.audit_info = ""
        self.ctx = None
        self.upgrade_info = None
        self.last_upgrade_try = 0.0
        self.cycle_errors = 0
        self.listing_due = False
        self.diag_due = []
        self.cmd_lock = threading.Lock()
        self.cmd_results = []      # finished pushed commands, sent with the next sync
        self.cmd_running = set()
        self.security = None       # 1.23.0: collected facts, sent with the next sync (cmd_lock)
        self.security_busy = False
        if self.state.get("portal_ips"):   # written by agents before 1.25.0: the address in use
            PORTAL["cached"][PORTAL["host"]] = list(self.state["portal_ips"])
        for ip, _, host in self.state.get("portal_all") or []:
            have = PORTAL["cached"].setdefault(host, [])
            if ip not in have:
                have.append(ip)
        self.ok_at = time.monotonic()   # last good answer of the portal; since the start as long as there was none
        self.peer_seen = {}             # address -> (monotonic time, "ok" / "standby" / "error" / "down")
        if conf["url"].startswith("https"):
            if conf.get("insecure"):
                self.ctx = ssl._create_unverified_context()  # noqa: S323 - explicit opt-in
            else:
                self.ctx = self._context(conf.get("trust", "pinned"))

    def _context(self, trust):
        """'pinned' = the portal certificate saved at enrollment; 'system' = the OS CA store (a publicly
        trusted certificate such as Let's Encrypt). Both verify the host name."""
        ca = self.conf.get("ca_file")
        if trust == "pinned" and ca and os.path.isfile(ca):
            return ssl.create_default_context(cafile=ca)
        return ssl.create_default_context()

    def _open(self, req, timeout):
        """urlopen that survives a portal certificate change: when verification fails with the current
        trust (pinned / system), try the other one and keep it if it works."""
        try:
            return urllib.request.urlopen(req, timeout=timeout, context=self.ctx)
        except (ssl.SSLError, ssl.CertificateError, urllib.error.URLError) as exc:
            if (self.ctx is None or self.conf.get("insecure") or "CERTIFICATE_VERIFY_FAILED" not in str(exc)
                    or not self.conf.get("ca_file")):
                raise
            cur = self.conf.get("trust", "pinned")
            other = "system" if cur == "pinned" else "pinned"
            ctx = self._context(other)
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)  # raises when this fails too
            self.ctx = ctx
            self.conf["trust"] = other
            try:
                write_file(CONF_FILE, json.dumps(self.conf, indent=1))
            except OSError:
                pass
            self.event("portal_cert_changed", "info",
                       "Portal certificate changed: now verified with the %s" %
                       ("system CA store (publicly trusted certificate)" if other == "system"
                        else "certificate pinned at enrollment"), str(exc)[:500])
            return resp

    # ---- state
    def save(self):
        self.state["events"] = self.state["events"][-500:]
        self.state["settings"] = self.settings
        write_file(STATE_FILE, json.dumps(self.state, indent=1))

    def event(self, etype, severity, message, details="", actor=""):
        log.log(logging.WARNING if severity != "info" else logging.INFO, "%s: %s%s", etype, message,
                (" [by %s]" % actor) if actor else "")
        self.state["events"].append({"ts": now_iso(), "type": etype, "severity": severity,
                                     "message": message, "details": details[:100000], "actor": actor})

    def actor(self):
        """Cached per check cycle: who changed iptables since the previous check."""
        if self._actor is None:
            self._actor = who_changed(self.last_check)
        return self._actor

    def baseline(self, st=None):
        """Record the current ruleset as 'expected' (after our own changes)."""
        st = st or inspect(self.settings)
        self.state["ruleset_hash"] = st["ruleset_hash"]
        self.state["applied_hash"] = st["managed_hash"]
        self.state["managed_drift"] = False
        write_file(LAST_SEEN, st["norm"])
        self.ruleset_dirty = True
        return st

    def save_last_good(self, st):
        if FW["backend"] != "iptables":   # the desired state is what gets restored there (restore_backend)
            self.state["last_good_at"] = now_iso() if self.state.get("last_good_hash") != st["ruleset_hash"] else self.state.get("last_good_at")
            self.state["last_good_hash"] = st["ruleset_hash"]
            return
        if self.state.get("last_good_hash") != st["ruleset_hash"]:
            write_file(LAST_GOOD, st["raw"])
            self.state["last_good_hash"] = st["ruleset_hash"]
            self.state["last_good_at"] = now_iso()

    # ---- http
    def _request(self, base, path, payload=None):
        if payload is None:
            return urllib.request.Request(base.rstrip("/") + path, headers={"User-Agent": "nirbaak-agent/" + VERSION})
        return urllib.request.Request(
            base.rstrip("/") + path, data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "nirbaak-agent/" + VERSION,
                     "X-Agent-Id": self.conf.get("agent_id", ""),
                     "Authorization": "Bearer " + self.conf.get("agent_key", "")})

    def _others(self):
        return [u for u in self.conf.get("urls") or [] if u.rstrip("/") != self.conf["url"].rstrip("/")]

    def _try(self, base, path, payload, timeout, quick):
        """One call to one address. 1.25.0: remembers what each address answered; with a second address to go to, an
        address that does not even accept a connection is given up after 5 seconds."""
        base = base.rstrip("/")
        if payload is not None and "ha" in payload:
            seen = [v[1] for u, v in self.peer_seen.items() if u != base and time.monotonic() - v[0] < 120]
            payload = dict(payload, ha={"since_ok": round(time.monotonic() - self.ok_at, 1), "term": int(self.state.get("ha_term") or 0),
                                        "peer": seen[0] if seen else ""})
        if quick and self.peer_seen.get(base, (0, ""))[1] == "down":
            timeout = min(timeout, 10)   # it hung last time (e.g. a frozen machine): do not lose half a minute again
        now = "down"
        try:
            if quick:
                p = urllib.parse.urlsplit(base)
                socket.create_connection((p.hostname, p.port or (443 if p.scheme == "https" else 80)), 5).close()
            with self._open(self._request(base, path, payload), timeout) as resp:
                body = resp.read()
            now = "ok"
            return body
        except urllib.error.HTTPError as exc:
            now = "error"
            if exc.code == 503:
                try:
                    info = json.loads(exc.read(65536).decode("utf-8", "replace"))
                    if info.get("standby"):
                        now = "standby"
                        self.ha_term(info.get("term"))
                except (ValueError, AttributeError, OSError):
                    pass
            raise
        finally:
            self.peer_seen[base] = (time.monotonic(), now)

    def ha_term(self, term):
        """The number of the last takeover, told by either server and passed on to both."""
        try:
            term = int(term)
        except (TypeError, ValueError):
            return
        if 0 <= term < 10 ** 9 and term > int(self.state.get("ha_term") or 0):
            self.state["ha_term"] = term

    def _call(self, path, payload, timeout):
        """1.16.0: when the portal cannot be reached at its address (connection or certificate name problem, not an
        HTTP error), try the other addresses the portal announced (conf "urls") and move to the first that works.
        1.25.0: also when it answers 500, 502, 503 or 504 (its portal or database is broken, or it is the standby)."""
        others = self._others()
        try:
            return self._try(self.conf["url"], path, payload, timeout, bool(others))
        except (urllib.error.URLError, OSError, ssl.SSLError, ssl.CertificateError) as first:
            if isinstance(first, urllib.error.HTTPError) and first.code not in (500, 502, 503, 504):
                raise
            for alt in others:
                try:
                    body = self._try(alt, path, payload, timeout, True)
                except (urllib.error.URLError, OSError, ssl.SSLError, ssl.CertificateError):
                    continue
                self.move_to(alt, "the address %s did not answer (%s)" % (self.conf["url"], str(first)[:200]))
                return body
            raise first

    def post(self, path, payload, timeout=30):
        return json.loads(self._call(path, payload, timeout).decode())

    def get(self, path, timeout=60):
        return self._call(path, None, timeout)

    def move_to(self, url, why):
        old = self.conf["url"]
        self.conf["url"] = url.rstrip("/")
        set_portal(self.conf["url"], self.conf.get("urls"))
        try:
            write_file(CONF_FILE, json.dumps(self.conf, indent=1))
        except OSError as exc:
            log.warning("could not save %s: %s", CONF_FILE, exc)
        self.event("portal_address_changed", "info", "Portal address changed from %s to %s" % (old, self.conf["url"]), why)

    def portal_info(self, info):
        """1.16.0: the portal's addresses (first = the one to use) and the certificate(s) to trust (pinned
        self-signed certificate, plus the next one before the portal changes it). Lets the portal move to a new
        name / certificate without re-enrolling the agents (reconfigure.sh --prepare, then the change)."""
        if not isinstance(info, dict):
            return
        urls = [str(u).rstrip("/") for u in info.get("urls") or []
                if isinstance(u, str) and re.match(r"^https?://[A-Za-z0-9.:\[\]-]+(:\d+)?/?$", u)][:5]
        changed = False
        if urls and urls != self.conf.get("urls"):
            self.conf["urls"], changed = urls, True
            set_portal(self.conf["url"], urls)
        ca = info.get("ca")
        if (isinstance(ca, str) and "BEGIN CERTIFICATE" in ca and self.conf.get("ca_file")
                and not self.conf.get("insecure")):
            try:
                with open(self.conf["ca_file"]) as fh:
                    have = fh.read().strip()
            except OSError:
                have = ""
            if ca.strip() != have:
                try:
                    ssl.create_default_context(cadata=ca)   # refuse anything that is not a usable certificate
                    write_file(self.conf["ca_file"], ca.strip() + "\n")
                    if self.conf.get("trust", "pinned") == "pinned":
                        self.ctx = self._context("pinned")
                    self.event("portal_trust_updated", "info", "Portal certificate(s) to trust updated (%d certificate(s))"
                               % ca.count("BEGIN CERTIFICATE"))
                except (ssl.SSLError, ValueError, OSError) as exc:
                    log.warning("portal certificate not taken: %s", exc)
        if changed:
            try:
                write_file(CONF_FILE, json.dumps(self.conf, indent=1))
            except OSError as exc:
                log.warning("could not save %s: %s", CONF_FILE, exc)
        if urls and urls[0] != self.conf["url"].rstrip("/") and time.time() - getattr(self, "_move_try", 0) > 300:
            self._move_try = time.time()
            try:   # the portal's preferred address: move when it answers from here
                with self._open(self._request(urls[0], "/healthz"), 15) as resp:
                    resp.read()
            except Exception as exc:  # noqa: BLE001
                log.info("portal address %s not reachable yet: %s", urls[0], exc)
                return
            self.move_to(urls[0], "the portal announced its new address")

    # ---- self-upgrade
    def maybe_upgrade(self):
        """Download, verify and switch to a newer agent the portal serves. Raises RestartAgent on success."""
        info, self.upgrade_info = self.upgrade_info, None
        if not isinstance(info, dict) or not info.get("auto_upgrade"):
            return
        ver, digest = str(info.get("version") or ""), str(info.get("sha256") or "").lower()
        if not ver or not re.match(r"^[0-9a-f]{64}$", digest) or version_tuple(ver) <= version_tuple(VERSION):
            return
        failed = self.state.get("upgrade_failed") or {}
        if failed.get("sha256") == digest and time.time() - float(failed.get("at", 0)) < UPGRADE_RETRY_SECONDS:
            return
        if time.time() - self.last_upgrade_try < 600:
            return
        self.last_upgrade_try = time.time()
        new = AGENT_PATH + ".new"
        try:
            data = self.get("/agent/files/nirbaak-agent.py")
            got = hashlib.sha256(data).hexdigest()
            if got != digest:
                raise ValueError("downloaded file sha256 %s does not match the portal's %s" % (got, digest))
            with open(new, "wb") as fh:
                fh.write(data)
            os.chmod(new, 0o755)
            p = run([sys.executable, new, "version"], check=False)
            if p.returncode != 0 or p.stdout.strip() != ver:
                raise ValueError("test run of the new file failed: %s" % (p.stderr.strip() or p.stdout.strip())[-500:])
            shutil.copy2(AGENT_PATH, PREV_PATH)
            os.replace(new, AGENT_PATH)
        except Exception as exc:  # noqa: BLE001
            if os.path.exists(new):
                os.remove(new)
            self.state["upgrade_failed"] = {"version": ver, "sha256": digest, "at": time.time()}
            self.event("agent_upgrade_failed", "warning",
                       "Automatic upgrade from %s to %s failed; still running %s" % (VERSION, ver, VERSION), str(exc))
            return
        self.event("agent_upgrading", "info", "Agent upgrading itself from %s to %s" % (VERSION, ver))
        self.state["upgrade"] = {"from": VERSION, "to": ver, "sha256": digest, "starts": 0, "at": time.time()}
        self.state.pop("upgrade_failed", None)
        self.save()
        raise RestartAgent(ver)

    def upgrade_done(self):
        up = self.state.pop("upgrade", None)
        if up:
            self.event("agent_upgraded", "info", "Agent upgraded from %s to %s" % (up.get("from", "?"), VERSION))


    # ---- 1.17.0: move from the old service name / paths to NirBAAK-agent
    def maybe_rename(self):
        """Runs only in a copy still installed as baakruddho-agent, after it reached the portal and finished any
        self-upgrade. The service sandbox cannot write /etc, so a one-off script runs outside it (systemd-run):
        it copies /opt, /etc and /var/lib to the new names, installs NirBAAK-agent.service, stops this service,
        starts the new one, checks it really runs, then removes the old service and folders. If the new one does
        not come up, it puts the old service back and the agent retries after a day."""
        if not LEGACY or not self.synced or self.state.get("upgrade") or getattr(self, "rename_tried", False):
            return
        failed = os.path.join(STATE_DIR, "rename-failed")
        try:
            if time.time() - os.path.getmtime(failed) < 86400:
                return
        except OSError:
            pass
        self.rename_tried = True
        if not (shutil.which("systemd-run") and shutil.which("systemctl") and os.path.isdir("/run/systemd/system")):
            self.event("agent_rename_failed", "warning", "Could not move the agent to the service name %s" % NEW_SERVICE,
                       "systemd-run / systemd not found; the agent keeps running as %s" % OLD_SERVICE)
            write_file(failed, str(time.time()))
            return
        work = os.path.join(STATE_DIR, "rename")
        try:
            os.makedirs(work, exist_ok=True)
            for name in ("NirBAAK-agent.service", "uninstall.sh"):
                data = self.get("/agent/files/" + name)
                if b"[Service]" not in data and name.endswith(".service"):
                    raise ValueError("the portal did not serve %s (portal older than 3.22.2?)" % name)
                with open(os.path.join(work, name), "wb") as fh:
                    fh.write(data)
            write_file(os.path.join(work, "rename.sh"), RENAME_SCRIPT, 0o700)
            write_file(os.path.join(STATE_DIR, "renaming"), str(time.time()))
            self.save()
            p = run(["systemd-run", "--unit=nirbaak-rename-%d" % int(time.time()), "/bin/sh",
                     os.path.join(work, "rename.sh")], check=False)
            if p.returncode != 0:
                raise RuntimeError("systemd-run: " + (p.stderr.strip() or p.stdout.strip())[-500:])
            log.info("moving to the service name %s", NEW_SERVICE)
        except Exception as exc:  # noqa: BLE001
            for f in ("renaming",):
                try:
                    os.remove(os.path.join(STATE_DIR, f))
                except OSError:
                    pass
            write_file(failed, str(time.time()))
            self.event("agent_rename_failed", "warning", "Could not move the agent to the service name %s" % NEW_SERVICE,
                       "%s; it keeps running as %s and tries again in a day" % (exc, OLD_SERVICE))

    # ---- 1.22.0: raw rules this host's iptables refuses
    def report_raw(self):
        """One warning when the list of refused raw rules changes, one info event when none is left."""
        now = [list(x) for x in RAW_REFUSED]
        before = self.state.get("raw_refused") or []
        if now == before:
            return
        self.state["raw_refused"] = now
        if now:
            self.event("raw_rule_refused", "warning", "%d raw rule(s) refused by %s on this host and left out: %s"
                       % (len(now), FW["backend"], "; ".join("%s: %s" % (c, err) for c, _, err in now)[:350]),
                       "\n\n".join("%s\n  %s\n  error: %s" % (c, rule, err) for c, rule, err in now)
                       + "\n\nEvery other rule is in place.")
        else:
            self.event("raw_rules_ok", "info", "All raw rules are in place again")

    # ---- apply
    def apply(self, desired, revision, reason="portal"):
        old, new = FW["backend"], desired_backend(desired)
        snapshot = iptables_save() if "iptables" in (old, new) else ""
        try:
            chains = put_firewall(self.state, desired)
        except Exception as exc:
            if snapshot and old == "iptables":
                run(["iptables-restore"], data=snapshot, check=False)   # nft and ufw undo their own part
            self.event("apply_failed", "critical", "Applying revision %s failed and was rolled back" % revision,
                       str(exc))
            raise
        self.report_raw()
        self.state["desired"] = desired
        self.state["revision"] = revision
        self.state.pop("failed_revision", None)
        if new == "iptables":
            geo_cleanup(set(geo_codes(desired)))
        if old != new:   # the country lists must be loaded into the new firewall's sets
            self.geo_loaded, self.detected_at = {}, 0.0
            self.event("backend_changed", "info", "Firewall type changed from %s to %s" % (old, new),
                       "The managed rules are now in %s; the ones in %s were removed." % (new, old))
        st = self.baseline()
        if st["has_input_drop"]:
            self.save_last_good(st)
        names = ", ".join(sorted({c["name"] for c in chains})) or "none"
        if reason == "portal":
            self.event("apply_ok", "info", "Revision %s applied (%d chain(s))" % (revision, len(chains)),
                       "Managed chains: %s" % names)
        log.info("applied revision %s (%s)", revision, reason)

    # ---- monitoring
    def check(self):
        started = time.time()
        self._actor = None
        try:
            return self._check()
        finally:
            self.last_check = started

    def _check(self):
        desired = self.state.get("desired")
        if desired is not None:
            now_at = portal_addresses()
            if now_at and now_at != self.state.get("portal_all"):
                if self.state.get("portal_all") is not None:
                    self.event("portal_ip_changed", "info", "The portal is now reached at %s; allow rules updated"
                               % ", ".join("%s (%s)" % (host, ip) if host != ip else ip for ip, _, host in now_at))
                self.state["portal_all"] = now_at
                self.state["portal_ips"] = [x[0] for x in now_at if x[2] == PORTAL["host"]]   # for a roll-back to 1.24.0
                self.apply(desired, self.state["revision"], reason="portal-ip")
        st = inspect(self.settings)
        now = time.time()
        if st.get("ufw_broken"):
            # someone flushed iptables under ufw: its INPUT policy is still DROP, so nothing gets in or answers the
            # agent any more. Waiting for the grace period would only keep the host cut off.
            who, whod = self.actor()
            rc, out = outside(UFW_REBUILD)
            self.event("flushed", "critical", "The iptables rules behind ufw were flushed; ufw was started again at once"
                       if rc == 0 else "The iptables rules behind ufw were flushed and ufw could not be started again",
                       whod + "\n\n" + out[-2000:], who)
            st = inspect(self.settings)
        self.watch_conflicts(st)
        # 1) Managed chains changed by someone else?
        if self.state.get("applied_hash") and st["managed_hash"] != self.state["applied_hash"]:
            if not self.state.get("managed_drift"):
                self.state["managed_drift"] = True
                who, whod = self.actor()
                self.event("managed_tampered", "critical",
                           "Baak Songjom chains were modified or removed outside the portal",
                           whod + "\n\nCurrent managed rules:\n" + (st["managed"] or "(none)"), who)
            if self.settings.get("enforce_managed") and self.state.get("desired") is not None:
                self.apply(self.state["desired"], self.state["revision"], reason="enforce")
                self.event("managed_enforced", "warning", "Managed chains re-applied automatically")
                st = inspect(self.settings)
        elif self.state.get("managed_drift"):
            self.state["managed_drift"] = False
            self.event("managed_restored", "info", "Managed chains match the portal again")

        # 2) Any change of the ruleset (flush / modify / disable)
        if self.state.get("ruleset_hash") and st["ruleset_hash"] != self.state["ruleset_hash"]:
            try:
                with open(LAST_SEEN) as fh:
                    before = fh.read()
            except OSError:
                before = ""
            diff = "\n".join(difflib.unified_diff(before.splitlines(), st["norm"].splitlines(),
                                                  "before", "after", lineterm="", n=0))
            who, whod = self.actor()
            if st["flushed"]:
                self.event("flushed", "critical", "%s was flushed / disabled (%s)" % (
                    FW["backend"], "ufw is off" if FW["backend"] == "ufw" else "no rules, all policies ACCEPT"),
                           whod + "\n\n" + diff[:20000], who)
            else:
                self.event("ruleset_changed", "warning", "%s rules were changed outside the portal" % FW["backend"],
                           whod + "\n\n" + diff[:20000], who)
            self.state["ruleset_hash"] = st["ruleset_hash"]
            write_file(LAST_SEEN, st["norm"])
            self.ruleset_dirty = True

        # 3) DROP watchdog on filter/INPUT
        if not st["has_input_drop"]:
            if not self.state.get("no_drop_since"):
                if not self.synced:
                    # first cycle after start: the portal may be about to apply a default DROP
                    return st
                self.state["no_drop_since"] = now
                who, whod = self.actor()
                self.event("no_drop", "warning",
                           "No catch-all DROP/REJECT reachable from INPUT (chain, sub-chains or policy); auto-restore in %d min"
                           % (self.settings["drop_grace_seconds"] // 60) if self.settings.get("auto_restore")
                           else "INPUT chain has no DROP rule or policy (auto-restore disabled)", whod, who)
            elif (self.settings.get("auto_restore")
                  and now - self.state["no_drop_since"] >= self.settings["drop_grace_seconds"]):
                self.auto_restore()
        else:
            if self.state.get("no_drop_since"):
                self.event("drop_back", "info", "INPUT chain has a DROP rule/policy again")
                self.state["no_drop_since"] = None
            if not self.state.get("managed_drift"):
                self.save_last_good(st)
        return st

    def watch_conflicts(self, st):
        """1.24.0: another firewall on an nftables host that drops what the policies accept (told once per change)."""
        now = st.get("conflicts") or []
        before = self.state.get("fw_conflicts") or []
        if now == before:
            return
        self.state["fw_conflicts"] = now
        if now:
            self.event("fw_conflict", "warning", "Another firewall on this host also drops incoming traffic: " + ", ".join(now)[:350],
                       "In nftables a packet must be accepted by every table. What the policies accept is still dropped by: "
                       + ", ".join(now) + ".\nSwitch that firewall off, or accept the same traffic there.")
        else:
            self.event("fw_conflict_gone", "info", "No other firewall on this host drops incoming traffic any more")

    def restore_backend(self):
        """auto_restore() for nftables / ufw: put the managed rules back (other tables and rules are not touched)."""
        mins = self.settings["drop_grace_seconds"] // 60
        try:
            put_firewall(self.state, self.state["desired"])
            st = self.baseline()
        except Exception as exc:  # noqa: BLE001
            self.state["no_drop_since"] = time.time()
            self.event("auto_restore_failed", "critical", "Auto-restore failed", str(exc))
            return
        if st["has_input_drop"]:
            self.state["no_drop_since"] = None
            self.event("auto_restored", "critical", "INPUT had no DROP for %d min: put the managed %s rules back" % (mins, FW["backend"]))
        else:
            self.state["no_drop_since"] = time.time()
            if not self.state.get("no_good_reported"):
                self.state["no_good_reported"] = True
                self.event("restore_unavailable", "critical", "INPUT has no DROP beyond the grace period and the portal's default "
                           "DROP is off for this host")

    def auto_restore(self):
        if FW["backend"] != "iptables" and self.state.get("desired") is not None:
            return self.restore_backend()
        if not os.path.isfile(LAST_GOOD):
            base = ((self.state.get("desired") or {}).get("baseline") or {})
            if base.get("drop_mode") in ("auto", "always"):
                try:
                    put_firewall(self.state, self.state["desired"])
                    st = self.baseline()
                    self.state["no_drop_since"] = None if st["has_input_drop"] else time.time()
                    self.event("baseline_drop_added", "critical",
                               "No DROP in INPUT for %d min and no snapshot: appended the default DROP (%s)"
                               % (self.settings["drop_grace_seconds"] // 60, BASE_END))
                    return
                except Exception as exc:  # noqa: BLE001
                    self.event("auto_restore_failed", "critical", "Appending default DROP failed", str(exc))
            if not self.state.get("no_good_reported"):
                self.state["no_good_reported"] = True
                self.event("restore_unavailable", "critical",
                           "INPUT has no DROP beyond the grace period but no last good snapshot exists")
            return
        with open(LAST_GOOD) as fh:
            snapshot = fh.read()
        try:
            restore_filter_table(snapshot)
            if self.state.get("desired") is not None:
                put_firewall(self.state, self.state["desired"])
            st = self.baseline()
            self.state["no_drop_since"] = None if st["has_input_drop"] else time.time()
            self.event("auto_restored", "critical",
                       "INPUT had no DROP for %d min: restored last good filter table from %s"
                       % (self.settings["drop_grace_seconds"] // 60, self.state.get("last_good_at", "?")))
        except Exception as exc:  # noqa: BLE001
            self.state["no_drop_since"] = time.time()  # retry after another grace period
            self.event("auto_restore_failed", "critical", "Auto-restore failed", str(exc))

    def status_payload(self, st):
        if time.time() - self.detected_at > 60:
            self.detected_at = time.time()
            try:
                self.detected = dict(fw_detect(), conflicts=fw_conflicts())
            except Exception as exc:  # noqa: BLE001 - only a hint
                log.warning("firewall detection failed: %s", exc)
        return {
            "firewall": FW["backend"], "fw": self.detected,
            "has_input_drop": st["has_input_drop"], "drop_chain": st.get("drop_chain"),
            "input_policy": st["input_policy"],
            "input_rules": st["input_rules"], "total_rules": st["total_rules"],
            "managed_ok": not self.state.get("managed_drift"),
            "no_drop_since": (datetime.datetime.fromtimestamp(self.state["no_drop_since"], datetime.timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S UTC") if self.state.get("no_drop_since") else None),
            "last_good_at": self.state.get("last_good_at"),
            "iptables_version": st["iptables_version"], "backend": st["backend"],
            "raw_refused": self.state.get("raw_refused") or [],
            "interfaces": net_interfaces(),
            "system": system_resources(),
        }

    def start_command(self, item):
        cid, command = int(item.get("id") or 0), str(item.get("command") or "")
        timeout = max(1, min(600, int(item.get("timeout") or 30)))
        if not cid or cid in self.cmd_running:
            return
        if self.conf.get("allow_commands") is False:
            with self.cmd_lock:
                self.cmd_results.append({"id": cid, "rc": -1, "output": "# refused: allow_commands is false in %s" % CONF_FILE})
            return
        log.info("running command #%d pushed by the portal (timeout %d s)", cid, timeout)
        self.cmd_running.add(cid)

        def work():
            try:
                rc, out = run_command(command, timeout)
            except Exception as exc:  # noqa: BLE001
                rc, out = -1, "# could not run the command: %s" % exc
            with self.cmd_lock:
                self.cmd_results.append({"id": cid, "rc": rc, "output": out})
                self.cmd_running.discard(cid)
        threading.Thread(target=work, name="cmd-%d" % cid, daemon=True).start()

    def collect_security(self):
        """1.23.0: a hardening report asked (want_security): collect the facts in a thread (package data can take a
        minute; the rule watch goes on). The portal asks at every sync until it has them, so ask-while-busy is ignored."""
        with self.cmd_lock:
            if self.security_busy or self.security is not None:
                return
            self.security_busy = True

        def work():
            facts = {"v": 1, "at": now_iso(), "error": "refused: allow_security is false in %s" % CONF_FILE}
            try:
                if self.conf.get("allow_security") is not False:
                    log.info("collecting security facts for a hardening report")
                    try:
                        updates = update_facts()
                    except Exception as exc:  # noqa: BLE001
                        log.warning("security facts: updates failed: %r", exc)
                        updates = None
                    facts = security_facts(updates)
            except Exception as exc:  # noqa: BLE001
                log.exception("security facts failed")
                facts["error"] = "could not collect: %s" % exc
            with self.cmd_lock:
                self.security, self.security_busy = facts, False
        threading.Thread(target=work, name="security", daemon=True).start()

    def sync(self, st, timeout=30):
        events = list(self.state["events"])
        payload = {"agent_version": VERSION, "hostname": socket.getfqdn(), "os": os_info(),
                   "revision": self.state["revision"], "status": self.status_payload(st), "events": events,
                   "ha": {}}   # filled in by _try for each address
        if self.ruleset_dirty:
            payload["ruleset"] = st["raw"]
        if self.want_desired:
            payload["want_desired"] = True
        listing = self.listing_due
        if listing:
            try:
                payload["listing"] = iptables_listing() if FW["backend"] == "iptables" else fw_listing()
            except (OSError, subprocess.SubprocessError) as exc:
                payload["listing"] = "# could not run iptables -nvL: %s" % exc
        diag = list(self.diag_due)
        if diag:
            payload["diag"] = {}
            for name in diag:
                try:
                    payload["diag"][name] = diag_output(name)
                except (OSError, subprocess.SubprocessError) as exc:
                    payload["diag"][name] = "# could not run %s: %s" % (name, exc)
        with self.cmd_lock:
            results, self.cmd_results = self.cmd_results, []
            facts, self.security = self.security, None
        if results:
            payload["command_results"] = results
        if facts is not None:
            payload["security"] = facts
        try:
            resp = self.post("/api/agent/sync", payload, timeout=timeout)
        except Exception:
            with self.cmd_lock:
                self.cmd_results = results + self.cmd_results   # send them again next time
                self.security = self.security or facts
            raise
        for item in resp.get("run_commands") or []:
            if isinstance(item, dict):
                self.start_command(item)
        if listing:
            self.listing_due = False
        if resp.get("want_listing"):
            self.listing_due = True
        self.diag_due = [d for d in self.diag_due if d not in diag]
        for name in resp.get("want_diag") or []:
            if name in DIAG_COMMANDS and name not in self.diag_due:
                self.diag_due.append(name)
        self.last_sync = time.time()
        self.ok_at = time.monotonic()
        if isinstance(resp.get("ha"), dict):
            self.ha_term(resp["ha"].get("term"))
        self.synced = True
        self.state["events"] = self.state["events"][len(events):]
        self.ruleset_dirty = False
        self.upgrade_done()
        self.upgrade_info = resp.get("agent")
        if isinstance(resp.get("settings"), dict):
            self.settings.update({k: v for k, v in resp["settings"].items() if k in DEFAULT_SETTINGS})
        if resp.get("want_security"):
            self.collect_security()
        if isinstance(resp.get("geo"), dict):
            self.geo_sync(resp["geo"])
        if isinstance(resp.get("portal"), dict):
            self.portal_info(resp["portal"])
        rev = int(resp.get("revision", self.state["revision"]))
        if "desired" in resp:
            self.want_desired = False
        # apply on a new revision, or when the same revision now means something else
        # (e.g. a portal upgrade added the baseline: lo / RELATED,ESTABLISHED / default DROP)
        if "desired" in resp and (rev != self.state["revision"] or resp["desired"] != self.state.get("desired")):
            failed = self.state.get("failed_revision")
            if failed and failed[0] == rev and time.time() - failed[1] < 300:
                return False
            try:
                self.apply(resp["desired"], rev)
            except Exception:  # noqa: BLE001
                log.exception("apply failed")
                self.state["failed_revision"] = [rev, time.time()]
            return True  # report result right away
        return self.listing_due or bool(self.diag_due)  # the portal asked for 'iptables -nvL' / ifconfig / route: send it right away

    def geo_sync(self, want):
        """1.15.0: load the country lists (GeoIP) the portal says this host's rules use, when they changed."""
        for cc, digest in sorted(want.items()):
            cc = str(cc).upper()
            if not GEO_CC_RE.match(cc) or self.geo_loaded.get(cc) == digest:
                continue
            try:
                data = self.post("/api/agent/geo", {"cc": cc}, timeout=120)
                if FW["backend"] == "iptables":
                    geo_ensure([cc])
                geo_load(cc, data.get("cidrs") or [])
                self.geo_loaded[cc] = digest
                log.info("GeoIP list %s loaded (%d networks)", cc, len(data.get("cidrs") or []))
            except Exception as exc:  # noqa: BLE001
                if self.geo_failed.get(cc) != str(exc):
                    self.geo_failed[cc] = str(exc)
                    self.event("geoip_failed", "warning", "Could not load the GeoIP country list %s" % cc, str(exc)[:2000])

    def startup(self):
        self.audit_info = setup_audit()
        self.event("agent_started", "info", "Agent %s started on %s" % (VERSION, socket.getfqdn()),
                   "Who-did-it tracking: " + self.audit_info)
        rlog = os.path.join(STATE_DIR, "rename", "rename.log")
        if LEGACY and os.path.exists(os.path.join(STATE_DIR, "rename-failed")) and os.path.exists(rlog):
            seen = str(os.path.getmtime(rlog))
            if self.state.get("rename_fail_seen") != seen:
                self.state["rename_fail_seen"] = seen
                with open(rlog) as fh:
                    detail = fh.read()[-3000:]
                self.event("agent_rename_failed", "warning", "Could not move the agent to the service name %s; "
                           "it runs as %s again and retries in a day" % (NEW_SERVICE, OLD_SERVICE), detail)
        marker = os.path.join(STATE_DIR, "renamed-from")
        if not LEGACY and os.path.exists(marker):
            try:
                with open(os.path.join(STATE_DIR, "rename.log")) as fh:
                    detail = fh.read()[-3000:]
            except OSError:
                detail = ""
            self.event("agent_renamed", "info", "Agent service is now %s (was %s); files in %s, %s, %s"
                       % (NEW_SERVICE, OLD_SERVICE, APP_DIR, CONF_DIR, STATE_DIR), detail)
            os.remove(marker)
        if self.state.get("desired") is not None:
            # e.g. after reboot the chains are gone: rebuild them before monitoring
            try:
                put_firewall(self.state, self.state["desired"])   # country sets are filled at the next sync
                self.report_raw()
            except Exception as exc:  # noqa: BLE001
                self.event("apply_failed", "critical", "Re-applying cached rules at startup failed", str(exc))
        st = inspect(self.settings)
        if not self.state.get("ruleset_hash"):
            self.baseline(st)
        else:
            self.state["applied_hash"] = st["managed_hash"] if self.state.get("desired") is not None \
                else self.state.get("applied_hash")
        self.save()

    def check_enabled(self):
        """Report once when someone disables the service (it keeps running until stopped)."""
        if time.time() - self.last_enabled_check < 60 or not shutil.which("systemctl"):
            return
        self.last_enabled_check = time.time()
        try:
            state = run(["systemctl", "is-enabled", SERVICE], check=False).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return
        if state in ("disabled", "masked") and not self.state.get("disabled_reported"):
            self.state["disabled_reported"] = True
            who, whod = who_changed(time.time() - 120)
            self.event("agent_disabled", "critical",
                       "Agent service was %s: it will not start after the next reboot" % state, whod, who)
        elif state == "enabled":
            self.state["disabled_reported"] = False

    def on_stop(self, signum):
        """systemctl stop / kill: tell the portal (and so the admins) before exiting."""
        if LEGACY and os.path.exists(os.path.join(STATE_DIR, "renaming")):
            self.event("agent_renaming", "info", "Agent moving to its new service name %s (was %s)"
                       % (NEW_SERVICE, OLD_SERVICE))
        elif system_stopping():
            self.event("agent_stopped", "warning", "Agent stopping: host is shutting down or rebooting")
        else:
            who, whod = who_changed(time.time() - 120)
            self.event("agent_stopped", "critical",
                       "Agent service was stopped (signal %s): %s is no longer watched" % (signum, FW["backend"]), whod, who)
        try:
            st = inspect(self.settings)
            self.sync(st, timeout=8)
        except Exception as exc:  # noqa: BLE001
            log.warning("could not report the stop to the portal: %s", exc)
        self.save()
        log.info("agent stopped")

    def loop(self):
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGHUP, _on_signal)
        try:
            self.startup()
            backoff = 0
            while True:
                try:
                    st = self.check()
                    self.check_enabled()
                    poll = max(5, int(self.settings.get("poll_seconds", 15))) 
                    if not self._others():
                        poll *= 1 + backoff // 3   # with a second server every poll counts: it may take over any moment
                    urgent = any(e.get("type") in URGENT_EVENTS or e.get("severity") == "critical"
                                 for e in self.state["events"])
                    with self.cmd_lock:
                        urgent = urgent or bool(self.cmd_results) or self.security is not None   # finished: send it now
                    if (urgent and backoff == 0) or time.time() - self.last_sync >= poll:
                        again = self.sync(st)
                        backoff = 0
                        if again:
                            st = self.check()
                            self.sync(st)
                    self.save()
                    self.cycle_errors = 0
                    self.maybe_upgrade()
                    self.maybe_rename()
                except RestartAgent:
                    raise
                except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as exc:
                    backoff = min(backoff + 1, 6)
                    self.last_sync = time.time()  # wait a full (backed-off) poll before retrying
                    log.warning("portal unreachable (%s); monitoring continues locally", exc)
                    self.save()
                except StopAgent:
                    raise
                except Exception as exc:  # noqa: BLE001
                    log.exception("cycle failed")
                    self.cycle_errors += 1
                    if self.state.get("upgrade") and self.cycle_errors >= UPGRADE_MAX_ERRORS \
                            and os.path.isfile(PREV_PATH):
                        rollback_upgrade(self.state, "%d check cycles failed in a row: %r" % (self.cycle_errors, exc))
                    self.save()
                time.sleep(WATCH_SECONDS)
        except RestartAgent as up:
            log.info("restarting into agent %s", up.args[0] if up.args else "?")
            restart_self()
        except StopAgent as stop:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            self.on_stop(stop.args[0] if stop.args else "?")


# --------------------------------------------------------------------- CLI
def cmd_enroll(args):
    os.makedirs(os.path.dirname(CONF_FILE), exist_ok=True)
    os.makedirs(STATE_DIR, exist_ok=True)
    conf = {"url": args.url.rstrip("/"), "ca_file": args.ca or "", "insecure": bool(args.insecure)}
    agent = Agent(conf)
    resp = agent.post("/api/agent/enroll", {"token": args.token, "hostname": socket.getfqdn(),
                                            "os": os_info(), "agent_version": VERSION})
    conf.update(agent_id=resp["agent_id"], agent_key=resp["agent_key"])
    write_file(CONF_FILE, json.dumps(conf, indent=1))
    # fresh state for a fresh enrollment
    for f in (STATE_FILE,):
        if os.path.exists(f):
            os.remove(f)
    print("Enrolled as host '%s' (agent id %s)" % (resp.get("host_name"), resp["agent_id"]))


def main():
    ap = argparse.ArgumentParser(description="Baak SHOILI agent (Baak Songjom iptables)")
    sub = ap.add_subparsers(dest="cmd")
    e = sub.add_parser("enroll")
    e.add_argument("--url", required=True)
    e.add_argument("--token", required=True)
    e.add_argument("--ca", default="")
    e.add_argument("--insecure", action="store_true", help="do not verify the portal TLS certificate")
    sub.add_parser("run")
    sub.add_parser("status")
    sub.add_parser("security")
    sub.add_parser("version")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if args.cmd == "version":
        print(VERSION)
        return
    if os.geteuid() != 0:
        sys.exit("must run as root")
    if args.cmd == "enroll":
        cmd_enroll(args)
    elif args.cmd == "status":
        FW["backend"] = read_json(STATE_FILE, {}).get("backend") or "iptables"
        st = inspect(DEFAULT_SETTINGS)
        for k in ("raw", "norm", "managed"):
            st.pop(k)
        st["detected"] = fw_detect()
        st["state"] = {k: v for k, v in read_json(STATE_FILE, {}).items() if k not in ("events", "desired")}
        print(json.dumps(st, indent=2, default=str))
    elif args.cmd == "security":
        print(json.dumps(security_facts(update_facts()), indent=1))
    elif args.cmd == "run":
        conf = read_json(CONF_FILE, None)
        if not conf or not conf.get("agent_id"):
            sys.exit("not enrolled: run '%s enroll' first" % AGENT_PATH)
        os.makedirs(STATE_DIR, exist_ok=True)
        upgrade_guard()
        Agent(conf).loop()
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
