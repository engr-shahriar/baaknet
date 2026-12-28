"""Hardening report (3.53.0): what a host's agent found (security facts) judged into PASS / WARN with a suggestion.

The agent (1.23.0+, security_facts()) only collects facts, read-only and only when a report asks for them; every
judgement is made here, so a check or its advice can change without a new agent.

  checks_for(host)   -> [Check]          hardening checks; older agents still get the ones the portal can answer itself
  user_rows(host)    -> rows             people's accounts (no system accounts), sudo, password state, last login
  login_rows(host)   -> rows             who is logged in now, the newest logins, failed logins of the last days
  build(db, rep)     -> files, totals    the CSV files of one report

To add a check: write a function(f, host) -> Check or None (None = does not apply) and add it to CHECKS.
The facts come from the host, and failed logins even from strangers: every value is treated as text that may be odd.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
import re
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core import fmt_ts
from ...models import Host, HostReport, utcnow
from .agent_api import SECURITY_AGENT_MIN, agent_supports_security

PARTS = {   # key: (label, file name part, what it holds)
    "checks": ("Hardening checks", "hardening-checks", "one line per host and check: PASS or WARN, what was found and what to do"),
    "users": ("User accounts", "user-accounts", "one line per host and account of a person (no system accounts): sudo, password, last login"),
    "logins": ("Last logins", "last-logins", "one line per login: who, from where, when; and failed logins of the last 7 days"),
}
HEADS = {
    "checks": ["Host", "IP", "Area", "Check", "Result", "Severity", "Finding", "Suggestion", "Collected"],
    "users": ["Host", "IP", "User", "UID", "Name", "Can log in", "Shell", "Sudo (admin)", "Docker group", "Password",
              "Password changed", "Password expires", "Last login", "Last login from", "Collected"],
    "logins": ["Host", "IP", "Type", "User", "From", "Terminal", "When", "Count", "Collected"],
}
SEVERITY = {"high": 0, "medium": 1, "low": 2, "": 3}
RESULT_ORDER = {"WARN": 0, "UNKNOWN": 1, "PASS": 2}
STALE_DAYS = 90          # an account not used for this long is reported
FAILED_MANY = 100        # failed logins in 7 days that count as an attack
LISTS_OLD_DAYS = 14      # package lists older than this say nothing about missing updates


@dataclass
class Check:
    area: str
    title: str
    result: str          # PASS | WARN | UNKNOWN
    severity: str = ""   # high | medium | low (WARN only)
    finding: str = ""
    advice: str = ""


def _ok(area, title, finding="") -> Check:
    return Check(area, title, "PASS", "", finding)


def _warn(sev, area, title, finding, advice) -> Check:
    return Check(area, title, "WARN", sev, finding, advice)


def _unknown(area, title, finding) -> Check:
    return Check(area, title, "UNKNOWN", "", finding)


# ------------------------------------------------------------------ reading the facts safely
def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return v if isinstance(v, list) else []


def _int(v, default=None):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def clean(v, limit=300) -> str:
    """One line of printable text."""
    return "".join(ch if ch.isprintable() else " " for ch in str("" if v is None else v))[:limit].strip()


def _names(items, limit=10) -> str:
    items = [clean(x, 120) for x in items]
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


def _when(v) -> dt.datetime | None:
    """Agent time stamp (UTC, 2026-12-23T10:00:00Z) -> naive UTC."""
    try:
        return dt.datetime.strptime(str(v), "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _ts(v) -> str:
    t = v if isinstance(v, dt.datetime) else _when(v)
    return fmt_ts(t) if t else ""


def facts(host: Host) -> dict:
    try:
        return _d(json.loads(host.security_json or "{}"))
    except ValueError:
        return {}


def _users(f) -> list[dict]:
    return [u for u in _l(_d(f.get("accounts")).get("users")) if isinstance(u, dict)]


# ------------------------------------------------------------------ checks: SSH
A_SSH, A_ACC, A_NET, A_UPD, A_FILE, A_SYS = "SSH", "Accounts", "Network", "Updates", "Files", "System"
RESTART = "then `sshd -t && systemctl reload sshd` (service `ssh` on Ubuntu / Debian)"


def _ssh(fn):
    def check(f, host):
        s = f.get("sshd")
        return fn(s, f) if isinstance(s, dict) else None   # no SSH server: does not apply
    return check


def _pw_login(s) -> bool:
    """Passwords accepted: PasswordAuthentication, or the keyboard-interactive way that asks for the same password."""
    kbd = s.get("kbdinteractiveauthentication") or s.get("challengeresponseauthentication")
    return str(s.get("passwordauthentication", "yes")).lower() != "no" or (s.get("source") == "sshd -T" and str(kbd).lower() == "yes")


@_ssh
def ssh_root(s, f):
    v, t = str(s.get("permitrootlogin", "")).lower(), "Root login over SSH"
    if v == "yes" and _pw_login(s):
        return _warn("high", A_SSH, t, "Root can log in over SSH with a password (PermitRootLogin yes).",
                     "Give each admin an own account with sudo, check it works, set `PermitRootLogin no` in /etc/ssh/sshd_config, " + RESTART + ".")
    if v == "yes":
        return _warn("medium", A_SSH, t, "Root can log in over SSH (PermitRootLogin yes); passwords are off, so only with a key.",
                     "Set `PermitRootLogin no` (or `prohibit-password` when a backup job needs root), " + RESTART + ".")
    if not v:
        return _unknown(A_SSH, t, "PermitRootLogin is not set in sshd_config; old SSH versions (before 7.0) then allow root with a password. "
                                  "Set `PermitRootLogin no` to be sure.")
    return _ok(A_SSH, t, "Not allowed" if v == "no" else f"Only with a key ({clean(v)})")


@_ssh
def ssh_password(s, f):
    t = "Password login over SSH"
    if _pw_login(s):
        return _warn("medium", A_SSH, t, "SSH accepts passwords, so they can be guessed.",
                     "Install SSH keys for every user, test a key login in a second window, then set `PasswordAuthentication no` and "
                     "`KbdInteractiveAuthentication no` (`ChallengeResponseAuthentication no` on old systems), " + RESTART
                     + ". Until then allow SSH only from trusted addresses in the host's whitelist policy.")
    return _ok(A_SSH, t, "Keys only")


@_ssh
def ssh_empty(s, f):
    t = "Empty passwords over SSH"
    if str(s.get("permitemptypasswords", "no")).lower() == "yes":
        return _warn("high", A_SSH, t, "SSH accepts accounts without a password (PermitEmptyPasswords yes).",
                     "Set `PermitEmptyPasswords no`, " + RESTART + ".")
    return _ok(A_SSH, t, "Refused")


@_ssh
def ssh_options(s, f):
    t, bad = "Other SSH options", []
    if "1" in re.split(r"[,\s]+", str(s.get("protocol", "2"))):
        return _warn("high", A_SSH, t, "The broken SSH protocol 1 is allowed.", "Set `Protocol 2`, " + RESTART + ".")
    tries = _int(s.get("maxauthtries"), 6)
    if tries > 6:
        bad.append((f"{tries} password tries per connection", "`MaxAuthTries 4`"))
    if str(s.get("x11forwarding", "no")).lower() == "yes":
        bad.append(("X11 forwarding is on", "`X11Forwarding no` (unless graphical programs are used over SSH)"))
    if bad:
        return _warn("low", A_SSH, t, "; ".join(b[0] for b in bad) + ".", "Set " + " and ".join(b[1] for b in bad) + ", " + RESTART + ".")
    return _ok(A_SSH, t, "No weak option found")


def ssh_guessing(f, host):
    t = "Protection against password guessing"
    s, failed, procs = f.get("sshd"), _d(_d(f.get("logins")).get("failed")), _l(f.get("procs"))
    guard = next((p for p in ("fail2ban-server", "sshguard", "crowdsec") if p in procs), "")
    n = _int(failed.get("count"), 0)
    many = f"{n}{'+' if failed.get('more') else ''} failed logins in {_int(failed.get('days'), 7)} days from {_int(failed.get('sources'), 0)} address(es)"
    if guard:
        return _ok(A_SSH, t, f"{guard} is running" + (f"; {many}" if n else ""))
    if n >= FAILED_MANY:
        return _warn("medium", A_SSH, t, f"{many}, and nothing blocks repeated attempts.",
                     "Allow SSH only from trusted addresses in the host's whitelist policy, and / or install fail2ban "
                     "(its `f2b-` chains are left alone by IlmAIS Fortify).")
    if isinstance(s, dict) and _pw_login(s):
        return _warn("low", A_SSH, t, "SSH accepts passwords and no fail2ban (or similar) is running.",
                     "Install fail2ban, or switch password login off.")
    return _ok(A_SSH, t, many if n else "No attack seen") if s is not None or n else None


# ------------------------------------------------------------------ checks: accounts
def _acc(fn):
    def check(f, host):
        a = f.get("accounts")
        return fn(a, f) if isinstance(a, dict) else None
    return check


def _need_shadow(a, title):
    return None if a.get("shadow") else _unknown(A_ACC, title, "The agent could not read the password states (/etc/shadow).")


@_acc
def acc_empty(a, f):
    t, bad = "Accounts without a password", _l(a.get("empty_password"))
    if bad:
        return _warn("high", A_ACC, t, "No password at all: " + _names(bad) + ".",
                     "Set one (`passwd <user>`) or lock the account (`passwd -l <user>`).")
    return _need_shadow(a, t) or _ok(A_ACC, t, "None")


@_acc
def acc_uid0(a, f):
    t, bad = "Other accounts with root rights (UID 0)", _l(a.get("uid0"))
    if bad:
        return _warn("high", A_ACC, t, "These accounts are root under another name: " + _names(bad) + ".",
                     "Find out who made them. Remove them (`userdel <user>`, or edit with `vipw` when the tool refuses) and use sudo instead.")
    return _ok(A_ACC, t, "Only root")


@_acc
def acc_weak(a, f):
    t, bad = "Weakly stored passwords", _l(a.get("weak_password"))
    if bad:
        return _warn("medium", A_ACC, t, "Stored in an old format (MD5 / DES) that is quickly cracked if the file leaks: " + _names(bad) + ".",
                     "Set `ENCRYPT_METHOD SHA512` in /etc/login.defs (CentOS / RHEL 7: `authconfig --passalgo=sha512 --update`), then let these users change their password.")
    return _need_shadow(a, t) or _ok(A_ACC, t, "None")


@_acc
def acc_expiry(a, f):
    t = "Passwords that never expire"
    if not a.get("shadow"):
        return _need_shadow(a, t)
    bad = [u.get("name") for u in _users(f) if u.get("login") and u.get("password") in ("set", "weak")
           and (_int(u.get("password_max_days")) is None or _int(u.get("password_max_days")) >= 9999)]
    if bad:
        return _warn("low", A_ACC, t, _names(bad) + ".",
                     "If your policy asks for regular changes: `chage -M 180 -W 14 <user>`, and `PASS_MAX_DAYS 180` in /etc/login.defs for new "
                     "accounts. Leave accounts used by programs out. Long unique passwords or SSH keys matter more.")
    return _ok(A_ACC, t, "None")


@_acc
def acc_stale(a, f):
    t = f"Accounts not used for {STALE_DAYS} days"
    if not _d(f.get("logins")).get("known"):
        return _unknown(A_ACC, t, "This host keeps no login records the agent can read.")
    limit, bad = utcnow() - dt.timedelta(days=STALE_DAYS), []
    for u in _users(f):
        if u.get("name") == "root" or not u.get("login"):
            continue
        last, changed = _when(_d(u.get("last_login")).get("at")), None
        try:
            changed = dt.datetime.strptime(str(u.get("password_changed")), "%Y-%m-%d")
        except ValueError:
            pass
        if (last is None and (changed is None or changed < limit)) or (last is not None and last < limit):
            bad.append(f"{clean(u.get('name'), 64)} ({'last ' + _ts(last)[:11].strip() if last else 'never logged in'})")
    if bad:
        return _warn("low", A_ACC, t, _names(bad) + ".",
                     "Ask whether they are still needed; if not: `usermod -L -e 1 <user>` (locks it, keys included), later `userdel <user>`.")
    return _ok(A_ACC, t, "None")


@_acc
def acc_nopasswd(a, f):
    t, bad = "sudo without a password", _l(a.get("nopasswd"))
    if bad:
        return _warn("medium", A_ACC, t, "NOPASSWD in the sudo rules for: " + _names(bad) + " (% = group).",
                     "Run `visudo` (and look in /etc/sudoers.d/) and take NOPASSWD out, or limit it to the exact commands a script needs. "
                     "Set a password for the account first.")
    return _ok(A_ACC, t, "None")


@_acc
def acc_docker(a, f):
    bad = [u.get("name") for u in _users(f) if u.get("docker") and u.get("name") != "root" and not u.get("sudo")]
    if not bad:
        return None
    return _warn("low", A_ACC, "Members of the docker group", "The docker group gives the same power as root: " + _names(bad) + ".",
                 "Take out who does not need it: `gpasswd -d <user> docker`.")


# ------------------------------------------------------------------ checks: network
def net_firewall(f, host):
    st, t = host.last_status, "Firewall blocks what is not allowed"
    if "has_input_drop" not in st:
        return _unknown(A_NET, t, "The agent has not reported the firewall yet.")
    if st["has_input_drop"]:
        return _ok(A_NET, t, f"INPUT ends in DROP ({clean(st.get('drop_chain') or 'policy ' + str(st.get('input_policy', '')))})")
    return _warn("high", A_NET, t, "INPUT has no DROP: every open port can be reached by anyone.",
                 "Apply whitelist policies to this host (SSH from your own address first!), then set BR_BASE_END_IN to *always* on its page in IlmAIS Fortify.")


def net_ipv6(f, host):
    v = f.get("ipv6")
    if not isinstance(v, dict) or not v.get("public"):
        return None
    t = "IPv6 firewall"
    if "filtered" not in v:
        return _unknown(A_NET, t, "This host has a public IPv6 address; its IPv6 rules could not be read.")
    if v["filtered"]:
        return _ok(A_NET, t, "IPv6 connections are filtered")
    return _warn("high", A_NET, t, "Public IPv6 address " + _names(_l(v["public"]), 3) + " without a firewall. IlmAIS Fortify rules are IPv4 only, "
                 "so its open ports can be reached over IPv6.",
                 "If IPv6 is not used: `sysctl -w net.ipv6.conf.all.disable_ipv6=1` (and in /etc/sysctl.d/). Else add ip6tables rules that end in DROP "
                 "(keep ICMPv6 allowed).")


CLEAR_TEXT = {("tcp", 21): "FTP", ("tcp", 23): "Telnet", ("tcp", 512): "rexec", ("tcp", 513): "rlogin", ("tcp", 514): "rsh", ("udp", 69): "TFTP"}
PRIVATE_SERVICES = {("tcp", 2375): "Docker API without a password", ("tcp", 3306): "MySQL / MariaDB", ("tcp", 5432): "PostgreSQL",
                    ("tcp", 6379): "Redis", ("tcp", 27017): "MongoDB", ("tcp", 9200): "Elasticsearch", ("tcp", 11211): "Memcached",
                    ("udp", 11211): "Memcached", ("tcp", 5038): "Asterisk manager (AMI)", ("tcp", 2049): "NFS", ("tcp", 445): "Windows shares (SMB)",
                    ("tcp", 5900): "VNC", ("udp", 161): "SNMP", ("tcp", 111): "rpcbind", ("udp", 111): "rpcbind"}


def _open(f, table) -> list[tuple[str, int, str]]:
    out = []
    for p in _l(f.get("listening")):
        if isinstance(p, dict) and (p.get("proto"), _int(p.get("port"))) in table:
            key = (p["proto"], _int(p["port"]))
            row = (key[0], key[1], table[key])
            if row not in out:
                out.append(row)
    return out


def _ports(rows) -> str:
    return ", ".join(f"{name} ({port}/{proto})" for proto, port, name in rows)


def net_cleartext(f, host):
    if "listening" not in f:
        return None
    bad, t = _open(f, CLEAR_TEXT), "Services that send passwords in clear text"
    if bad:
        return _warn("high" if any(b[1] != 21 and b[1] != 69 for b in bad) else "medium", A_NET, t, "Listening: " + _ports(bad) + ".",
                     "Use SSH / SFTP instead and switch the old service off (`systemctl disable --now <service>`).")
    return _ok(A_NET, t, "None is listening")


def net_private(f, host):
    if "listening" not in f:
        return None
    bad, t = _open(f, PRIVATE_SERVICES), "Internal services open to the network"
    if bad:
        return _warn("high" if any(b[1] == 2375 for b in bad) else "medium", A_NET, t, "Listening on a network address: " + _ports(bad)
                     + ". The firewall may still block them.",
                     "Let them listen on 127.0.0.1 only (`bind-address`, `bind`, `listen_addresses` in their settings) when nothing else uses them; "
                     "otherwise make sure the host's policies allow only the servers that need them.")
    return _ok(A_NET, t, "None is listening")


def net_kernel(f, host):
    s = f.get("sysctl")
    if not isinstance(s, dict) or not s:
        return None
    want = {"net.ipv4.tcp_syncookies": ("1", "2"), "net.ipv4.conf.all.accept_source_route": ("0",), "net.ipv4.conf.all.accept_redirects": ("0",)}
    if s.get("net.ipv4.ip_forward") == "0":
        want["net.ipv4.conf.all.send_redirects"] = ("0",)
    bad, t = [k for k, ok in want.items() if k in s and str(s[k]) not in ok], "Kernel network settings"
    if bad:
        return _warn("medium" if "net.ipv4.tcp_syncookies" in bad else "low", A_NET, t, ", ".join(f"{k} = {clean(s[k], 20)}" for k in bad) + ".",
                     "Put these lines in /etc/sysctl.d/60-hardening.conf and run `sysctl --system`: " + "; ".join(f"{k} = {want[k][0]}" for k in bad) + ".")
    return _ok(A_NET, t, "SYN cookies on, source routing and redirects refused")


# ------------------------------------------------------------------ checks: updates
# End of free security updates (endoflife.date, read 2026-12-23). Add new versions here; one that is missing shows UNKNOWN.
EOL = {
    "ubuntu": {"14.04": "2019-04-30", "16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31", "22.04": "2027-06-01",
               "24.04": "2029-05-31", "24.10": "2025-07-10", "25.04": "2026-01-15", "25.10": "2026-07-09", "26.04": "2031-05-29", "26.10": "2027-07-15"},
    "debian": {"7": "2018-05-31", "8": "2020-06-30", "9": "2022-07-01", "10": "2024-06-30", "11": "2026-08-31", "12": "2028-06-30", "13": "2030-06-30"},
    "centos": {"5": "2017-03-31", "6": "2020-11-30", "7": "2024-06-30", "8": "2021-12-31"},
    "centos-stream": {"8": "2024-05-31", "9": "2027-05-31", "10": "2030-05-31"},
    "rhel": {"6": "2020-11-30", "7": "2024-06-30", "8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
    "rocky": {"8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
    "almalinux": {"8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
    "ol": {"6": "2021-03-31", "7": "2024-12-31", "8": "2029-07-31", "9": "2032-06-30", "10": "2035-06-30"},
    "linuxmint": {"19": "2023-04-01", "20": "2025-04-30", "21": "2027-04-30", "22": "2029-04-30"},
}
OS_WORDS = [("centos stream", "centos-stream"), ("ubuntu", "ubuntu"), ("debian", "debian"), ("centos", "centos"), ("red hat enterprise", "rhel"),
            ("rocky", "rocky"), ("almalinux", "almalinux"), ("oracle linux", "ol"), ("linux mint", "linuxmint")]


def os_support(f, host) -> tuple[str, str]:
    """(name of the system, last day of its security updates or "")."""
    o = _d(f.get("os"))
    name = clean(o.get("pretty_name") or host.os_info)
    osid, ver = clean(o.get("id")).lower(), clean(o.get("version_id"))
    if osid == "centos" and "stream" in name.lower():
        osid = "centos-stream"
    if not osid or not ver:   # agents before 1.23.0: only the name, e.g. "Ubuntu 24.04.1 LTS"
        osid = next((k for w, k in OS_WORDS if w in name.lower()), "")
        m = re.search(r"\d+(?:\.\d+)?", name)
        ver = m.group(0) if m else ""
    table = EOL.get(osid, {})
    return name, table.get(ver) or table.get(ver.split(".")[0], "")


def upd_os(f, host):
    name, end = os_support(f, host)
    t = "Operating system still supported"
    if not end:
        return _unknown(A_UPD, t, (name or "Unknown system") + ": the portal does not know until when it gets security updates.")
    day = dt.date.fromisoformat(end)
    left = (day - utcnow().date()).days
    if left < 0:
        return _warn("high", A_UPD, t, f"{name} has had no free security updates since {day:%d-%b-%Y}.",
                     "Plan a move to a supported version (or buy extended support). Until then allow only trusted addresses to reach this host.")
    if left < 180:
        return _warn("low", A_UPD, t, f"{name} gets security updates only until {day:%d-%b-%Y}.", "Plan the upgrade to the next version now.")
    return _ok(A_UPD, t, f"{name}: until {day:%d-%b-%Y}")


def upd_pending(f, host):
    u, t = f.get("updates"), "Pending updates"
    if not isinstance(u, dict) or not u.get("manager"):
        return _unknown(A_UPD, t, "No apt / yum / dnf information on this host.")
    total, sec = _int(u.get("total")), _int(u.get("security"))
    cmd = "`apt update && apt upgrade`" if u["manager"] == "apt" else f"`{clean(u['manager'], 10)} update`"
    if total is None:
        return _unknown(A_UPD, t, f"The package lists on this host could not be read. Run {cmd} on it once.")
    if u["manager"] == "apt" and not total:
        at = _when(u.get("lists_at"))
        if at is None or utcnow() - at > dt.timedelta(days=LISTS_OLD_DAYS):
            return _warn("low", A_UPD, t, "The package lists are " + (f"from {_ts(at)}" if at else "missing") + ", so missing updates cannot be seen.",
                         "Run `apt update` and check that the host reaches its update servers.")
    if sec:
        return _warn("high", A_UPD, t, f"{sec} security update(s) waiting, {total} update(s) in all.", f"Install them: {cmd}, in a maintenance window.")
    if total:
        return _warn("low", A_UPD, t, f"{total} update(s) waiting" + ("; none marked as security." if sec == 0 else
                     "; this system does not say which are security updates."), f"Install them: {cmd}, in a maintenance window.")
    return _ok(A_UPD, t, "Up to date")


def upd_auto(f, host):
    u, t = f.get("updates"), "Automatic security updates"
    if not isinstance(u, dict) or "auto" not in u:
        return None
    if u["auto"]:
        return _ok(A_UPD, t, "On")
    return _warn("low", A_UPD, t, "Off: updates only arrive when someone installs them.",
                 "`apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades`" if u.get("manager") == "apt" else
                 "Install dnf-automatic (`yum-cron` on version 7) and enable its timer, for security updates only.")


def upd_reboot(f, host):
    if "reboot" not in f:
        return None
    t, why = "Restart needed after updates", clean(f.get("reboot"))
    return _warn("medium", A_UPD, t, f"Restart waiting: {why}.", "Restart the host in a maintenance window; until then the old version keeps running.") \
        if why else _ok(A_UPD, t, "No")


# ------------------------------------------------------------------ checks: files, system
def file_modes(f, host):
    rows = [x for x in _l(f.get("files")) if isinstance(x, dict)]
    if not rows:
        return None
    t, bad, fix, secret = "Permissions of important files", [], [], False
    for x in rows:
        path = clean(x.get("path"), 200)
        try:
            mode = int(str(x.get("mode")), 8)
        except ValueError:
            continue
        hidden = "shadow" in path or path.endswith("_key") or path == "/etc/sudoers"
        limit = 0o640 if hidden else 0o644
        if _int(x.get("uid"), 0) != 0:
            bad.append(f"{path} belongs to UID {_int(x.get('uid'))}")
            fix.append(f"chown root {path}")
        if mode & ~limit & 0o066:   # readable by all for secrets, writable by group / all for every file
            bad.append(f"{path} has mode {mode:04o}")
            fix.append(f"chmod {'600' if path.endswith('_key') else '440' if path == '/etc/sudoers' else '640' if hidden else '644'} {path}")
            secret = secret or hidden or bool(mode & 0o002)
    if bad:
        return _warn("high" if secret else "medium", A_FILE, t, "; ".join(bad) + ".", "`" + "`, `".join(fix) + "`")
    return _ok(A_FILE, t, f"{len(rows)} files checked")


def file_writable(f, host):
    w, t = f.get("writable"), "Files anyone can change"
    if not isinstance(w, dict):
        return None
    n, cut = _int(w.get("count"), 0), " (search stopped early: very many files)" if w.get("cut") else ""
    if n:
        return _warn("medium", A_FILE, t, f"{n} in system and program folders{cut}: " + _names(_l(w.get("list")), 8) + ".",
                     "Check each and take the right away: `chmod o-w <file>`.")
    return _ok(A_FILE, t, "None in system and program folders" + cut)


def sys_aslr(f, host):
    v = _d(f.get("sysctl")).get("kernel.randomize_va_space")
    if v is None:
        return None
    t = "Memory address randomisation"
    return _ok(A_SYS, t, "On") if str(v) == "2" else _warn(
        "medium", A_SYS, t, f"Not fully on (kernel.randomize_va_space = {clean(v, 10)}).",
        "Set `kernel.randomize_va_space = 2` in /etc/sysctl.d/60-hardening.conf and run `sysctl --system`.")


def sys_mac(f, host):
    m, t = f.get("mac"), "SELinux / AppArmor"
    if not isinstance(m, dict):
        return None
    if m.get("selinux") == "enforcing" or m.get("apparmor") == "on":
        return _ok(A_SYS, t, "SELinux enforcing" if m.get("selinux") else "AppArmor on")
    return _warn("low", A_SYS, t, "SELinux only logs (permissive)." if m.get("selinux") else "Off.",
                 "Switch it on where the software on this host supports it, first in permissive mode. PBX systems such as Issabel / FreePBX "
                 "often need it off: then leave it.")


def sys_time(f, host):
    if "timesync" not in f and "procs" not in f:
        return None
    t = "Clock synchronised"
    if f.get("timesync") == "yes" or (f.get("timesync") != "no" and set(_l(f.get("procs"))) & {"chronyd", "ntpd", "openntpd", "systemd-timesyn"}):
        return _ok(A_SYS, t, "Yes")
    if f.get("timesync") == "no":
        return _warn("low", A_SYS, t, "The clock is not synchronised, so log times cannot be trusted.", "Install and enable chrony, or `timedatectl set-ntp true`.")
    return _unknown(A_SYS, t, "No time service was found; a virtual machine may get its time from its host.")


def sys_audit(f, host):
    if "procs" not in f:
        return None
    t = "Audit log (auditd)"
    return _ok(A_SYS, t, "Running") if "auditd" in f["procs"] else _warn(
        "low", A_SYS, t, "Not running, so changes on this host are harder to trace to a person.",
        "Install auditd (`apt install auditd` / `yum install audit`). The agent then also names who changed iptables more reliably.")


CHECKS = [ssh_root, ssh_password, ssh_empty, ssh_options, ssh_guessing, acc_empty, acc_uid0, acc_weak, acc_nopasswd, acc_docker, acc_stale,
          acc_expiry, net_firewall, net_ipv6, net_cleartext, net_private, net_kernel, upd_os, upd_pending, upd_auto, upd_reboot, file_modes,
          file_writable, sys_aslr, sys_mac, sys_time, sys_audit]
PORTAL_CHECKS = (net_firewall, upd_os)   # the portal answers these without the hardening facts (older agents)


def why_no_facts(host: Host, f: dict) -> str:
    """"" when the host has facts, else the reason in plain words."""
    if f.get("error"):
        return "The agent did not collect: " + clean(f["error"])
    if f:
        return ""
    if host.status == "pending" or not host.agent_version:
        return "No agent on this host yet."
    if not agent_supports_security(host):
        return (f"Agent {clean(host.agent_version, 20)} is too old: needs {'.'.join(map(str, SECURITY_AGENT_MIN))}. Agents upgrade themselves; "
                "make a new report then.")
    if host.status == "offline":
        return "The host is offline and was never checked before."
    return "The agent did not answer in time. Make a new report in a few minutes."


def checks_for(host: Host) -> list[Check]:
    f = facts(host)
    why = why_no_facts(host, f)
    out = []
    if why:
        out.append(_unknown("Report", "Data from this host", why))
    if host.status == "pending":
        return out
    for fn in PORTAL_CHECKS if why else CHECKS:
        try:
            c = fn({} if why else f, host)
        except Exception:  # noqa: BLE001 - one odd value from a host must not stop the report
            c = _unknown("Report", fn.__name__.replace("_", " "), "The answer of this host could not be read.")
        if c is not None:
            out.append(c)
    return sorted(out, key=lambda c: (RESULT_ORDER[c.result], SEVERITY[c.severity]))


# ------------------------------------------------------------------ accounts and logins
PW_TEXT = {"set": "set", "weak": "set (old weak format)", "locked": "none / locked (keys may still work)", "empty": "EMPTY", "unknown": ""}


def _yes(v) -> str:
    return "yes" if v else "no"


def user_rows(host: Host) -> list[list]:
    f = facts(host)
    known = _d(f.get("logins")).get("known")
    rows = []
    for u in _users(f):
        last, days = _d(u.get("last_login")), _int(u.get("password_max_days"))
        pw = str(u.get("password"))
        rows.append([clean(u.get("name"), 64), _int(u.get("uid"), ""), clean(u.get("comment"), 80), _yes(u.get("login")), clean(u.get("shell"), 64),
                     _yes(u.get("sudo")), _yes(u.get("docker")), PW_TEXT.get(pw, ""), clean(u.get("password_changed"), 10),
                     "" if pw not in ("set", "weak") else "never" if days is None or days >= 9999 else f"after {days} days",
                     _ts(last.get("at")) or ("never" if known else "unknown"), clean(last.get("from"), 128) or ("local" if last.get("at") else "")])
    return rows


def login_rows(host: Host, limit: int = 20) -> list[list]:
    lg = _d(facts(host).get("logins"))
    rows = [["logged in now", clean(x, 200), "", "", "", ""] for x in _l(lg.get("now"))]
    for x in _l(lg.get("recent"))[:limit]:
        x = _d(x)
        rows.append(["login", clean(x.get("user"), 64), clean(x.get("from"), 128) or "local", clean(x.get("tty"), 32), _ts(x.get("at")), ""])
    fl = _d(lg.get("failed"))
    if _int(fl.get("count"), 0):
        days = f"last {_int(fl.get('days'), 7)} days"
        rows.append(["failed logins, all", "", f"{_int(fl.get('sources'), 0)} address(es)", "", days, f"{_int(fl['count'])}{'+' if fl.get('more') else ''}"])
        for key, label, pos in (("top_from", "failed logins, most from", 2), ("top_user", "failed logins, most tried user", 1)):
            for x in _l(fl.get(key)):
                if isinstance(x, list) and len(x) == 2:
                    row = [label, "", "", "", days, str(_int(x[1], 0))]
                    row[pos] = clean(x[0], 128)
                    rows.append(row)
    return rows


# ------------------------------------------------------------------ the files of one report
def cell(v) -> str:
    """Text from hosts (even names typed by an attacker at a login prompt) must not become a formula in Excel."""
    v = str("" if v is None else v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def build(db: Session, rep: HostReport) -> tuple[dict[str, str], dict]:
    ids, statuses = set(json.loads(rep.host_ids_json or "[]")), set((rep.statuses or "").split(","))
    parts = [p for p in json.loads(rep.columns_json or "[]") if p in PARTS] or list(PARTS)
    opt = _d(json.loads(rep.options_json or "{}"))
    hosts = [h for h in db.scalars(select(Host).order_by(Host.name)) if h.id in ids and h.status in statuses]
    bufs = {p: io.StringIO() for p in parts}
    out = {p: csv.writer(b, lineterminator="\r\n") for p, b in bufs.items()}
    for p in parts:
        out[p].writerow(HEADS[p])
    total = {"hosts": len(hosts), "no_data": 0, "high": 0, "medium": 0, "low": 0, "per_host": [], "top": []}
    for h in hosts:
        f, base = facts(h), [h.name, h.ip]
        why, at = why_no_facts(h, f), _ts(h.security_at)
        total["no_data"] += bool(why)
        checks = checks_for(h)
        n = {s: sum(1 for c in checks if c.severity == s) for s in ("high", "medium", "low")}
        for s, v in n.items():
            total[s] += v
        total["per_host"].append((h.name, n, why))
        total["top"] += [(h.name, c) for c in checks if c.severity == "high"]
        rows = {"checks": [[c.area, c.title, c.result, c.severity, c.finding, c.advice] for c in checks
                           if c.result != "PASS" or not opt.get("only_warn")]}
        if "users" in parts:
            rows["users"] = user_rows(h) or [[why or "No accounts found"] + [""] * 11]
        if "logins" in parts:
            rows["logins"] = login_rows(h) or [[why or "No login records on this host"] + [""] * 5]
        for p in parts:
            for r in rows[p]:
                out[p].writerow([cell(x) for x in base + r + [at]])
    return {p: b.getvalue() for p, b in bufs.items()}, total
