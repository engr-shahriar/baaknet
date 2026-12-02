"""Server monitor (container `sysmon`): live facts about the Docker host and its containers for the dashboard.

Runs as root with the host's network (to see the server's IP addresses), the host's root file system mounted
read-only at SYSMON_HOSTROOT (OS name, hostname, root disk) and the Docker socket read-only. It talks to nobody
on the network: the portal and the worker read the latest snapshot over a unix socket (SYSMON_SOCKET).
Standard library only.
"""
from __future__ import annotations

import fcntl
import http.client
import json
import logging
import os
import socket
import socketserver
import struct
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler

HOSTROOT = os.environ.get("SYSMON_HOSTROOT", "/hostroot")
SOCKET = os.environ.get("SYSMON_SOCKET", "/run/sysmon/sysmon.sock")
DOCKER_SOCK = os.environ.get("SYSMON_DOCKER_SOCKET", "/var/run/docker.sock")
PUBLIC_IP_URL = os.environ.get("SYSMON_PUBLIC_IP_URL", "https://api.ipify.org")
HOST_EVERY, DOCKER_EVERY, SIZE_EVERY, PUBLIC_EVERY = 5, 15, 300, 1800

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s sysmon: %(message)s")
log = logging.getLogger("baaknet.sysmon")
STATE: dict = {"host": {}, "docker": {}, "at": 0}
_lock = threading.Lock()


# ------------------------------------------------------------------ host
def _read(path: str, default: str = "") -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


def os_name() -> str:
    for line in _read(os.path.join(HOSTROOT, "etc/os-release")).splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"')
    return "unknown"


def hostname() -> str:
    return _read(os.path.join(HOSTROOT, "etc/hostname")).strip() or socket.gethostname()


def ipv4_addresses() -> list[dict]:
    out = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _, name in socket.if_nameindex():
            if name == "lo" or name.startswith(("veth", "br-", "docker")):
                continue
            try:
                raw = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name[:15].encode()))  # SIOCGIFADDR
            except OSError:
                continue
            out.append({"iface": name, "ip": socket.inet_ntoa(raw[20:24])})
    finally:
        s.close()
    for line in _read("/proc/net/if_inet6").splitlines():   # global IPv6 addresses
        parts = line.split()
        if len(parts) >= 6 and parts[3] == "00" and parts[5] != "lo" and not parts[5].startswith(("veth", "br-", "docker")):
            ip = ":".join(parts[0][i:i + 4] for i in range(0, 32, 4))
            out.append({"iface": parts[5], "ip": socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, ip))})
    return out


_cpu_prev: list[int] | None = None
_cpu_hist: list[float] = []


def cpu_sample() -> float | None:
    global _cpu_prev
    line = _read("/proc/stat").splitlines()[0].split()
    vals = [int(x) for x in line[1:9]]
    idle = vals[3] + vals[4]
    total = sum(vals)
    pct = None
    if _cpu_prev:
        dt_total, dt_idle = total - _cpu_prev[0], idle - _cpu_prev[1]
        pct = round(100.0 * (dt_total - dt_idle) / dt_total, 1) if dt_total > 0 else 0.0
        _cpu_hist.append(pct)
        del _cpu_hist[:-12]          # last minute (12 x 5 s)
    _cpu_prev = [total, idle]
    return pct


def cpu_model() -> str:
    for line in _read("/proc/cpuinfo").splitlines():
        if line.lower().startswith("model name"):
            return line.split(":", 1)[1].strip()
    return ""


def memory() -> dict:
    info = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        info[k] = int(v.split()[0]) * 1024 if v.split() else 0
    total, avail = info.get("MemTotal", 0), info.get("MemAvailable", 0)
    used = total - avail
    return {"total": total, "used": used, "pct": round(100.0 * used / total, 1) if total else 0.0,
            "swap_total": info.get("SwapTotal", 0), "swap_used": info.get("SwapTotal", 0) - info.get("SwapFree", 0)}


def disk() -> dict:
    st = os.statvfs(HOSTROOT if os.path.isdir(HOSTROOT) else "/")
    total = st.f_blocks * st.f_frsize
    free = st.f_bfree * st.f_frsize
    avail = st.f_bavail * st.f_frsize
    used = total - free
    return {"total": total, "used": used, "free": avail,
            "pct": round(100.0 * used / (used + avail), 1) if used + avail else 0.0}


_public = {"ip": "", "at": 0.0}


def public_ip() -> str:
    if PUBLIC_IP_URL and time.time() - _public["at"] > PUBLIC_EVERY:
        _public["at"] = time.time()
        try:
            with urllib.request.urlopen(PUBLIC_IP_URL, timeout=5) as r:
                v = r.read(64).decode().strip()
            if v and len(v) < 46:
                _public["ip"] = v
        except Exception as e:  # noqa: BLE001
            log.info("public IP lookup failed: %s", e)
    return _public["ip"]


def host_info() -> dict:
    pct = cpu_sample()
    up = float((_read("/proc/uptime", "0").split() or ["0"])[0])
    return {
        "os": os_name(), "kernel": os.uname().release, "hostname": hostname(), "ips": ipv4_addresses(),
        "public_ip": public_ip(),
        "cpu": {"count": os.cpu_count() or 0, "model": cpu_model(), "pct": pct,
                "avg1m": round(sum(_cpu_hist) / len(_cpu_hist), 1) if _cpu_hist else pct,
                "load": _read("/proc/loadavg").split()[:3]},
        "memory": memory(), "disk": disk(), "uptime": int(up),
    }


# ------------------------------------------------------------------ docker
class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 10):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def docker_get(path: str, timeout: float = 10):
    c = _UnixHTTP(DOCKER_SOCK, timeout)
    try:
        c.request("GET", path)
        r = c.getresponse()
        body = r.read()
        if r.status != 200:
            raise OSError(f"docker {path}: HTTP {r.status}")
        return json.loads(body)
    finally:
        c.close()


_prev_cpu: dict[str, tuple[int, int]] = {}
_sizes: dict[str, dict] = {}
_sizes_at = 0.0


def _stats(cid: str) -> dict:
    s = docker_get(f"/containers/{cid}/stats?stream=false&one-shot=true", 15)
    cpu = s.get("cpu_stats", {})
    total = cpu.get("cpu_usage", {}).get("total_usage", 0)
    system = cpu.get("system_cpu_usage", 0)
    ncpu = cpu.get("online_cpus") or len(cpu.get("cpu_usage", {}).get("percpu_usage") or []) or 1
    pct = None
    prev = _prev_cpu.get(cid)
    if prev and system > prev[1]:
        pct = round(100.0 * (total - prev[0]) / (system - prev[1]) * ncpu, 1)
    _prev_cpu[cid] = (total, system)
    mem = s.get("memory_stats", {})
    st = mem.get("stats", {})
    used = max(0, mem.get("usage", 0) - st.get("inactive_file", st.get("total_inactive_file", 0)))
    net = s.get("networks", {}) or {}
    return {"cpu_pct": pct, "mem": used, "mem_limit": mem.get("limit", 0),
            "net_rx": sum(n.get("rx_bytes", 0) for n in net.values()),
            "net_tx": sum(n.get("tx_bytes", 0) for n in net.values()),
            "pids": s.get("pids_stats", {}).get("current", 0)}


def docker_info() -> dict:
    global _sizes_at
    if not os.path.exists(DOCKER_SOCK):
        return {"error": "Docker socket not mounted"}
    try:
        ver = docker_get("/version")
        if time.time() - _sizes_at > SIZE_EVERY or not _sizes:
            _sizes_at = time.time()
            for c in docker_get("/containers/json?all=1&size=1", 60):
                _sizes[c["Id"]] = {"rw": c.get("SizeRw", 0), "rootfs": c.get("SizeRootFs", 0)}
        conts = docker_get("/containers/json?all=1")
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    running = [c for c in conts if c.get("State") == "running"]
    with ThreadPoolExecutor(max_workers=8) as ex:
        stats = dict(zip([c["Id"] for c in running], ex.map(lambda c: _safe_stats(c["Id"]), running)))
    out = []
    for c in sorted(conts, key=lambda c: (c.get("State") != "running", (c.get("Names") or ["?"])[0])):
        st = stats.get(c["Id"], {})
        out.append({"name": (c.get("Names") or ["?"])[0].lstrip("/"), "image": c.get("Image", ""),
                    "state": c.get("State", ""), "status": c.get("Status", ""),
                    "project": (c.get("Labels") or {}).get("com.docker.compose.project", ""),
                    "service": (c.get("Labels") or {}).get("com.docker.compose.service", ""),
                    **st, "disk": _sizes.get(c["Id"], {}).get("rw", 0),
                    "image_size": _sizes.get(c["Id"], {}).get("rootfs", 0)})
    return {"version": ver.get("Version", ""), "api": ver.get("ApiVersion", ""),
            "running": len(running), "stopped": len(conts) - len(running), "containers": out}


def _safe_stats(cid: str) -> dict:
    try:
        return _stats(cid)
    except Exception:  # noqa: BLE001
        return {}


# ------------------------------------------------------------------ loop + unix socket server
def collect_loop() -> None:
    last_docker = 0.0
    while True:
        try:
            h = host_info()
            with _lock:
                STATE["host"], STATE["at"] = h, int(time.time())
        except Exception:  # noqa: BLE001
            log.exception("host info failed")
        if time.time() - last_docker >= DOCKER_EVERY:
            last_docker = time.time()
            d = docker_info()
            with _lock:
                STATE["docker"] = d
        time.sleep(HOST_EVERY)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        with _lock:
            body = json.dumps(STATE).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def address_string(self):
        return "unix"

    def log_message(self, *a):
        pass


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main() -> None:
    os.makedirs(os.path.dirname(SOCKET), exist_ok=True)
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    cpu_sample()
    threading.Thread(target=collect_loop, daemon=True).start()
    srv = Server(SOCKET, Handler)
    os.chmod(SOCKET, 0o666)   # the portal and the worker run as uid 10001
    log.info("server monitor on %s (host root %s, docker %s)", SOCKET, HOSTROOT,
             "yes" if os.path.exists(DOCKER_SOCK) else "no")
    srv.serve_forever()



# ------------------------------------------------------------------ client (portal and worker)
def read(timeout: float = 3) -> dict:
    """Latest snapshot from the monitor, or {"error": ...}."""
    path = os.environ.get("BAAKNET_SYSMON_SOCKET", "/run/sysmon/sysmon.sock")
    if not os.path.exists(path):
        return {"error": "the server monitor (container sysmon) is not running"}
    try:
        c = _UnixHTTP(path, timeout)
        try:
            c.request("GET", "/")
            data = json.loads(c.getresponse().read())
        finally:
            c.close()
    except Exception as e:  # noqa: BLE001
        return {"error": f"server monitor not reachable: {e}"}
    if not data.get("at") or time.time() - data["at"] > 120:
        data["stale"] = True
    return data


if __name__ == "__main__":
    main()
