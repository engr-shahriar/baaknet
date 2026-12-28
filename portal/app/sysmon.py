"""Server monitor (container `sysmon`): live facts about the Docker host and its containers for the dashboard.

Runs as root with the host's network (to see the server's IP addresses), the host's root file system mounted
read-only at SYSMON_HOSTROOT (OS name, hostname, root disk) and the Docker socket read-only. It talks to nobody
on the network: the portal and the worker read the latest snapshot over a unix socket (SYSMON_SOCKET).
Standard library only.
"""
from __future__ import annotations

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


def _netlink_addresses() -> dict[int, list[dict]]:
    """Every IPv4 / IPv6 address with its prefix length, per interface index (netlink RTM_GETADDR)."""
    NLMSG_DONE, NLMSG_ERROR, RTM_NEWADDR, RTM_GETADDR = 3, 2, 20, 22
    IFA_ADDRESS, IFA_LOCAL, IFA_LABEL = 1, 2, 3
    out: dict[int, list[dict]] = {}
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as nl:   # NETLINK_ROUTE
        nl.settimeout(3)
        nl.bind((0, 0))
        req = struct.pack("=IHHII", 16 + 8, RTM_GETADDR, 0x301, 1, 0) + struct.pack("=BBBBI", 0, 0, 0, 0, 0)
        nl.send(req)   # NLM_F_REQUEST | NLM_F_DUMP
        done = False
        while not done:
            data = nl.recv(65536)
            off = 0
            while off + 16 <= len(data):
                ln, typ, _, _, _ = struct.unpack_from("=IHHII", data, off)
                if ln < 16:
                    done = True
                    break
                if typ in (NLMSG_DONE, NLMSG_ERROR):
                    done = True
                    break
                if typ == RTM_NEWADDR:
                    fam, plen, _flags, scope, idx = struct.unpack_from("=BBBBI", data, off + 16)
                    attrs, a = {}, off + 24
                    while a + 4 <= off + ln:
                        alen, atype = struct.unpack_from("=HH", data, a)
                        if alen < 4:
                            break
                        attrs[atype] = data[a + 4:a + alen]
                        a += (alen + 3) & ~3
                    raw = attrs.get(IFA_LOCAL) or attrs.get(IFA_ADDRESS)
                    if raw and fam in (socket.AF_INET, socket.AF_INET6):
                        ip = socket.inet_ntop(fam, raw)
                        out.setdefault(idx, []).append({
                            "ip": ip, "prefix": plen, "cidr": f"{ip}/{plen}", "family": 4 if fam == socket.AF_INET else 6,
                            "scope": {0: "global", 200: "site", 253: "link", 254: "host"}.get(scope, str(scope)),
                            "label": (attrs.get(IFA_LABEL) or b"").rstrip(b"\0").decode(errors="replace")})
                off += (ln + 3) & ~3
    return out


def _sys(name: str, key: str) -> str:
    return _read(f"/sys/class/net/{name}/{key}").strip()


def interfaces() -> list[dict]:
    """Network interfaces of the server: name, kind, state, MAC, MTU, speed, bridge, traffic and IP/CIDR list."""
    try:
        addrs = _netlink_addresses()
    except OSError as e:
        log.warning("netlink: %s", e)
        addrs = {}
    out = []
    for idx, name in socket.if_nameindex():
        master = os.path.basename(os.path.realpath(f"/sys/class/net/{name}/master")) \
            if os.path.exists(f"/sys/class/net/{name}/master") else ""
        if name == "lo":
            kind = "loopback"
        elif name.startswith("veth"):
            kind = "container link"
        elif name == "docker0" or name.startswith("br-"):
            kind = "docker bridge"
        elif os.path.isdir(f"/sys/class/net/{name}/bridge"):
            kind = "bridge"
        elif os.path.exists(f"/sys/class/net/{name}/device"):
            kind = "physical"
        elif os.path.isdir(f"/sys/class/net/{name}/wireless"):
            kind = "wireless"
        else:
            kind = "virtual"
        speed = _sys(name, "speed")
        ips = sorted(addrs.get(idx, []), key=lambda a: (a["family"], a["scope"] != "global"))
        out.append({"name": name, "kind": kind, "state": _sys(name, "operstate") or "unknown",
                    "mac": _sys(name, "address"), "mtu": int(_sys(name, "mtu") or 0),
                    "speed": int(speed) if speed.lstrip("-").isdigit() and int(speed) > 0 else None,
                    "master": master, "rx": int(_sys(name, "statistics/rx_bytes") or 0),
                    "tx": int(_sys(name, "statistics/tx_bytes") or 0), "ips": ips})
    return out


def ipv4_addresses(ifaces: list[dict]) -> list[dict]:
    """Main addresses for the summary line: global addresses of non-Docker interfaces."""
    return [{"iface": i["name"], "ip": a["ip"], "cidr": a["cidr"]} for i in ifaces
            if i["kind"] not in ("loopback", "container link", "docker bridge")
            for a in i["ips"] if a["scope"] == "global"]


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
    ifaces = interfaces()
    up = float((_read("/proc/uptime", "0").split() or ["0"])[0])
    return {
        "os": os_name(), "kernel": os.uname().release, "hostname": hostname(), "ips": ipv4_addresses(ifaces), "interfaces": ifaces,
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
        nets = docker_get("/networks")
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
                    "image_size": _sizes.get(c["Id"], {}).get("rootfs", 0),
                    "network_mode": (c.get("HostConfig") or {}).get("NetworkMode", ""),
                    "networks": [{"network": n, "ip": v.get("IPAddress", ""), "prefix": v.get("IPPrefixLen", 0),
                                  "cidr": f"{v['IPAddress']}/{v.get('IPPrefixLen', 0)}" if v.get("IPAddress") else "",
                                  "ip6": v.get("GlobalIPv6Address", ""), "gateway": v.get("Gateway", ""),
                                  "mac": v.get("MacAddress", "")}
                                 for n, v in sorted(((c.get("NetworkSettings") or {}).get("Networks") or {}).items())],
                    "ports": sorted({f"{p.get('IP', '')}:{p['PublicPort']}->{p.get('PrivatePort')}/{p.get('Type', 'tcp')}"
                                     .replace("0.0.0.0:", "").replace(":::", "[::]:")
                                     if p.get("PublicPort") else f"{p.get('PrivatePort')}/{p.get('Type', 'tcp')}"
                                     for p in c.get("Ports") or []})})
    used: dict[str, int] = {}
    for c in out:
        for n in c["networks"]:
            used[n["network"]] = used.get(n["network"], 0) + 1
    networks = []
    for n in sorted(nets, key=lambda n: n.get("Name", "")):
        cfg = ((n.get("IPAM") or {}).get("Config") or [])
        opts = n.get("Options") or {}
        bridge = opts.get("com.docker.network.bridge.name", "")
        if not bridge and n.get("Driver") == "bridge":
            bridge = "br-" + n.get("Id", "")[:12]
        networks.append({"name": n.get("Name", ""), "driver": n.get("Driver", ""), "scope": n.get("Scope", ""),
                         "internal": bool(n.get("Internal")), "bridge": bridge,
                         "project": (n.get("Labels") or {}).get("com.docker.compose.project", ""),
                         "subnets": [x.get("Subnet", "") for x in cfg if x.get("Subnet")],
                         "gateways": [x.get("Gateway", "") for x in cfg if x.get("Gateway")],
                         "containers": used.get(n.get("Name", ""), 0)})
    return {"version": ver.get("Version", ""), "api": ver.get("ApiVersion", ""),
            "running": len(running), "stopped": len(conts) - len(running), "containers": out, "networks": networks}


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


# ------------------------------------------------------------------ ping (host page of IlmAIS Fortify, 3.9.0)
def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def ping(ip: str, count: int = 4, timeout: float = 2.0) -> str:
    """IPv4 ICMP echo from the server itself (this container has the host's network), output like 'ping -4'."""
    import ipaddress
    import random
    addr = str(ipaddress.IPv4Address(ip))
    ident = random.randint(0, 0xFFFF)
    lines = [f"PING {addr} ({addr}) 56(84) bytes of data."]
    sent = got = 0
    rtts: list[float] = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError:
        return "# ping needs root in the sysmon container"
    with sock:
        for seq in range(1, count + 1):
            payload = struct.pack("!d", time.time()) + bytes(48)
            hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
            pkt = struct.pack("!BBHHH", 8, 0, _checksum(hdr + payload), ident, seq) + payload
            start = time.monotonic()
            sock.sendto(pkt, (addr, 0))
            sent += 1
            answered = False
            while True:
                left = timeout - (time.monotonic() - start)
                if left <= 0:
                    break
                sock.settimeout(left)
                try:
                    data, src = sock.recvfrom(2048)
                except socket.timeout:
                    break
                ihl = (data[0] & 0x0F) * 4
                typ, _, _, rid, rseq = struct.unpack("!BBHHH", data[ihl:ihl + 8])
                if typ == 0 and rid == ident and rseq == seq and src[0] == addr:
                    ms = (time.monotonic() - start) * 1000
                    rtts.append(ms)
                    got += 1
                    lines.append(f"{len(data) - ihl} bytes from {addr}: icmp_seq={seq} ttl={data[8]} time={ms:.2f} ms")
                    answered = True
                    break
                if typ == 3 and src[0] != addr and len(data) >= ihl + 8 + 28:   # destination unreachable for our packet
                    lines.append(f"From {src[0]} icmp_seq={seq} Destination Unreachable")
                    answered = True
                    break
            if not answered:
                lines.append(f"no answer for icmp_seq={seq} within {timeout:g} s")
            if seq < count:
                time.sleep(max(0.0, 1.0 - (time.monotonic() - start)))
    loss = 100 * (sent - got) / sent if sent else 100
    lines += ["", f"--- {addr} ping statistics ---", f"{sent} packets transmitted, {got} received, {loss:.0f}% packet loss"]
    if rtts:
        avg = sum(rtts) / len(rtts)
        mdev = (sum((r - avg) ** 2 for r in rtts) / len(rtts)) ** 0.5
        lines.append(f"rtt min/avg/max/mdev = {min(rtts):.3f}/{avg:.3f}/{max(rtts):.3f}/{mdev:.3f} ms")
    return "\n".join(lines)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path.startswith("/ping?"):
            from urllib.parse import parse_qs, urlparse
            q = parse_qs(urlparse(self.path).query)
            try:
                text = ping(q.get("ip", [""])[0], max(1, min(10, int(q.get("count", ["4"])[0]))))
                code = 200
            except ValueError as e:
                text, code = f"# {e}", 400
            body = json.dumps({"text": text}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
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


def ping_via_monitor(ip: str, count: int = 4) -> str:
    """Portal side: ask the sysmon container to ping (it runs as root with the server's network)."""
    from urllib.parse import urlencode
    path = os.environ.get("BAAKNET_SYSMON_SOCKET", "/run/sysmon/sysmon.sock")
    if not os.path.exists(path):
        return "# The server monitor (container sysmon) is not running: sudo docker compose up -d sysmon"
    try:
        c = _UnixHTTP(path, count * 3 + 5)
        try:
            c.request("GET", "/ping?" + urlencode({"ip": ip, "count": count}))
            return json.loads(c.getresponse().read()).get("text", "")
        finally:
            c.close()
    except Exception as e:  # noqa: BLE001
        return f"# server monitor not reachable: {e}"


if __name__ == "__main__":
    main()
