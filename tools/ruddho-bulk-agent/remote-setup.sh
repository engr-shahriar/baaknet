#!/usr/bin/env bash
# IlmAIS Fortify bulk installer - the part that runs ON each target host (as root, through sudo).
# Uploaded with the agent files by baak-bulk-agent.py into a private temp folder and run as:
#   sudo bash remote-setup.sh fwread   <dir>                      (3.65.0: copy the existing firewall rules, changes nothing)
#   sudo bash remote-setup.sh prepare  <dir> <agent_url> <open_route 0|1>
#   sudo bash remote-setup.sh enroll   <dir> <agent_url>          (host enrolls itself: needs host -> portal)
#   sudo bash remote-setup.sh conf     <dir>                      (workstation enrolled: install agent.conf)
#   sudo bash remote-setup.sh start    <dir>
#   sudo bash remote-setup.sh fallback <dir> <seconds>            (3.58.0: run <dir>/fallback.sh with <dir>/fallback.env)
#   sudo bash remote-setup.sh cleanup  <dir>
# Lines starting with @@ are read by the Windows tool; everything else goes to its log.
# Mirrors agent/install-agent.sh (keep them in step), but takes the agent files from <dir> instead of
# downloading them, so installing does not need the host to reach the portal.
set -uo pipefail

APP_DIR=/opt/nirbaak
CONF_DIR=/etc/nirbaak
STATE_DIR=/var/lib/nirbaak
CA_FILE="$CONF_DIR/portal-ca.crt"
CONF_FILE="$CONF_DIR/agent.conf"

say() { echo "[host] $*"; }
die() { echo "@@ERROR $*"; exit 1; }
# die_at <stage> <message>: the stage is what a fallback script's "on" condition is compared with
die_at() { echo "@@STAGE $1"; shift; die "$@"; }
# CentOS / RHEL 6 and older have no /etc/os-release
# Systems built on CentOS (Issabel, Elastix ...) can call themselves anything: "Issabel 4" -> "Issabel 4 (CentOS 7)",
# so that a fallback script for "centos 7" is found (3.65.1). baak-bulk-agent.py uses this function for --check too.
os_name() {
  (
    . /etc/os-release 2>/dev/null
    name="${PRETTY_NAME:-$(head -1 /etc/redhat-release 2>/dev/null || uname -sr)}"
    case "${ID:-}" in rhel|rocky|almalinux|ol|fedora|amzn) echo "$name"; exit ;; esac
    el=""
    command -v rpm >/dev/null && el=$(rpm -E '%{?rhel}' 2>/dev/null | tr -dc 0-9)
    [ -n "$el" ] || el=$(uname -r | sed -n 's/.*\.el\([0-9][0-9]*\).*/\1/p')
    if [ -n "$el" ] && ! echo "$name" | grep -qiE "centos.* $el([. ]|\$)"; then name="$name (CentOS $el)"; fi
    echo "$name"
  )
}

PHASE="${1:-}"; DIR="${2:-}"
[ "$(id -u)" -eq 0 ] || die "not root (sudo failed?)"
[ -n "$DIR" ] && [ -d "$DIR" ] || die "work folder '$DIR' missing"

install_pkgs() {
  if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null; then dnf install -y -q "$@"
  elif command -v yum >/dev/null; then yum install -y -q "$@"
  else return 1; fi
}

# reach <url>: can this host open the portal over HTTPS (certificate + host name verified)?
reach() {
  python3 - "$1" "$CA_FILE" <<'PY'
import ssl, sys, urllib.request
url, ca = sys.argv[1].rstrip("/"), sys.argv[2]
import os
ctx = None
if url.startswith("https"):
    ctx = ssl.create_default_context(cafile=ca) if os.path.isfile(ca) else ssl.create_default_context()
try:
    req = urllib.request.Request(url + "/agent/files/uninstall.sh", headers={"User-Agent": "baak-bulk-installer"})
    with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
        r.read(64)
    print("@@REACH ok")
except Exception as exc:  # noqa: BLE001 - reported to the operator as-is
    print("@@REACH fail %s" % str(exc).replace("\n", " ")[:300])
PY
}

case "$PHASE" in
fwread)
  # The firewall as it is before the agent: read only, for the policy CSV (fwexport.py). Needs neither python3 nor systemd.
  # firewalld / ufw / fail2ban rules are in these listings too, as they put them into iptables or nftables.
  out="$DIR/fw"; mkdir -p "$out"
  if command -v iptables-save >/dev/null; then
    iptables-save -t filter > "$out/save" 2>/dev/null
    # both kinds at once: the default program writes nftables, older programs still use the legacy tables
    case "$(iptables --version 2>/dev/null)" in *nf_tables*)
      if command -v iptables-legacy-save >/dev/null && grep -qx filter /proc/net/ip_tables_names 2>/dev/null; then
        iptables-legacy-save -t filter 2>/dev/null | grep -q '^-A' && iptables-legacy-save -t filter > "$out/legacy" 2>/dev/null
      fi ;;
    esac
  fi
  if command -v nft >/dev/null; then
    if nft list tables 2>/dev/null | grep -qE '^table (ip|inet) '; then
      nft -j list ruleset > "$out/nft" 2>/dev/null \
        || { rm -f "$out/nft"; nft list tables | grep -qvE '^table ip6? (filter|nat|mangle|raw|security)$' \
             && echo "ATTENTION: nft on this host cannot list its rules as JSON; its own nftables tables were not read" >> "$out/info"; }
    fi
  fi
  if command -v ufw >/dev/null && LC_ALL=C ufw status 2>/dev/null | grep -q '^Status: active'; then echo "ufw was active" >> "$out/info"; fi
  systemctl is-active --quiet firewalld 2>/dev/null && echo "firewalld was active" >> "$out/info"
  [ -s "$out/save" ] || [ -s "$out/nft" ] || echo "no iptables or nftables rules found" >> "$out/info"
  chmod 755 "$out"; chmod 644 "$out"/* 2>/dev/null   # $DIR itself is closed to everyone but the SSH user
  echo "@@OK fwread"
  ;;
prepare)
  AGENT_URL="${3:-}"; OPEN_ROUTE="${4:-0}"
  echo "@@HOSTNAME $(hostname -f 2>/dev/null || hostname)"
  echo "@@OS $(os_name)"
  command -v systemctl >/dev/null || die_at systemd "systemd is required"
  need=()
  command -v python3 >/dev/null || need+=(python3)
  command -v iptables >/dev/null || need+=(iptables)
  if [ ${#need[@]} -gt 0 ]; then
    say "installing: ${need[*]}"
    out=$(install_pkgs "${need[@]}" 2>&1) || { echo "$out" | grep -v '^[[:space:]]*$' | tail -8; false; } || die_at packages "could not install ${need[*]} (no package repository reachable?)"
  fi
  command -v iptables-save >/dev/null || die_at packages "iptables-save not found"
  if ! command -v auditctl >/dev/null; then
    say "installing auditd (names who changes iptables)"
    if command -v apt-get >/dev/null; then install_pkgs auditd >/dev/null 2>&1 || say "WARNING: auditd install failed"
    else install_pkgs audit >/dev/null 2>&1 || say "WARNING: audit install failed"; fi
  fi
  command -v auditctl >/dev/null && { systemctl enable --now auditd >/dev/null 2>&1 || service auditd start >/dev/null 2>&1 || true; }
  systemctl is-active --quiet firewalld 2>/dev/null && say "WARNING: firewalld is active; its reloads can remove IlmAIS Fortify chains"

  mkdir -p "$APP_DIR" "$CONF_DIR" "$STATE_DIR"
  chmod 700 "$CONF_DIR" "$STATE_DIR"
  for f in nirbaak-agent.py NirBAAK-agent.service uninstall.sh; do
    [ -s "$DIR/$f" ] || die "missing uploaded file $f"
    install -m 755 "$DIR/$f" "$APP_DIR/$f.new" && mv "$APP_DIR/$f.new" "$APP_DIR/$f"
  done
  chmod 644 "$APP_DIR/NirBAAK-agent.service"
  if [ -s "$DIR/portal-ca.crt" ]; then
    install -m 644 "$DIR/portal-ca.crt" "$CA_FILE"; say "pinned portal certificate to $CA_FILE"
  else
    rm -f "$CA_FILE"
  fi
  ver=$(python3 "$APP_DIR/nirbaak-agent.py" version 2>&1) \
    || die_at packages "$(python3 --version 2>&1 | tail -1) cannot run the agent (Python 3.6 or newer is needed)"
  echo "@@AGENT_VERSION $ver"
  r=$(reach "$AGENT_URL"); echo "$r"
  if [ "$r" != "@@REACH ok" ] && [ "$OPEN_ROUTE" = "1" ]; then
    # Open this host's firewall for the portal (both directions) so the agent can make first contact.
    # Not saved: after the first sync the agent's own baseline keeps the portal open (BR_BASE_TOP_IN/OUT).
    PHOST=$(python3 -c 'import sys,urllib.parse as u;print(u.urlsplit(sys.argv[1]).hostname or "")' "$AGENT_URL")
    PPORT=$(python3 -c 'import sys,urllib.parse as u;p=u.urlsplit(sys.argv[1]);print(p.port or (443 if p.scheme=="https" else 80))' "$AGENT_URL")
    IPS=$(getent ahostsv4 "$PHOST" 2>/dev/null | awk '{print $1}' | sort -u)
    [ -n "$IPS" ] || IPS="$PHOST"
    for ip in $IPS; do
      c=(-m comment --comment "Baak SHOILI portal (bulk installer)")
      iptables -C INPUT -s "$ip" "${c[@]}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -s "$ip" "${c[@]}" -j ACCEPT
      iptables -C OUTPUT -d "$ip" -p tcp --dport "$PPORT" "${c[@]}" -j ACCEPT 2>/dev/null \
        || iptables -I OUTPUT 1 -d "$ip" -p tcp --dport "$PPORT" "${c[@]}" -j ACCEPT
      say "opened iptables INPUT/OUTPUT for portal $ip:$PPORT"
    done
    echo "@@ROUTE_OPENED $IPS"
    r=$(reach "$AGENT_URL"); echo "$r"
  fi
  echo "@@OK prepare"
  ;;
enroll)
  AGENT_URL="${3:-}"; TOKEN=$(cat "$DIR/token" 2>/dev/null)
  [ -n "$TOKEN" ] || die "no token"
  systemctl stop NirBAAK-agent 2>/dev/null || true
  args=(enroll --url "$AGENT_URL" --token "$TOKEN")
  [ -s "$CA_FILE" ] && args+=(--ca "$CA_FILE")
  python3 "$APP_DIR/nirbaak-agent.py" "${args[@]}" 2>&1 || die_at enroll "agent enroll failed"
  echo "@@OK enroll"
  ;;
conf)
  [ -s "$DIR/agent.conf" ] || die "no agent.conf uploaded"
  systemctl stop NirBAAK-agent 2>/dev/null || true
  install -m 600 "$DIR/agent.conf" "$CONF_FILE"
  rm -f "$STATE_DIR/state.json"
  say "wrote $CONF_FILE (enrolled by the workstation)"
  echo "@@OK conf"
  ;;
start)
  # an agent installed under the old name (baakruddho-agent, portal before 3.22.2) is replaced by this one
  if [ -e /etc/systemd/system/baakruddho-agent.service ] || [ -d /opt/baakruddho ]; then
    systemctl disable --now baakruddho-agent >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/baakruddho-agent.service
    rm -rf /opt/baakruddho /etc/baakruddho /var/lib/baakruddho
    say "removed the agent installed under the old name (baakruddho-agent)"
  fi
  install -m 644 "$APP_DIR/NirBAAK-agent.service" /etc/systemd/system/NirBAAK-agent.service
  systemctl daemon-reload
  systemctl enable NirBAAK-agent >/dev/null 2>&1
  systemctl restart NirBAAK-agent
  sleep 3
  if systemctl is-active --quiet NirBAAK-agent; then echo "@@SERVICE active"
  else echo "@@SERVICE $(systemctl is-active NirBAAK-agent 2>/dev/null)"; journalctl -u NirBAAK-agent -n 15 --no-pager 2>/dev/null; fi
  echo "@@OK start"
  ;;
fallback)
  # The attached script gets the portal address, the token and why it runs as BAAK_* variables. They come from a
  # file, not from the command line, so the token does not show in the host's process list or sudo log.
  # The script is "enrolled" when it wrote a new agent.conf by itself; otherwise the tool repeats the normal install.
  LIMIT="${3:-900}"
  [ -s "$DIR/fallback.sh" ] && [ -s "$DIR/fallback.env" ] || die "fallback script not uploaded"
  before=$(cksum "$CONF_FILE" 2>/dev/null)
  set -a; . "$DIR/fallback.env"; set +a
  # run it with the interpreter of its first line (bash when it has none)
  read -r first < "$DIR/fallback.sh" || true
  chmod 700 "$DIR/fallback.sh"
  case "$first" in "#!"*) run=("$DIR/fallback.sh") ;; *) run=(bash "$DIR/fallback.sh") ;; esac
  case "$first" in "#!"*sh|"#!"*sh\ *) run=(${first#\#!} "$DIR/fallback.sh") ;; esac   # also when /tmp is noexec
  cd "$DIR" || die "cannot enter $DIR"
  timeout -k 10 "$LIMIT" "${run[@]}" </dev/null 2>&1 | sed 's/^@@/ @@/'   # its output cannot pass for our marks
  code=${PIPESTATUS[0]}
  [ "$code" = 124 ] && say "the fallback script was stopped after $LIMIT s"
  echo "@@EXIT $code"
  after=$(cksum "$CONF_FILE" 2>/dev/null)
  if [ -s "$CONF_FILE" ] && [ "$before" != "$after" ]; then
    echo "@@ENROLLED yes"
    sleep 3
    echo "@@SERVICE $(systemctl is-active NirBAAK-agent 2>/dev/null || true)"
  fi
  echo "@@OK fallback"
  ;;
cleanup)
  case "$DIR" in /tmp/baak-bulk.*|/var/tmp/baak-bulk.*) rm -rf "$DIR" ;; esac
  echo "@@OK cleanup"
  ;;
*) die "unknown phase '$PHASE'" ;;
esac
