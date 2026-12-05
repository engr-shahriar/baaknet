#!/usr/bin/env bash
# NirBAAK agent installer (Baak SHOILI host agent, Baak Songjom iptables) - served by the portal with values filled in.
#   curl -fsSL 'https://PORTAL/agent/install.sh?token=TOKEN' | sudo bash
set -euo pipefail

PORTAL_URL="__PORTAL_URL__"
TOKEN="__TOKEN__"
APP_DIR=/opt/nirbaak
CONF_DIR=/etc/nirbaak
STATE_DIR=/var/lib/nirbaak
SERVICE=NirBAAK-agent
CA_FILE="$CONF_DIR/portal-ca.crt"

say() { echo -e "\033[1;36m[NirBAAK]\033[0m $*"; }
die() { echo -e "\033[1;31m[NirBAAK] ERROR:\033[0m $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (pipe into 'sudo bash')"
command -v systemctl >/dev/null || die "systemd is required"

. /etc/os-release 2>/dev/null || true
say "Host: $(hostname -f 2>/dev/null || hostname)  OS: ${PRETTY_NAME:-unknown}"

install_pkgs() {
  if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null; then dnf install -y -q "$@"
  elif command -v yum >/dev/null; then yum install -y -q "$@"
  else die "no supported package manager found; install: $*"; fi
}

need=()
command -v python3 >/dev/null || need+=(python3)
command -v iptables >/dev/null || need+=(iptables)
command -v curl >/dev/null || need+=(curl)
if [ ${#need[@]} -gt 0 ]; then say "Installing: ${need[*]}"; install_pkgs "${need[@]}"; fi
command -v iptables-save >/dev/null || die "iptables-save not found"

# auditd lets the agent name WHO flushed / changed iptables or stopped the agent (login user, even after sudo/su)
if ! command -v auditctl >/dev/null; then
  say "Installing auditd (records who runs iptables/systemctl)"
  if command -v apt-get >/dev/null; then install_pkgs auditd || say "WARNING: auditd install failed; who-did-it falls back to sudo logs"
  else install_pkgs audit || say "WARNING: audit install failed; who-did-it falls back to sudo logs"; fi
fi
command -v auditctl >/dev/null && { systemctl enable --now auditd >/dev/null 2>&1 || service auditd start >/dev/null 2>&1 || true; }

if systemctl is-active --quiet firewalld 2>/dev/null; then
  say "WARNING: firewalld is active. Baak Songjom manages iptables directly; firewalld reloads can remove its chains (the agent will detect and report that)."
fi

mkdir -p "$APP_DIR" "$CONF_DIR" "$STATE_DIR"
chmod 700 "$CONF_DIR" "$STATE_DIR"

CURL_TLS=()
ENROLL_TLS=()
CA_PEM=$(cat <<'PEM'
__CA_PEM__
PEM
)
if [ -n "${CA_PEM// /}" ]; then
  printf '%s\n' "$CA_PEM" > "$CA_FILE"
  CURL_TLS=(--cacert "$CA_FILE")
  ENROLL_TLS=(--ca "$CA_FILE")
  say "Pinned portal certificate to $CA_FILE"
fi

say "Downloading agent from $PORTAL_URL"
for f in nirbaak-agent.py NirBAAK-agent.service uninstall.sh; do
  curl -fsS ${CURL_TLS[@]+"${CURL_TLS[@]}"} "$PORTAL_URL/agent/files/$f" -o "$APP_DIR/$f.new"
  mv "$APP_DIR/$f.new" "$APP_DIR/$f"
done
chmod 755 "$APP_DIR/nirbaak-agent.py" "$APP_DIR/uninstall.sh"

systemctl stop "$SERVICE" 2>/dev/null || true
say "Enrolling with the portal"
python3 "$APP_DIR/nirbaak-agent.py" enroll --url "$PORTAL_URL" --token "$TOKEN" ${ENROLL_TLS[@]+"${ENROLL_TLS[@]}"}

# an agent installed under the old name (baakruddho-agent, before 3.22.2) is replaced now that this enrollment worked
if [ -e /etc/systemd/system/baakruddho-agent.service ] || [ -d /opt/baakruddho ]; then
  say "Removing the agent installed under the old name (baakruddho-agent)"
  systemctl disable --now baakruddho-agent 2>/dev/null || true
  rm -f /etc/systemd/system/baakruddho-agent.service
  rm -rf /opt/baakruddho /etc/baakruddho /var/lib/baakruddho
fi

install -m 644 "$APP_DIR/NirBAAK-agent.service" /etc/systemd/system/NirBAAK-agent.service
systemctl daemon-reload
systemctl enable --now "$SERVICE"
sleep 2
systemctl --no-pager --lines=5 status "$SERVICE" || true
say "Done. Service: $SERVICE   Logs: journalctl -u $SERVICE -f   Local status: sudo python3 $APP_DIR/nirbaak-agent.py status"
