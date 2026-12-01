#!/usr/bin/env bash
# =============================================================================
#  Baak SAL - change the public address of an installed portal
#
#  Use it when the portal is reached through a domain / NAT / port-forward, e.g.
#    LAN 10.1.1.138:14135  <-- DNAT --  voicecloud.bol-online.com:14135
#
#    sudo ./reconfigure.sh --domain voicecloud.bol-online.com --public-port 14135 \
#                          --extra-san 10.1.1.138
#
#  Updates BAAKNET_PUBLIC_URL in /opt/baaknet/.env, re-issues the self-signed
#  certificate for the new name (or installs yours with --cert/--key) and restarts
#  the stack. Log: /home/<you>/baaknet-reconfigure-<timestamp>.log
# =============================================================================
set -Eeuo pipefail

INSTALL_DIR="/opt/baaknet"
DOMAIN="" PUBLIC_PORT="" LISTEN_PORT="" EXTRA_SAN="" CERT_FILE="" KEY_FILE="" KEEP_CERT=0

usage() {
cat <<EOF
  sudo ./reconfigure.sh --domain NAME [options]

  --domain NAME        Public DNS name users, Google and agents use (required)
  --public-port N      Port on the public side (default: current BAAKNET_PORT)
  --listen-port N      Port this server listens on, if it differs (default: unchanged)
  --extra-san LIST     Extra names/IPs for the self-signed cert, comma separated (e.g. 10.1.1.138)
  --cert F --key F     Install your own certificate (e.g. Let's Encrypt) instead of self-signed
  --keep-cert          Do not touch the certificate
  --install-dir DIR    Default /opt/baaknet
EOF
}
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2;;
    --public-port) PUBLIC_PORT="$2"; shift 2;;
    --listen-port) LISTEN_PORT="$2"; shift 2;;
    --extra-san) EXTRA_SAN="$2"; shift 2;;
    --cert) CERT_FILE="$2"; shift 2;;
    --key) KEY_FILE="$2"; shift 2;;
    --keep-cert) KEEP_CERT=1; shift;;
    --install-dir) INSTALL_DIR="$2"; shift 2;;
    -h|--help) usage; exit 0;;
    *) echo "Unknown option $1"; usage; exit 1;;
  esac
done

# The person who ran this: sudo user, or the original login user after "sudo su -" / "su -"
# (/proc/self/loginuid survives su), else logname, else whoever we are.
REAL_USER="${SUDO_USER:-}"
if [ -z "$REAL_USER" ] || [ "$REAL_USER" = root ]; then
  _luid="$(cat /proc/self/loginuid 2>/dev/null || true)"
  if [ -n "$_luid" ] && [ "$_luid" != 4294967295 ] && [ "$_luid" != 0 ]; then
    REAL_USER="$(getent passwd "$_luid" | cut -d: -f1 || true)"
  fi
fi
[ -n "$REAL_USER" ] || REAL_USER="$(logname 2>/dev/null || id -un)"
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6 || true)"; [ -d "${REAL_HOME:-}" ] || REAL_HOME=/root
LOG_FILE="$REAL_HOME/baaknet-reconfigure-$(date +%Y%m%d-%H%M%S).log"
touch "$LOG_FILE"; chmod 600 "$LOG_FILE"; chown "$REAL_USER" "$LOG_FILE" 2>/dev/null || true
exec > >(tee -a "$LOG_FILE") 2>&1
die() { echo "ERROR: $*"; echo "Log: $LOG_FILE"; exit 1; }
trap 'die "failed at line $LINENO: $BASH_COMMAND"' ERR

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -n "$DOMAIN" ] || { usage; die "--domain is required"; }
ENV="$INSTALL_DIR/.env"
[ -f "$ENV" ] || die "$ENV not found - install first with ./install.sh"

get() { grep -E "^$1=" "$ENV" | tail -1 | cut -d= -f2-; }
setv() { if grep -qE "^$1=" "$ENV"; then sed -i "s#^$1=.*#$1=$2#" "$ENV"; else echo "$1=$2" >> "$ENV"; fi; }

MODE="$(get BAAKNET_TLS_MODE)"; SCHEME=https; [ "$MODE" = "http" ] && SCHEME=http
CUR_PORT="$(get BAAKNET_PORT)"
[ -n "$LISTEN_PORT" ] && setv BAAKNET_PORT "$LISTEN_PORT"
PUBLIC_PORT="${PUBLIC_PORT:-${LISTEN_PORT:-$CUR_PORT}}"
if { [ "$SCHEME" = https ] && [ "$PUBLIC_PORT" = 443 ]; } || { [ "$SCHEME" = http ] && [ "$PUBLIC_PORT" = 80 ]; }; then
  URL="$SCHEME://$DOMAIN"
else
  URL="$SCHEME://$DOMAIN:$PUBLIC_PORT"
fi
OLD_URL="$(get BAAKNET_PUBLIC_URL)"
cp -a "$ENV" "$ENV.bak-$(date +%Y%m%d-%H%M%S)"
setv BAAKNET_PUBLIC_URL "$URL"
echo "Public URL: $OLD_URL  ->  $URL"

if [ "$SCHEME" = https ] && [ "$KEEP_CERT" = 0 ]; then
  mkdir -p "$INSTALL_DIR/certs"
  [ -f "$INSTALL_DIR/certs/portal.crt" ] && cp -a "$INSTALL_DIR/certs/portal.crt" "$INSTALL_DIR/certs/portal.crt.bak"
  if [ -n "$CERT_FILE" ]; then
    install -m 644 "$CERT_FILE" "$INSTALL_DIR/certs/portal.crt"
    install -m 600 "$KEY_FILE" "$INSTALL_DIR/certs/portal.key"
    echo "Installed your certificate $CERT_FILE"
  else
    san_item() { if [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo "IP:$1"; else echo "DNS:$1"; fi; }
    SAN="$(san_item "$DOMAIN"),DNS:localhost,IP:127.0.0.1"
    IFS=',' read -r -a extras <<< "$EXTRA_SAN"
    for x in "${extras[@]}"; do [ -n "$x" ] && SAN="$SAN,$(san_item "$x")"; done
    openssl req -x509 -nodes -newkey rsa:3072 -sha256 -days 825 \
      -keyout "$INSTALL_DIR/certs/portal.key" -out "$INSTALL_DIR/certs/portal.crt" \
      -subj "/CN=$DOMAIN/O=Baak SAL" -addext "subjectAltName=$SAN" >/dev/null 2>&1
    chmod 644 "$INSTALL_DIR/certs/portal.crt"; chmod 600 "$INSTALL_DIR/certs/portal.key"
    echo "New self-signed certificate for: $SAN"
  fi
fi

cd "$INSTALL_DIR"
docker compose up -d --force-recreate portal worker web
PORT="$(get BAAKNET_PORT)"
for i in $(seq 1 40); do
  curl -fsk --max-time 3 "$SCHEME://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && { echo "Portal is up."; break; }
  [ "$i" = 40 ] && die "portal did not come back - check: docker compose logs portal"
  sleep 3
done

cat <<EOF

Done.
  Portal URL            : $URL
  Google redirect URI   : $URL/auth/google/callback   (add it in Google Cloud Console)
  Google JS origin      : $URL

  Agents enrolled BEFORE this change still point to $OLD_URL and pin the old
  certificate. Re-enroll them: host page -> "Re-enroll agent" -> run the new command.

  LAN hosts that cannot reach $DOMAIN (no NAT hairpin on the router) can map it
  to the server's LAN IP:  echo "<LAN-IP> $DOMAIN" | sudo tee -a /etc/hosts
  Log: $LOG_FILE
EOF
