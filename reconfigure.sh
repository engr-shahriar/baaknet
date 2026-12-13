#!/usr/bin/env bash
# =============================================================================
#  Baak SHOILI - change the public address of an installed portal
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
#
#  Keep the agents (3.22.0, agents 1.16.0+): run it twice.
#    1) sudo ./reconfigure.sh --domain NEW-NAME --public-port P --prepare
#       nothing changes for users; the portal tells every agent the coming address and
#       certificate. Wait until the hosts show the event "portal_trust_updated" (a minute).
#    2) sudo ./reconfigure.sh --domain NEW-NAME --public-port P
#       switches. Agents move to the new address by themselves (event
#       "portal_address_changed"); the old address stays a fallback for them.
# =============================================================================
set -Eeuo pipefail

INSTALL_DIR="/opt/baaknet"
DOMAIN="" PUBLIC_PORT="" LISTEN_PORT="" EXTRA_SAN="" CERT_FILE="" KEY_FILE="" KEEP_CERT=0 PREPARE=0

usage() {
cat <<EOF
  sudo ./reconfigure.sh --domain NAME [options]

  --domain NAME        Public DNS name users, Google and agents use (required)
  --public-port N      Port on the public side (default: current BAAKNET_PORT)
  --listen-port N      Port this server listens on, if it differs (default: unchanged)
  --extra-san LIST     Extra names/IPs for the self-signed cert, comma separated (e.g. 10.1.1.138)
  --cert F --key F     Install your own certificate (e.g. Let's Encrypt) instead of self-signed
  --keep-cert          Do not touch the certificate
  --prepare            Step 1 of a move: only announce the new address and certificate to the
                       agents (1.16.0+); run again without --prepare to switch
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
    --prepare) PREPARE=1; shift;;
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
OLD_HOST="$(echo "$OLD_URL" | sed -E 's#^[a-z]+://##; s#[:/].*$##')"
san_item() { if [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo "IP:$1"; else echo "DNS:$1"; fi; }
make_san() {   # new name + the old one (agents still using it keep verifying) + localhost + --extra-san
  local san; san="$(san_item "$DOMAIN"),DNS:localhost,IP:127.0.0.1"
  [ -n "$OLD_HOST" ] && [ "$OLD_HOST" != "$DOMAIN" ] && [ "$OLD_HOST" != localhost ] && san="$san,$(san_item "$OLD_HOST")"
  IFS=',' read -r -a extras <<< "$EXTRA_SAN"
  for x in "${extras[@]}"; do [ -n "$x" ] && san="$san,$(san_item "$x")"; done
  echo "$san"
}
cp -a "$ENV" "$ENV.bak-$(date +%Y%m%d-%H%M%S)"

if [ "$PREPARE" = 1 ]; then
  [ "$URL" != "$OLD_URL" ] || die "the portal already uses $URL"
  setv BAAKNET_AGENT_URLS "$URL"
  if [ "$SCHEME" = https ] && [ "$KEEP_CERT" = 0 ] && [ -z "$CERT_FILE" ]; then
    mkdir -p "$INSTALL_DIR/certs"
    SAN="$(make_san)"
    openssl req -x509 -nodes -newkey rsa:3072 -sha256 -days 825 \
      -keyout "$INSTALL_DIR/certs/portal-next.key" -out "$INSTALL_DIR/certs/portal-next.crt" \
      -subj "/CN=$DOMAIN/O=Baak SHOILI" -addext "subjectAltName=$SAN" >/dev/null 2>&1
    chmod 644 "$INSTALL_DIR/certs/portal-next.crt"; chmod 600 "$INSTALL_DIR/certs/portal-next.key"
    echo "Coming self-signed certificate (not in use yet) for: $SAN"
  elif [ -n "$CERT_FILE" ]; then
    echo "Your own certificate is installed in step 2; agents 1.10.0+ follow a publicly trusted one by themselves."
  fi
  cd "$INSTALL_DIR"
  docker compose up -d --force-recreate portal worker
  cat <<EOF

Prepared (nothing changed for users yet).
  Agents 1.16.0+ now learn the coming address $URL
  and the coming certificate at their next sync (about a minute).
  Check: Baak Songjom -> Firewall events, type "portal_trust_updated" on each host,
  or on a host: grep -c BEGIN /etc/nirbaak/portal-ca.crt   (2 = ready)
  Agents older than 1.16.0 cannot follow: let them upgrade first (Hosts page shows the version).

  Then make the new name point to this server and switch:
    sudo ./reconfigure.sh --domain $DOMAIN --public-port $PUBLIC_PORT${EXTRA_SAN:+ --extra-san $EXTRA_SAN}
  Log: $LOG_FILE
EOF
  exit 0
fi

setv BAAKNET_PUBLIC_URL "$URL"
# the old address stays a fallback for agents that cannot reach the new one yet
if [ -n "$OLD_URL" ] && [ "$OLD_URL" != "$URL" ]; then setv BAAKNET_AGENT_URLS "$OLD_URL"; fi
echo "Public URL: $OLD_URL  ->  $URL"

if [ "$SCHEME" = https ] && [ "$KEEP_CERT" = 0 ]; then
  mkdir -p "$INSTALL_DIR/certs"
  [ -f "$INSTALL_DIR/certs/portal.crt" ] && cp -a "$INSTALL_DIR/certs/portal.crt" "$INSTALL_DIR/certs/portal.crt.bak"
  if [ -n "$CERT_FILE" ]; then
    install -m 644 "$CERT_FILE" "$INSTALL_DIR/certs/portal.crt"
    install -m 600 "$KEY_FILE" "$INSTALL_DIR/certs/portal.key"
    echo "Installed your certificate $CERT_FILE"
  elif [ -f "$INSTALL_DIR/certs/portal-next.crt" ] && openssl x509 -in "$INSTALL_DIR/certs/portal-next.crt" -noout -text 2>/dev/null | grep -q "DNS:$DOMAIN\b\|IP Address:$DOMAIN\b"; then
    mv "$INSTALL_DIR/certs/portal-next.crt" "$INSTALL_DIR/certs/portal.crt"
    mv "$INSTALL_DIR/certs/portal-next.key" "$INSTALL_DIR/certs/portal.key"
    echo "Switched to the certificate made by --prepare (the agents already trust it)"
  else
    SAN="$(make_san)"
    openssl req -x509 -nodes -newkey rsa:3072 -sha256 -days 825 \
      -keyout "$INSTALL_DIR/certs/portal.key" -out "$INSTALL_DIR/certs/portal.crt" \
      -subj "/CN=$DOMAIN/O=Baak SHOILI" -addext "subjectAltName=$SAN" >/dev/null 2>&1
    chmod 644 "$INSTALL_DIR/certs/portal.crt"; chmod 600 "$INSTALL_DIR/certs/portal.key"
    echo "New self-signed certificate for: $SAN"
  fi
fi

chown -R 10001:10001 "$INSTALL_DIR/certs" 2>/dev/null || true   # 3.42.0: the portal may replace certificates from Settings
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

  Agents 1.16.0+ that got the --prepare step move to the new address by themselves
  (event "portal_address_changed"; the old address stays their fallback). Agents that did
  not (older, or no --prepare with a self-signed certificate) keep the old address and
  certificate: re-enroll them (host page -> "Re-enroll agent"). README section 6.2.

  LAN hosts that cannot reach $DOMAIN (no NAT hairpin on the router) can map it
  to the server's LAN IP:  echo "<LAN-IP> $DOMAIN" | sudo tee -a /etc/hosts
  Log: $LOG_FILE
EOF
