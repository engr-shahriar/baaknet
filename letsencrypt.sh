#!/usr/bin/env bash
# =============================================================================
#  Baak SHOILI - replace the self-signed certificate with a free, browser-trusted
#  Let's Encrypt certificate (removes the "Not secure" warning).
#
#    sudo /opt/baaknet/letsencrypt.sh --email you@company.com                 # HTTP check (port 80)
#    sudo /opt/baaknet/letsencrypt.sh --email you@company.com --method dns    # DNS TXT check
#    sudo /opt/baaknet/letsencrypt.sh --renew       # (cron) renew when due, reload nginx
#    sudo /opt/baaknet/letsencrypt.sh --revert      # back to the previous (self-signed) certificate
#
#  The name is taken from BAAKNET_PUBLIC_URL (e.g. voicecloud.bol-online.com).
#  Let's Encrypt must be able to check that you control that name:
#   * --method http (default, renews by itself): the PUBLIC IP of the name must
#     forward TCP port 80 to this server (only port 80; the portal stays on its port).
#   * --method dns: you add one TXT record (_acme-challenge.<name>) when asked.
#     Works without opening any port, but must be repeated every ~60 days.
#  certbot runs in its own container (certbot/certbot); nothing is installed on the host.
#  Log: /home/<you>/baaknet-letsencrypt-<timestamp>.log
# =============================================================================
set -Eeuo pipefail

INSTALL_DIR="/opt/baaknet"
CERTBOT_IMAGE="certbot/certbot:v2.11.0"
DOMAIN="" EMAIL="" METHOD="http" STAGING=0 ACTION="issue" YES=0 CRON_TIME="03:17"

usage() {
cat <<EOF
  sudo ./letsencrypt.sh --email ADDRESS [options]

  --email ADDRESS      Let's Encrypt account / expiry notices (required to issue)
  --domain NAME        Default: the host name in BAAKNET_PUBLIC_URL
  --method http|dns    http = port 80 must reach this server (auto-renew, default)
                       dns  = add a TXT record when asked (renew by hand every ~60 days)
  --staging            Use Let's Encrypt's test CA first (certificate is NOT trusted)
  --renew              Renew if due and reload nginx (used by the cron job)
  --revert             Put the previous certificate back (e.g. the self-signed one)
  --yes                Do not ask for confirmation
  --install-dir DIR    Default /opt/baaknet
EOF
}
while [ $# -gt 0 ]; do
  case "$1" in
    --email) EMAIL="$2"; shift 2;;
    --domain) DOMAIN="$2"; shift 2;;
    --method) METHOD="$2"; shift 2;;
    --staging) STAGING=1; shift;;
    --renew) ACTION="renew"; shift;;
    --revert) ACTION="revert"; shift;;
    --yes|-y) YES=1; shift;;
    --install-dir) INSTALL_DIR="$2"; shift 2;;
    -h|--help) usage; exit 0;;
    *) echo "Unknown option $1"; usage; exit 1;;
  esac
done

REAL_USER="${SUDO_USER:-}"
if [ -z "$REAL_USER" ] || [ "$REAL_USER" = root ]; then
  _luid="$(cat /proc/self/loginuid 2>/dev/null || true)"
  if [ -n "$_luid" ] && [ "$_luid" != 4294967295 ] && [ "$_luid" != 0 ]; then
    REAL_USER="$(getent passwd "$_luid" | cut -d: -f1 || true)"
  fi
fi
[ -n "$REAL_USER" ] || REAL_USER="$(logname 2>/dev/null || id -un)"
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6 || true)"; [ -d "${REAL_HOME:-}" ] || REAL_HOME=/root
if [ "$ACTION" = renew ]; then
  LOG_FILE="/var/log/baaknet-letsencrypt.log"
else
  LOG_FILE="$REAL_HOME/baaknet-letsencrypt-$(date +%Y%m%d-%H%M%S).log"
fi
touch "$LOG_FILE"; chmod 600 "$LOG_FILE"; chown "$REAL_USER" "$LOG_FILE" 2>/dev/null || true
exec > >(tee -a "$LOG_FILE") 2>&1
die() { echo "ERROR: $*"; echo "Log: $LOG_FILE"; exit 1; }
trap 'die "failed at line $LINENO: $BASH_COMMAND"' ERR
echo "=== $(date '+%F %T') letsencrypt.sh $ACTION"

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
ENV="$INSTALL_DIR/.env"
[ -f "$ENV" ] || die "$ENV not found - install first with ./install.sh"
command -v docker >/dev/null || die "docker not found"
get() { grep -E "^$1=" "$ENV" | tail -1 | cut -d= -f2-; }
[ "$(get BAAKNET_TLS_MODE)" != "http" ] || die "the portal runs in plain HTTP mode (BAAKNET_TLS_MODE=http); TLS is handled elsewhere"

URL="$(get BAAKNET_PUBLIC_URL)"
[ -n "$DOMAIN" ] || DOMAIN="$(printf '%s' "$URL" | sed -E 's#^[a-z]+://##; s#[:/].*$##')"
[[ "$DOMAIN" =~ ^[0-9.]+$ ]] && die "BAAKNET_PUBLIC_URL uses an IP address ($DOMAIN). Let's Encrypt needs a DNS name: run reconfigure.sh --domain <name> first"
[[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]] || die "invalid domain '$DOMAIN'"

CERTS="$INSTALL_DIR/certs"
LE="$INSTALL_DIR/letsencrypt"          # certbot's config, account and certificates
mkdir -p "$CERTS" "$LE"; chmod 700 "$LE"
LIVE="$LE/live/$DOMAIN"

reload_web() {
  cd "$INSTALL_DIR"
  # nginx reads the new certificate on reload; the portal re-reads it for new agent installs
  docker compose exec -T web nginx -s reload >/dev/null 2>&1 || docker compose restart web
  docker compose restart portal >/dev/null
}

install_cert() {
  [ -s "$LIVE/fullchain.pem" ] && [ -s "$LIVE/privkey.pem" ] || die "certbot did not produce $LIVE/fullchain.pem"
  if [ -f "$CERTS/portal.crt" ] && ! cmp -s "$CERTS/portal.crt" "$LIVE/fullchain.pem"; then
    if [ ! -f "$CERTS/portal.crt.before-letsencrypt" ]; then
      cp -a "$CERTS/portal.crt" "$CERTS/portal.crt.before-letsencrypt"
      cp -a "$CERTS/portal.key" "$CERTS/portal.key.before-letsencrypt"
    fi
  fi
  install -m 644 "$LIVE/fullchain.pem" "$CERTS/portal.crt"
  install -m 600 "$LIVE/privkey.pem" "$CERTS/portal.key"
  reload_web
  echo "Installed: $(openssl x509 -in "$CERTS/portal.crt" -noout -subject -issuer -enddate | tr '\n' ' ')"
}

port80_check() {
  if ss -ltnH 'sport = :80' 2>/dev/null | grep -q .; then
    die "port 80 is in use on this server ($(ss -ltnpH 'sport = :80' | head -1)). Stop that service while issuing, or use --method dns"
  fi
}

certbot() {
  local args=(run --rm -v "$LE:/etc/letsencrypt" -v "$LE/lib:/var/lib/letsencrypt")
  [ "${1:-}" = "-it" ] && { args+=(-it); shift; }
  [ "${1:-}" = "-p80" ] && { args+=(-p 80:80); shift; }
  docker "${args[@]}" "$CERTBOT_IMAGE" "$@"
}

case "$ACTION" in
revert)
  [ -f "$CERTS/portal.crt.before-letsencrypt" ] || die "no saved certificate ($CERTS/portal.crt.before-letsencrypt)"
  install -m 644 "$CERTS/portal.crt.before-letsencrypt" "$CERTS/portal.crt"
  install -m 600 "$CERTS/portal.key.before-letsencrypt" "$CERTS/portal.key"
  rm -f /etc/cron.d/baaksal-letsencrypt
  reload_web
  echo "Previous certificate restored; automatic renewal removed."
  exit 0;;
renew)
  [ -d "$LIVE" ] || die "no Let's Encrypt certificate for $DOMAIN yet"
  if grep -q "authenticator = manual" "$LE/renewal/$DOMAIN.conf" 2>/dev/null; then
    echo "This certificate was issued with --method dns: renew it by hand with: sudo $INSTALL_DIR/letsencrypt.sh --method dns --email <you>"
    exit 0
  fi
  port80_check
  certbot -p80 renew --non-interactive --standalone
  if ! cmp -s "$CERTS/portal.crt" "$LIVE/fullchain.pem"; then install_cert; else echo "Not due yet."; fi
  exit 0;;
esac

[ -n "$EMAIL" ] || { usage; die "--email is required"; }
[ "$METHOD" = http ] || [ "$METHOD" = dns ] || die "--method must be http or dns"

cat <<EOF

  Domain   : $DOMAIN   (portal $URL)
  Method   : $METHOD$( [ "$STAGING" = 1 ] && echo "  (STAGING: test certificate, not trusted)")
EOF
if [ "$METHOD" = http ]; then
cat <<EOF
  Needs    : $DOMAIN resolves to your public IP, and that IP forwards TCP port 80 to this
             server (same NAT as port $(printf '%s' "$URL" | sed -nE 's#.*:([0-9]+).*#\1#p') today). Renewal runs twice a day from cron.
EOF
else
cat <<EOF
  Needs    : access to the DNS of $DOMAIN to add a TXT record _acme-challenge.$DOMAIN
             (certbot shows the value and waits). Renew the same way every ~60 days.
EOF
fi
cat <<EOF

  IMPORTANT for agents: agents 1.10.0+ switch to the new certificate by themselves.
  Agents older than 1.10.0 pinned the self-signed certificate and will stop reaching the
  portal: let them upgrade first (Hosts page: every agent 1.10.0), or re-enroll them after.
EOF
if [ "$YES" != 1 ]; then
  read -r -p "Continue? [y/N] " ans </dev/tty
  [[ "$ans" =~ ^[Yy] ]] || { echo "Cancelled."; exit 0; }
fi

docker pull -q "$CERTBOT_IMAGE" >/dev/null
common=(certonly --agree-tos -m "$EMAIL" -d "$DOMAIN" --cert-name "$DOMAIN" --keep-until-expiring)
[ "$STAGING" = 1 ] && common+=(--staging)
if [ "$METHOD" = http ]; then
  port80_check
  certbot -p80 "${common[@]}" --non-interactive --standalone --preferred-challenges http
else
  # manual DNS challenge is interactive: certbot prints the TXT value and waits for Enter
  certbot -it "${common[@]}" --manual --preferred-challenges dns
fi
install_cert

if [ "$METHOD" = http ] && [ "$STAGING" = 0 ]; then
  H="${CRON_TIME%%:*}"; M="${CRON_TIME##*:}"
  cat > /etc/cron.d/baaksal-letsencrypt <<EOF
# Baak SHOILI: renew the Let's Encrypt certificate when due (certbot renews 30 days before expiry)
$M $H,$(( (10#$H + 12) % 24 )) * * * root $INSTALL_DIR/letsencrypt.sh --renew --install-dir $INSTALL_DIR >/dev/null 2>&1
EOF
  chmod 644 /etc/cron.d/baaksal-letsencrypt
  echo "Automatic renewal: /etc/cron.d/baaksal-letsencrypt (log /var/log/baaknet-letsencrypt.log)"
fi

cat <<EOF

Done. Open $URL : the browser should show a padlock (reload with Ctrl+F5).
  Check     : curl -sv $URL/healthz 2>&1 | grep -E 'subject|issuer|expire'
  Undo      : sudo $INSTALL_DIR/letsencrypt.sh --revert
  Log       : $LOG_FILE
EOF
