#!/usr/bin/env bash
# =============================================================================
#  Baak SHOILI - full server backup: MariaDB dump + .env + certificates + stored
#  portal backups (+ Baakkalap session logs with --with-session-logs), in one tar.gz.
#  Use restore.sh to restore it.
#
#    sudo ./backup.sh                         # -> /var/backups/baaknet/baaksal-server-<ts>.tar.gz
#    sudo ./backup.sh --dir /mnt/nas --keep 30
#    sudo ./backup.sh --install-cron 02:30    # nightly via /etc/cron.d/baaksal-backup
#    sudo ./backup.sh --remove-cron
#    sudo ./backup.sh --with-session-logs     # also /opt/baaknet/sutra-logs (can be large)
#  How many archives to keep: --keep (default 14), or the number set in the portal under
#  Administration -> Settings -> Storage & retention, which wins when it is not 0.
# =============================================================================
set -Eeuo pipefail
INSTALL_DIR="/opt/baaknet" DEST="/var/backups/baaknet" KEEP=14 CRON="" REMOVE_CRON=0 WITH_PORTAL=1 WITH_LOGS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DEST="$2"; shift 2;;
    --keep) KEEP="$2"; shift 2;;
    --install-dir) INSTALL_DIR="$2"; shift 2;;
    --install-cron) CRON="${2:-02:30}"; [ $# -ge 2 ] && shift 2 || shift;;
    --remove-cron) REMOVE_CRON=1; shift;;
    --no-portal-backups) WITH_PORTAL=0; shift;;
    --with-session-logs) WITH_LOGS=1; shift;;
    -h|--help) sed -n '2,16p' "$0"; exit 0;;
    *) echo "Unknown option $1"; exit 1;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
SELF="$(readlink -f "$0")"

if [ "$REMOVE_CRON" = 1 ]; then rm -f /etc/cron.d/baaksal-backup; echo "cron job removed"; exit 0; fi
if [ -n "$CRON" ]; then
  [[ "$CRON" =~ ^([0-2]?[0-9]):([0-5][0-9])$ ]] || { echo "--install-cron HH:MM"; exit 1; }
  H=$((10#${BASH_REMATCH[1]})) M=$((10#${BASH_REMATCH[2]}))
  cat > /etc/cron.d/baaksal-backup <<CRONEOF
# Baak SHOILI nightly server backup (created by backup.sh)
$M $H * * * root $SELF --dir $DEST --keep $KEEP --install-dir $INSTALL_DIR$( [ "$WITH_LOGS" = 1 ] && echo " --with-session-logs") >> /var/log/baaksal-backup.log 2>&1
CRONEOF
  chmod 644 /etc/cron.d/baaksal-backup
  echo "Nightly backup at $(printf %02d:%02d "$H" "$M") -> $DEST (keep $KEEP). Log: /var/log/baaksal-backup.log"
  exit 0
fi

# 3.51.0: Administration -> Settings -> Storage & retention may say how many archives to keep (digits only; 0 = --keep)
N="$(sed -n 's/^SERVER_BACKUPS_KEEP=\([0-9]\{1,6\}\)$/\1/p' "$INSTALL_DIR/backups/retention.conf" 2>/dev/null | head -1 || true)"
if [ "${N:-0}" -gt 0 ]; then KEEP="$N"; fi
# keep the cron log small: over 1 MB, only its last 200 KB stay
LOG=/var/log/baaksal-backup.log
if [ -f "$LOG" ] && [ "$(stat -c %s "$LOG")" -gt 1048576 ]; then T="$(tail -c 204800 "$LOG")"; printf '%s\n' "$T" > "$LOG"; fi

[ -f "$INSTALL_DIR/.env" ] || { echo "$INSTALL_DIR/.env not found"; exit 1; }
TS="$(date +%Y%m%d-%H%M%S)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$DEST"; chmod 700 "$DEST"
cd "$INSTALL_DIR"
echo "$(date '+%F %T') backing up $INSTALL_DIR"
docker compose exec -T db sh -c 'exec mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --single-transaction --max-allowed-packet=512M --routines --triggers --databases baaknet' \
  | gzip -9 > "$WORK/db.sql.gz"
[ "$(gzip -dc "$WORK/db.sql.gz" | head -c 100 | wc -c)" -gt 0 ] || { echo "ERROR: database dump is empty"; exit 1; }
cp -a .env "$WORK/env"
cp -a certs "$WORK/certs" 2>/dev/null || true
cp -a docker-compose.yml "$WORK/" 2>/dev/null || true
[ "$WITH_PORTAL" = 1 ] && [ -d backups ] && cp -a backups "$WORK/portal-backups"
[ "$WITH_LOGS" = 1 ] && [ -d sutra-logs ] && cp -a sutra-logs "$WORK/sutra-logs"
{ echo "created=$TS"; echo "host=$(hostname -f 2>/dev/null || hostname)"; grep -E '^(BAAKNET_VERSION|BAAKNET_PUBLIC_URL)=' .env || true; } > "$WORK/BACKUP_INFO"
OUT="$DEST/baaksal-server-$TS.tar.gz"
tar -C "$WORK" -czf "$OUT" .
chmod 600 "$OUT"
echo "$(date '+%F %T') wrote $OUT ($(du -h "$OUT" | cut -f1))"
ls -1t "$DEST"/baaksal-server-*.tar.gz 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f
{ ls -1t "$DEST"/pre-restore-*.sql.gz 2>/dev/null || true; } | tail -n +$((KEEP + 1)) | xargs -r rm -f   # safety dumps of restore.sh
