#!/usr/bin/env bash
# =============================================================================
#  ilmGRID - restore a server backup made by backup.sh
#
#    sudo ./restore.sh /var/backups/baaknet/baaksal-server-<ts>.tar.gz          # database + config
#    sudo ./restore.sh FILE --db-only        # only the database
#    sudo ./restore.sh FILE --config-only    # only .env (keeps this server's DB passwords) + certificates
#    add --yes to skip the confirmation
#  The current database is dumped to /var/backups/baaknet/pre-restore-<ts>.sql.gz first.
#  For a new server: run ./install.sh first (same port), then restore.sh.
# =============================================================================
set -Eeuo pipefail
INSTALL_DIR="/opt/baaknet" FILE="" DO_DB=1 DO_CFG=1 YES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --db-only) DO_CFG=0; shift;;
    --config-only) DO_DB=0; shift;;
    --yes|-y) YES=1; shift;;
    --install-dir) INSTALL_DIR="$2"; shift 2;;
    -h|--help) sed -n '2,12p' "$0"; exit 0;;
    *) FILE="$1"; shift;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
[ -f "$FILE" ] || { echo "usage: sudo ./restore.sh BACKUP.tar.gz [--db-only|--config-only] [--yes]"; exit 1; }
[ -f "$INSTALL_DIR/.env" ] || { echo "$INSTALL_DIR/.env not found - run ./install.sh first"; exit 1; }
HA_ROLE="$(cd "$INSTALL_DIR" && docker compose exec -T ha python -m app.ha.cli role 2>/dev/null | tr -d '\r' || true)"
if [ "$HA_ROLE" = standby ] && [ "$DO_DB" = 1 ]; then
  echo "This is the standby of a High availability pair: its database is a live copy. Restore on the primary, the copy follows."; exit 1
fi
[ "$HA_ROLE" = primary ] && echo "High availability: the second server receives the restored database too."
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
tar -C "$WORK" -xzf "$FILE"
echo "Backup info:"; sed 's/^/  /' "$WORK/BACKUP_INFO" 2>/dev/null || true
echo "Restore into $INSTALL_DIR: database=$([ $DO_DB = 1 ] && echo yes || echo no) config=$([ $DO_CFG = 1 ] && echo yes || echo no)"
if [ "$YES" != 1 ]; then read -r -p "This overwrites the current data. Type 'restore' to continue: " a < /dev/tty; [ "$a" = restore ] || { echo aborted; exit 1; }; fi
cd "$INSTALL_DIR"
TS="$(date +%Y%m%d-%H%M%S)"
mkdir -p /var/backups/baaknet; chmod 700 /var/backups/baaknet

if [ "$DO_CFG" = 1 ]; then
  cp -a .env ".env.pre-restore-$TS"
  # keep THIS server's database passwords: they live in the database volume, not in the dump
  keep="$(grep -E '^(DB_PASSWORD|DB_ROOT_PASSWORD)=' .env)"
  grep -vE '^(DB_PASSWORD|DB_ROOT_PASSWORD)=' "$WORK/env" > .env.new
  printf '%s\n' "$keep" >> .env.new
  chmod 600 .env.new; mv .env.new .env
  if [ -d "$WORK/certs" ]; then
    [ -d certs ] && cp -a certs "certs.pre-restore-$TS"
    cp -a "$WORK/certs/." certs/
  fi
  if [ -d "$WORK/portal-backups" ]; then
    mkdir -p backups; cp -an "$WORK/portal-backups/." backups/ ; chown -R 10001:10001 backups
  fi
  if [ -d "$WORK/sutra-logs" ]; then  # IlmAIS AccessHub session logs (backup.sh --with-session-logs)
    mkdir -p sutra-logs; cp -an "$WORK/sutra-logs/." sutra-logs/ ; chown -R 10001:10001 sutra-logs
  fi
  echo "config restored (previous .env kept as .env.pre-restore-$TS)"
fi

if [ "$DO_DB" = 1 ]; then
  [ -f "$WORK/db.sql.gz" ] || { echo "no db.sql.gz in the backup"; exit 1; }
  docker compose up -d db
  for i in $(seq 1 40); do docker compose exec -T db healthcheck.sh --connect >/dev/null 2>&1 && break; sleep 3; done
  echo "saving the current database to /var/backups/baaknet/pre-restore-$TS.sql.gz"
  docker compose exec -T db sh -c 'exec mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --single-transaction --max-allowed-packet=512M --databases baaknet' \
    | gzip > "/var/backups/baaknet/pre-restore-$TS.sql.gz"
  docker compose stop portal worker
  gzip -dc "$WORK/db.sql.gz" | docker compose exec -T db sh -c 'exec mariadb --max-allowed-packet=512M -uroot -p"$MARIADB_ROOT_PASSWORD"'
  echo "database restored"
fi

docker compose up -d --force-recreate portal worker web
PORT="$(grep -E '^BAAKNET_PORT=' .env | cut -d= -f2)"; MODE="$(grep -E '^BAAKNET_TLS_MODE=' .env | cut -d= -f2)"
SCHEME=https; [ "$MODE" = http ] && SCHEME=http
for i in $(seq 1 40); do
  curl -fsk --max-time 3 "$SCHEME://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && { echo "Portal is up."; exit 0; }
  sleep 3
done
echo "Portal did not come back - check: cd $INSTALL_DIR && sudo docker compose logs portal"; exit 1
