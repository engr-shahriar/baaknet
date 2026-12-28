#!/usr/bin/env bash
# =============================================================================
#  ilmGRID - High availability: a second server with a live copy (README, "High availability")
#
#    sudo ./ha.sh status            # role of this server, live copy, last events
#    sudo ./ha.sh join              # on the second server: paste the join code from Settings -> High availability
#    sudo ./ha.sh switch            # swap the roles while both servers work (on either server)
#    sudo ./ha.sh promote           # on the standby: take over because the primary is broken or off
#    sudo ./ha.sh promote --force   # ... also when the last changes of the primary may be missing here
#    sudo ./ha.sh recopy            # copy the primary's database to the standby again
#    sudo ./ha.sh sync-env          # on the standby: take the shared .env settings of the primary again
#    sudo ./ha.sh pause 20          # no automatic takeover for 20 minutes (e.g. before a reboot)
#    sudo ./ha.sh leave             # on the standby: make this server an independent portal with the data it has
#    sudo ./ha.sh db-version 12.3   # on a second server before join: use the primary's MariaDB version
#    add --yes to skip questions
# =============================================================================
set -Eeuo pipefail
INSTALL_DIR="${BAAKNET_DIR:-/opt/baaknet}" CMD="" YES=0 ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) YES=1; shift;;
    --install-dir) INSTALL_DIR="$2"; shift 2;;
    -h|--help) sed -n '2,18p' "$0"; exit 0;;
    *) if [ -z "$CMD" ]; then CMD="$1"; else ARGS+=("$1"); fi; shift;;
  esac
done
CMD="${CMD:-status}"
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
[ -f "$INSTALL_DIR/.env" ] || { echo "$INSTALL_DIR/.env not found - run ./install.sh first"; exit 1; }
cd "$INSTALL_DIR"
WHO="ha.sh (${SUDO_USER:-root})"
cli() { docker compose exec -T -e HA_WHO="$WHO" ha python -m app.ha.cli "$@"; }
sure() { # sure QUESTION WORD
  [ "$YES" = 1 ] && return 0
  local a; read -r -p "$1 Type '$2' to continue: " a < /dev/tty; [ "$a" = "$2" ] || { echo "aborted, nothing was changed"; exit 1; }
}
dump() { # dump FILE: this server's database
  mkdir -p /var/backups/baaknet; chmod 700 /var/backups/baaknet
  echo "Saving this server's database to $1"
  ( umask 077; docker compose exec -T db sh -c 'exec mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --single-transaction --max-allowed-packet=512M --databases baaknet' </dev/null | gzip > "$1" )
}
merge_env() { # shared settings of the primary (ha/join.env, written by the ha container) -> .env
  [ -f ha/join.env ] || { echo "ha/join.env is missing"; exit 1; }
  local keep="certificate, address, port and database passwords"
  cp -a .env ".env.before-ha"
  ( umask 077
    awk -F= 'NR==FNR { new[$1]=1; next } !($1 in new)' ha/join.env .env > .env.new
    cat ha/join.env >> .env.new )
  chmod 600 .env.new; mv .env.new .env; rm -f ha/join.env
  echo ".env: shared settings of the primary taken over (this server keeps its own $keep; the old file is .env.before-ha)"
}
restart_portal() {
  docker compose up -d --remove-orphans >/dev/null 2>&1 || docker compose up -d --remove-orphans
  # modules that are not on the primary
  case "$(sed -n 's/^COMPOSE_PROFILES=//p' .env)" in *sutra*) ;; *) docker compose --profile sutra rm -sf guacd >/dev/null 2>&1 || true;; esac
  local i; for i in $(seq 1 60); do cli role </dev/null >/dev/null 2>&1 && return 0; sleep 2; done
  echo "The ha container does not answer. Check: cd $INSTALL_DIR && sudo docker compose logs --tail=50 ha"; exit 1
}

case "$CMD" in
  status) cli status "${ARGS[@]}" </dev/null;;
  join)
    [ "$(cli role </dev/null | tr -d '\r')" = alone ] || { echo "This server is already part of a pair (see: sudo ./ha.sh status)."; exit 1; }
    echo "This server becomes the standby of another server."
    echo "Everything stored in THIS server's portal (hosts, users, policies, tasks ...) is replaced by the copy."
    sure "" "replace"
    CODE="${BAAKNET_JOIN_CODE:-}"
    if [ -z "$CODE" ]; then
      read -r -p "Join code (primary: Settings -> High availability): " CODE < /dev/tty
    fi
    dump "/var/backups/baaknet/before-ha-join-$(date +%Y%m%d-%H%M%S).sql.gz"
    printf '%s\n' "$CODE" | cli join
    merge_env
    restart_portal
    echo "Copying the primary's data (Ctrl+C is safe, it goes on in the background):"
    cli wait-copy </dev/null
    cli status </dev/null
    ;;
  sync-env)
    [ "$(cli role </dev/null | tr -d '\r')" = standby ] || { echo "Run this on the standby."; exit 1; }
    cli env </dev/null; merge_env; restart_portal; echo "Done.";;
  switch) sure "The standby becomes the primary and the primary the standby." "switch"; cli switch </dev/null;;
  promote)
    echo "Only when the other server is off or broken: two working servers would each collect different changes."
    sure "" "promote"; cli promote "${ARGS[@]}" </dev/null;;
  recopy) sure "The standby's database is replaced by a new copy of the primary's." "copy"; cli recopy </dev/null;;
  pause) cli pause "${ARGS[@]}" </dev/null; echo "No automatic takeover for ${ARGS[0]:-20} minutes.";;
  leave)
    echo "This server becomes an independent portal. Remove the second server on the primary too (Settings -> High availability)."
    sure "" "leave"; cli leave </dev/null;;
  db-version)
    VER="${ARGS[0]:-}"
    [[ "$VER" =~ ^[0-9]+\.[0-9]+$ ]] || { echo "usage: sudo ./ha.sh db-version 12.3"; exit 1; }
    [ "$(cli role </dev/null | tr -d '\r')" = alone ] || { echo "Only for a second server that has not joined yet."; exit 1; }
    echo "This server's database is created again, EMPTY, with MariaDB $VER. Use it only on a second server right before 'join', which replaces the data anyway."
    sure "" "empty"
    docker pull "mariadb:$VER"
    dump "/var/backups/baaknet/before-db-version-$(date +%Y%m%d-%H%M%S).sql.gz"
    VOL="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/mysql"}}{{.Name}}{{end}}{{end}}' "$(docker compose ps -aq db)")"
    [ -n "$VOL" ] || { echo "database volume not found"; exit 1; }
    docker compose stop portal worker ha >/dev/null
    docker compose rm -sf db >/dev/null
    docker volume rm "$VOL" >/dev/null
    if grep -q '^BAAKNET_DB_IMAGE=' .env; then sed -i "s|^BAAKNET_DB_IMAGE=.*|BAAKNET_DB_IMAGE=mariadb:$VER|" .env; else echo "BAAKNET_DB_IMAGE=mariadb:$VER" >> .env; fi
    restart_portal; echo "Done. Now run: sudo ./ha.sh join";;
  *) sed -n '2,18p' "$0"; exit 1;;
esac
