#!/usr/bin/env bash
# Stop and remove the Baak Net Management stack.
#   sudo ./uninstall.sh            stop containers, keep data (database volume, .env, certs)
#   sudo ./uninstall.sh --purge    also delete the database volume and /opt/baaknet
set -euo pipefail
INSTALL_DIR="${INSTALL_DIR:-/opt/baaknet}"
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
cd "$INSTALL_DIR"
if [ "${1:-}" = "--purge" ]; then
  read -r -p "This deletes ALL Baak Net data (hosts, profiles, users, audit). Type 'purge' to continue: " a < /dev/tty
  [ "$a" = "purge" ] || { echo "aborted"; exit 1; }
  docker compose down -v --rmi local
  cd / && rm -rf "$INSTALL_DIR"
  echo "Baak Net removed completely. Agents on target hosts keep running until you uninstall them."
else
  docker compose down
  echo "Stack stopped. Data kept in the 'baaknet_db_data' volume and $INSTALL_DIR. Start again: cd $INSTALL_DIR && docker compose up -d"
fi
