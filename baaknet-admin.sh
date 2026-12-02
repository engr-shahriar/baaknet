#!/usr/bin/env bash
# Admin helper for an installed portal. Examples:
#   sudo ./baaknet-admin.sh create-superadmin --email noc@bol-online.com --name "NOC"
#   sudo ./baaknet-admin.sh set-password --email noc@bol-online.com
#   sudo ./baaknet-admin.sh list-users
#   sudo ./baaknet-admin.sh mail-test --to you@company.com [--send]
set -euo pipefail
INSTALL_DIR="${INSTALL_DIR:-/opt/baaknet}"
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
cd "$INSTALL_DIR"
exec docker compose exec portal python -m app.cli "$@"
