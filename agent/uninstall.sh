#!/usr/bin/env bash
# Remove the NirBAAK agent (Baak SHOILI host agent; also an older install named baakruddho-agent).
# By default the managed BR_* chains are kept in iptables; pass --remove-chains to delete them too.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
for s in NirBAAK-agent baakruddho-agent; do
  systemctl disable --now "$s" 2>/dev/null || true
  rm -f "/etc/systemd/system/$s.service"
done
systemctl daemon-reload
if [ "${1:-}" = "--remove-chains" ]; then
  for t in filter nat mangle raw; do
    for c in $(iptables -t "$t" -S 2>/dev/null | awk '/^-N BR_/{print $2}'); do
      iptables -t "$t" -S | grep -E -- "-j $c( |$)" | sed 's/^-A/-D/' | while read -r rule; do
        eval iptables -t "$t" $rule || true
      done
      iptables -t "$t" -F "$c"; iptables -t "$t" -X "$c"
      echo "removed $t/$c"
    done
  done
fi
rm -rf /etc/nirbaak /var/lib/nirbaak /opt/nirbaak /etc/baakruddho /var/lib/baakruddho /opt/baakruddho
echo "NirBAAK agent removed."
