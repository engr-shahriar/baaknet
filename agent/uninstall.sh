#!/usr/bin/env bash
# Remove the IlmAgent (ilmGRID host agent; also an older install named baakruddho-agent).
# By default the managed rules are kept (BR_* chains in iptables, BR_* tables in nftables, ufw rules whose comment
# starts with BR_); pass --remove-chains to delete them too. ufw itself stays on, with its default policy.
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
  if command -v nft >/dev/null; then   # hosts that used nftables (agent 1.24.0)
    for t in BR_FILTER BR_NAT BR_MANGLE BR_RAW; do
      nft delete table ip "$t" 2>/dev/null && echo "removed nft table $t" || true
    done
  fi
  if command -v ufw >/dev/null; then   # hosts that used ufw: from the last rule up, so that the numbers stay right
    for n in $(ufw status numbered 2>/dev/null | sed -n 's/^\[ *\([0-9]*\)\].*# BR_[A-Z0-9_]*: .*/\1/p' | sort -rn); do
      ufw --force delete "$n" >/dev/null && echo "removed ufw rule $n" || true
    done
  fi
fi
rm -rf /etc/nirbaak /var/lib/nirbaak /opt/nirbaak /etc/baakruddho /var/lib/baakruddho /opt/baakruddho
echo "IlmAgent removed."
