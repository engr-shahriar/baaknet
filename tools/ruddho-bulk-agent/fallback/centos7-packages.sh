#!/bin/bash
# Fallback script for CentOS 7 and what is built on it (Issabel 4, Elastix 4): installs what the agent needs.
# CentOS 7 reached its end of life in 2024 and its package mirrors are gone, so "yum install python3" fails and with
# it the normal enrollment. This script installs the packages from the CentOS archive (vault). When it ends well the
# bulk installer repeats the normal enrollment.
# It uses its own temporary yum configuration: the host's repository files are neither used nor changed.
#
# Your own scripts can use these variables, filled in by the bulk installer at run time:
#   BAAK_PORTAL_URL   portal address for this host      BAAK_TOKEN       the host's one-time enrollment token
#   BAAK_INSTALL_URL  address of the one-line installer (portal address + token)
#   BAAK_CA_FILE      portal certificate to trust ("" = a public one)
#   BAAK_FILES        folder with nirbaak-agent.py, NirBAAK-agent.service, uninstall.sh
#   BAAK_HOST_NAME  BAAK_HOST_IP  BAAK_OS      BAAK_FAILED / BAAK_ERROR   which step failed, and why
# The marks __PORTAL_URL__ and __TOKEN__ in a script are replaced too. Example, enrolling from a script:
#   curl -fsS ${BAAK_CA_FILE:+--cacert "$BAAK_CA_FILE"} "$BAAK_INSTALL_URL" | bash
set -u
VAULT="http://vault.centos.org/7.9.2009"     # or your own mirror of it

echo "Failed step: ${BAAK_FAILED:-?} (${BAAK_ERROR:-})"
grep -q 'release 7' /etc/redhat-release 2>/dev/null || { echo "not CentOS 7: $(cat /etc/redhat-release 2>/dev/null)"; exit 1; }
[ "$(uname -m)" = x86_64 ] || { echo "the archive address in this script is for x86_64 only"; exit 1; }

work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
mkdir "$work/norepos"
{
  printf '[main]\ncachedir=%s/cache\nlogfile=/var/log/yum.log\nreposdir=%s/norepos\nplugins=0\ngpgcheck=1\ntimeout=30\nretries=3\n' "$work" "$work"
  # keep the host's own proxy, if yum needs one
  grep -E '^[[:space:]]*proxy(_username|_password)?[[:space:]]*=' /etc/yum.conf 2>/dev/null
  for r in os updates extras; do
    printf '[vault-%s]\nname=CentOS 7 archive %s\nbaseurl=%s/%s/x86_64/\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7\nenabled=1\n' \
      "$r" "$r" "$VAULT" "$r"
  done
} > "$work/yum.conf"
Y=(yum -c "$work/yum.conf" -y -q)

# ca-certificates: an old list of authorities is why some hosts refuse a valid portal certificate
"${Y[@]}" install python3 iptables ca-certificates || { echo "yum could not install from $VAULT (can this host reach it?)"; exit 1; }
"${Y[@]}" install audit || echo "audit not installed (optional: names who changes iptables)"
command -v python3 && python3 --version
