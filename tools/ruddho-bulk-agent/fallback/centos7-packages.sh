#!/bin/bash
# Fallback script for CentOS 7 and what is built on it (Issabel 4, Elastix 4): installs what the agent needs.
# CentOS 7 reached its end of life in 2024 and its package mirrors are gone, so "yum install python3" fails and with
# it the normal enrollment. This script installs the packages from the CentOS archive. When it ends well the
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
# Copies of the archive, tried in this order; add your own mirror in front if you have one. Plain http on purpose: the
# old curl of CentOS 7 fails on the https redirect of vault.centos.org. The packages themselves are signature-checked.
ARCHIVES="http://archive.kernel.org/centos-vault/7.9.2009 http://vault.centos.org/7.9.2009"

echo "Failed step: ${BAAK_FAILED:-?} (${BAAK_ERROR:-})"
if [ "${BAAK_FAILED:-}" = unreachable ]; then
  # python3 is there, but the portal cannot be opened: only an outdated list of authorities can be repaired here
  case "${BAAK_ERROR:-}" in *[Cc]ertificate*|*CERTIFICATE*) ;; *) echo "not a certificate problem, nothing to repair"; exit 1 ;; esac
fi
{ rpm -E 'el%{?rhel}.'; uname -r; cat /etc/redhat-release /etc/centos-release; } 2>/dev/null | grep -qE 'el7\.|release 7' \
  || { echo "not built on CentOS 7: $(cat /etc/redhat-release 2>/dev/null)"; exit 1; }
[ "$(uname -m)" = x86_64 ] || { echo "the archive addresses in this script are for x86_64 only"; exit 1; }

# only what is missing; an old ca-certificates is why some hosts refuse a valid portal certificate, so it is updated
need=(ca-certificates)
command -v python3 >/dev/null || need+=(python3)
command -v iptables-save >/dev/null || need+=(iptables)

work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
mkdir "$work/norepos"

yum_conf() {   # yum_conf <archive address> : a yum configuration with that archive only
  rm -rf "$work/cache"
  printf '[main]\ncachedir=%s/cache\nlogfile=/var/log/yum.log\nreposdir=%s/norepos\nplugins=0\ngpgcheck=1\ntimeout=30\nretries=2\n' "$work" "$work"
  # keep the host's own proxy, if yum needs one
  grep -E '^[[:space:]]*proxy(_username|_password)?[[:space:]]*=' /etc/yum.conf 2>/dev/null
  for r in os updates extras; do
    printf '[archive-%s]\nname=CentOS 7 archive %s\nbaseurl=%s/%s/x86_64/\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7\nenabled=1\n' \
      "$r" "$r" "$1" "$r"
  done
}
Y=(yum -c "$work/yum.conf" -y -q)

done=""
for a in $ARCHIVES; do
  echo "installing ${need[*]} from $a"
  yum_conf "$a" > "$work/yum.conf"
  if "${Y[@]}" install "${need[@]}"; then done=1; break; fi
  echo "did not work with $a"
done
[ -n "$done" ] || { echo "no CentOS 7 archive worked; this host must reach one of them over http: $ARCHIVES"; exit 1; }
command -v python3 >/dev/null || { echo "python3 is still missing"; exit 1; }
command -v auditctl >/dev/null || "${Y[@]}" install audit || echo "audit not installed (optional: names who changes iptables)"
python3 --version
