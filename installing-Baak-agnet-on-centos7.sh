#!/usr/bin/env bash
set -euo pipefail

PORTAL_URL="${PORTAL_URL:-https://voicecloud.bol-online.com:14135}"
TOKEN="${1:-${TOKEN:-}}"
INSTALLER="/tmp/install.sh"
BACKUP_DIR="/root/yum-repo-backup"
VAULT_HTTP="http://archive.kernel.org/centos-vault/7.9.2009"
SERVICE="NirBAAK-agent.service"

log()  { echo -e "\033[1;36m[AUTO-NIRBAAK]\033[0m $*"; }
warn() { echo -e "\033[1;33m[AUTO-NIRBAAK WARN]\033[0m $*"; }
die()  { echo -e "\033[1;31m[AUTO-NIRBAAK ERR]\033[0m $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run as root (sudo bash $0 <TOKEN>)."
[ -n "$TOKEN" ] || die "Usage: $0 <TOKEN> [PORTAL_URL]"

# Strip accidental brackets [...] if someone pasted a bracketed URL/token
PORTAL_URL="${PORTAL_URL//\[/}" PORTAL_URL="${PORTAL_URL//\]/}"
TOKEN="${TOKEN//\[/}" TOKEN="${TOKEN//\]/}"

backup_repos_once() {
  if [ ! -d "$BACKUP_DIR" ] && [ -d /etc/yum.repos.d ]; then
    mkdir -p "$BACKUP_DIR"
    cp -a /etc/yum.repos.d/*.repo "$BACKUP_DIR/" 2>/dev/null || true
    log "Backed up /etc/yum.repos.d/*.repo to $BACKUP_DIR"
  fi
}

switch_base_to_archive_http() {
  backup_repos_once
  local base_repo="/etc/yum.repos.d/CentOS-Base.repo"
  [ -f "$base_repo" ] || return 0
  log "Switching CentOS-Base.repo to $VAULT_HTTP (avoids mirrorlist DNS & vault.centos.org 301/curl#35)"
  sed -i 's|^[[:space:]]*mirrorlist=|#mirrorlist=|g' "$base_repo"
  sed -i -E "s|^[#[:space:]]*baseurl=https?://[^/]+/centos/\\\$releasever/|baseurl=${VAULT_HTTP}/\vert{}g" "$base_repo"
  sed -i -E "s|^[#[:space:]]*baseurl=https?://vault\.centos\.org/7\.9\.2009/|baseurl=${VAULT_HTTP}/\vert{}g" "$base_repo"
  sed -i -E "s|baseurl=https://archive\.kernel\.org/centos-vault/7\.9\.2009/|baseurl=${VAULT_HTTP}/\vert{}g" "$base_repo"
}

disable_broken_third_party_repos() {
  backup_repos_once
  for pattern in "*zabbix*" "*commercial-addons*" "*elastix*" "*epel*"; do
    for f in /etc/yum.repos.d/$pattern.repo; do
      [ -f "$f" ] || continue
      if grep -qE '^[[:space:]]*enabled=1' "$f"; then
        warn "Disabling legacy/broken repo file: $f"
        sed -i 's/^[[:space:]]*enabled=1/enabled=0/' "$f"
      fi
    done
  done
}

disable_failing_repo_from_output() {
  local out="$1"
  local repo_id=""
  repo_id="$(printf '\%s\n' "$out" | sed -nE 's/.*for repository: ([^/[:space:]]+).*/\1/p; s/.*for repo: ([^/[:space:]]+).*/\1/p' | head -n1 || true)"
  if [ -n "$repo_id" ] && [ "$repo_id" != "base" ] && [ "$repo_id" != "updates" ] && [ "$repo_id" != "extras" ]; then
    backup_repos_once
    warn "Disabling failing repo '$repo_id'"
    if command -v yum-config-manager >/dev/null 2>&1; then
      yum-config-manager --disable "$repo_id" >/dev/null 2>&1 || true
    fi
    for f in /etc/yum.repos.d/*.repo; do
      [ -f "$f" ] && awk -v r="[$repo_id]" '
        /^\[/ { in_sec = ($0 == r) }
        in_sec && /^[[:space:]]*enabled=/ { $0 = "enabled=0" }
        { print }
      ' "$f" > "$f.tmp" && mv "$f.tmp" "$f"
    done
    return 0
  fi
  return 1
}

repair_yum_and_install_python3() {
  command -v yum >/dev/null 2>&1 || return 0
  if command -v python3 >/dev/null 2>&1; then
    log "python3 already installed: $(python3 --version)"
    return 0
  fi

  disable_broken_third_party_repos

  local attempt=1
  local max_attempts=8
  while [ "$attempt" -le "$max_attempts" ]; do
    log "Preparing yum cache and installing python3 (attempt $attempt/$max_attempts)..."
    set +e
    out=$(yum clean all 2>&1 && yum makecache fast 2>&1 && yum install -y python3 2>&1)
    rc=$?
    set -e

    if [ "$rc" -eq 0 ] && command -v python3 >/dev/null 2>&1; then
      log "Installed $(python3 --version) successfully."
      return 0
    fi

    if printf '%s\n' "$out" | grep -qE "mirrorlist\.centos\.org|HTTPS Error 301|curl#35.*vault\.centos\.org|Cannot find a valid baseurl for repo: (base|updates|extras)"; then
      switch_base_to_archive_http
    elif disable_failing_repo_from_output "$out"; then
      :
    else
      warn "Unclassified yum error; disabling non-core repos and retrying."
      disable_broken_third_party_repos
      switch_base_to_archive_http
    fi

    attempt=$((attempt + 1))
  done

  die "Failed to install python3 via yum after $max_attempts attempts. Last output:\n$out"
}

download_and_patch_installer() {
  local url="${PORTAL_URL}/agent/install.sh?token=${TOKEN}"
  log "Downloading installer from $PORTAL_URL"
  curl -fsSLgk --tlsv1.2 "$url" -o "$INSTALLER"
  [ -s "$INSTALLER" ] || die "Downloaded installer is empty."

  cp -a "$INSTALLER" "${INSTALLER}.bak"

  # 1. Fix accidental 'command -v curl --tlsv1.2' check
  sed -i 's/command -v curl --tlsv1\.2/command -v curl/g' "$INSTALLER"

  # 2. Enforce --tlsv1.2 on curl commands without duplicating it
  python3 - "$INSTALLER" <<'PY'
import re, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    lines = f.readlines()

out = []
for line in lines:
    stripped = line.lstrip