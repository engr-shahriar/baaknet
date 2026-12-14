#!/usr/bin/env bash
set -euo pipefail

DEFAULT_PORTAL_URL="${PORTAL_URL:-https://voicecloud.bol-online.com:14135}"
DEFAULT_TOKEN="${TOKEN:-}"
INSTALLER="/tmp/install.sh"
BACKUP_DIR="/root/yum-repo-backup"
VAULT_HTTP="http://archive.kernel.org/centos-vault/7.9.2009"
SERVICE="NirBAAK-agent.service"

log()  { echo -e "\033[1;36m[AUTO-NIRBAAK]\033[0m $*"; }
warn() { echo -e "\033[1;33m[AUTO-NIRBAAK WARN]\033[0m $*"; }
die()  { echo -e "\033[1;31m[AUTO-NIRBAAK ERR]\033[0m $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run as root (sudo bash $0)."

strip_brackets_and_trim() {
  local val="$1"
  val="${val//\[/}"
  val="${val//\]/}"
  val="${val#"${val%%[![:space:]]*}"}"
  val="${val%"${val##*[![:space:]]}"}"
  printf '%s' "$val"
}

prompt_credentials() {
  local arg_token="${1:-}"
  local arg_portal="${2:-}"
  local input_portal=""
  local input_token=""

  if [ -n "$arg_portal" ]; then
    PORTAL_URL="$(strip_brackets_and_trim "$arg_portal")"
  else
    read -r -p "Enter NirBAAK Portal URL [${DEFAULT_PORTAL_URL}]: " input_portal
    input_portal="$(strip_brackets_and_trim "$input_portal")"
    PORTAL_URL="${input_portal:-$DEFAULT_PORTAL_URL}"
  fi
  PORTAL_URL="${PORTAL_URL%/}"

  if [ -n "$arg_token" ]; then
    TOKEN="$(strip_brackets_and_trim "$arg_token")"
  else
    read -r -p "Enter NirBAAK Enrollment Token [NYwTpPVL4pWen3Cfy_QExQ33xClmPhGl]: " input_token
    input_token="$(strip_brackets_and_trim "$input_token")"
    TOKEN="${input_token:-$DEFAULT_TOKEN}"
  fi

  [ -n "$PORTAL_URL" ] || die "Portal URL cannot be empty."
  [ -n "$TOKEN" ] || die "Enrollment Token cannot be empty."
}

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
  sed -i -E "s|^[#[:space:]]*baseurl=https?://[^/]+/centos/\\\$releasever/|baseurl=${VAULT_HTTP}/|g" "$base_repo"
  sed -i -E "s|^[#[:space:]]*baseurl=https?://vault\.centos\.org/7\.9\.2009/|baseurl=${VAULT_HTTP}/|g" "$base_repo"
  sed -i -E "s|baseurl=https://archive\.kernel\.org/centos-vault/7\.9\.2009/|baseurl=${VAULT_HTTP}/|g" "$base_repo"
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
  repo_id="$(printf '%s\n' "$out" | sed -nE 's/.*for repository: ([^/[:space:]]+).*/\1/p; s/.*for repo: ([^/[:space:]]+).*/\1/p' | head -n1 || true)"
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
    stripped = line.lstrip()
    if stripped.startswith("#"):
        out.append(line)
        continue
    if re.search(r'\bcurl\b', line) and "--tlsv1.2" not in line:
        line = re.sub(r'(\bcurl)(\s+)', r'\1 --tlsv1.2\2', line)
    if "/agent/files/" in line and re.search(r'\bcurl\b', line):
        line = re.sub(r'(curl(?:\s+--tlsv1\.2)?\s+-fsS)([^-a-zA-Z0-9])', r'\1k\2', line)
        if re.search(r'\bcurl\b[^\n]*-fsS\b', line) and "k" not in re.search(r'-fsS[a-zA-Z]*', line).group(0):
            line = re.sub(r'-fsS\b', '-fsSk', line)
    out.append(line)

with open(path, "w", encoding="utf-8") as f:
    f.writelines(out)
PY

  # 3. Ensure enroll passes --insecure on legacy CentOS 7 OpenSSL / Python 3.6
  if grep -q 'nirbaak-agent\.py" enroll ' "$INSTALLER" && ! grep -q 'nirbaak-agent\.py" enroll .*--insecure' "$INSTALLER"; then
    sed -i '/nirbaak-agent\.py" enroll /s/$/ --insecure/' "$INSTALLER"
  fi

  # 4. Replace 'systemctl enable --now "$SERVICE"' for CentOS 7 compatibility
  sed -i 's/systemctl enable --now "\$SERVICE"/systemctl enable "$SERVICE" \&\& systemctl start "$SERVICE"/g' "$INSTALLER"

  log "Patched $INSTALLER (backup saved at ${INSTALLER}.bak)"
}

run_installer_and_verify() {
  log "Executing patched installer..."
  bash "$INSTALLER"

  systemctl is-enabled "$SERVICE" >/dev/null 2>&1 || die "$SERVICE is not enabled."
  systemctl is-active --quiet "$SERVICE" || die "$SERVICE is not active."

  log "$SERVICE is enabled and active (running)."
  systemctl status NirBAAK-agent.service -l --no-pager
  rm -f /tmp/install.sh /tmp/install.sh.bak
  log "Cleaned up temporary installer files."
}

prompt_credentials "${1:-}" "${2:-}"
repair_yum_and_install_python3
download_and_patch_installer
run_installer_and_verify