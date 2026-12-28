#!/usr/bin/env bash
# =============================================================================
#  ilmGRID - server installer
#  Module 1: IlmAIS Fortify (centralized iptables manager)
#
#  * Detects the OS (Debian / Ubuntu / Linux Mint / Pop!_OS ... and RHEL / Rocky /
#    Alma / CentOS Stream / Fedora)
#  * Installs Docker Engine + Compose plugin from Docker's official repository if
#    missing. The web server (nginx), MariaDB and Python runtime all run as
#    containers, so nothing else is installed on the host.
#  * Generates secrets, a TLS certificate and .env, then starts the stack on the
#    port you choose.
#  * Logs everything to /home/<you>/baaknet-installation-<timestamp>.log
#
#  Usage:  sudo ./install.sh                 (interactive)
#          sudo ./install.sh --help          (all flags, for unattended installs)
# =============================================================================
set -Eeuo pipefail

# ----------------------------------------------------------------- logging
TS="$(date +%Y%m%d-%H%M%S)"
# The person who ran this: sudo user, or the original login user after "sudo su -" / "su -"
# (/proc/self/loginuid survives su), else logname, else whoever we are.
REAL_USER="${SUDO_USER:-}"
if [ -z "$REAL_USER" ] || [ "$REAL_USER" = root ]; then
  _luid="$(cat /proc/self/loginuid 2>/dev/null || true)"
  if [ -n "$_luid" ] && [ "$_luid" != 4294967295 ] && [ "$_luid" != 0 ]; then
    REAL_USER="$(getent passwd "$_luid" | cut -d: -f1 || true)"
  fi
fi
[ -n "$REAL_USER" ] || REAL_USER="$(logname 2>/dev/null || id -un)"
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6 || true)"
[ -d "${REAL_HOME:-}" ] || REAL_HOME="/root"
LOG_FILE="$REAL_HOME/baaknet-installation-$TS.log"
touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
chown "$REAL_USER" "$LOG_FILE" 2>/dev/null || true
exec > >(tee -a "$LOG_FILE") 2>&1

C_B="\033[1;36m"; C_G="\033[1;32m"; C_Y="\033[1;33m"; C_R="\033[1;31m"; C_0="\033[0m"
step() { echo -e "\n${C_B}==> $*${C_0}"; }
ok()   { echo -e "${C_G}  ✔ $*${C_0}"; }
warn() { echo -e "${C_Y}  ! $*${C_0}"; }
die()  { echo -e "${C_R}  ✘ $*${C_0}"; echo "Installation log: $LOG_FILE"; exit 1; }
trap 'die "Failed at line $LINENO: $BASH_COMMAND"' ERR

# ----------------------------------------------------------------- defaults
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/baaknet"
PORT=""
DOMAIN=""
ADMIN_EMAILS=""
ALLOWED_DOMAIN=""
GOOGLE_ID=""
GOOGLE_SECRET=""
TLS_MODE=""          # selfsigned | custom | http
CERT_FILE=""
KEY_FILE=""
BIND="0.0.0.0"
NON_INTERACTIVE=0
SKIP_FIREWALL=0
SMTP_HOST="" SMTP_PORT="587" SMTP_USER="" SMTP_PASSWORD="" SMTP_FROM="" SMTP_TLS="starttls"
MODULES_ARG=""       # all | none | a list of ruddho,sutra,boraddo,shutro (default: all; switch them on/off in the portal)
WINBOX_ARG=""        # yes | no: WinBox gateway for MikroTik (default: yes; switch it on/off in the portal)
CHOOSE_MODULES=0     # --choose-modules: accepted for old scripts; the module question is asked again by default (3.22.0)

usage() {
cat <<EOF
ilmGRID installer

  sudo ./install.sh [options]

  --port N                 Portal port on this server (default 8443)
  --domain NAME            DNS name (or IP) users and agents use to reach the portal
  --admin-email EMAILS     Superadmin Google email(s), comma separated
  --allowed-domain DOMAIN  Also allow every user of this email domain to log in (optional)
  --google-client-id ID    Google OAuth client id (optional, can be added later in .env)
  --google-client-secret S Google OAuth client secret
  --tls MODE               selfsigned (default) | custom | http
  --cert FILE --key FILE   Certificate + key for --tls custom (e.g. Let's Encrypt)
  --bind IP                Address to publish the port on (default 0.0.0.0)
  --install-dir DIR        Where the stack lives (default /opt/baaknet)
  --smtp-host H --smtp-port P --smtp-user U --smtp-password P --smtp-from F --smtp-tls starttls|ssl|none
  --modules WHICH          all | none | one or more of ruddho,sutra,boraddo,shutro to install (no question; with -y: all).
                           Installed modules are switched on / off in the portal: Settings -> Modules.
                           The WinBox gateway is never asked: it comes with IlmAIS AccessHub and is switched in the portal
                             ruddho  = IlmAIS Fortify   (Securing Remote Host, iptables manager)
                             sutra   = IlmAIS AccessHub (Accessing Remote Host, SSH / RDP / VNC / WinBox in the browser)
                             boraddo = IlmAIS TelcoCore (Search, Book, Allot: number pool booking)
                             shutro  = IlmAIS TeamFlow  (Agile Task, Ticket & Workflow Tracker)
                             none    = Administration only. Administration is always installed.
  --winbox yes|no          IlmAIS AccessHub: WinBox gateway for MikroTik routers (downloads WinBox from mikrotik.com)
  --skip-firewall          Do not open the port in ufw / firewalld
  -y, --yes                Non-interactive (use flags / defaults, no questions)
  -h, --help               This help

Re-running the installer on an existing installation upgrades it and keeps .env.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2;;
    --domain) DOMAIN="$2"; shift 2;;
    --admin-email) ADMIN_EMAILS="$2"; shift 2;;
    --allowed-domain) ALLOWED_DOMAIN="$2"; shift 2;;
    --google-client-id) GOOGLE_ID="$2"; shift 2;;
    --google-client-secret) GOOGLE_SECRET="$2"; shift 2;;
    --tls) TLS_MODE="$2"; shift 2;;
    --cert) CERT_FILE="$2"; shift 2;;
    --key) KEY_FILE="$2"; shift 2;;
    --bind) BIND="$2"; shift 2;;
    --install-dir) INSTALL_DIR="$2"; shift 2;;
    --smtp-host) SMTP_HOST="$2"; shift 2;;
    --smtp-port) SMTP_PORT="$2"; shift 2;;
    --smtp-user) SMTP_USER="$2"; shift 2;;
    --smtp-password) SMTP_PASSWORD="$2"; shift 2;;
    --smtp-from) SMTP_FROM="$2"; shift 2;;
    --smtp-tls) SMTP_TLS="$2"; shift 2;;
    --modules) MODULES_ARG="$2"; shift 2;;
    --choose-modules) CHOOSE_MODULES=1; shift;;
    --winbox) WINBOX_ARG="$2"; shift 2;;
    --skip-firewall) SKIP_FIREWALL=1; shift;;
    -y|--yes) NON_INTERACTIVE=1; shift;;
    -h|--help) usage; exit 0;;
    *) die "Unknown option: $1 (see --help)";;
  esac
done

# Interactive prompt helpers (read from the terminal even though stdout is tee'd)
ask() {  # ask VAR "Question" "default" [seconds]: with seconds, no answer in time = the default (3.25.1)
  local __var="$1" __q="$2" __def="${3:-}" __t="${4:-}" __ans=""
  if [ -n "${!__var:-}" ]; then return; fi
  if [ "$NON_INTERACTIVE" = 1 ] || [ ! -r /dev/tty ]; then printf -v "$__var" '%s' "$__def"; return; fi
  if [ -n "$__t" ]; then
    if ! read -r -t "$__t" -p "  $__q${__def:+ [$__def]} (${__t} s, then $__def): " __ans < /dev/tty; then
      echo; echo "  (no answer within ${__t} s: $__def)"; __ans=""; ASK_TIMED_OUT=1
    fi
  else
    read -r -p "  $__q${__def:+ [$__def]}: " __ans < /dev/tty || true
  fi
  printf -v "$__var" '%s' "${__ans:-$__def}"
}
ask_secret() {
  local __var="$1" __q="$2" __ans=""
  if [ -n "${!__var:-}" ] || [ "$NON_INTERACTIVE" = 1 ] || [ ! -r /dev/tty ]; then return; fi
  read -r -s -p "  $__q: " __ans < /dev/tty || true; echo
  printf -v "$__var" '%s' "$__ans"
}
rand() { head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c "${1:-48}"; }

echo -e "${C_B}"
cat <<'BANNER'
  _ _            ____ ____  ___ ____
 (_) |_ __ ___  / ___|  _ \|_ _|  _ \     ilmGRID - System Hardening, Orchestration,
 | | | '_ ` _ \| |  _| |_) || || | | |    Inventory & Lifecycle Integration
 | | | | | | | | |_| |  _ < | || |_| |    Modules: IlmAIS Fortify | IlmAIS AccessHub | IlmAIS TelcoCore | IlmAIS TeamFlow
 |_|_|_| |_| |_|\____|_| \_\___|____/     A Project of BUSINESS ADVANCED AUTOMATION KEYHOLDERS (BAAK)
BANNER
echo -e "${C_0}"
echo "Started : $(date -Is)"
echo "User    : $REAL_USER (running as $(id -un))"
echo "Log file: $LOG_FILE"

# ----------------------------------------------------------------- checks
step "Checking privileges"
[ "$(id -u)" -eq 0 ] || die "Please run as root: sudo ./install.sh"
ok "running as root"

step "Detecting operating system"
[ -r /etc/os-release ] || die "/etc/os-release not found - unsupported OS"
# shellcheck disable=SC1091
. /etc/os-release
OS_ID="${ID:-unknown}"; OS_LIKE="${ID_LIKE:-}"
ARCH="$(uname -m)"
echo "  OS      : ${PRETTY_NAME:-$OS_ID} (id=$OS_ID like=${OS_LIKE:-none})"
echo "  Kernel  : $(uname -r)  Arch: $ARCH"
FAMILY=""
case " $OS_ID $OS_LIKE " in
  *" ubuntu "*|*" debian "*) FAMILY="debian";;
  *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*) FAMILY="rhel";;
esac
[ -n "$FAMILY" ] || die "Unsupported distribution '$OS_ID'. Supported: Debian/Ubuntu family, RHEL family."
case "$ARCH" in x86_64|aarch64|arm64) ;; *) warn "Architecture $ARCH is untested";; esac

if [ "$FAMILY" = "debian" ]; then
  if [ "$OS_ID" = "ubuntu" ] || [[ " $OS_LIKE " == *" ubuntu "* ]]; then
    DOCKER_DIST="ubuntu"; DOCKER_CODENAME="${UBUNTU_CODENAME:-$VERSION_CODENAME}"
  else
    DOCKER_DIST="debian"; DOCKER_CODENAME="${DEBIAN_CODENAME:-$VERSION_CODENAME}"
  fi
  ok "Debian family -> Docker repo: $DOCKER_DIST/$DOCKER_CODENAME"
else
  case "$OS_ID" in
    fedora) DOCKER_DIST="fedora";;
    rhel) DOCKER_DIST="rhel";;
    *) DOCKER_DIST="centos";;
  esac
  ok "RHEL family -> Docker repo: $DOCKER_DIST"
fi

step "Checking resources"
MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
DISK_GB=$(df -Pk "$(dirname "$INSTALL_DIR")" | awk 'NR==2{print int($4/1024/1024)}')
echo "  RAM: ${MEM_MB} MB   Free disk: ${DISK_GB} GB"
[ "$MEM_MB" -ge 900 ] || warn "Less than 1 GB RAM: MariaDB may be slow"
[ "$DISK_GB" -ge 3 ] || warn "Less than 3 GB free disk"

# ----------------------------------------------------------------- packages
# apt may be busy (unattended-upgrades, Mint's mint-refresh-cache / update manager):
# wait up to 10 minutes for the lock instead of failing.
APT_OPTS=(-o DPkg::Lock::Timeout=600)
apt_get() {
  local i
  for i in $(seq 1 60); do
    if DEBIAN_FRONTEND=noninteractive apt-get "${APT_OPTS[@]}" "$@"; then return 0; fi
    if pgrep -x 'apt|apt-get|dpkg|unattended-upgr|mint-refresh-ca|mintupdate-cli|packagekitd' >/dev/null 2>&1; then
      warn "apt is busy (another package process is running) - waiting 10s ($i/60)"
      sleep 10
    else
      return 1
    fi
  done
  return 1
}

pkg_install() {
  if [ "$FAMILY" = "debian" ]; then
    apt_get install -y "$@"
  else
    dnf install -y "$@"
  fi
}

step "Installing base tools (curl, openssl, ca-certificates)"
if [ "$FAMILY" = "debian" ]; then
  apt_get update -y
  pkg_install ca-certificates curl gnupg openssl iproute2
else
  command -v dnf >/dev/null || die "dnf not found"
  pkg_install ca-certificates curl openssl iproute dnf-plugins-core || pkg_install ca-certificates curl openssl iproute
fi
ok "base tools present"

install_docker_debian() {
  for p in docker.io docker-doc docker-compose docker-compose-v2 podman-docker containerd runc; do
    if dpkg -s "$p" >/dev/null 2>&1; then warn "removing conflicting package $p"; apt_get remove -y "$p"; fi
  done
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/$DOCKER_DIST/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$DOCKER_DIST $DOCKER_CODENAME stable" \
    > /etc/apt/sources.list.d/docker.list
  apt_get update -y
  pkg_install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

install_docker_rhel() {
  for p in docker docker-client docker-client-latest docker-common docker-latest docker-latest-logrotate \
           docker-logrotate docker-engine podman-docker; do
    rpm -q "$p" >/dev/null 2>&1 && { warn "removing conflicting package $p"; dnf remove -y "$p"; }
  done
  curl -fsSL "https://download.docker.com/linux/$DOCKER_DIST/docker-ce.repo" -o /etc/yum.repos.d/docker-ce.repo
  dnf install -y --allowerasing docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

step "Checking Docker"
if command -v docker >/dev/null 2>&1; then
  ok "Docker found: $(docker --version)"
else
  warn "Docker not installed - installing the latest Docker Engine from download.docker.com"
  if [ "$FAMILY" = "debian" ]; then install_docker_debian; else install_docker_rhel; fi
  ok "Installed $(docker --version)"
fi
systemctl enable --now docker >/dev/null 2>&1 || service docker start || true
docker info >/dev/null 2>&1 || die "Docker daemon is not running (check: systemctl status docker)"
ok "Docker daemon running"

step "Checking Docker Compose plugin"
if docker compose version >/dev/null 2>&1; then
  ok "$(docker compose version)"
else
  warn "Compose plugin missing - installing"
  if [ "$FAMILY" = "debian" ]; then
    if apt-cache policy docker-compose-plugin | grep -qE 'Candidate: [0-9]'; then pkg_install docker-compose-plugin
    else pkg_install docker-compose-v2; fi
  else
    pkg_install docker-compose-plugin
  fi
  docker compose version >/dev/null 2>&1 || die "Could not install docker compose plugin"
  ok "$(docker compose version)"
fi
if [ "$REAL_USER" != "root" ] && ! id -nG "$REAL_USER" | grep -qw docker; then
  usermod -aG docker "$REAL_USER" && ok "added $REAL_USER to the docker group (re-login to use docker without sudo)"
fi

# ----------------------------------------------------------------- config
UPGRADE=0
if [ -f "$INSTALL_DIR/.env" ]; then
  UPGRADE=1
  step "Existing installation found in $INSTALL_DIR - upgrading (keeping .env, database and certificates)"
  # shellcheck disable=SC1091
  set -a; . "$INSTALL_DIR/.env"; set +a
  PORT="$BAAKNET_PORT"; TLS_MODE_ENV="$BAAKNET_TLS_MODE"
else
  step "Configuration"
  DEFAULT_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
  DEFAULT_IP="${DEFAULT_IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
  ask PORT "Portal port" "8443"
  [[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "Invalid port '$PORT'"
  ask DOMAIN "DNS name or IP of this server (used by browsers and agents)" "$(hostname -f 2>/dev/null || echo "${DEFAULT_IP:-localhost}")"
  ask ADMIN_EMAILS "Superadmin Google email(s), comma separated" ""
  [ -n "$ADMIN_EMAILS" ] || warn "No superadmin email: only the local break-glass admin can log in until you set BAAKNET_SUPERADMIN_EMAILS"
  ask ALLOWED_DOMAIN "Allow a whole email domain to log in (optional, e.g. example.com)" ""
  ask TLS_MODE "TLS mode: selfsigned / custom / http" "selfsigned"
  if [ "$TLS_MODE" = "custom" ]; then
    ask CERT_FILE "Path to certificate (fullchain PEM)" ""
    ask KEY_FILE "Path to private key (PEM)" ""
    [ -r "$CERT_FILE" ] && [ -r "$KEY_FILE" ] || die "Certificate or key not readable"
  fi
  ask GOOGLE_ID "Google OAuth client id (Enter to skip, add later in .env)" ""
  if [ -n "$GOOGLE_ID" ]; then ask_secret GOOGLE_SECRET "Google OAuth client secret (hidden)"; fi
  if [ -z "$SMTP_HOST" ] && [ "$NON_INTERACTIVE" = 0 ] && [ -r /dev/tty ]; then
    CONF_SMTP=""; ask CONF_SMTP "Configure SMTP for alert emails now? (y/N)" "n"
    if [[ "$CONF_SMTP" =~ ^[Yy] ]]; then
      ask SMTP_HOST "SMTP host" ""; ask SMTP_PORT "SMTP port" "587"; ask SMTP_TLS "Encryption starttls/ssl/none" "starttls"
      ask SMTP_USER "SMTP username" ""; ask_secret SMTP_PASSWORD "SMTP password (hidden)"; ask SMTP_FROM "From address" "baaknet@$DOMAIN"
    fi
  fi
fi

# ----------------------------------------------------------------- modules (asked on every run)
normalize_modules() {  # "all" / "1,3" / "ruddho boraddo" ... -> "ruddho,sutra,boraddo,shutro" (any subset, fixed order) | "" ; "?" when invalid
  local v t r="" s="" b="" t4="" bad=""
  v="$(echo "$1" | tr 'A-Z' 'a-z' | tr ',;+' '   ')"
  case "$(echo "$v" | tr -d ' ')" in
    a|all) echo "ruddho,sutra,boraddo,shutro"; return;;
    n|0|none|admin|administration) echo ""; return;;
    both) echo "ruddho,sutra"; return;;   # 2.x wording
    "") echo "?"; return;;
  esac
  for t in $v; do
    case "$t" in
      1|ruddho|fortify|songjom|baakruddho|module1) r=1;;
      2|sutra|accesshub|baakkalap|kalap|baaksutra|module2) s=1;;
      3|boraddo|telcocore|baakboraddo|module3) b=1;;
      4|shutro|teamflow|baakshutro|tasks|module4) t4=1;;
      *) bad=1;;
    esac
  done
  [ -n "$bad" ] && { echo "?"; return; }
  echo "${r:+ruddho,}${s:+sutra,}${b:+boraddo,}${t4:+shutro,}" | sed 's/,$//'
}
modules_label() {  # "ruddho,boraddo" -> "IlmAIS Fortify + IlmAIS TelcoCore"
  local out=""
  case ",$1," in *,ruddho,*) out="IlmAIS Fortify";; esac
  case ",$1," in *,sutra,*) out="${out:+$out + }IlmAIS AccessHub";; esac
  case ",$1," in *,boraddo,*) out="${out:+$out + }IlmAIS TelcoCore";; esac
  case ",$1," in *,shutro,*) out="${out:+$out + }IlmAIS TeamFlow";; esac
  echo "${out:-none}"
}
modules_numbers() {  # "ruddho,boraddo" -> "1,3" (default answer of the question)
  local out=""
  case ",$1," in *,ruddho,*) out="1";; esac
  case ",$1," in *,sutra,*) out="${out:+$out,}2";; esac
  case ",$1," in *,boraddo,*) out="${out:+$out,}3";; esac
  case ",$1," in *,shutro,*) out="${out:+$out,}4";; esac
  echo "${out:-none}"
}
step "Modules"
MODULE_WAIT="${BAAKNET_MODULE_WAIT:-5}"   # 3.25.1: seconds to answer the module question, then all modules
CURRENT_MODULES="${BAAKNET_MODULES-ruddho,sutra,boraddo,shutro}"
# 3.23.0: a server that ran every module of 3.22 (1,2,3) is offered module 4 too (answer 1,2,3 to leave it out)
[ "$CURRENT_MODULES" = "ruddho,sutra,boraddo" ] && CURRENT_MODULES="ruddho,sutra,boraddo,shutro"
if [ -n "$MODULES_ARG" ]; then
  MODULES="$(normalize_modules "$MODULES_ARG")"
  [ "$MODULES" = "?" ] && die "Invalid --modules '$MODULES_ARG' (all | none | ruddho,sutra,boraddo,shutro or a part of it)"
elif [ "$NON_INTERACTIVE" = 1 ] || [ ! -r /dev/tty ]; then
  # -y / no terminal: every module is installed; a superadmin switches them on / off in the portal
  # (Administration -> Settings -> Modules). Modules this server did not run before start switched off there.
  MODULES="ruddho,sutra,boraddo,shutro"
  if [ "$UPGRADE" = 1 ] && [ "$CURRENT_MODULES" != "$MODULES" ] && ! grep -q "^BAAKNET_MODULES_INITIAL=" "$INSTALL_DIR/.env" 2>/dev/null; then
    MODULES_INITIAL="$CURRENT_MODULES"
  fi
  ok "all modules installed; switch them on or off in the portal: Administration -> Settings -> Modules"
else
  echo "  Which modules should this server run? Administration (users, roles, settings, backup, audit) is always installed."
  echo "    1) IlmAIS Fortify   - Securing Remote Host (centralized iptables manager with agents)"
  echo "    2) IlmAIS AccessHub - Accessing Remote Host (SSH / RDP / VNC / WinBox in the browser, session logs)"
  echo "    3) IlmAIS TelcoCore - Search, Book, Allot (number pool booking with approval)"
  echo "    4) IlmAIS TeamFlow  - Agile Task, Ticket & Workflow Tracker (tasks, updates, reminders, Eisenhower matrix)"
  echo "    Answer one or more numbers (e.g. 1,3), 'all' or 'none'. Current: $(modules_label "$CURRENT_MODULES")"
  echo "    No answer within ${MODULE_WAIT}s (or just Enter) installs all modules, so the script can run unattended."
  echo "    (Installed modules can also be switched on / off later in the portal: Administration -> Settings -> Modules.)"
  while :; do
    MOD_CHOICE=""; ask MOD_CHOICE "Modules" "all" "$MODULE_WAIT"
    MODULES="$(normalize_modules "$MOD_CHOICE")"
    [ "$MODULES" != "?" ] && break
    warn "Please answer numbers 1-4 (e.g. 1,2,3,4), all or none"
  done
  # unattended (no answer in time): like -y, modules this server did not run before start switched off in the portal
  if [ "${ASK_TIMED_OUT:-0}" = 1 ] && [ "$UPGRADE" = 1 ] && [ "$CURRENT_MODULES" != "$MODULES" ] \
     && ! grep -q "^BAAKNET_MODULES_INITIAL=" "$INSTALL_DIR/.env" 2>/dev/null; then
    MODULES_INITIAL="$CURRENT_MODULES"
  fi
fi
if [ -n "$MODULES" ]; then ok "modules: $(modules_label "$MODULES") (+ Administration)"; else ok "Administration only (no module)"; fi
if [ "$UPGRADE" = 1 ] && [ "$MODULES" != "$CURRENT_MODULES" ]; then
  warn "module choice changed from '${CURRENT_MODULES:-none}' to '${MODULES:-none}': data of a switched-off module stays in the database and comes back when you enable it again"
fi
WINBOX="false"
if [[ ",$MODULES," == *,sutra,* ]]; then
  case "${BAAKNET_WINBOX:-true}" in true|1|yes) WB_DEF="y";; *) WB_DEF="n";; esac
  if [ -z "$WINBOX_ARG" ]; then
    WINBOX="true"   # 3.20.0: never asked; installed with IlmAIS AccessHub, switched on / off in the portal (Settings -> Modules)
    case "${BAAKNET_WINBOX:-true}" in true|1|yes) ;; *) [ "$UPGRADE" = 1 ] && ! grep -q "^BAAKNET_WINBOX_INITIAL=" "$INSTALL_DIR/.env" 2>/dev/null && WINBOX_INITIAL="false";; esac
  elif [ -n "$WINBOX_ARG" ]; then
    case "$(echo "$WINBOX_ARG" | tr 'A-Z' 'a-z')" in y|yes|true|1|on) WINBOX="true";; n|no|false|0|off) WINBOX="false";;
      *) die "Invalid --winbox '$WINBOX_ARG' (yes | no)";; esac
  elif [ "$NON_INTERACTIVE" = 1 ] || [ ! -r /dev/tty ]; then
    [ "$WB_DEF" = "y" ] && WINBOX="true"
  else
    WB_CHOICE=""; ask WB_CHOICE "IlmAIS AccessHub: enable the WinBox gateway for MikroTik routers? It downloads WinBox from mikrotik.com (Y/n)" "$WB_DEF"
    [[ "$WB_CHOICE" =~ ^[Yy] ]] && WINBOX="true"
  fi
  if [ "$WINBOX" = "true" ]; then ok "WinBox gateway: on"; else ok "WinBox gateway: off"; fi
fi
case ",$MODULES," in *,sutra,*) COMPOSE_PROFILES="sutra";; *) COMPOSE_PROFILES="";; esac
[ "$WINBOX" = "true" ] && COMPOSE_PROFILES="sutra,winbox"
export COMPOSE_PROFILES

set_env() {  # set_env KEY VALUE: replace or append a line in .env (values here never contain secrets)
  if grep -q "^$1=" "$INSTALL_DIR/.env"; then sed -i "s|^$1=.*|$1=$2|" "$INSTALL_DIR/.env"; else echo "$1=$2" >> "$INSTALL_DIR/.env"; fi
  export "$1=$2"   # 3.63.0: the .env read above is in this shell's environment, which wins over the file in docker compose
}

case "${TLS_MODE_ENV:-$TLS_MODE}" in selfsigned|custom|https) NGINX_MODE="https"; SCHEME="https";; http) NGINX_MODE="http"; SCHEME="http";; *) die "Invalid TLS mode";; esac

step "Checking port $PORT"
if ss -ltnH "( sport = :$PORT )" 2>/dev/null | grep -q .; then
  if [ "$UPGRADE" = 1 ] && docker ps --format '{{.Names}} {{.Ports}}' | grep -q ":$PORT->"; then
    ok "port $PORT is used by the existing ilmGRID stack"
  else
    die "Port $PORT is already in use: $(ss -ltnpH "( sport = :$PORT )" | head -1)"
  fi
else
  ok "port $PORT is free"
fi

# ----------------------------------------------------------------- files
step "Installing application files to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
if [ "$SRC_DIR" != "$INSTALL_DIR" ]; then
  tar -C "$SRC_DIR" --exclude=.git --exclude=.env --exclude='certs/*' --exclude='./backups' --exclude='./sutra-logs' --exclude='./ha' --exclude='*.log' -cf - . | tar -C "$INSTALL_DIR" -xf -
fi
mkdir -p "$INSTALL_DIR/certs" "$INSTALL_DIR/backups"
chown 10001:10001 "$INSTALL_DIR/backups"; chmod 750 "$INSTALL_DIR/backups"   # portal/worker run as uid 10001
mkdir -p "$INSTALL_DIR/sutra-logs"   # IlmAIS AccessHub SSH session logs (mounted even when the module is off)
chown 10001:10001 "$INSTALL_DIR/sutra-logs"; chmod 750 "$INSTALL_DIR/sutra-logs"
mkdir -p "$INSTALL_DIR/ha/db"   # 3.63.0: High availability: role of this server + the database's settings for it
[ -f "$INSTALL_DIR/ha/db/ha.cnf" ] || printf '[mariadbd]\nserver_id=1\nbinlog_expire_logs_seconds=3600\n' > "$INSTALL_DIR/ha/db/ha.cnf"
chown -R 10001:10001 "$INSTALL_DIR/ha"; chmod 755 "$INSTALL_DIR/ha" "$INSTALL_DIR/ha/db"; chmod 644 "$INSTALL_DIR/ha/db/ha.cnf"
chmod 750 "$INSTALL_DIR"
ok "files copied"

if [ "$UPGRADE" = 0 ]; then
  step "Generating secrets and .env"
  LOCAL_PW="$(rand 20)"
  HOSTPART="$DOMAIN"
  if { [ "$SCHEME" = "https" ] && [ "$PORT" = "443" ]; } || { [ "$SCHEME" = "http" ] && [ "$PORT" = "80" ]; }; then
    PUBLIC_URL="$SCHEME://$HOSTPART"
  else
    PUBLIC_URL="$SCHEME://$HOSTPART:$PORT"
  fi
  umask 077
  cat > "$INSTALL_DIR/.env" <<EOF
# Generated by install.sh on $(date -Is). Keep this file secret.
BAAKNET_VERSION=1.0.0
BAAKNET_PORT=$PORT
BAAKNET_BIND=$BIND
BAAKNET_TLS_MODE=$NGINX_MODE
BAAKNET_PUBLIC_URL=$PUBLIC_URL
BAAKNET_SECRET_KEY=$(rand 64)
BAAKNET_SUPERADMIN_EMAILS=$ADMIN_EMAILS
GOOGLE_CLIENT_ID=$GOOGLE_ID
GOOGLE_CLIENT_SECRET=$GOOGLE_SECRET
BAAKNET_LOCAL_ADMIN_ENABLED=true
BAAKNET_LOCAL_ADMIN_USER=admin
BAAKNET_LOCAL_ADMIN_PASSWORD=$LOCAL_PW
DB_PASSWORD=$(rand 32)
DB_ROOT_PASSWORD=$(rand 32)
SMTP_HOST=$SMTP_HOST
SMTP_PORT=$SMTP_PORT
SMTP_TLS=$SMTP_TLS
SMTP_USER=$SMTP_USER
SMTP_PASSWORD=$SMTP_PASSWORD
SMTP_FROM=${SMTP_FROM:-baaknet@$DOMAIN}
EOF
  umask 022
  chmod 600 "$INSTALL_DIR/.env"
  ok ".env written (secrets are not printed to this log)"

  if [ "$NGINX_MODE" = "https" ]; then
    step "TLS certificate"
    if [ "$TLS_MODE" = "custom" ]; then
      install -m 644 "$CERT_FILE" "$INSTALL_DIR/certs/portal.crt"
      install -m 600 "$KEY_FILE" "$INSTALL_DIR/certs/portal.key"
      ok "using your certificate $CERT_FILE"
    else
      SAN="DNS:localhost,IP:127.0.0.1"
      if [[ "$DOMAIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then SAN="IP:$DOMAIN,$SAN"; else SAN="DNS:$DOMAIN,$SAN"; fi
      [ -n "${DEFAULT_IP:-}" ] && [ "$DEFAULT_IP" != "$DOMAIN" ] && SAN="$SAN,IP:$DEFAULT_IP"
      openssl req -x509 -nodes -newkey rsa:3072 -sha256 -days 825 \
        -keyout "$INSTALL_DIR/certs/portal.key" -out "$INSTALL_DIR/certs/portal.crt" \
        -subj "/CN=$DOMAIN/O=ilmGRID" -addext "subjectAltName=$SAN" >/dev/null 2>&1
      chmod 644 "$INSTALL_DIR/certs/portal.crt"
      ok "self-signed certificate created for $SAN (agents pin it automatically)"
    fi
    # nginx's master process (root) reads the key; the portal only needs the public cert
    chmod 600 "$INSTALL_DIR/certs/portal.key"
  fi
fi

APP_VERSION="$(sed -n 's/^ *self.version = "\(.*\)"/\1/p' "$SRC_DIR/portal/app/config.py" | head -1)"
set_env BAAKNET_VERSION "${APP_VERSION:-1.0.0}"   # also the image tag: docker compose images shows it
# 3.51.0: numbers set in the portal under Settings -> Storage & retention (written by the portal, so digits only)
conf_num() { local v; v="$(sed -n "s/^$1=\([0-9]\{1,6\}\)\$/\1/p" "$INSTALL_DIR/backups/retention.conf" 2>/dev/null | head -1 || true)"; echo "${v:-$2}"; }
set_env BAAKNET_LOG_MAX_SIZE "$(conf_num DOCKER_LOG_MAX_MB 10)m"   # container logs: size of one file ...
set_env BAAKNET_LOG_FILES "$(conf_num DOCKER_LOG_FILES 5)"         # ... and files per container
set_env BAAKNET_MODULES "$MODULES"
if [ -n "${MODULES_INITIAL+x}" ]; then set_env BAAKNET_MODULES_INITIAL "${MODULES_INITIAL:-none}"; fi
if [ -n "${WINBOX_INITIAL:-}" ]; then set_env BAAKNET_WINBOX_INITIAL "$WINBOX_INITIAL"; fi
set_env COMPOSE_PROFILES "$COMPOSE_PROFILES"
set_env BAAKNET_WINBOX "$WINBOX"
if [ "$WINBOX" = "true" ] && ! grep -q "^BAAKNET_WINBOX_TOKEN=." "$INSTALL_DIR/.env"; then
  sed -i "/^BAAKNET_WINBOX_TOKEN=/d" "$INSTALL_DIR/.env"
  echo "BAAKNET_WINBOX_TOKEN=$(rand 48)" >> "$INSTALL_DIR/.env"   # portal <-> gateway shared secret (not printed)
fi
ok ".env: BAAKNET_MODULES=${MODULES:-(none)} COMPOSE_PROFILES=${COMPOSE_PROFILES:-(none)}"

# ----------------------------------------------------------------- start
cd "$INSTALL_DIR"
# 3.63.0: pin MariaDB to the version in use, so that "lts" cannot move to the next major version by itself and both servers
# of a High availability pair stay equal. New minor updates still arrive with every run. To change it: README, High availability.
db_version_of() { docker image inspect "$1" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | sed -n 's/^MARIADB_VERSION=1:\([0-9]*\.[0-9]*\)\..*/\1/p' | head -1; }
if ! grep -q '^BAAKNET_DB_IMAGE=.' .env; then
  DB_CID="$(docker compose ps -aq db 2>/dev/null | head -1 || true)" DB_VER=""
  [ -n "$DB_CID" ] && DB_VER="$(db_version_of "$(docker inspect -f '{{.Image}}' "$DB_CID" 2>/dev/null)" || true)"
  if [ -z "$DB_VER" ]; then docker pull -q mariadb:lts >/dev/null && DB_VER="$(db_version_of mariadb:lts || true)"; fi
  if [ -n "$DB_VER" ]; then set_env BAAKNET_DB_IMAGE "mariadb:$DB_VER"; ok "database image: mariadb:$DB_VER"; fi
fi
HA_ROLE="$(docker compose exec -T ha python -m app.ha.cli role 2>/dev/null </dev/null | tr -d '\r' || true)"
if [ "$HA_ROLE" = primary ] || [ "$HA_ROLE" = standby ]; then
  ok "High availability: this is the $HA_ROLE. No automatic takeover for the next 20 minutes"
  docker compose exec -T ha python -m app.ha.cli pause 20 </dev/null || warn "the ha container did not answer"
fi
if [ -n "$COMPOSE_PROFILES" ]; then
  step "Pulling images (latest nginx stable, MariaDB LTS, Python 3.12, Apache guacd for RDP / VNC)"
  docker compose pull db web guacd
else
  step "Pulling images (latest nginx stable, MariaDB LTS, Python 3.12)"
  docker compose pull db web
  # IlmAIS AccessHub switched off: stop its RDP / VNC gateway if an earlier run started it
  docker compose --profile sutra rm -sf guacd >/dev/null 2>&1 || true
fi
if [ "$WINBOX" != "true" ]; then
  docker compose --profile winbox rm -sf winbox >/dev/null 2>&1 || true   # gateway switched off
fi
step "Building the portal image"
docker compose build --pull
step "Starting the stack"
docker compose up -d --remove-orphans
# nginx reads its config from a bind-mounted file that was just replaced: recreate it so it loads the new one
docker compose up -d --force-recreate --no-deps web

step "Waiting for the portal to become healthy"
# shellcheck disable=SC1091
set -a; . "$INSTALL_DIR/.env"; set +a
HEALTH_IP="${BAAKNET_BIND:-0.0.0.0}"; [ "$HEALTH_IP" = 0.0.0.0 ] && HEALTH_IP=127.0.0.1   # 3.63.0: --bind IP publishes only there
HEALTH_URL="${BAAKNET_PUBLIC_URL%%://*}://$HEALTH_IP:$BAAKNET_PORT/healthz"
for i in $(seq 1 60); do
  if curl -fsk --max-time 3 "$HEALTH_URL" >/dev/null 2>&1; then ok "portal is up ($HEALTH_URL)"; break; fi
  [ "$i" = 60 ] && { docker compose ps; docker compose logs --tail=80; die "Portal did not become healthy in 3 minutes"; }
  sleep 3
done

step "Removing old installer logs and portal images"
KEEP_LOGS="$(conf_num INSTALL_LOGS_KEEP 10)" KEEP_IMAGES="$(conf_num IMAGE_VERSIONS_KEEP 2)" REMOVED=0
if [ "$KEEP_LOGS" -gt 0 ]; then
  while IFS= read -r f; do rm -f -- "$REAL_HOME/$f" && REMOVED=$((REMOVED + 1)); done < <(
    find "$REAL_HOME" -maxdepth 1 -type f -name 'baaknet-installation-*.log' -printf '%f\n' 2>/dev/null \
      | grep -E '^baaknet-installation-[0-9]{8}-[0-9]{6}\.log$' | sort -r | tail -n +$((KEEP_LOGS + 1)) || true)
fi
ok "installer logs: $REMOVED removed (keep $([ "$KEEP_LOGS" -gt 0 ] && echo "$KEEP_LOGS" || echo all))"
REMOVED=0
if [ "$KEEP_IMAGES" -gt 0 ]; then
  for repo in baaknet/portal baaknet/winbox-gw; do   # only this product's images, never the running version
    for tag in $(docker image ls "$repo" --format '{{.Tag}}' 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' \
                   | grep -vxF "${APP_VERSION:-1.0.0}" | sort -rV | tail -n +"$KEEP_IMAGES" || true); do
      if docker image rm "$repo:$tag" >/dev/null 2>&1; then REMOVED=$((REMOVED + 1)); fi   # no -f: one in use stays
    done
  done
fi
ok "old portal images: $REMOVED removed (keep $([ "$KEEP_IMAGES" -gt 0 ] && echo "$KEEP_IMAGES versions" || echo all))"

if [ "$WINBOX" = "true" ]; then
  step "WinBox gateway (downloads WinBox for Linux from mikrotik.com on first start)"
  for i in $(seq 1 30); do
    WB="$(docker compose exec -T winbox python -c "import json,urllib.request;d=json.load(urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=3));print(('ok ' + d['winbox']) if d['ok'] else ('wait ' + (d['error'] or '')))" 2>/dev/null || true)"
    case "$WB" in ok*) ok "WinBox ${WB#ok } ready"; break;; esac
    if [ "$i" = 30 ]; then
      warn "WinBox is not ready yet: ${WB#wait }"
      warn "check: cd $INSTALL_DIR && sudo docker compose logs winbox | tail -20 (it retries every 10 minutes; or copy WinBox_Linux.zip in, see README)"
    fi
    sleep 3
  done
fi

if [ "$UPGRADE" = 0 ] && [ -n "$ALLOWED_DOMAIN" ]; then
  step "Adding $ALLOWED_DOMAIN to the login allowlist"
  docker compose exec -T portal python - "$ALLOWED_DOMAIN" <<'PY' && ok "domain allowed (role: Viewer)"
import sys
from sqlalchemy import select
from app.db import SessionLocal
from app.models import AccessRule, Role
with SessionLocal() as db:
    role = db.scalar(select(Role).where(Role.name == "Viewer"))
    d = sys.argv[1].strip().lower().lstrip("@")
    if not db.scalar(select(AccessRule).where(AccessRule.kind == "domain", AccessRule.value == d)):
        db.add(AccessRule(kind="domain", value=d, default_role=role, created_by="install.sh"))
        db.commit()
PY
fi

# ----------------------------------------------------------------- firewall
if [ "$SKIP_FIREWALL" = 0 ]; then
  step "Host firewall"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "$BAAKNET_PORT/tcp" comment 'Baak SHOILI portal' && ok "ufw: allowed $BAAKNET_PORT/tcp"
  elif systemctl is-active --quiet firewalld 2>/dev/null; then
    firewall-cmd --permanent --add-port="$BAAKNET_PORT/tcp" && firewall-cmd --reload && ok "firewalld: allowed $BAAKNET_PORT/tcp"
  else
    ok "no active ufw/firewalld (Docker publishes the port itself)"
  fi
fi

# ----------------------------------------------------------------- summary
chown -R root:root "$INSTALL_DIR"
# ...except the folders the portal / worker (uid 10001) write to
chown -R 10001:10001 "$INSTALL_DIR/backups" "$INSTALL_DIR/sutra-logs" "$INSTALL_DIR/ha"
chown -R 10001:10001 "$INSTALL_DIR/certs"; chmod 755 "$INSTALL_DIR/certs"   # 3.42.0: Settings -> HTTPS certificate writes here (the key stays 600, nginx runs as root)
echo
echo -e "${C_G}=====================================================================${C_0}"
echo -e "${C_G}  ilmGRID is running${C_0}"
echo -e "${C_G}=====================================================================${C_0}"
echo "  Portal URL          : $BAAKNET_PUBLIC_URL"
echo "  Modules             : $(modules_label "$MODULES") + Administration   (change: re-run install.sh)"
echo "  Install directory   : $INSTALL_DIR   (docker compose -f $INSTALL_DIR/docker-compose.yml ps)"
echo "  Superadmin(s)       : ${BAAKNET_SUPERADMIN_EMAILS:-none set}"
echo "  Google redirect URI : $BAAKNET_PUBLIC_URL/auth/google/callback"
echo "  Break-glass login   : user '$BAAKNET_LOCAL_ADMIN_USER', password in $INSTALL_DIR/.env (BAAKNET_LOCAL_ADMIN_PASSWORD)"
[ -z "${GOOGLE_CLIENT_ID:-}" ] && echo "  NOTE: Google login not configured yet - set GOOGLE_CLIENT_ID/SECRET in .env, then: cd $INSTALL_DIR && docker compose up -d"
[ "$NGINX_MODE" = "https" ] && [ "${TLS_MODE:-selfsigned}" != "custom" ] && echo "  NOTE: self-signed certificate - browsers will warn. Google OAuth needs a real DNS name; use --tls custom with a trusted cert for production."
echo "  Installation log    : $LOG_FILE"
echo "Finished: $(date -Is)"
if { true > /dev/tty; } 2>/dev/null && [ "$UPGRADE" = 0 ]; then
  echo -e "\n  ${C_Y}Break-glass password (shown once on screen, not stored in the log):${C_0}"
  printf '  %s\n' "$BAAKNET_LOCAL_ADMIN_PASSWORD" > /dev/tty
fi
