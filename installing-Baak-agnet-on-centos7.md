# Standard Operating Procedure (SOP): Installing and Running NirBAAK Agent on CentOS 7

- **Document ID:** SOP-INFRA-NIRBAAK-CENTOS7-002
- **Target Host Examples:** `bikroy-el4-247-136-cs`, `e4`
- **Operating System:** CentOS Linux 7 (Core) (`x86_64`) — EOL June 2024
- **Service:** `NirBAAK-agent.service`
- **Portal Endpoint Example:** `https://voicecloud.bol-online.com:14135`

---

## 1. Purpose & Scope

This SOP documents how to install, enroll, and run `NirBAAK-agent` (`NirBAAK-agent.service`) on **CentOS 7** hosts when legacy OS components cause setup or enrollment failures:
1. `curl: option --tls1.2: is unknown` or `curl: (35)` TLS handshake errors during download.
2. `curl: (60) Peer's Certificate issuer is not recognized` when downloading agent files inside `/tmp/install.sh` (especially when `CA_PEM` in the script is empty).
3. `yum` repository resolution/mirror failures (such as `Could not resolve host: mirrorlist.centos.org` or Zabbix repo `404` errors on EOL CentOS 7).
4. Python 3.6 `ssl.SSLError: [SSL: CERTIFICATE_VERIFY_FAILED]` during `nirbaak-agent.py enroll` against a Sectigo (`Root R46`) certificate chain on legacy CentOS 7 OpenSSL.
5. `systemctl: unrecognized option '--now'` on CentOS 7's older `systemd`.

---

## 2. Prerequisites & Safety Notes

- Root or `sudo` privileges on the target CentOS 7 host.
- Network reachability to the portal (`voicecloud.bol-online.com:14135`).
- **Security & Operational Notes:**
  - CentOS 7 reached End of Life (EOL) in June 2024; `mirrorlist.centos.org` and legacy third-party repos may be unreachable or broken.
  - Using `-k` (`--insecure`) with `curl` and `--insecure` with `nirbaak-agent.py enroll` disables TLS certificate verification. Use only when explicitly intended for your environment and isolated network path.
  - Download `/tmp/install.sh` to disk and inspect it before execution rather than piping directly to `sudo bash`.
  - If `firewalld` is active alongside `iptables` rules managed by NirBAAK, monitor agent logs if `firewalld` reloads.
  - Older CentOS 7 `openssl x509` does not support `-ext subjectAltName`; use `-checkhost` or `-text` when inspecting certificates on CentOS 7.

---

## 3. Resolution Procedure

### Step 1: Download and Inspect `/tmp/install.sh` Using `--tlsv1.2`

Use `--tlsv1.2` (not `--tls1.2`) and `-k` to save `/tmp/install.sh` locally and inspect it before running:

```bash
curl -fsSLgk --tlsv1.2 'https://voicecloud.bol-online.com:14135/agent/install.sh?token=YOUR_TOKEN' -o /tmp/install.sh
# curl -fsSLk --tlsv1.2 '[https://voicecloud.bol-online.com:14135/agent/install.sh?token=YOUR_TOKEN](https://voicecloud.bol-online.com:14135/agent/install.sh?token=YOUR_TOKEN)' -o /tmp/install.sh
ls -lh /tmp/install.sh
head -n 40 /tmp/install.sh
```

**Expected Result:** `/tmp/install.sh` exists with non-zero size and starts with `#!/usr/bin/env bash`.

---

### Step 2: Patch `curl` Flags Inside `/tmp/install.sh`

1. Inspect `curl` occurrences and line numbers in `/tmp/install.sh`:

```bash
grep -n "curl" /tmp/install.sh
```

2. Back up `/tmp/install.sh`, fix any accidental `command -v curl --tlsv1.2` check so `command -v curl` only checks the binary name, and ensure the agent file download line uses `--tlsv1.2` and `-k`:

```bash
cp /tmp/install.sh /tmp/install.sh.bak
sed -i 's/command -v curl --tlsv1\.2/command -v curl/' /tmp/install.sh
sed -i -E 's/\bcurl(\s+)/curl --tlsv1.2\1/g' /tmp/install.sh
sed -i 's/curl --tlsv1\.2 -fsS/curl --tlsv1.2 -fsSk/' /tmp/install.sh
grep -n "curl" /tmp/install.sh
```

**Expected Result:** `command -v curl` is clean and the download `curl` line includes both `--tlsv1.2` and `-k` (`-fsSk`).

---

### Step 3: Handle Broken `yum` Repositories (If Package Install Fails)

If `/tmp/install.sh` fails during `yum` package installation due to `mirrorlist.centos.org` or an unavailable repo (such as a `404` on a Zabbix repo):

1. Back up affected `.repo` files before modifying them:

```bash
mkdir -p /root/yum-repo-backup
cp /etc/yum.repos.d/*.repo /root/yum-repo-backup/
```

2. If a Zabbix repo fails with `404`, disable it (`enabled=0`):

```bash
sed -i 's/^enabled=1/enabled=0/' /etc/yum.repos.d/*zabbix* 2>/dev/null || true
yum clean all && yum makecache fast
```

*(If CentOS base/mirrorlist repos cannot resolve and packages are already installed, verify whether required binaries such as `python3`, `curl`, and `iptables-save` are already present before editing CentOS base repo files.)*

---

### Step 4: Handle Python 3.6 `CERTIFICATE_VERIFY_FAILED` During Enrollment & Fix `systemctl --now`

On unpatched CentOS 7, Python 3.6's OpenSSL stack can still raise `[SSL: CERTIFICATE_VERIFY_FAILED]` during `nirbaak-agent.py enroll` against a Sectigo (`Root R46`) chain even when `CA_PEM` in `/tmp/install.sh` is empty or the chain is placed in `/etc/pki/ca-trust/source/anchors/`.

1. Confirm the `enroll` subcommand supports `--insecure`:

```bash
python3 /opt/nirbaak/nirbaak-agent.py enroll --help 2>/dev/null || true
```

2. Update the `enroll` invocation and replace `systemctl enable --now "$SERVICE"` in `/tmp/install.sh` with `systemctl enable "$SERVICE" && systemctl start "$SERVICE"`:

```bash
sed -i '/nirbaak-agent\.py" enroll /s/$/ --insecure/' /tmp/install.sh
sed -i 's/systemctl enable --now "\$SERVICE"/systemctl enable "$SERVICE" \&\& systemctl start "$SERVICE"/' /tmp/install.sh
grep -n -E "enroll|systemctl enable" /tmp/install.sh
```

**Expected Result:** The `enroll` line includes `--insecure`, and service enable/start uses `systemctl enable "$SERVICE" && systemctl start "$SERVICE"` without `--now`.

---

### Step 5: Run Installer, Verify Service Health, and Clean Up

1. Run the updated installer script:

```bash
bash /tmp/install.sh
```

2. Confirm `NirBAAK-agent.service` is enabled and active:

```bash
systemctl is-enabled NirBAAK-agent.service
systemctl status NirBAAK-agent.service -l --no-pager
```

**Expected Result:**
- `systemctl is-enabled NirBAAK-agent.service` prints `enabled`.
- `systemctl status` shows `Active: active (running)` and recent agent logs without enrollment `SSLError` tracebacks.

3. Remove temporary installer files when finished:

```bash
rm -f /tmp/install.sh /tmp/install.sh.bak
ls -la /tmp/install.sh*
```

**Expected Result:** No `/tmp/install.sh` or `/tmp/install.sh.bak` files remain.

---

## 4. Rollback & Recovery Notes

- **Restore installer or repo backups:** Restore `/tmp/install.sh.bak` or files from `/root/yum-repo-backup/` if you need to revert local edits.
- **Stop or disable the agent:** Run `systemctl stop NirBAAK-agent.service` and `systemctl disable NirBAAK-agent.service` to halt the service and prevent startup on boot.