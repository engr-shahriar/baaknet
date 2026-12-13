# Standard Operating Procedure (SOP): Installing and Running NirBAAK Agent on CentOS 7

- **Document ID:** SOP-INFRA-NIRBAAK-CENTOS7-001
- **Target Host Example:** `bikroy-el4-247-136-cs`
- **Operating System:** CentOS Linux 7 (Core) (`x86_64`)
- **Service:** `NirBAAK-agent.service` (Agent ID example: `br-98041f8593e114c1`)
- **Portal Endpoint Example:** `https://voicecloud.bol-online.com:14135`

---

## 1. Purpose & Scope

This SOP documents how to resolve common installation failures when deploying `NirBAAK-agent` on **CentOS 7**, specifically addressing:
1. `curl: (35) Peer reports incompatible or unsupported protocol version` caused by CentOS 7's `curl`/NSS default TLS negotiation against port `14135`.
2. `yum` failures caused by an unavailable Zabbix repository (`HTTP Error 404 - Not Found` for Zabbix 7.4 on RHEL/CentOS 7) and the absence of `yum-config-manager`.
3. `curl: (35)` occurring during the agent file download step inside `/tmp/install.sh`.
4. `systemctl: unrecognized option '--now'` on CentOS 7's older `systemd`, leaving `NirBAAK-agent.service` disabled until manually enabled.

---

## 2. Prerequisites & Safety Notes

- Root or `sudo` privileges on the target CentOS 7 host.
- Network access to the portal (`voicecloud.bol-online.com:14135`).
- **Security & Operational Notes:**
  - CentOS 7 reached End of Life (EOL) in June 2024.
  - The installer uses `-k` (`--insecure`) to pin/fetch from the portal over HTTPS; download and inspect `/tmp/install.sh` before executing rather than piping directly to `sudo bash`.
  - `firewalld` may be active alongside `iptables` rules managed by NirBAAK; monitor agent logs if `firewalld` reloads.
  - On CentOS 7 `systemd`, `Unknown lvalue` warnings for newer directives such as `ProtectSystem`, `ProtectHome`, or `ReadWritePaths` in `/etc/systemd/system/NirBAAK-agent.service` can appear when a unit file uses newer `systemd` sandboxing keys not supported by CentOS 7's `systemd` version.

---

## 3. Resolution Procedure

### Step 1: Download and Inspect the Installer Script Using TLS 1.2

CentOS 7's `curl` (`7.29.0` with NSS) may fail default TLS handshake negotiation with `curl: (35)` unless `--tlsv1.2` is explicitly specified.

```bash
curl -fSLk --tlsv1.2 '[https://voicecloud.bol-online.com:14135/agent/install.sh?token=BXhC_UeWBh0Ry4uBSPJIi7qKMLDCXoGa](https://voicecloud.bol-online.com:14135/agent/install.sh?token=BXhC_UeWBh0Ry4uBSPJIi7qKMLDCXoGa)' -o /tmp/install.sh
ls -lh /tmp/install.sh
head -n 40 /tmp/install.sh
```

**Expected Result:** `/tmp/install.sh` is downloaded (non-empty) and begins with a valid shell script header (`#!/usr/bin/env bash`).

---

### Step 2: Disable Broken Zabbix Repository in `yum`

If running `bash /tmp/install.sh` fails during `yum` package installation (such as `python3`) with `HTTP Error 404 - Not Found` on `repo.zabbix.com/.../7/...` and `yum-config-manager` is not installed:

1. Back up Zabbix `.repo` files and disable enabled repositories (`enabled=1` -> `enabled=0`):

```bash
ls -la /etc/yum.repos.d/*zabbix*
mkdir -p /root/yum-repo-backup
cp /etc/yum.repos.d/*zabbix* /root/yum-repo-backup/
sed -i 's/^enabled=1/enabled=0/' /etc/yum.repos.d/*zabbix*
grep -n "enabled=" /etc/yum.repos.d/*zabbix*
```

2. Clean and rebuild the `yum` metadata cache:

```bash
yum clean all && yum makecache fast
```

**Expected Result:** `yum makecache fast` completes with exit status `0` and creates the metadata cache without Zabbix `404` errors.

---

### Step 3: Enforce `--tlsv1.2` for `curl` Calls Inside `/tmp/install.sh`

If `/tmp/install.sh` progresses past certificate pinning and fails with `curl: (35)` when downloading agent files:

1. Back up `/tmp/install.sh` and update `curl` invocations inside the script to include `--tlsv1.2`:

```bash
cp /tmp/install.sh /tmp/install.sh.bak
sed -i -E 's/\bcurl(\s+)/curl --tlsv1.2\1/g' /tmp/install.sh
grep -n "curl" /tmp/install.sh
```

**Expected Result:** `curl` lines in `/tmp/install.sh` include `--tlsv1.2`, and `/tmp/install.sh.bak` is saved.

---

### Step 4: Run Installer and Enable `NirBAAK-agent.service` on CentOS 7

1. Execute the updated script:

```bash
bash /tmp/install.sh
```

> **Note on CentOS 7 `systemd`:** CentOS 7's `systemctl` does not support `--now`. If the script exits with `systemctl: unrecognized option '--now'`, check if the agent already enrolled and installed `/etc/systemd/system/NirBAAK-agent.service`.

2. Start the service (if not already running) and enable it for boot using standard `systemctl enable`:

```bash
systemctl start NirBAAK-agent.service
systemctl enable NirBAAK-agent.service
systemctl is-enabled NirBAAK-agent.service
```

**Expected Result:** `systemctl enable NirBAAK-agent.service` creates the symlink under `/etc/systemd/system/multi-user.target.wants/`, and `systemctl is-enabled NirBAAK-agent.service` returns `enabled`.

---

### Step 5: Verify Service Health and Clean Up Temporary Files

1. Verify the service status and recent logs:

```bash
systemctl status NirBAAK-agent.service -l --no-pager
```

**Expected Result:**
- `Loaded: loaded (/etc/systemd/system/NirBAAK-agent.service; enabled)`
- `Active: active (running)`
- Agent logs show startup and policy/revision application (e.g., `apply_ok`).

2. Remove temporary installer files from `/tmp`:

```bash
rm -f /tmp/install.sh /tmp/install.sh.bak
ls -la /tmp/install.sh*
```

**Expected Result:** No temporary `/tmp/install.sh` or `/tmp/install.sh.bak` files remain.

---

## 4. Rollback / Recovery Notes

- **Restore Zabbix repo config:** Copy files back from `/root/yum-repo-backup/` to `/etc/yum.repos.d/` if you later need to restore the original repository definitions.
- **Stop/disable agent:** Run `systemctl stop NirBAAK-agent.service` and `systemctl disable NirBAAK-agent.service` if the service must be halted.