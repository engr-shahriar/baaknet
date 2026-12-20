# Standard Operating Procedure (SOP): Installing and Running NirBAAK Agent on CentOS 7

- **Document ID:** SOP-INFRA-NIRBAAK-CENTOS7-002
- **Target Host Examples:** `bikroy-el4-247-136-cs`, `e4`, `Al-Gazi-Travels`
- **Operating System:** CentOS Linux 7 (Core) (`x86_64`) — EOL June 2024
- **Service:** `NirBAAK-agent.service`
- **Portal Endpoint Example:** `https://voicecloud.bol-online.com:14135`

---

## 1. Purpose & Scope

This SOP documents how to install, enroll, and run `NirBAAK-agent` (`NirBAAK-agent.service`) on **CentOS 7** hosts, with explicit conditional rules (**কি পেলে কি করতে হবে**) for every failure mode encountered across legacy CentOS 7 hosts (`e4` and `Al-Gazi-Travels`):

1. `curl: (3) [globbing] error` when brackets `[` / `]` wrap the URL.
2. `curl: option --tls1.2: is unknown` or `curl: (35)` TLS handshake errors.
3. `curl: (60) Peer's Certificate issuer is not recognized` when downloading agent files inside `/tmp/install.sh` (especially when `CA_PEM` in the script is empty).
4. `yum` repository failures on EOL CentOS 7:
   - `Could not resolve host: mirrorlist.centos.org`
   - `http://vault.centos.org/...: [Errno 14] HTTPS Error 301 - Moved Permanently`
   - `https://vault.centos.org/...: [Errno 14] curl#35 - "Peer reports incompatible or unsupported protocol version."`
   - `Could not resolve host: mirror.elastix.org` (`commercial-addons` / `elastix-*`)
   - `Cannot retrieve metalink for repository: epel/x86_64`
5. Python 3.6 `ssl.SSLError: [SSL: CERTIFICATE_VERIFY_FAILED]` during `nirbaak-agent.py enroll` against a Sectigo (`Root R46`) chain on legacy CentOS 7 OpenSSL.
6. `systemctl enable --now` failure on CentOS 7's older `systemd`.

---

## 2. Prerequisites & Safety Notes

- Root or `sudo` privileges on the target CentOS 7 host.
- Network reachability to the portal (`voicecloud.bol-online.com:14135`).
- **Security & Operational Notes:**
  - CentOS 7 reached End of Life (EOL) in June 2024; `mirrorlist.centos.org` and legacy third-party repos may be unreachable or broken.
  - Using `-k` (`--insecure`) with `curl` and `--insecure` with `nirbaak-agent.py enroll` disables TLS certificate verification. Use only when explicitly intended for your environment and isolated network path.
  - Download `/tmp/install.sh` to disk and inspect it before execution rather than piping directly to `sudo bash`.
  - Older CentOS 7 `openssl x509` does not support `-ext subjectAltName`; use `-checkhost` or `-text` when inspecting certificates on CentOS 7.

---

## 3. Resolution Procedure (কি পেলে কি করতে হবে)

### Step 1: Download `/tmp/install.sh` Without URL Brackets

Run `curl` with `-fsSLgk --tlsv1.2` and plain quotes around the URL (never `[https://...]`):

```bash
curl -fsSLgk --tlsv1.2 'https://voicecloud.bol-online.com:14135/agent/install.sh?token=YOUR_TOKEN' -o /tmp/install.sh
ls -lh /tmp/install.sh
head -n 40 /tmp/install.sh
```

**কি পেলে কি করতে হবে (Step 1 Decision Rules):**
- **`curl: (3) [globbing] error` পেলে:** URL-এর শুরু বা শেষে `[` অথবা `]` থাকলে সেটি সরান এবং `-g` (`--globoff`) ফ্ল্যাগ ব্যবহার করুন।
- **`curl: option --tls1.2: is unknown` পেলে:** `--tls1.2` এর বদলে `--tlsv1.2` লিখুন।
- **`/tmp/install.sh` non-zero size-এ ডাউনলোড হলে এবং `#!/usr/bin/env bash` দেখা গেলে:** Step 2-এ যান।

---

### Step 2: Patch `curl` Flags Inside `/tmp/install.sh`

Inspect `curl` lines, back up `/tmp/install.sh`, fix any accidental `command -v curl --tlsv1.2` check, and ensure download `curl` uses `--tlsv1.2` and `-k`:

```bash
grep -n "curl" /tmp/install.sh
cp /tmp/install.sh /tmp/install.sh.bak
sed -i 's/command -v curl --tlsv1\.2/command -v curl/' /tmp/install.sh
sed -i -E 's/\bcurl(\s+)/curl --tlsv1.2\1/g' /tmp/install.sh
sed -i 's/curl --tlsv1\.2 -fsS/curl --tlsv1.2 -fsSk/' /tmp/install.sh
grep -n "curl" /tmp/install.sh
```

**কি পেলে কি করতে হবে (Step 2 Decision Rules):**
- **`grep -n "curl"` আউটপুটে `command -v curl --tlsv1.2` থাকলে:** `sed -i 's/command -v curl --tlsv1\.2/command -v curl/' /tmp/install.sh` দিয়ে ঠিক করুন যাতে `command -v` শুধু `curl` বাইনারি চেক করে।
- **Agent file download লাইনে `-k` না থাকলে:** `-fsS` কে `-fsSk` করুন যাতে `CA_PEM` ফাঁকা থাকলেও `curl: (60)` না আসে।

---

### Step 3: Fix `yum` Repositories & Install `python3` (কি পেলে কি করতে হবে)

Back up existing `.repo` files first:

```bash
mkdir -p /root/yum-repo-backup
cp /etc/yum.repos.d/*.repo /root/yum-repo-backup/
```

Now follow the exact outcome you get when running `yum` or checking `python3`:

- **যদি `python3` ইতিমধ্যে সিস্টেমে থাকে:**
  ```bash
  find / -name "python3*" -type f -executable 2>/dev/null | grep -E "bin/python3(\.[0-9]+)?$" || true
  ```
  `python3` পাওয়া গেলে আলাদা করে `yum install python3` না করলেও চলবে; সরাসরি Step 4-এ যান।

- **যদি `Could not resolve host: mirrorlist.centos.org` বা `Cannot find a valid baseurl for repo: base/7/x86_64` পান:**
  `mirrorlist` বন্ধ করে `archive.kernel.org` CentOS 7.9.2009 HTTP vault mirror সেট করুন:
  ```bash
  sed -i 's|^mirrorlist=|#mirrorlist=|g' /etc/yum.repos.d/CentOS-Base.repo
  sed -i 's|^#baseurl=http://mirror.centos.org/centos/\$releasever/|baseurl=http://archive.kernel.org/centos-vault/7.9.2009/|g' /etc/yum.repos.d/CentOS-Base.repo
  ```

- **যদি `http://vault.centos.org/...` এ `HTTPS Error 301 - Moved Permanently` পান:**
  `http://vault.centos.org/`-এ না গিয়ে HTTP vault mirror `http://archive.kernel.org/centos-vault/7.9.2009/` ব্যবহার করুন (কারণ `vault.centos.org` HTTPS-এ `301` রিডাইরেক্ট দেয়):
  ```bash
  sed -i 's|https\?://vault\.centos\.org/7\.9\.2009/|http://archive.kernel.org/centos-vault/7.9.2009/|g' /etc/yum.repos.d/CentOS-Base.repo
  ```

- **যদি `https://vault.centos.org/...` এ `curl#35 - "Peer reports incompatible or unsupported protocol version."` পান:**
  CentOS 7-এর পুরনো `curl`/NSS/OpenSSL `vault.centos.org`-এর TLS protocol/cipher-এর সাথে মেলে না। তাই `https://vault.centos.org/` বাদ দিয়ে `http://archive.kernel.org/centos-vault/7.9.2009/` সেট করুন:
  ```bash
  sed -i 's|https://vault\.centos\.org/7\.9\.2009/|http://archive.kernel.org/centos-vault/7.9.2009/|g' /etc/yum.repos.d/CentOS-Base.repo
  ```

- **যদি `Could not resolve host: mirror.elastix.org` (`commercial-addons` / `elastix-*`) বা Zabbix repo `404` পান:**
  অকার্যকর third-party repo গুলো `enabled=0` করে দিন:
  ```bash
  sed -i 's/^enabled=1/enabled=0/' /etc/yum.repos.d/commercial-addons.repo /etc/yum.repos.d/elastix.repo /etc/yum.repos.d/*zabbix* 2>/dev/null || true
  ```

- **যদি `Cannot retrieve metalink for repository: epel/x86_64` পান:**
  `python3` `base`/`updates` থেকেই পাওয়া যায়, তাই `epel` disable করে দিন:
  ```bash
  sed -i 's/^enabled=1/enabled=0/' /etc/yum.repos.d/epel.repo
  ```

Verify `yum` metadata cache and install `python3`:

```bash
yum clean all && yum makecache fast
yum install -y python3
python3 --version
```

**কি পেলে কি করতে হবে (Cache & Install Outcome):**
- **যদি `Metadata Cache Created` এবং `python3` `Complete!` দেখা যায়:** Step 4-এ যান।
- **যদি অন্য কোনো repo এখনও fail করে:** যে repo-এর নাম এরর মেসেজে আসবে, সেটিকে `--disablerepo=<repoid>` দিয়ে বাদ দিন বা সংশ্লিষ্ট `.repo` ফাইলে `enabled=0` করুন।

---

### Step 4: Patch Enrollment (`--insecure`) & `systemd` (`systemctl enable && start`) in `/tmp/install.sh`

Update `/tmp/install.sh` so `nirbaak-agent.py enroll` passes `--insecure` (when needed due to legacy CentOS 7 OpenSSL/CA verification failures) and CentOS 7 `systemctl` enables and starts the service without `--now`:

```bash
sed -i '/nirbaak-agent\.py" enroll /s/$/ --insecure/' /tmp/install.sh
sed -i 's/systemctl enable --now "\$SERVICE"/systemctl enable "$SERVICE" \&\& systemctl start "$SERVICE"/' /tmp/install.sh
grep -n -E "enroll|systemctl enable" /tmp/install.sh
```

**কি পেলে কি করতে হবে (Step 4 Decision Rules):**
- **যদি `enroll` চলাকালীন Python 3.6-এ `ssl.SSLError: [SSL: CERTIFICATE_VERIFY_FAILED]` পান:** `/tmp/install.sh`-এর `enroll` কমান্ডে `--insecure` যুক্ত আছে কি না যাচাই করুন এবং পুনরায় চালান।
- **যদি `systemctl: unrecognized option '--now'` বা `No such file or directory` পান:** `systemctl enable --now "$SERVICE"` এর বদলে `systemctl enable "$SERVICE" && systemctl start "$SERVICE"` ব্যবহার করুন।

---

### Step 5: Execute `/tmp/install.sh`, Verify Service, and Clean Up

Run the installer and verify the service state:

```bash
bash /tmp/install.sh
systemctl is-enabled NirBAAK-agent.service
systemctl status NirBAAK-agent.service -l --no-pager
```

**কি পেলে কি করতে হবে (Step 5 Decision Rules):**
- **যদি `Active: active (running)` এবং `enabled` পান:** Agent সফলভাবে চালু হয়েছে; নিচের কমান্ড দিয়ে `/tmp/install.sh` ও `/tmp/install.sh.bak` মুছে ফেলুন:
  ```bash
  rm -f /tmp/install.sh /tmp/install.sh.bak
  ls -la /tmp/install.sh*
  ```
- **যদি `Unit NirBAAK-agent.service could not be found` বা `inactive (dead)` পান:** `bash /tmp/install.sh` আউটপুটে `Enrolling with the portal` অংশে কোনো Python traceback বা `curl` error এসেছে কি না দেখুন এবং `journalctl -u NirBAAK-agent.service -n 30 --no-pager` চেক করুন।

---

## 4. Rollback & Recovery Notes

- **Restore repo or installer backups:** Restore `/tmp/install.sh.bak` or files from `/root/yum-repo-backup/` if you need to revert local changes.
- **Stop or disable the service:** Run `systemctl stop NirBAAK-agent.service` and `systemctl disable NirBAAK-agent.service` if needed.


## 5. Execute at once by script

Keep ready of the portal domain (e.g. `https://voicecloud.abcd-online.com:14135/'` and token (e.g.`c2cfly5T_gWY5vd-RXzUED4-LXez48uT`) from the host enrollment.

```bash
curl -fsSLgk --tlsv1.2 'https://raw.githubusercontent.com/engr-shahriar/baaknet/refs/heads/main/installing-Baak-agnet-on-centos7.sh' -o /root/nirbaak-centos7-auto.sh && chmod +x /root/nirbaak-centos7-auto.sh && /root/nirbaak-centos7-auto.sh < /dev/tty
```