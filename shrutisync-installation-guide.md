# BaakBaComm Installation Guide

Repository: https://github.com/shahriarhasib/shrutisync · Version 3.12.0 · by Shahriar

Install on a new Issabel 5 server, or upgrade one that already runs BaakBaComm, in two ways: **(1) from Git** or **(2) manually / offline from a tarball**. Report the exact error text if a step fails.

Quick map:

| Situation | Go to |
|---|---|
| New server, Git | §1 |
| New server, offline tarball | §2 |
| **Existing server, upgrade** (Git clone or tarball) | **§3** |
| Backup / restore / move to a new server | §4 |
| Turn on the Browser Webphone (v3.6) | §5 |
| **What's new in this release / check the version / Server Information portion** | **§0.1, §3.1, §7** |

---

## 0. Before anything (as root)

```bash
head -3 /etc/issabel.conf              # Issabel installed? (the installer reads DB access from here)
php -v | head -1                       # PHP 7.4
systemctl is-active httpd mariadb asterisk
dnf install -y git                     # Git methods only
```

The `call_center` database must exist (Issabel Call Center installed). Do not run the installer from Issabel's own `/usr/src/callcenter-issabel5`; use `/root/shrutisync`.

**About the confirmation prompt.** `bash install.sh` asks you to type `YES`. Older versions cancelled with `Cancelled - nothing was changed` if the answer carried a stray carriage return (pasted input). 3.10.0 tolerates that, and `bash install.sh --yes` skips the question altogether.

**About backups.** Plain `mysqldump call_center ...` fails on Issabel with `Access denied for user 'root'@'localhost' (using password: NO)` because root has a password. Use `bash install.sh --backup` (or `ccctl backup` once installed): it reads the password from `/etc/issabel.conf` itself. Details in §4.

---

### 0.1 What is new in 3.12.0 (read before upgrading)

- **Baak Swadhinota call recording:** outbound web-phone calls are now recorded; per-agent **Inbound / Outbound** switches (Super Admin → Issabel Agents), **Apply to all agents**, and all-agents switches in Settings → Baak Swadhinota. Needs **one extra server step** (§3.1).
- **Reports show full phone numbers by default** (Settings → Reports can mask them).
- Dashboard portion renamed **Live Agent Matrix**; new transparent, animated favicon.
- Database: migration `014` (additive, safe to re-run). No new packages; Asterisk gets a dialplan **reload** only (no restart, calls are not dropped).
- Still included from 3.11: Server Information portion, ⓘ About button, `ccctl version`.

---

## 1. New server, from Git

### Private repository (deploy key)

```bash
ssh-keygen -t ed25519 -f /root/.ssh/shrutisync_deploy -N "" -C "deploy@$(hostname)"
cat /root/.ssh/shrutisync_deploy.pub        # paste the WHOLE line (ssh-ed25519 AAAA...) in GitHub: repo > Settings > Deploy keys (read-only)
printf 'Host github.com\n  IdentityFile /root/.ssh/shrutisync_deploy\n  IdentitiesOnly yes\n' >> /root/.ssh/config
ssh -T git@github.com                        # "Hi shahriarhasib/shrutisync! You've successfully authenticated"
git clone git@github.com:shahriarhasib/shrutisync.git /root/shrutisync && cd /root/shrutisync
git checkout v3.12.0
bash install.sh --check                      # read-only pre-flight
bash install.sh --yes                        # install
```

Never put a token or password on a command line or in a file.

### Public repository

```bash
curl -fsSL https://raw.githubusercontent.com/shahriarhasib/shrutisync/main/get.sh -o /root/get.sh
bash /root/get.sh --ref v3.12.0 --check
bash /root/get.sh --ref v3.12.0 --yes
```

(The raw URL returns 404 for a private repo; use the deploy-key route.)

### First install only

```bash
ccctl create-admin
ccctl create-developer shahriar      # asks for the password; it is never stored in the repo
ccctl status ; ccctl ami-test
```

Browse to `https://<server>/contactcenter`. If `ccctl: command not found`, the install did not finish: run it again and read the last lines.

---

## 2. New server, manual / offline

On a computer with internet, either use the delivered `shrutisync-repo-v3.12.0.tar.gz`, or build one:

```bash
git clone --branch v3.12.0 --depth 1 git@github.com:shahriarhasib/shrutisync.git
tar czf shrutisync-repo-v3.12.0.tar.gz --exclude=.git shrutisync
```

(GitHub's *Code > Download ZIP* also works; the folder is then `shrutisync-main` and you use `unzip`.)

Copy to the server and install:

```bash
scp shrutisync-repo-v3.12.0.tar.gz root@<server>:/root/
# on the server
cd /root && tar xzf shrutisync-repo-v3.12.0.tar.gz && cd shrutisync-3.12.0     # folder name = what the archive contains
bash install.sh --check
bash install.sh --yes
ccctl create-admin ; ccctl create-developer shahriar
ccctl status ; ccctl ami-test
```

The portal needs no internet; fonts and icons are bundled (only optional CRM calls go outside).

---

## 3. Upgrade a server that already runs BaakBaComm

The installer is safe to re-run: config, users and settings are kept; new SQL migrations run once; it never restarts Asterisk, MariaDB or Apache (Apache gets a graceful reload only). Do it in a quiet period anyway and tell agents to press Ctrl+F5 afterwards.

### 3A. The server has a Git clone (`/root/shrutisync`)

First publish the new version from your workstation (unpack the tarball over your clone, then):

```bash
tar xzf shrutisync-repo-v3.12.0.tar.gz --strip-components=1
git add -A && git commit -m "v3.12.0" && git tag -f v3.12.0
git push origin main && git push -f origin v3.12.0
```

Then on the server:

```bash
cd /root/shrutisync
bash install.sh --backup                         # 1. backup, then copy /root/cc-backup-* off the server
git fetch --tags --force origin                  # --force: a re-pointed tag is otherwise refused
git checkout -f main && git reset --hard origin/main
bash install.sh --check                          # 2. pre-flight (look for [FAIL])
bash install.sh --yes                            # 3. upgrade
ccctl status                                     # expect: Portal v3.12.0, all OK
```

Note: the first time you upgrade *from a version older than 3.10.0* the old `install.sh` has no `--backup`. Take the backup with the new script from the freshly updated clone, **before** running the install:

```bash
git fetch --tags --force origin && git checkout -f main && git reset --hard origin/main
bash install.sh --backup        # the new file is already on disk; nothing is installed yet
bash install.sh --yes
```

### 3B. Offline, from the tarball

```bash
cd /root && tar xzf shrutisync-repo-v3.12.0.tar.gz && cd shrutisync-3.12.0
bash install.sh --backup
bash install.sh --check
bash install.sh --yes
ccctl status
```

### After any upgrade

- `ccctl version` prints `v3.12.0` (see §7 for every way to check the version).
- `ccctl status` shows the new version and all OK; open the portal and refresh with Ctrl+F5.
- One test call (inbound queue call: screen-pop, wrap-up, record in Reports).
- Roll back by installing the previous tag/tarball the same way (migrations are additive and are not reversed).

### 3.1 Extra steps for 3.11.x → 3.12.x (recording)

1. Upgrade as above (`bash install.sh --yes`; migration 014 runs).
2. **As root, once:** install the recording dialplan and re-point the browser-phone endpoints:
   ```bash
   ccctl webphone-setup            # check only: look for the "4b. Recording contexts" [WOULD] lines
   ccctl webphone-setup --apply    # writes extensions_ccportal_rec.conf, dialplan reload, PJSIP reload
   ccctl recording-sync            # expect: dialplan installed: yes · outbound ON · inbound off
   ```
3. Web-phone agents: Ctrl+F5, sign in again. Make a test call from Baak Swadhinota, hang up, and find it in Call Recordings (or `ls -lt /var/spool/asterisk/monitor/$(date +%Y/%m/%d) | head`).
4. Supervisors: Super Admin → Issabel Agents → tick/untick Inbound / Outbound per agent, or *Apply to all agents*. Inbound is Off by default because the queue already records; to record the agent's leg turn it on in Settings, then agents release and bind again.
5. Report numbers: nothing to do (full numbers). To mask them: Settings → Reports.

### 3.2 Earlier extra steps, 3.10.x → 3.11.x

1. Upgrade as above (nothing else to install; the new files are `app/src/ServerInfo.php`, `app/sql/013_server_info.sql` and the updated `web/assets/*.js/css`).
2. Super Admin → **Role Permissions** → tick **Portion: Server Information** for every role that should see it (CC Manager already has it).
3. Each user: open the dashboard → **Customize** → switch on *Server Information* if it is hidden.
4. Optional: Settings → *Server Information portion* → *Look up the public IP* = No, if the server must not contact the internet (default: Yes, cached 1 hour).
5. Verify: the card shows CPU %, memory, storage and the interface list; the ⓘ button shows `v3.12.0`.


---

## 4. Backup, restore, and moving to a new server

```bash
ccctl backup                  # installed servers
bash install.sh --backup      # from the repo folder (works before install and on older installs)
```

Creates `/root/cc-backup-<date>_<time>/` with `ccp-tables.sql` (portal tables only), `cc-files.tgz` (application, public files, Apache and webphone config, **`config/secret.key`**) and `SHA256SUMS`. **Copy it off the server**: without `secret.key`, saved CRM and webphone secrets cannot be decrypted.

Restore / move: install the same version on the target first, then
```bash
cnf=$(mktemp /root/.my.XXXXXX); chmod 600 "$cnf"
printf '[client]\nuser=root\npassword="%s"\n' "$(grep -m1 '^mysqlrootpwd=' /etc/issabel.conf | cut -d= -f2-)" > "$cnf"
mysql --defaults-extra-file="$cnf" call_center < ccp-tables.sql ; rm -f "$cnf"
tar xzf cc-files.tgz -C / opt/cc-portal/config/secret.key       # restore the key before testing any CRM connector
```
Then `ccctl status`.

---

## 5. Browser Webphone (v3.6): turn it on

Installing 3.6 changes nothing for agents; the feature is **off** until you enable it. As root, in a quiet window (no restart, no dropped calls):

```bash
ccctl webphone-setup            # CHECK only: shows what is present / would change
ccctl webphone-setup --apply    # PJSIP WebSocket transport, dialplan hook, Apache wss proxy; creates agent logins
ccctl webphone-status           # who is registered
```

Then in the portal: **Super Admin > Settings > Browser Webphone = On**, and tick **Use Browser Webphone** for each role that may use it. Agents then see *Webphone* in "Desk Extension Binding".

If an agent sees **"Registration failed: Authentication Error"**, run `ccctl webphone-diagnose <agent>` and fix the first FAIL line (usually `ccctl webphone-sync`; versions before 3.10.0 had a bug where the PJSIP reload was refused, so upgrade first). `ccctl webphone-setup` (check mode) also reports the HTTPS certificate.

Needs: trusted HTTPS certificate (microphone), RTP UDP 10000-20000 reachable from agent PCs, a headset. Details and troubleshooting: README section 7.14. First use must be confirmed with real test calls (inbound, outbound, transfer, conference).

---

## 6. What the installer automates

- PHP / database / AMI pre-flight checks
- The limited `ccportal` database user and its grants
- All SQL migrations (`app/sql/00N_*.sql`, applied once each)
- The `[ccportal]` AMI block in `/etc/asterisk/manager_custom.conf` (backup first, manager reload only)
- The Apache config and the `/callcenter` redirect to `/contactcenter`
- Log rotation, session and cache folders, and the `ccctl` command

---

## 7. Check the installed version

```bash
ccctl version                                  # BaakBaComm Contact Center v3.12.0
ccctl status                                   # first line: Portal v3.12.0
grep CC_VERSION /opt/cc-portal/bootstrap.php   # constant used by the running code
git -C /root/shrutisync describe --tags        # tag of your clone (should match)
```

In the portal: click the **ⓘ** button in the top bar (version, PHP, platform, *Developed by* links); the sign-in page footer also shows `Portal v…`.

---

## 8. Notes and standing items

- Developer `shahriar` is created fresh on each server by `ccctl create-developer`.
- On every server: `DROP USER 'root'@'%'; FLUSH PRIVILEGES;`, bind MariaDB to localhost (`bind-address=127.0.0.1` at the next quiet restart), HTTPS only.
- Rotate the MariaDB root password only with `/bin/issabel-admin-passwords` in a quiet window (it restarts Asterisk and drops calls), then `ccctl ami-test` and `ccctl status`. Do not change it by hand.
- Leave the AMI `admin` secret alone.
- This guide is updated with every release (see `docs/installation-guide.md` in the repository and README §14.12).

---

## 9. Pushing to GitHub (first time, from a workstation)

```bash
git config --global user.name "shahriarhasib"
git config --global user.email "<your email>"
git init -b main && git add -A && git commit -m "BaakBaComm v3.12.0"
git tag v3.12.0
git remote add origin git@github.com:shahriarhasib/shrutisync.git
git push -u origin main --tags
```

If the commit fails with "Author identity unknown", set the two config lines first; without a commit `main` does not exist and the push fails with `src refspec main does not match any`. "Permission denied (publickey)": add your SSH key in GitHub settings, or use HTTPS with `gh auth login`. A re-pointed tag needs `git push -f origin vX.Y.Z`, and servers then need `git fetch --tags --force`. Never commit `config.php` or `secret.key` (`.gitignore` blocks them). On a Windows drive under WSL, `git config core.fileMode false` avoids false "modified" noise.

---

*BaakBaComm Contact Center · Authorized users only · by Shahriar*
