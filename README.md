# Baak Net Management

A modular network management web portal. **Module 1, Baak Ruddho**, manages iptables whitelists on many remote Linux servers from one place.

- Google sign-in. A superadmin decides which emails or whole domains may log in.
- Role based access control (RBAC). Admins create roles from a permission catalogue.
- **Target hosts**: add a server by name and IP, then enroll the agent with one command.
- **Whitelist profiles**: each rule has source IP\*, source port, destination IP, protocol\*, destination port\*, date (defaults to today), a reference, and a table and chain.
- Applying a profile creates a **sub-chain named after the profile** (for example `BR_WEB_SERVERS_IN`). The built-in chain (`INPUT`, `OUTPUT`, `FORWARD`, ...) jumps to it. A host can have many profiles at once.
- Every rule carries a comment: `/* On 2025.04.16, by shahriar.kabir, CR-1234 */`. The user part is the email of whoever added the rule, without the domain.
- Each profile has an editor list: roles, emails or domains that an admin allows to edit it.
- Admins, or any address you configure, get an email when rules are applied and when the agent detects tampering.
- **Agent watchdog**: it reports any flush, disable or change of iptables made outside the portal. If `INPUT` has had no `DROP` for 10 minutes (configurable), it restores the last good rules and alerts the admins.

```
 Browser ──HTTPS──► nginx (port you choose) ──► portal (FastAPI) ──► MariaDB
                                                  ▲   worker: emails, offline detection
                                                  │
     target hosts: baakruddho-agent ──HTTPS pull──┘  (no inbound port needed on targets)
```

## Repository layout

| Path | What it is |
|---|---|
| `install.sh` | Server installer. Checks the OS and Docker, installs what is missing, configures and starts the stack, and writes the install log |
| `uninstall.sh` | Stops the stack. `--purge` also deletes the data |
| `reconfigure.sh` | Changes the public domain or port (NAT / port-forward) and re-issues the certificate |
| `baaknet-admin.sh` | Creates local password superadmins, resets passwords, lists users |
| `docker-compose.yml` | `db` (MariaDB LTS), `portal` (Python 3.12 / FastAPI), `worker`, `web` (nginx stable) |
| `portal/app/` | Web application. Core (auth, RBAC, settings, audit, email) lives here; modules go in `modules/<name>/` |
| `portal/app/modules/ruddho/` | Module 1: hosts, profiles, rule validation, agent API |
| `agent/` | Remote agent (`baakruddho-agent.py`, Python standard library only), its systemd unit, and the installer and uninstaller the portal serves |
| `nginx/` | `https.conf` (TLS) and `http.conf` (when you run behind your own proxy) |

## 1. Install the portal on a server

Supported: Ubuntu 20.04+, Debian 11+, Linux Mint 21+, other Debian/Ubuntu derivatives, and RHEL / Rocky / Alma / CentOS Stream 8+ / Fedora.

```bash
git clone https://github.com/<your-account>/baaknet.git
cd baaknet
sudo ./install.sh
```

The installer:

1. Starts a log at `/home/<your user>/baaknet-installation-<YYYYmmdd-HHMMSS>.log` (or `/root/...` when run as root). Secrets are never written to it.
2. Detects the OS family, CPU architecture, RAM and free disk.
3. Installs `curl`, `openssl` and `ca-certificates`. If Docker or the Compose plugin is missing, it installs the latest Docker Engine from Docker's official repository and removes conflicting distro packages first. Linux Mint is mapped to its Ubuntu base (`UBUNTU_CODENAME`).
4. Asks for: the **port** (default 8443), the DNS name or IP, the superadmin Google email(s), an optional domain to allow, the TLS mode, optional Google OAuth credentials, and optional SMTP settings.
5. Checks the port is free. Writes `/opt/baaknet/.env` (mode 600) with random secrets and creates a self-signed certificate, or installs the one you supply.
6. Pulls nginx, MariaDB and Python, builds the portal image, starts everything, waits for `/healthz`, and opens the port in ufw or firewalld if either is active.

Unattended example:

```bash
sudo ./install.sh -y --port 9443 --domain fw.example.com \
  --admin-email shahriar.kabir@example.com --allowed-domain example.com \
  --tls custom --cert /etc/letsencrypt/live/fw.example.com/fullchain.pem \
  --key /etc/letsencrypt/live/fw.example.com/privkey.pem \
  --google-client-id XXXX.apps.googleusercontent.com --google-client-secret YYYY
```

To **upgrade**, pull the repo and run `sudo ./install.sh` again. It sees the existing `/opt/baaknet/.env` and keeps your config, database and certificates.

Day-to-day commands: `cd /opt/baaknet && docker compose ps | logs -f portal | restart`.

### Behind NAT / port-forward (change the public address)

Example: the server is `10.1.1.138:14135` on the LAN, and the router DNATs `voicecloud.bol-online.com:14135` (103.129.247.213) to it.

```bash
cd ~/baaknet && git pull && sudo ./install.sh        # upgrade to the latest code first (keeps data)
sudo ./reconfigure.sh --domain voicecloud.bol-online.com --public-port 14135 --extra-san 10.1.1.138
```

The script backs up `.env`, sets `BAAKNET_PUBLIC_URL=https://voicecloud.bol-online.com:14135`, and issues a new self-signed certificate valid for both the domain and the LAN IP. It then restarts the stack and prints the new Google redirect URI. Its log is `~/baaknet-reconfigure-<timestamp>.log`. Afterwards:

- In Google Cloud Console, set the redirect URI to `https://voicecloud.bol-online.com:14135/auth/google/callback`.
- **Re-enroll** any agent enrolled before the change. Those agents still point to the old URL and pin the old certificate. On the host page, click *Re-enroll agent* and run the new command on the target.
- Hosts **inside the LAN** must also reach `voicecloud.bol-online.com:14135`. If your router has no NAT hairpin (loopback), add `10.1.1.138 voicecloud.bol-online.com` to `/etc/hosts` on those hosts.
- To use a real certificate (no browser warning), run `sudo ./reconfigure.sh --domain voicecloud.bol-online.com --public-port 14135 --cert fullchain.pem --key privkey.pem`. Port 80 isn't forwarded here, so get a Let's Encrypt certificate with a DNS challenge (`certbot certonly --manual --preferred-challenges dns -d voicecloud.bol-online.com`).

### Local superadmins and users (no Google needed)

You can sign in with **email + password** on the same login page, so Google is optional.

```bash
# create (or promote) a superadmin with a password - asks for the password twice
sudo ./baaknet-admin.sh create-superadmin --email noc@bol-online.com --name "NOC Admin"
sudo ./baaknet-admin.sh set-password --email noc@bol-online.com     # reset a password
sudo ./baaknet-admin.sh list-users
```

You can also manage this in the portal. A superadmin goes to **Administration → Users → Add local user** to give an email, password and role (with an optional *Superadmin* tick). The same page has the key button to set or reset a password, and *Make / Revoke superadmin*. Every user can change their own password under **Account**.

- Local users skip the login allowlist, because an admin created them on purpose. If Google is enabled later, the same email can sign in with either method.
- Passwords are at least 10 characters and must mix letters with digits or symbols. They are stored as scrypt hashes.
- After 8 failed logins, an account is locked for 10 minutes. After 30, a client IP is locked for 10 minutes.

**Break-glass login.** A local superadmin `admin` is created with a random password. The installer shows the password once on screen, and it is stored in `/opt/baaknet/.env` (`BAAKNET_LOCAL_ADMIN_PASSWORD`). Use it before Google is set up. Once you have a named superadmin (Google or local password), set `BAAKNET_LOCAL_ADMIN_ENABLED=false` and run `docker compose up -d`.

## 2. Set up Google sign-in

1. In Google Cloud Console, go to **APIs & Services → OAuth consent screen**. Choose *Internal* (Workspace) or *External*, and add the scopes `openid`, `email` and `profile`.
2. Go to **Credentials → Create credentials → OAuth client ID → Web application**.
   - Authorized JavaScript origin: `https://fw.example.com:8443`
   - Authorized redirect URI: `https://fw.example.com:8443/auth/google/callback`. This must equal `BAAKNET_PUBLIC_URL` + `/auth/google/callback`; the installer prints it.
3. Put the ID and secret into `/opt/baaknet/.env` (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`), then run `cd /opt/baaknet && docker compose up -d`.

> Google only accepts redirect URIs on a **real DNS name** (or `localhost`), not a bare IP. Use a hostname, ideally with a trusted certificate (`--tls custom`).

Who can log in:

- Emails in `BAAKNET_SUPERADMIN_EMAILS` are always superadmins, and so are users granted superadmin in the portal or CLI.
- Local password users (see above) can always sign in.
- Everyone else must match an entry under **Administration → Login allowlist**: an exact email, or a domain (`example.com`, or `*.example.com` to include sub-domains). Each entry can set the role a user gets on first login.
- Admins change roles and deactivate users under **Users**. They create or modify roles under **Roles (RBAC)**.

Default roles (all editable):

| Role | Can |
|---|---|
| Admin | everything except the login allowlist (superadmin only by default) |
| Network Operator | manage hosts, create and edit profiles, apply them |
| Profile Editor | create and edit profiles, no apply |
| Viewer | read only |

## 3. Enroll a target host (agent)

1. Go to **Baak Ruddho → Hosts → Add host** and enter a name and IP. The portal shows a one-time enrollment command, valid for 24 hours.
2. Run it on the target as root:
   ```bash
   curl -fsSLk 'https://fw.example.com:8443/agent/install.sh?token=…' | sudo bash
   ```
   This installs `python3`, `iptables` and `curl` if missing. It **pins the portal's certificate** to `/etc/baakruddho/portal-ca.crt`, so all later traffic is verified. The `-k` is needed only for that first download with a self-signed certificate, and you can drop it when the portal has a trusted certificate. It then enrolls the agent and starts the `baakruddho-agent` systemd service.
3. Within a few seconds the host shows **online**. Now apply profiles from the host page, or from a profile's page.

On the target: `journalctl -u baakruddho-agent -f`, `sudo python3 /opt/baakruddho/baakruddho-agent.py status`. To uninstall, run `sudo /opt/baakruddho/uninstall.sh`, adding `--remove-chains` to also delete the `BR_*` chains.

The agent needs **outbound** access from the target to the portal port. Nothing listens on the target.

## How applying works

On a **host's page**, tick one or more profiles and click **Apply selected profiles**. A profile's page lists every host it is applied on, with that host's status and version.

### Baseline: default DROP and RELATED,ESTABLISHED (per host)

Each host has a **Baseline** card that manages the outer frame of `filter/INPUT`:

```
INPUT:  BR_BASE_TOP_IN   -s <portal IP> ACCEPT · -i lo ACCEPT · RELATED,ESTABLISHED ACCEPT · (optional) icmp ACCEPT
        BR_<PROFILE>_IN  ... your whitelist profiles, in order ...
        (other firewalls' chains, e.g. ISSABEL_INPUT, stay where they are)
        BR_BASE_END_IN   DROP          <- always kept as the LAST rule of INPUT
```

| Default DROP | Behaviour |
|---|---|
| **Auto** (default) | Appends the DROP unless **INPUT itself** already has a DROP policy or a catch-all `-j DROP` rule. DROPs inside other chains (`ISSABEL_INPUT`, `ufw-*` ...) are deliberately ignored, because their owner can unhook them at any time. Conditional drops like `-s 1.2.3.4 -j DROP` don't count either |
| Always | Always keeps `BR_BASE_END_IN` as the last INPUT rule |
| Off | Never adds a DROP. The watchdog still alerts and restores if INPUT loses its DROP |

**Portal unlock rule** (on by default): the agent resolves the portal's host name from its URL, for example `voicecloud.bol-online.com`, using DNS or `/etc/hosts`. It then allows that IP first in INPUT and opens tcp to the portal port in OUTPUT (`BR_BASE_TOP_OUT`), so agent and portal can always talk even under a strict policy. If the name later resolves to a different IP, the agent updates the rule by itself. The agent only connects outward to the portal; the portal never connects to the agent, so no inbound agent port is needed.

If another tool appends rules after the DROP, the next apply moves the DROP back to the end. Under *Auto*, if someone removes every DROP and no snapshot exists yet, the watchdog appends the default DROP after the grace period.

> **Lockout guard:** before enabling the default DROP, make sure a profile allows SSH (tcp/22) from your admin IPs. The host page shows a red warning when none does. Open sessions survive thanks to RELATED,ESTABLISHED, but NEW SSH sessions from IPs not on a whitelist are dropped.

- A profile's rules are grouped by table and chain. Each group becomes one chain, `BR_<PROFILE>_<IN|OUT|FWD|PRE|POST>`, holding `-j ACCEPT` rules in the order shown. A jump is inserted at the top of the parent chain.
- When you apply a profile, the portal freezes a copy of its rules for that host. If you edit the profile later, hosts show **"v5 available"**, and nothing changes on a server until someone clicks **Push**. This is deliberate, so an edit can't reach production by accident.
- The agent pulls the desired state every 15 s and re-validates it: IPs, ports, protocol and chain names. A tampered portal cannot inject arbitrary iptables arguments. The agent builds each table with one `iptables-restore --noflush`, then adds jumps and removes chains of profiles no longer applied. If anything fails, it rolls back to the snapshot it took first and reports `apply_failed`.
- Results go to the host's event log and to the alert recipients (Settings: notification emails and/or everyone whose role has `alerts.receive`).

## Monitoring and auto-restore

| Event | Severity | Trigger |
|---|---|---|
| `managed_tampered` | critical | a `BR_*` chain or its jump was changed or removed outside the portal |
| `flushed` | critical | iptables emptied with all policies ACCEPT (flush, or `ufw disable` / `iptables -F`) |
| `ruleset_changed` | warning | any other iptables change outside the portal, with a diff (chains matching the ignore regex, Docker by default, are skipped) |
| `no_drop` | warning | no DROP/REJECT is reachable from `filter/INPUT`: not as the policy, not in INPUT, and not in any chain INPUT jumps to (e.g. Issabel's `ISSABEL_INPUT`, ufw, fail2ban) |
| `auto_restored` | critical | no DROP for the grace period (10 min). The last good **filter** table is restored and the managed chains re-applied. nat, which Docker uses, is not touched |
| `offline` | critical | the agent has not reported for 3 min (stopped, disabled or unreachable) |
| `apply_ok` / `apply_failed` | info / critical | result of each apply |

"Last good" is the most recent state where `INPUT` had a DROP and the managed chains were intact. The agent keeps it in `/var/lib/baakruddho/last_good.rules`. If the portal is unreachable, the watchdog keeps working and the agent queues its events until it can send them. Under **Settings → Agent monitoring** you can change the grace period and the poll interval, turn auto-restore off, or turn on *enforce*, which re-applies tampered `BR_*` chains immediately.

## Assumptions made (change them if they don't fit)

1. **nginx** is the web server container rather than Apache, because it is lighter as a TLS reverse proxy. Swapping in `httpd` only means changing the `web` service.
2. The stack is **Python (FastAPI) + MariaDB**, so PHP is not used.
3. In the rule form, `*` marks required fields as in your spec: source IP, protocol, and destination port for tcp/udp. Use `0.0.0.0/0` for "any source". Ports take `22`, `80,443` or `8000:8100`.
4. Profiles **whitelist only** (ACCEPT). The baseline DROP policy on each server stays yours, and the watchdog protects it.
5. **IPv4 only** in this version. ip6tables would be a later addition.
6. Chain names get a direction suffix (`_IN`, `_OUT`, ...), so one profile can cover INPUT and OUTPUT without a name clash. iptables limits names to 28 characters, so the profile part is cut to 18.
7. The rule comment uses the user who **added** the rule, and the date and reference entered on it.
8. The UI loads Bootstrap from the jsDelivr CDN, so browsers need internet access. Agents do not.

## Development (on Linux Mint or any Linux)

```bash
cd portal && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
BAAKNET_LOCAL_ADMIN_PASSWORD=dev uvicorn app.main:app --reload   # SQLite, http://localhost:8000, login admin/dev
```

To add the next module, create `portal/app/modules/<name>/` with its routes and models, add its permissions to `rbac.PERMISSIONS`, then add its router and `NAV` entries in `main.py`.
