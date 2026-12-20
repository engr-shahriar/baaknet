# বাক SHOILI - System Hardening, Orchestration, Inventory & Lifecycle Integration

**Baak — Network Management.** A modular web portal for managing network security across many Linux servers, built module by module.

| Module | Status | What it does |
|---|---|---|
| **1 · Baak Songjom** (রুদ্ধ) · *Securing Remote Host* | v2.0.0 | Centralized iptables whitelist manager with a watchdog agent on every server |
| **2 · Baakkalap** (বাককলাপ) · *Accessing Remote Host* | v2.0.0 (new) | Central access terminal in the browser: SSH (colour terminal + SFTP), RDP and VNC, tabbed sessions, session logs, private saved credentials |
| **3 · Baak Boraddo** (বাক বরাদ্দ) · *Search, Book, Allot* | v3.0.0 (new) | Number pool booking for an ANS operator: search any number or range of the allowed prefix(es), see Free / Prebooked / Allotted / Discontinued with client, by, on and remarks, bulk changes with approval (email link + bell), CSV import / export |
| **4 · Baak Shutro** (বাক সূত্র) · *Agile Task, Ticket & Workflow Tracker* | v3.23.0 (new) | Tasks with a Taskid (T-00001), stakeholder, agenda, status, Eisenhower priority, weight, lead, dates and a reminder; timestamped updates; an email for every new task, update and change (previous → current); reminder box with Complete / Postpone on the web and as a phone notification; personal dashboard with resizable drag-and-drop boards; Eisenhower matrix; stakeholders typed in, from CSV or from an API / curl; scheduled task-list emails (§22) |
| **Administration** · *common to all modules* | v2.0.0 | Login, users, user groups, roles (per-module permissions), settings, backup, audit |
| **Android app** · *Baak SHOILI on the phone* | app 1.3.0 (portal 3.25.2+) | Every module of your portal on an Android phone, with push notifications from the bell: Google or password sign-in, SSH / RDP / VNC / WinBox with a key bar, downloads and uploads, self-signed certificates (§21) |

`install.sh` asks on every run which modules this server runs: any mix of Baak Songjom, Baakkalap, Baak Boraddo and Baak Shutro, all, or none (Administration only).

Author: [github.com/engr-shahriar](https://github.com/engr-shahriar) · [linkedin.com/in/engrshahriar](https://www.linkedin.com/in/engrshahriar) · Repository: [github.com/engr-shahriar/baaknet](https://github.com/engr-shahriar/baaknet)

---

## Contents

1. [Features](#1-features)
2. [Version log](#2-version-log)
3. [Architecture and technology stack](#3-architecture-and-technology-stack)
4. [Server (portal): new install](#4-server-portal-new-install)
5. [Server (portal): upgrade an existing install](#5-server-portal-upgrade-an-existing-install)
6. [Public address, NAT and certificates](#6-public-address-nat-and-certificates)
7. [Login: local superadmins and Google](#7-login-local-superadmins-and-google)
8. [Client hosts (agent): new install](#8-client-hosts-agent-new-install)
9. [Client hosts (agent): upgrade](#9-client-hosts-agent-upgrade)
10. [How Baak Songjom works](#10-how-baak-songjom-works)
11. [Developer guide: where everything is](#11-developer-guide-where-everything-is)
12. [Logs](#12-logs)
13. [Troubleshooting](#13-troubleshooting)
14. [Publishing changes from Windows (Git Bash)](#14-publishing-changes-from-windows-git-bash)
15. [Design decisions and assumptions](#15-design-decisions-and-assumptions)
16. [Backup, restore and CSV import / export](#16-backup-restore-and-csv-import--export)
17. [Baakkalap: remote access (module 2)](#17-baakkalap-remote-access-module-2)
18. [Check the version](#18-check-the-version)
19. [Docker / container operations](#19-docker--container-operations)
20. [Baak Boraddo: number pool booking (module 3)](#20-baak-boraddo-number-pool-booking-module-3)
21. [Android app](#21-android-app)
22. [Baak Shutro: tasks, tickets and workflow (module 4)](#22-baak-shutro-tasks-tickets-and-workflow-module-4)
23. [Knowledge base: picture guides (SOPs) per module](#23-knowledge-base-picture-guides-sops-per-module)
24. [Windows app](#24-windows-app)

---

## 1. Features

**Portal and Administration (common)**
- **Knowledge base (3.29.0, animated since 3.33.0, §23)**: every module has a *Knowledge base* in its sidebar section with interactive animated step-by-step guides (SOPs) for each task (a pointer clicks and types through the real page while each step is explained), e.g. *Add a host*, *Enroll the agent*, *Search and book numbers*, *Approve a request*, *Add a task*, *Add a widget to my dashboard*. Real screenshots with numbered red marks that match the numbered steps, written for first-time users; *Getting started* guides are for everyone, Administration guides only for administrators. Each user sees only the guides for what their role allows. The navbar **? Help** menu lists the guides for the page you are on. Print / save as PDF from any guide.
- **Modules**: the sidebar has one collapsible section per installed module (*Baak Songjom · Securing Remote Host*, *Baakkalap · Accessing Remote Host*) plus *Administration*, common to all. Folded sections are remembered per browser.
- **Per-module roles**: the role editor groups permissions by module (one card each, with an *all of this module* switch), so a role can be limited to one module or to some options of it.

- **Notification bell** (top right): each user's own events, coloured by severity (critical and approval requests red, warning amber, info blue, success green), unread count, mark read, full list with a severity filter.
- **About (i)**: version, installed modules and *Developed by* links, from the navbar or the version text in the sidebar.
- **Server and Docker widgets** on the dashboard (permission `system.view`, live every 15 s): OS, hostname, IP addresses, public IP, uptime, CPU / memory / root storage with total and use %, Docker version, running and stopped containers and every container's CPU, memory and storage. **Resource alerts**: critical bell + email when CPU, memory or root storage reaches a set % (default 80 %, *Settings → Server monitor*), repeated hourly while it lasts, and a notice when it is back to normal.

**Baak Songjom: bulk agent install (3.8.0), details in §8.5**
- *Hosts → Bulk enrollment* downloads one-time tokens for many hosts; the Windows tool `tools/ruddho-bulk-agent` installs and enrolls the agent on all of them over SSH with your sudo account, also on hosts that cannot reach the portal yet.

**Android app (portal 3.6.0+ and app 1.2.0), details in §21**
- **Push notifications** (app 1.1.0, portal 3.6.0): every bell notification of the signed-in user (critical, approvals, warnings, info) also pops up on the phone, with sound for critical and approval ones; a tap opens its page. *Instant* (checks every 30 s) or *every 15 minutes* (saves battery), chosen in the app menu; phones are listed and removable under *Account*.
- **App 1.4.0** (portal 3.45.0): **stays signed in until you sign out yourself**; an expired portal session is renewed by the app with its device token. §21.9.
- **App 1.3.0**: **updates itself from your portal**, like the agent: the portal serves the newest APK, the app checks at every start and every 6 hours, downloads it, checks its SHA-256 and installs it (Android asks one tap the first time; on Android 12+ later updates install without a question). §21.8.
- **App 1.2.0**: notifications arrive reliably while the app is closed (watchdog alarm, restart after swipe-away, battery question at sign-in, status screen with *Battery settings* / *App settings*); the app is now called **Baak SHOILI** on the phone.
- **`baaksal-1.2.0.apk`**: type the portal address once, then the whole portal (every module, Administration, dashboard, bell) runs in the app. Sign-in stays until you sign out (app 1.4.0+, §21.9).
- **Google sign-in** opens in the phone's browser (Google blocks it inside apps) and comes back to the app with a one-time code; password sign-in works in the app itself.
- **Self-signed certificate**: the app shows its SHA-256 fingerprint once; after *Trust* it accepts exactly that certificate (pinned per address).
- **Downloads** (CSV exports, backups, session logs, SFTP files) are saved in *Downloads/Baak SHOILI* with *Open* / *Share*; **uploads** (CSV import, restore, SFTP) use the phone's file picker.
- **Phones in any browser too**: menu button with a slide-in sidebar, compact navbar, wide tables scroll sideways; **key bar** under SSH (Esc, Tab, Ctrl, Alt, arrows, Home/End, PgUp/PgDn, `| / ~ -`, Paste) and RDP / VNC / WinBox (also Win, Del, Enter); on RDP / VNC a tap clicks, a long press right-clicks, and the keyboard button opens the phone keyboard.

**Baak Shutro (module 4), details in §22**
- **Tasks** with a unique **Taskid** (`T-00001`, …): Stakeholder (drop-down), Agenda, Status (Pending → In Progress / On Hold / Completed), Priority matrix (the four Eisenhower squares), Priority weight 1–5, Lead (any user), Details, Reference, Start time, Deadline, Reminder; Created time (UTC+6) and Created by are filled in by the portal. Dates are shown as `DD-MMM-YY` (e.g. `06-Dec-26`) with a pop-up calendar.
- **Updates**: any number of timestamped notes per task (who and when kept); each can be edited or deleted later, keeping who changed it last. Every field change is kept in the task's **History**.
- **Emails** (each event on / off with its own cc / bcc and subject): new task or new lead (to the lead), update added / edited / deleted, field changed (*previous → current*), task completed (every field in a clean table), reminder. **Bell and phone app per event (3.24.4)**: the *Bell / phone app* column of the same table sends each event as a bell notification, which the Android app shows as a phone notification. Tick it for the event's own people (the *To* column) and choose roles, user groups or users who also get it (Ctrl / Shift + click for several; the line under the list shows the choice). The person who made the change is skipped. Stored in the setting `shutro_mail` as `push` and `push_to` per event (`mail.push_targets()`, called from `mail._send()` before the email on / off check).

**Scheduled task-list emails**: chosen statuses, priorities, leads and stakeholders, on chosen days at a chosen time.
- **Reminder box** at the reminder time, for the lead, on every portal page and in the Android app (bell → phone notification): Agenda, Stakeholder, **Complete** or **Postpone** 5 / 10 / 15 / 30 min / 1 h / 3 h (15 min preselected); it comes back after the postponed time.
- **My dashboard**: the tasks you lead first, then the rest (stakeholder, agenda, status, priority, lead, start, deadline); add any number of **boards** (widgets) with four columns by priority, or columns by lead / status / stakeholder, sortable by any field, **resizable**, cards **movable by drag and drop** between columns. **Eisenhower matrix** page with drag and drop between the squares.
- **Stakeholder Management**: a typed-in list, CSV import / export, and API sources (URL or a pasted `curl` command, JSON or CSV, pulled on demand or every N minutes).

**Baak Boraddo (module 3), details in §20**
- **Number pools**: allowed prefixes with their number length (e.g. `09609` and 11 digits = `09609000000`–`09609999999`); every number starts Free.
- **Search**: prefix | field 1 | field 2: both fields = range, one field = whole or partial match; status counts; filter boxes per column (number, status, client, by, on, remarks); 50–500 per page.
- **Book / allot in bulk**: select one, many or all results and change status, client, by, on and / or remarks; held as a change request until an approver approves (email link + red bell). The approver may edit the values; requester and approver are each notified after the decision. Numbers in a pending request are locked.
- **History** per number, **CSV import** (ranges, dry run, becomes one request) and **export** (any search or every booked number), backup section.

**Baakkalap (module 2), details in §17**
- **SSH in the browser**: xterm.js colour terminal (`xterm-256color`), resizes with the window. **Selecting text copies it** to the clipboard, the **right mouse button pastes** (Ctrl+Shift+V or Ctrl+V paste too).
- **Server memory per tab**: every console tab shows how much RAM its session takes on the portal server.
- **SFTP** file browser beside the terminal (on by default): browse, upload (button or drag and drop), download, rename, new folder, delete.
- **RDP and VNC** in the browser through Apache Guacamole (`guacd`): mouse, keyboard, clipboard box, Ctrl+Alt+Del, full screen, resize.
- **Tabs**: several sessions at once in a tab bar above the screen; the selected tab is filled with the brand colour, the others are grey; a dot shows connecting / live / ended.
- **Idle timeout**: a session closes after 15 minutes without keyboard or mouse input (Settings).
- **Session logs**: per SSH session, file `<hostname>-<YYYYmmdd-HHMMSS>.log` in portal time (UTC+6); view, download (plain text or raw with colours), export several as a zip; rotated by age and count (Settings).
- **Active sessions**: count and list (dashboard card and *Sessions & logs*); admins terminate any session.
- **My credentials**: each user saves logins (password or SSH key), encrypted per user; nobody else can see or use them, administrators included.
- **Hosts, host groups & access, CSV import / export** like Baak Songjom; grants per role / user group / domain / user with view, connect or manage, per protocol.

**Baak Songjom (module 1)**
- **Global baseline rules (3.30.0, §10.3a)**: rules for `BR_BASE_TOP_IN` / `BR_BASE_TOP_OUT` set once under *Baak Songjom → Global baseline* and enforced on every host, new ones included; per host they can be switched off or moved only with `ruddho.baseline.override`.
- **Login**: local email + password accounts, a break-glass admin, and optional Google sign-in. A superadmin decides which emails or domains may use Google.
- **RBAC**: a permission catalogue and editable roles (Admin, Network Operator, Policy Editor, Viewer, Remote Access User).
- **Target hosts**: add a server by name and IP, then enroll its agent with one command. The Hosts page has a search box that filters on any text (name, IP, group, policy, agent version, status, hostname, OS).
- **Whitelist policies** (called *profiles* before 2.0; URLs, permission keys and CSV kind names still say `profiles`): each rule has source IP\*, source port, destination IP, protocol\*, destination port\* (\* = required for tcp/udp), date (defaults to today), a **reference\*** (ticket / change request / reason), and a table and chain. Profiles can be renamed (chain names on the hosts stay the same).
- **Sub-chain per profile**: a profile becomes `BR_<PROFILE>_<IN|OUT|FWD|PRE|POST>`, and the built-in chain jumps to it. One host can carry many profiles.
- **Rule comments**: every rule is tagged `/* On 2025.04.16, by shahriar.kabir, <reference> */`, using the email of whoever added the rule, without the domain.
- **User groups**: put users in groups (like host groups); a group can carry a role, and grants, approvers and profile editors can name a group.
- **Who-pickers**: wherever you give access (host, host group, profile, profile editors, role approvers) a drop-down lists the existing roles, user groups, domains and users, with *Custom…* for a new value.
- **Per-profile editor ACL**: roles, user groups, emails or domains an admin allows to edit (and rename) that profile.
- **Scoped access (host groups + grants)**: let a role, a person or a domain view / apply / edit only some profiles on some hosts or host groups, without host-management rights (§10.6).
- **Per-object access**: every host, host group and profile page has a *Who can access* card: give a role, email or domain **view only**, apply or edit on just that object (e.g. view a host and all its profiles, but edit only one of them).
- **Approval workflow**: a role can be bound to approvers (roles, emails or domains). Its members' firewall changes are held until an approver accepts them from the emailed link; the email carries the change list, the iptables difference and the complete expected `iptables-save`.
- **Interfaces**: each rule can be limited to an in interface (`-i`) and / or out interface (`-o`); blank = any interface.
- **Disable instead of delete**: switch a profile off on one host, or on every host, and switch it back on later.
- **Auto-push**: edited profiles reach their hosts automatically after a quiet period (default 5 minutes), or immediately with *Push*.
- **Personal dashboard**: each user chooses widgets (summary counters, hosts, host groups, firewall events, profiles), their scope and layout.
- **Per-host baseline**: accept rules for the portal IP, loopback, RELATED,ESTABLISHED and (optionally) ICMP at the top of INPUT, plus a default DROP kept as the last INPUT rule.
- **GeoIP in whitelist policies** (3.21.0, agent 1.15.0): a rule can accept sources only from chosen countries (e.g. `BD, SG`); country lists are downloaded, refreshed and loaded on the hosts as ipsets automatically.
- **Comparison report of script runs** (3.22.0): one email with a table, a row per script and a column per host; *Compare* view on the results page. Preset scripts have CSV import / export.
- **Move the portal to a new name without re-enrolling agents** (3.22.0, agent 1.16.0, `reconfigure.sh --prepare`).
- **Import / export CSV on each list page** (3.21.0): Hosts, Whitelist policies and Host groups each have an *Import / export* button: export all, the rows shown or the ticked rows; import several files at once.
- **Host details** on the host page (3.20.0, agent 1.14.0): interfaces with IP/CIDR, CPU cores, memory and storage with usage %.
- **Modules switched on / off in the portal** (3.20.0): Settings → Modules, no installer question.
- **Run preset scripts on many hosts / host groups at once** (3.19.0), results page and email (one per host or a section per host).
- **Several roles per user** and user groups set on the Users page (3.19.0).
- **Notification rules** (3.19.0): who (user / role / user group) gets which severities for which hosts / host groups, by bell, email or both.
- **Send a message** from Settings to users, user groups or roles, as bell, email or both (3.19.0).
- **Add new policy from a host page** (3.18.0): create a policy, add its rules, apply it on that host in one click.
- **Choose your columns** on every list page (3.17.0): hide columns and change their order with the *Columns* button; saved for your user, on any browser. Every list can be sorted by clicking a column header.
- **Multi-value host filters** in both modules (3.16.0): comma = any of several values, *Filter by* drop-downs per column.
- **Interfaces** per host on the Hosts list (3.15.0, agent 1.13.0).
- **Policies**: search box, apply a policy on several hosts from its own page (3.14.0).
- **Preset scripts** (3.13.0): write scripts once, run them on any host from its page; host tools open in a popup.
- **Bulk actions** (3.12.0): tick several hosts / policies and delete them or change their groups at once.
- **Duplicate** policies, rules and hosts; **sortable** host lists in both modules (3.11.0).
- **Run command** (3.10.0): any shell command on a host from its page, output shown, audited.
- **Network tools per host** (3.9.0): *ifconfig*, *route -n* (from the agent) and *ping -4* (from the server); *SSH / RDP / VNC* buttons open the host in Baakkalap.
- **Readable rules**: *iptables -nvL* button on each host (live from the agent, with packet / byte counters), next to the raw *iptables-save*.
- **Firewall events search**: free-text search over host, IP, event type, message, who and details.
- **Trusted HTTPS**: `letsencrypt.sh` gets a free Let's Encrypt certificate (no browser warning) and renews it; agents 1.10.0+ follow a certificate change by themselves.
- **Animated favicon**: বাক between pulsing audio-wave bars, like the login logo.
- **Agent self-upgrade** (agent 1.9.0+): agents notice a newer agent version on the portal and upgrade themselves (download, sha256 check, test run, restart in place, automatic rollback if the new version fails).
- **Agent watchdog**: checks iptables every 3 seconds and reports flushes, disables, outside changes and a stopped or disabled agent within seconds, naming **who did it** (auditd login user, sudo log, logged-in users). If INPUT has no catch-all DROP for 10 minutes, it restores the last good rules.
- **Email alerts** use an admin-defined subject and body template (Settings), with times in your time zone.
- **Themes**: each user picks System, Light, Dark or Midnight from the navbar.
- **Email alerts**: sent through SMTP to configured addresses and to every user whose role has `alerts.receive`.
- **Full audit log** of every action in the portal.
**Windows app (portal 3.46.0+, app 1.0.0), details in §24**
- **`BaakSHOILI-Setup.exe`** for Windows 10 / 11, downloadable from GitHub (`portal/app/static/app/windows/`) or the portal's *Account* page; installs per user without administrator rights. The whole portal in its own window, like the Android app.
- **Runs in the notification area (system tray)**: closing or minimizing keeps it running next to the clock; starts hidden with Windows (on by default).
- **Windows notifications** for every bell notification (Instant every 30 s / every 5 minutes / off); a click opens its page.
- **Stays signed in** until you sign out (device token, §21.9), **updates itself from your portal** (SHA-256 checked, silent), Google sign-in through the default browser, trust-once certificate fingerprints.

- **CSV import / export** of hosts, host groups and profiles (Excel / LibreOffice friendly, dry run first).
- **Backup & restore**: full or partial portal backups (download, stored on the server, automatic every N hours), merge or replace restore with dry run, plus `backup.sh` / `restore.sh` for the whole server (database dump, `.env`, certificates) with a nightly cron option (§16).

## 2. Version log

| Version | Date | Changes |
|---|---|---|
| **3.46.0** | 2026-12-20 | **Windows 10 / 11 app 1.0.0** (`windows-app/`, §24): **`BaakSHOILI-Setup.exe`** in the repository at `portal/app/static/app/windows/` (download it from GitHub or from *Account* on the portal), per-user install without administrator rights. The whole portal in an Edge WebView2 window with the same `window.BaakSALApp` bridge as the Android app; **minimizes / closes to the notification area** and keeps running, **starts hidden with Windows**; **Windows notifications** for the bell (same device token and `/api/app/notifications` as Android; Instant 30 s / 5 min / off; click opens the page); **stays signed in** with `POST /auth/app/resume` (3.45.0); Google sign-in through the default browser and `baaksal://`; trust-once certificate fingerprints; **self-update from the portal** (`GET /api/app/version?platform=windows`, SHA-256 checked, silent installer `/S /UPDATE`, every start + 6 h). Portal: `app_api.py` (`?platform=windows`, `app_downloads()`), `static/app.js` (push registration and app menu button for both apps, download hand-over Android only, `in-desktop-app` class), `static/sutra-console.js` (no phone key bar in the Windows app), *Account* page lists phones and PCs and has download buttons for both apps. No database change. |
| **3.45.0** | 2026-12-20 | **The Android app stays signed in until you sign out yourself** (app **1.4.0**, §21.9). Before, the app signed itself out after `BAAKNET_SESSION_HOURS` (default 8) without use, because its login is the portal's normal login cookie. Now, when the app lands on the sign-in page while it holds the phone's device token (the one it uses for push notifications, §21.7), it posts the token to the new **`POST /auth/app/resume`** and gets a fresh login, back on the page it wanted. The app is signed out only when the user signs out by hand (*Sign out* or the app menu's *Sign out and clear app data*: `/logout` now also removes that phone from the user's list, so its token stops working), when the phone is removed under *Account → Phones*, or when the user is deactivated. Browser sessions are unchanged. Audit: `login` / `app-resume`, `app.device.signout`. Changed: `app_api.py` (`device_from_token()`, `app_resume()`, `forget_session_device()`, `register_device()` remembers `session["app_dev"]`), `auth.py` (`/logout`), `android-app` 1.4.0 (`MainActivity.resumeIfSignedOut()` / `signOutPage()`), `static/app/baaksal.apk` + `version.json` (phones on 1.3.0 update themselves). No database change. |
| **3.44.1** | 2026-12-20 | **Baak Shutro: bulk delete of stakeholders.** On *Baak Shutro → Stakeholders* every row has a tick box (permission `shutro.stakeholders`); the top box ticks everything the search box currently shows, so *search → tick all → Delete selected* removes a whole group (e.g. one API source's clients). Stakeholders used by tasks are switched off instead of deleted, as with the single delete. Audit `shutro.stakeholder_bulk_delete`. No database change. |
| **3.44.0** | 2026-12-20 | **Baak Boraddo: status list you can edit, new status Reserved, no request limit for a superadmin** (§20). (1) The **Status** values are now a list in *Baak Boraddo → Settings → Number statuses* (superadmin only): rename, colour, **add** (e.g. *Quarantine*) and **remove** (only when no number has it). New default list: Free, Prebooked, **Reserved**, Allotted, Discontinued. *Free* is built in. The search, filters, sorting, change form, CSV import / export, API sources and the dashboard card all follow the list; requesters without `boraddo.status_all` can still ask only for Free and Prebooked. (2) **A superadmin is not bound by *Most numbers in one request***: bulk changes from the search (including *Select all N results*), CSV imports (also ranges of any size per line, before 100,000) and change requests take any number of numbers; everybody else keeps the limit (Settings; default 10,000). Setting `boraddo_statuses` (JSON); audit `boraddo.statuses`. No database change. |
| **3.43.3** | 2026-12-13 | **RESOLVED emails have a green banner.** The HTML part of a *RESOLVED* email (§10.4) now shows a **green** banner labelled *RESOLVED (was CRITICAL)* / *(was WARNING)* and a green *What to do* box, instead of the red / orange alert style. The subject stays the alert's subject, so it still lands in the same mail thread. Only `core.html_body()` changed; no database or agent change. |
| **3.43.2** | 2026-12-13 | **Settings: a stale page can no longer switch a setting off.** *Administration → Settings* saved every on/off switch that was missing from the posted form as **off**. A page opened before an upgrade (cached tab) does not have the newer switches (for example *Email RESOLVED when an alerted problem is fixed*, 3.40.0), so saving it silently turned them off and the RESOLVED emails stopped while the bell still turned green. Every switch now sends a marker (`has_<key>`); a switch without it is left as it is. If RESOLVED emails are missing: Settings → *Email RESOLVED...* must be on, then check *Email delivery* (last emails) and the host mute (§10.4a). No database change. |
| **3.43.1** | 2026-12-13 | **Safer HTTPS certificate upload** (§6.1 B; after a user's agents went offline once the wildcard certificate was installed). Before installing, the portal now (1) verifies the certificate and the chain it will send against the public root certificates and refuses one that would not verify (a missing intermediate is the usual reason; tick *Install even if it does not verify* only for a company / private CA), (2) prefers the cross-signed intermediate (e.g. Sectigo R46 signed by USERTrust) over the same-named self-signed root, so older hosts can verify it, (3) warns when an address the portal announces to agents (`BAAKNET_PUBLIC_URL`, `BAAKNET_AGENT_URLS`) is an IP address or a name the certificate does not cover: agents using such an address go offline after the change. **Before installing a certificate**: every agent must reach the portal by a name the certificate covers (a wildcard `*.bol-online.com` does not cover `10.1.1.138`), and its host must trust the issuer (old CentOS 7 / Debian: `yum update ca-certificates`). If agents go offline anyway, press *Back to the previous certificate* (§13). No database or agent change. |
| **3.43.0** | 2026-12-13 | **Baak Songjom: Host report (CSV by email)** (§10.4b). New menu item *Baak Songjom → Host report* (`/ruddho/reports`, also a *Host report* button on the Hosts page): pick the host status (**online / offline / pending**, any mix), optionally **host groups** and / or **single hosts**, tick the **columns** you want (41 items in 6 blocks: host, agent, firewall, policies, system, baseline, e.g. Hostname, OS, Agent version, INPUT policy, INPUT has DROP, Total rules, Interfaces, CPU, Memory, Storage, Last good snapshot, Last change by, Applied whitelist policies, BR_BASE_TOP_IN / BR_BASE_END_IN / BR_BASE_TOP_OUT, Docker guard) and type one or more **email addresses**. The worker makes the CSV (one host per line) within a minute, emails it as an **attachment**, rings your bell and keeps it 30 days for download under *Recent reports*. Anyone who can see hosts may use it (role `ruddho.hosts.view` or a scoped grant: only the hosts they may see). New table `br_host_reports`, new columns `email_outbox.attach_name` / `attach_data` (added automatically); emails can now carry one text attachment. New `modules/ruddho/reports.py`, `templates/ruddho/reports.html`; new knowledge base guide *Email a report on your hosts (CSV)*. No agent change. |
| **3.42.0** | 2026-12-13 | **Install your own HTTPS certificate from Settings** (§6.1 B). *Administration → Settings → HTTPS certificate* (superadmin): upload the certificate file(s) (one fullchain file, or the server and intermediate `.crt` files in any order) and the private key; the portal checks the key, expiry and name, builds the chain, installs `portal.crt` / `portal.key`, keeps the previous pair for *Back to the previous certificate*, and the `web` container reloads nginx by itself within about 20 seconds (it now watches the two files, so `reconfigure.sh` and `letsencrypt.sh` also need no restart). The card shows the certificate in use (name, issuer, expiry, self-signed or trusted). Audit `settings.certificate`. **Needs `sudo ./install.sh` once** (the `certs` folder becomes writable for the portal; compose changed). New `tls_cert.py`. README §6.1 explains the wildcard certificate and where the files go. No database or agent change. |
| **3.41.1** | 2026-12-13 | **Baak Boraddo: more Prime numbers.** A variable part made of a **quad plus a pair** (XXXXYY, e.g. `111122`, or YYXXXX, e.g. `221111`) is now **Prime** too (before: Special). Existing numbers are re-marked once at the first start (per 1,000,000-number prefix: Prime 1,270, Special 810); a Category you typed yourself is never changed. |
| **3.41.0** | 2026-12-13 | **Baak Boraddo: Category field.** New field **Category** right after *Client name* in the number list (and in the change form, CSV, export, backup). Default **Generic**. Numbers whose variable part (the digits after the prefix, e.g. `112233` in `09609112233`) is a **repeated pair** (XXYYZZ) are **Special**; numbers made of a **triple repeat** (XXXYYY) or two equal halves (XYZXYZ) are **Prime** (Prime wins when both fit, e.g. `000000`). Existing numbers are marked once at the first start (about 990 Special and 1,090 Prime per 1,000,000-number prefix), new numbers are marked when they are created. Category can be edited like any field (bulk change with approval, CSV column `category`, filter box, sort); empty + ticked sets it back to the automatic value. Column `boraddo_numbers.category` is added automatically. Your saved column order gets the new column right after *Client name*. |
| **3.40.0** | 2026-12-11 | **Baak Songjom: several rules at once, and resolved alerts.** (1) A policy's *Add rule* form has **+ Another rule**: each click opens the fields for one more rule (table, chain, protocol, action, date and reference are copied from the rule above; *remove* takes one out). The button is now **Submit rule** / **Submit N rules** and saves them all together as **one** new policy version (one push). If one rule is wrong, nothing is saved, the message says which rule (*Rule 2: ...*) and every rule stays in the form to fix. (2) **Resolved alerts** (§10.4): when an alert's problem is fixed later (agent back *online*, DROP back, chains restored, apply ok, agent started, upgrade done), the portal sends a **RESOLVED** email with the **same subject** as the alert (e.g. `[Baak SHOILI] CRITICAL: web-01`), so mail clients show it in the same thread, to the same recipients; the alert's **bell notification turns green** (*RESOLVED · ...*, with when and by what). Events pages and host pages show **open** / **resolved** badges on alerted events. New setting *Email when an alerted problem is fixed (RESOLVED, same subject)* (on by default; the bell turns green anyway). New columns `br_host_events.alert_ref`, `resolved_at`, `resolved_by` and `notifications.ref` (added automatically). New `modules/ruddho/resolve.py`. No agent change (agent stays **1.21.0**). |
| **3.39.1** | 2026-12-10 | **Knowledge base: Baak Shutro guides updated for 3.38.0** (§23). *Arrange your task dashboard (widgets)* now covers the counters (click to filter the task list), widgets above the task list, the widget **search box** and the new **Customize** window (which counters, section order, *Default*); *Add a task* shows the optional **Co-Leads**. All pictures retaken (also the 3.39.0 Songjom list search). Only knowledge base files changed, no database change. |
| **3.39.0** | 2026-12-10 | **Baak Songjom: search in group lists and in a policy's rules.** On *Host groups & access*, every host list (new / edit host group, host group page) and policy list (new / edit policy group, policy group page) has a **search box** above it (name or IP; comma = any of several), **selected only**, **select shown** / **clear shown** and a count (*N selected of M*). A plain click now ticks / unticks one entry (no Ctrl needed); entries hidden by the search stay ticked and are saved. A **policy page** has a search box above its rules (IP, port, protocol, chain, action, comment, reference, date, created by; comma = any of several) and **Filter by** drop-downs for *Table / chain*, *Proto* and *Action*, with a *N of M rule(s)* count. Front end only (`static/app.js`, `templates/ruddho/access.html`, `group_detail.html`, `policy_group_detail.html`, `profile_detail.html`); no database or agent change. |
| **3.38.0** | 2026-12-10 | **Baak Shutro: customizable My dashboard, widget search, Co-Lead** (§22). (1) **Counters** on top of *My dashboard* are chosen per user (*Customize*): Open led by me, Mine overdue, Open co-led by me, Co-led overdue, Mine due today, Mine due in 7 days, Open created by me, Mine Urgent & Important, All open, All overdue, Pending, In Progress, On Hold, Completed in the last 7 days; click a counter to show just those tasks in the task list (again = all). (2) **Section order**: *Widgets first* (new default) or *Tasks first*, per user. (3) **Search box in every widget** (header): hides the cards that don't match, column counts show *n / total*. (4) **Co-Lead** on a task: optional, any number of users (multi-select with a filter box). Co-Leads get every email and bell the Lead gets (new task / assigned, update, change, completed, reminder, reminder box) and the Lead's rights on the task; Co-Leads added later get the *assigned* email; changes are in the history and change emails (*Co-Lead* field); placeholder `{colead}`; task list column *Co-Lead*; widgets / matrix *Led or co-led by me*; backups keep them. New table `sh_task_coleads` (created on start); preferences in `users.prefs_json` key `shutro_dash`. Module 1 search items from the same message are in the policy groups thread. |
| **3.37.1** | 2026-12-09 | **Knowledge base brought up to date with 3.34.0 to 3.37.0** (§23). Guides changed to match the pages: *Give a team access to some hosts only* and *Give a role rights on a group of policies* use the single **Hosts** / **Policies** drop-downs and the **Level**, with tips on the grant **pencil** (edit) and that grant changes by non-superadmins wait under *Approvals → Access grant changes*; *Allow a person to sign in with Google* has the required **Group on first login** and the optional role, plus the entry pencil; *Make a user group* ticks **several roles**; *Add a remote-access host* and *Open Windows (RDP), VNC, WinBox or Telnet* cover **Telnet** (port 23, not encrypted). *Approve or reject a firewall change* and *Approve or reject a number request* are now shown only to approvers (pseudo-permissions `ruddho.approver` / `boraddo.approver`, like the menus); the request guides tell non-approvers where to follow their own requests. New guide **Mute a host's notifications for a while** (3.34.0 feature). All pictures retaken: 57 guides, 104 pictures. No database change. |
| **3.37.0** | 2026-12-09 | **Access grants, approvals, user groups, allowlist** (§10.6, §10.6b, §10.8, §7). (1) **Access grants: blank means none.** The grant forms (*Host groups & access* and the *Who can access* cards) now have one **Hosts** and one **Policies** drop-down each: **-** = none, **All hosts / All policies** = everything, then groups and single items. A grant on hosts with policies **-** lets people see / manage those hosts only; a grant on policies with hosts **-** lets them view / edit those policies only; both **-** is refused. Before, an empty choice silently meant *all*. (2) **Grants are editable** (pencil on every grant row, on the access page and on host / host group / policy / policy group pages). (3) **Every grant change needs approval** (add, edit, remove), except a superadmin's: it waits under *Baak Songjom → Approvals → Access grant changes* for the approvers on the requester's role or anyone with `ruddho.approvals.manage`; the cards show it as *Waiting for approval*; emails and bell say who requested and who approved. (4) **Approvals pages only for approvers**: the *Approvals* menu (Baak Songjom) and *Change requests* menu (Baak Boraddo) are shown only to approvers; others opening the page see only their own requests (to submit, reply or follow them). (5) **Decision emails** for host changes, number requests and grant changes now carry *Requested by* and *Approved / Rejected by* (with times) on top and in the subject. (6) **User groups can carry several roles** (tick list). (7) **Login allowlist: Group on first login** (required for new entries) and optional *Role on first login* (*None* = only the group's roles, *Default role*, or a role); entries are editable (pencil). New tables `br_grant_requests`, `user_group_roles`; new columns `access_rules.default_group_id`, `access_rules.no_role` (added on start). New `modules/ruddho/grant_requests.py`, `templates/ruddho/_grant_edit.html`. Sidebar folding from the same list shipped in 3.36.0. |
| **3.36.0** | 2026-12-08 | **Sidebar: only the current module stays open.** On every page change the sidebar opens only the section of the page you are on (Baak Songjom, Baakkalap, Baak Boraddo, Baak Shutro or Administration); any other section you had expanded folds again automatically. On the Dashboard every section is folded (a user with only one module still sees it open). Before, sections opened by hand stayed open until logout. `static/app.js` no longer re-opens them; no database change. |
| **3.35.0** | 2026-12-08 | **Baakkalap: Telnet** besides SSH, RDP, VNC and WinBox (§17.7). New protocol `telnet` (default port 23, new host field **Telnet port**, CSV column `telnet_port`, backup). It opens in the same xterm.js terminal tab as SSH: colours, copy / paste, session log, idle timeout, leave and come back, *Terminate*, *Sessions & logs*; no SFTP. With a saved login or a typed user name / password the portal answers the host's `login:` / `Password:` prompts once; otherwise you type them in the terminal. Telnet is **not encrypted** (the dialog says so). Hosts list, host pages, the *Open ...* buttons on Baak Songjom host pages and grants offer **TELNET**; roles with `sutra.connect` get it at once, existing scoped grants only when an admin ticks TELNET on them. New `modules/sutra/telnet_ws.py`, column `sutra_hosts.telnet_port` (added on start). |
| **3.34.0** | 2026-12-08 | **Baak Songjom: mute a host's notifications** (§10.4a). Host page → new card **Mute notifications**: anyone who may edit the host (role permission `ruddho.hosts.manage`, or an access grant with *manage host*) mutes that host **for themselves, for another user or for everyone**, for 1 hour / 4 hours / 8 hours / 1 day / 3 days / 1 week or until switched off, with an optional reason. While muted, that host's emails and bell notifications (agent alerts, offline, apply results, `CHANGE`, `APPROVED`, `REJECTED` mails, notification-rule targets) skip those people, or go to nobody when muted for everyone. Events are still recorded on the host page. `APPROVAL NEEDED` requests to approvers are never muted. A bell-slash badge shows on the host page and in the hosts list; **Unmute** ends it early, expired mutes end by themselves. Audit `host.mute` / `host.unmute`. New table `br_host_mutes` (created on start), new `modules/ruddho/mutes.py`; no agent change (agent stays **1.21.0**). |
| **3.33.0** | 2026-12-08 | **Knowledge base: animated step-by-step guides, Administration guides only for administrators** (§23). Every guide now opens with an **interactive animated walk-through**: press *Show me how* and a pointer moves to each control on the real page, the camera zooms in, the control is spotlighted with its step number, text is typed into the boxes, drop-downs open and pick the value, tick boxes get ticked and buttons are clicked, while the step's text is shown underneath. Play / pause, previous / next step, a dot per step to jump, speed (slow / normal / fast), zoom on/off, keys (space, ← →); at the end *Watch again* or *Try it now*. The play button next to each step in *All steps at a glance* jumps there. Guides stay role-based (same permissions as the page). **Administration**: the four guides for everyone (sign in, my account, bell, dashboard widgets) moved to a new **Getting started** section (`/kb/start`, in the *? Help* menu); the *Administration → Knowledge base* link and `/kb/admin` are now only for users holding an Administration permission whose guide they may see. New guide **Ask the requester, reply, or change a waiting request** (Baak Boraddo, 3.31.0 feature). Pictures are now clean screenshots plus `<slug>.json` (position, kind and example value of each step's control), the marks are drawn by the page (`static/kb-player.js`, `.kbp-*` styles); 56 guides, 102 pictures. No database change, no new permission. |
| **3.32.0** | 2026-12-08 | **Baak Songjom: policy groups** (§10.6a). Policies can be put in **policy groups** (like host groups), on *Baak Songjom → Host groups & access* → **Policy groups**, on the new policy group page (`/ruddho/policy-groups/<id>`) or on a policy page (*Policy groups: … Change*). An **access grant** can now target **a policy group**, so a role, user group, user or domain gets view / apply / edit on every policy of the group (on all hosts, a host group or one host); a policy added to the group later is covered at once, one taken out is no longer covered. The host page and host group page access cards offer *on policy group X* too; a policy page lists grants on its groups as inherited. *Whitelist policies* shows group badges and has a **policy group** filter. *Duplicate* copies the groups. Deleting a policy group deletes the grants on it (policies stay). Backups (section *groups* / *grants*) include policy groups. New tables `br_policy_groups`, `br_policy_group_members` (created automatically), `br_access_grants.profile_scope` gains the value `group`. No new permission (managing groups needs `ruddho.access.manage`, as host groups), no agent change. New knowledge base guide *Give a role rights on a group of policies*. |
| **3.31.0** | 2026-12-08 | **Baak Boraddo: who may request which status, and talk before the decision.** A requester without the new permission `boraddo.status_all` (the built-in *Number Booking User*) can only request **Free** or **Prebooked**: the Status list shows only those, and Allotted / Discontinued are refused in change requests, CSV imports and edits. *Number Approver* and *Admin* get `boraddo.status_all` once (superadmins always have it); an approver can still set Allotted when approving. On a pending request an approver can **Ask the requester** a question (email + bell to the requester; the request shows *question to the requester* and stays pending), the requester can **Reply**, and until it is approved the requester can **edit** the request: the values for all numbers, the note, and take numbers out (tick *Remove*, *Save changes*); the approvers get an email + bell with what changed. The conversation and every edit are listed on the request page and in the audit log (`boraddo.query`, `boraddo.reply`, `boraddo.request_edit`). New table `boraddo_request_msgs`, column `boraddo_requests.awaiting`. **Baak Shutro**: the new-task / new-Lead email lists every field that has a value (now also *Last changed* and *Completed*) **and every update added so far**, oldest first. |
| **3.30.0** | 2026-12-08 | **Baak Songjom: global baseline rules** (§10.3a). New page *Baak Songjom → Global baseline* (`/ruddho/baseline`, also linked from *Administration → Settings*): rules added there go into `BR_BASE_TOP_IN` (INPUT) or `BR_BASE_TOP_OUT` (OUTPUT) of **every host**, the hosts there now and every host added later, right after the portal rule and above each host's own baseline rules and policies. Add / edit / delete / on-off / reorder there reaches all hosts at once (new desired revision; held hosts get it in their approved rules too). On a host page global rows carry a blue **global** badge; users with the new permission **`ruddho.baseline.override`** may switch one off or move it for that host only, and the Global baseline page lists those hosts with **Enforce on all hosts** to take it back. Managing the list needs the new permission **`ruddho.baseline.global`**. The built-in Admin role gets both once. A host's own baseline rules can no longer be moved above the enforced global rules. Setting `ruddho_global_base`; no database or agent change (agent stays **1.21.0**, global rules need **1.20.0+** like own baseline rules). New `modules/ruddho/global_baseline.py`, `templates/ruddho/baseline_global.html`; new knowledge base guide *Enforce a rule on every host (global baseline)*. |
| **3.29.0** | 2026-12-07 | **Knowledge base: picture guides (SOPs) for every module** (§23). New sidebar link *Knowledge base* in Baak Songjom, Baakkalap, Baak Boraddo, Baak Shutro and Administration, and a navbar **? Help** menu (*Guides for this page*, *Knowledge base: all guides*). 53 guides with 94 annotated screenshots: Administration 13 (sign in, my account, bell, dashboard widgets, allow logins, add a user, create a role, user groups, email settings, send a message, modules on/off, backup, audit log), Baak Songjom 16 (add a host, enroll the agent, create / apply / edit a policy, check a host, baseline, request and approve changes, events, run a command, preset scripts, access, CSV, bulk enrollment, GeoIP), Baakkalap 8 (add a host, save a credential, SSH session, SFTP, RDP / VNC / WinBox, end other sessions, session logs, access), Baak Boraddo 8 (search, book, approve, number history, import, export, prefixes and approvers, API sources) and Baak Shutro 8 (stakeholders, add / update / edit a task, dashboard widgets, matrix, reminders, email settings). Each guide shows who can do it (roles), what you need first, numbered steps beside the picture, the result, tips and related guides. A guide is shown only when its module is on and the user holds one of its permissions (the same permissions as the page itself; no new permissions). New `portal/app/kb/` (catalogue in Python), `templates/kb/`, `static/kb/<module>/*.webp` and the picture tool `tools/kb-screens/capture.py`, which rebuilds every screenshot from a test portal. |
| **3.28.0** | 2026-12-07 | **Baak Shutro emails and stakeholder details.** `{lead}` in an email subject is now the Lead's **name only** ("New task for Tasnif Khan"; `{lead_email}` gives the address). Each event gets an editable **email intro** under its subject in *Shutro → Settings* (several lines, e.g. "Dear Mr. {lead},⏎The following task is for your lead:"), shown above the task table; placeholders `{lead}`, `{lead_email}`, `{taskid}`, `{agenda}`, `{stakeholder}`, `{status}`, `{deadline}`, `{creator}`, `{by}`. Stakeholders get **Description 2** and **Description 3** (typed in, CSV columns `description2`, `description3`, API sources *Description field2 / field3*). Tasks get **Additional Information** after *Details*: choosing a stakeholder fills it with that stakeholder's descriptions 1–3, one per line (empty ones skipped); it can be edited, is never overwritten once you typed in it, is in the change history and every task email. New columns `sh_stakeholders.description2/3`, `sh_tasks.additional_info` (added automatically). |
| **3.27.4** | 2026-12-07 | **Baak Boraddo field names**: *Date* is now **Act. Date** (activation date) and *On* is now **Updated On** everywhere on the pages (Search & book columns and filters, bulk change, requests, number history, API field mapping). Only the names changed: stored values, URLs and the CSV export header (`on`, `date`) stay the same, and CSV import also accepts `updated on`, `act. date`, `act date`, `activation date`. |
| **3.27.3** | 2026-12-07 | **Sort Search & book by any column.** Click a column header (Number, Status, Channel, Client, By, On, Shortcode, CDR name, Rate, Date, Address, Credit limit, History, Remarks) to sort the whole result, click again to reverse; the arrow shows the sort. Sorting is done by the database over all matching numbers (not only the page shown), keeps the search, filters and page size, and also applies to *Export this search*. Numbers (Channel, Shortcode, Rate, Credit limit) sort as numbers, Status in the order Free → Prebooked → Allotted → Discontinued, and empty values always go last. URL parameters `sort=<field>&dir=desc` (`pool.Search.sort/desc`, `_order()`; `_py_key()` while a pool is still being generated). |
| **3.27.2** | 2026-12-07 | **Pull API sources every X days at a set time.** Boraddo API sources and Shutro stakeholder sources get a *Schedule* choice: *every N minutes* (as before) or **every X days at HH:MM** (portal time zone, e.g. daily at 02:00, every 7 days at 23:30). The first run is at the next such time; a source still running is not started twice; if the worker was down at that time, the run starts as soon as it is back the same day. The list shows *daily at 02:00* / *every 3 days at 20:00*. New source fields `sched`, `every_days`, `at_time`, `last_sched` (`apiclient.sched_from_form()`, `days_due()`, `anchor()`, `sched_label()`, template `_api_sched.html`). |
| **3.27.1** | 2026-12-07 | **Fix: a big API source no longer hangs the portal (504 Gateway Time-out).** *Run now* used to read every page inside the web request, which blocked the whole portal until it ended. Runs now go to the **worker, page by page**: each page is applied and its place saved in the same commit, the list shows *running: page N of M* with a progress bar, **Stop** ends a run after the current page and **Continue from page N** carries on (a run interrupted by a restart continues by itself). Direct mode keeps one approved request per run that grows page by page; approval mode makes a request every *Most numbers in one request* numbers. **Test** reads only the first 5 pages. Baak Shutro stakeholder sources: *Pull now* and scheduled pulls also run in the worker page by page; *Test* reads at most 5 pages. Job state in the settings `boraddo_api_job:<id>` / `shutro_src_job:<id>`. |
| **3.27.0** | 2026-12-07 | **IPTSP API for Baak Boraddo numbers and Baak Shutro stakeholders** (built to the *IPTSP API Integration Guide*, §20.4c and §22.6). API sources (both modules) get a **Credentials** box (Basic auth user + password and an API key sent as `X-API-Key`, encrypted, never shown again or logged, never in the URL), **query filters**, **reading all pages** (page / per_page up to 200, until `pagination.total_pages`), **retries** for network errors and 5xx only, plain messages for 401/403/404/405/409/422/500/503, HTML error pages and `success: false`, and a **Check connection** button (health URL). **IPTSP preset**: numbers.php with the field mapping (status, channel, cdr_name, rate, activation_date, address, credit_limit, remarks) and the status values `active=allotted`, `inactive=discontinued`; for stakeholders the client names from `cdr_name` with the address as description. Boraddo: new *Status values* map, `+880…` numbers matched, numbers that come more than once take the values their records agree on (disagreeing fields are left unchanged and reported). New shared `portal/app/apiclient.py` and `templates/_api_conn.html`. |
| **3.26.0** | 2026-12-06 | **Brand in the Baak BAComm style.** বাক is now a vector drawing (the same glyph and 9 audio-wave bars as Baak BAComm) instead of text in the Noto Sans Bengali font, so it looks the same on every device and needs no web font: login logo, navbar logo, About window and the animated favicon. Login logo: **SHOILI** in Inter ExtraBold, the *by* line in JetBrains Mono, a thin rule, and *System Hardening, Orchestration, Inventory & Lifecycle Integration* in Cormorant Garamond with the S-H-O-I-L-I initials in bold and a cyan &. The quote *“Every port guarded, every change accountable.”* is white semibold like Baak BAComm. All texts are unchanged. New `templates/_brand.html` (macros `baak_mark()` and `baak_logo()`). |
| **3.25.3** | 2026-12-06 | **Fix: the bell list on a phone** (and in the Android app) ran off the left edge of the screen. On narrow screens it now spans the screen width just under the navbar, with its own scroll (`app.css` `.bell-menu.show`, `--bell-top` set by `app.js`). |
| **3.25.2** | 2026-12-06 | **Android app 1.3.0 updates itself from the portal** (§21.8). The portal now serves the newest APK (`portal/app/static/app/baaksal.apk` + `version.json`, built by `android-app/build.sh PUBLISH=1`), and the new public endpoint `GET /api/app/version` tells the app about it. The app checks at every start and every 6 hours, downloads the APK, checks the SHA-256 and installs it with Android's PackageInstaller. The first time it asks for one tap; on Android 12+ later updates install without a question. App menu: *App update…* (*Check now*). Phones on 1.2.0 or older need 1.3.0 installed by hand once |
| **3.25.1** | 2026-12-06 | **Unattended upgrades**: the installer's module question waits **5 seconds**; no answer (or Enter) installs **all** modules, so `sudo ./install.sh` runs to the end without anyone at the keyboard. On an upgrade that times out, modules this server did not run before start switched off in the portal (Settings → Modules), as with `-y`. Change the wait with `BAAKNET_MODULE_WAIT=30 sudo -E ./install.sh`; `--modules` and `-y` still skip the question. |
| **3.25.0** | 2026-12-06 | **Docker guard: published container ports follow the host's allow lists** (agent **1.21.0**, §10.3). Docker publishes ports through nat PREROUTING and filter FORWARD, so INPUT (and every policy) never sees them and a published port (e.g. a MySQL container on 3306) was open to the whole internet even with the default DROP. New switch on the host page → *Baseline*: **`BR_BASE_DOCKER`**, first in `DOCKER-USER`, lets a published port be reached only by the portal, your `BR_BASE_TOP_IN` own rules, the INPUT policies' sources and the ports you list as *open to everyone* (e.g. `14135/tcp` for the portal's own web port); everything else DNAT-ed to a container is dropped. Off by default. Columns `br_hosts.base_docker` / `base_docker_open` are added automatically. Troubleshooting rows for a lost portal after `iptables -F` or a reboot. |
| **3.24.4** | 2026-12-06 | **Baak Shutro task events reach chosen roles in the bell and the phone app.** On *Baak Shutro → Emails & schedules* every event (new task / new lead, update added / edited / deleted, field changed, completed, reminder) has a **Bell / phone app** column: a tick for the event's own people (lead, or lead and creator) and a list of roles, user groups or users who also get it, e.g. *Role: Task Manager*. The bell works even with the event's email switched off; whoever made the change is not notified. Before, only a new task, a new lead and the reminder rang the lead's bell. **Installer banner** now reads *Baak SHOILI* (it still showed the old *Baak SAL* letters). |
| **3.24.3** | 2026-12-06 | **Each module has its own email From address and subject prefix.** New Settings section *Email per module: From and subject prefix* with a From address and a subject prefix for Administration (Send a message, server alerts, test email), Baak Songjom, Baakkalap, Baak Boraddo and Baak Shutro (only running modules are shown). An empty From uses the SMTP From; the prefix defaults to `[Baak SHOILI]`, can be changed (e.g. `[Baak Shutro]`) or emptied for no prefix. Baak Shutro's own *Emails & schedules* page has the same two fields. The host email subject template got the placeholder `{prefix}` (new default `{prefix} {severity}: {host}`; a saved template still equal to the old default `[{app}] {severity}: {host}` follows it). *Send test email* takes a module, and the outbox list shows each email's module. Column `email_outbox.module` is added automatically. |
| **3.24.2** | 2026-12-06 | **Policy edits reach their hosts right away.** Adding, editing, deleting, duplicating or moving a rule of a policy now pushes the new version to every host that has the policy at once (no *Push* button needed; the agents apply it on their next poll, ~15 s). New setting **Push policy edits to all hosts of the policy right away** (Settings → Notifications, on by default); with it off, the older *auto-push after N quiet minutes* / manual *Push* applies. Policies changed by CSV import or restore go out on the worker's next run. Changes by a role that needs approval are held in the host's change request, as before. Agent unchanged (1.20.0) |
| **3.24.1** | 2026-12-06 | **Fix: a rule address typed as `0.0.0.0` now means any address.** It used to be stored as the single address `0.0.0.0` (iptables reads it as `0.0.0.0/32`), so such a rule matched nothing (e.g. an RTP rule `udp 10000:60000` from `0.0.0.0` dropped every RTP packet at the default DROP). The portal now saves `0.0.0.0`, `0` or `0.0.0.0/32` as `0.0.0.0/0`, corrects existing rules at start, and sends `0.0.0.0/0` to the hosts at once (no push needed). Agent unchanged (1.20.0) |
| **3.24.0** | 2026-12-06 | **Every rule can ACCEPT, DROP, REJECT or RETURN** (Baak Songjom, §10.1): policy rules have an **Action** (form, coloured badge in the list, CSV column `action`, backups, duplicates), and so have your own rules in `BR_BASE_TOP_IN`, `BR_BASE_END_IN` and now also **`BR_BASE_TOP_OUT`** (OUTPUT, after the portal rule; interface = `-o` there). REJECT only in the filter table (INPUT / FORWARD / OUTPUT), DROP not in nat. Agent **1.20.0** applies the action; a policy with a DROP / REJECT / RETURN rule is **held back** from older agents (they would treat it as ACCEPT) and the host page says so. The SSH lockout warning counts only ACCEPT rules. Portal backups now also keep a rule's source countries. New column `br_profile_rules.target` (ACCEPT for every existing rule) |
| **3.23.2** | 2026-12-06 | **Every rule of `BR_BASE_TOP_IN` and `BR_BASE_END_IN` is editable** (host page → *Baseline*, §10.3): each rule has a position box and ⤒ ↑ ↓ ⤓, an on / off switch, and your own rules can be added, edited and deleted (action ACCEPT / DROP / REJECT, protocol, source, destination, in interface, ports, comment). The portal rule stays first in `BR_BASE_TOP_IN` and the default DROP stays last in `BR_BASE_END_IN`; a rule that drops everything is refused in `BR_BASE_TOP_IN`. Agent **1.19.0** builds the chains in that order (older agents only follow the on / off of loopback, RELATED,ESTABLISHED and ICMP). New column `br_hosts.base_rules_json`; kept in change requests and portal backups |
| **3.23.1** | 2026-12-06 | **Baak Songjom: move rules and policies in one click.** Every rule on a policy page and every policy on a host page has a **position box** (its number; type another number and press Enter to move it there) and **top / up / down / bottom** buttons (⤒ ↑ ↓ ⤓). **On / off switches for the baseline chains** on the host page: `BR_BASE_TOP_IN` (portal, loopback, RELATED,ESTABLISHED, ICMP) and `BR_BASE_END_IN` (default DROP, Auto / Always). With `BR_BASE_TOP_IN` off the agent (**1.18.0**) removes it and lets the portal through just before the default DROP (or keeps the chain with only the portal rule when no default DROP is placed), so it never loses the portal (§10.3). **Baak Shutro**: the Stakeholder list has **Else Other (type it)…** for a stakeholder that is not in the list (§22.2). README title now *বাক SHOILI - System Hardening, Orchestration, Inventory & Lifecycle Integration* |
| **3.23.0** | 2026-12-06 | **New module 4: Baak Shutro — Agile Task, Ticket & Workflow Tracker** (§22). Tasks with a Taskid, stakeholder, agenda, status, Eisenhower priority, weight, lead, details, reference, start time, deadline and reminder; timestamped updates (edit / delete kept with who and when); history of every change; emails per event (new task / new lead, update, change *previous → current*, completed, reminder) with on / off, cc, bcc and subject per event; scheduled task-list emails; reminder box with Complete / Postpone (web, and as a phone notification through the bell); personal dashboard with resizable drag-and-drop boards; Eisenhower matrix; Stakeholder Management (typed in, CSV, API / curl). New roles **Task User** and **Task Manager**; Admin gets every `shutro.*` permission. The installer offers it as module **4**. Emails can now carry **Cc** (`email_outbox.cc_addrs` / `bcc_addrs`). Portal backup has a `shutro` section. Sidebar: only the best-matching link of a section is highlighted. Agent unchanged (1.17.0) |
| **3.22.2** | 2026-12-06 | **The agent is now NirBAAK-agent** (agent **1.17.0**): service `NirBAAK-agent`, program `/opt/nirbaak/nirbaak-agent.py`, settings `/etc/nirbaak`, state `/var/lib/nirbaak`. Hosts running `baakruddho-agent` move by themselves after their self-upgrade (§9.1): enrollment, key, pinned certificate and rules are kept; if the new service does not come up, the old one is put back and it retries a day later. Comments on the hosts' managed rules now say *Baak Songjom baseline*, *Baak Songjom default DROP* and *Baak SHOILI portal*. **Preset scripts from files**: Import accepts any `.sh`, `.txt`, `.md`, `.py`... file (one script per file, named after the file; a `.md` gives its first code block), and the script editor has *Load from file*. |
| **3.22.1** | 2026-12-06 | **Agent 1.16.1**: works with older iptables. Hosts with iptables 1.4.20 / 1.4.21 (CentOS 7 and similar) failed every apply with *iptables -w 5 … Bad argument `5'* and rolled back; the agent now checks once which lock-wait option the host's iptables takes (`-w 5`, `-w`, or none on 1.4.7 and older) and uses it. Agents upgrade themselves; nothing else to do. |
| **3.22.0** | 2026-12-05 | **New names**: the product is now **Baak SHOILI** (*System Hardening, Orchestration, Inventory & Lifecycle Integration*) and module 1 is **Baak Songjom** (was Baak Ruddho). New login page: বাক **SHOILI** in large letters (the *SECURE, ACCESS & LOG* line is gone), the full name under the logo on one line, and *A Project of BUSINESS ADVANCED AUTOMATION KEYHOLDERS (BAAK)* above the time-zone line; navbar, About box, emails and scripts use the new names. Code keys, URLs (`/ruddho/...`), permissions (`ruddho.*`), the agent's service and paths (`baakruddho-agent`, `/etc/baakruddho`) and the iptables comments on the hosts (*Baak Ruddho baseline*, *Baak SAL portal*) stay as they are, so nothing changes on the hosts. **Installer asks which modules to install again** (it stopped in 3.20.0); the WinBox gateway is still not asked (portal setting). **Preset scripts**: a third email choice **one email, comparison table (script x host)** (a row per script, a column per host, each cell the exit code and output, cut at 4,000 characters per cell), and a **List / Compare** switch on the results page. **Preset scripts import / export**: *Import / export* button on the Preset scripts page (all, the shown or the ticked scripts; several files at once; columns `name,description,timeout,script`). **Moving the portal to a new name without losing agents**: agent **1.16.0** learns the portal's other addresses and the coming certificate on every sync, moves to the new address by itself and falls back to the old one; `reconfigure.sh --prepare` announces the change first (§6.2). |
| **3.21.1** | 2026-12-05 | **CSV import accepts the dates a spreadsheet writes.** A policies file opened and saved in Excel / LibreOffice had its `date` column turned into e.g. `12/5/2026`, and the import refused every row (*Date must be YYYY-MM-DD*). The rule date now also accepts `2026/12/05`, `2026.12.05`, `12/5/2026` (with `/` the month comes first, as Excel writes it), `05-12-2026` and `05.12.2026` (day first), `5-Dec-2026`, `05-Dec-26`, with or without a time after it. An unreadable date names the value in the error. Agent unchanged (1.15.0) |
| **3.21.0** | 2026-12-05 | **GeoIP for whitelist policies**: the rule form has **Source countries** (two-letter codes, e.g. `BD, SG`; INPUT / PREROUTING rules). The rule then accepts only sources in those countries (and in *Source IP*: use `0.0.0.0/0` for any address there). New page **Baak Songjom → GeoIP countries** lists the countries in use, how many networks each list has, when it was updated and any download problem; with the new permission `ruddho.geoip.manage` (given to the built-in Admin role) you can update a list now, upload one from a file, and set the download address and refresh interval (default ipdeny.com, every 7 days). **Agent 1.15.0** (agents upgrade themselves) loads each country into an ipset `brgeo_<cc>` and writes one rule per country (`-m set --match-set brgeo_<cc> src`, comment ends with `[CC]`); it needs the **`ipset`** program on the host. Older agents leave GeoIP rules out. **Import / export moved onto the pages**: the separate *Import / export CSV* menu item is gone; Hosts, Whitelist policies and Host groups each have an **Import / export** button: *All*, *The rows shown* (after search / filters), *The ticked rows*, and **Import CSV file(s)** where you can pick several files at once (policies, hosts and host groups are imported in one go, in that order; one report per file). Policies CSV has a new column `src_countries`. Every row on these three pages now has a tick box (also for users without bulk actions). |
| **3.20.0** | 2026-12-04 | **Host page → Agent status** shows more of the host: every interface (loopback not counted) with its IP/CIDR addresses, state and *virtual* tag; **CPU** cores with use % since the last sync and the load averages; **Memory** total with use % (and swap); **Storage** total of all real file systems with use %, plus each mount point. Use % turns amber at 80 % and red at 90 %. CPU / memory / storage come from **agent 1.14.0** (`status.system`; agents upgrade themselves). **Modules in the portal instead of the installer**: Administration → Settings → **Modules** (superadmins) switches Baak Songjom, Baakkalap, Baak Boraddo and the WinBox gateway on or off at once; the installer no longer asks (it installs all; `--modules` / `--choose-modules` still work). A switched-off module leaves the menu, roles, dashboard and settings, its pages answer *switched off*, and its data stays; Baak Songjom agents keep their rules and keep reporting while it is off. On upgrade, modules that were off stay off. |
| **3.19.0** | 2026-12-04 | **Run preset scripts on several hosts** (Baak Songjom → Preset scripts → *Run scripts on several hosts*): tick one or more scripts, host groups and / or hosts (only hosts you may manage; needs `ruddho.scripts.run`, as on a host page), optionally *Email the results to me* plus more addresses, as *one email with a section per host* or *one email per host* (host name in the subject). A results page (`/ruddho/scripts/runs/<n>`) fills in as the agents answer; *Recent runs* lists them. Every section of the email is headed `===== host (IP) · script 'name' · exit code N =====`; hosts that did not answer are listed as NOT RUN / NO ANSWER. The starter also gets a bell notification. **Several roles per user**: on *Users* the *Roles* column is a tick list (permissions of all ticked roles add up; *Add local user* takes several too), and the *User groups* column sets the user's groups (a user can be in several). **Notification rules** (Settings → *Notification rules*): a rule = who (role, user group, user, email or domain) × severities (critical, warning, approval, info, success) × hosts (all, some host groups or some hosts) × channel (bell, email, both); used for every Baak Songjom host notification (agent alerts, changes, approvals) on top of the older settings. New setting *Bell notification for every user whose role has alerts.receive* (on by default; switch it and *Also email every user …* off to rely on the rules only). **Send a message** (Settings → *Send a message*): title, text, severity, optional link, to any mix of roles, user groups and users, as bell, email or both; audited. New tables `br_script_runs`, `notify_rules`, `user_roles`, new column `br_host_commands.run_id` (all added automatically). Agent stays 1.13.0 |
| **3.18.0** | 2026-12-03 | **Baak Songjom host page: *Add new policy*** button in the *Applied whitelist policies* card (needs `ruddho.profiles.create` and the right to apply policies on that host). Type a name (and description) and press *Create*: the policy page opens with a blue *Created for host …* banner. Add the whitelist rules, then press **Apply on <host>** in the banner (that host is also pre-ticked under *Apply … on hosts*); the policy is added at the end of the host's list and you are taken back to the host page. A name that is taken or not valid takes you back to the host page with the error. No database change, agent stays 1.13.0 |
| **3.17.0** | 2026-12-03 | **Choose and arrange the columns of every list page**, per user. A **Columns** button (top right of the list, or at the end of the *Filter by* bar on the Hosts pages) opens a list of the columns: untick to hide one, drag it or use the arrows to move it, *Save*; *Default* goes back to the normal layout. Saved on the server for your user (`users.prefs_json`), so it follows you to other browsers and does not change what other users see. Pages: Baak Songjom Hosts, Whitelist policies, Preset scripts, Approvals, Firewall events, access grants; Baakkalap Hosts, live sessions, session history, access grants; Baak Boraddo Requests, API sources, Prefixes (Search & book keeps its own *Columns* button since 3.9.0); Administration Users, Roles, Login allowlist, Audit log. All these lists can now also be **sorted** by clicking a column header. Sort and *Filter by* ticks are remembered by column name, so they still fit after you move columns. No database change, agent stays 1.13.0 |
| **3.16.0** | 2026-12-03 | **Filter host lists by several values** (Baak Songjom and Baakkalap *Hosts*): in the search box, separate values with a comma to show rows matching **any** of them (`web-01, web-02` or `10.5.0.11, 10.5.0.12`; words inside one value still all have to match). New **Filter by** drop-downs above the table: tick one or more values per column (Baak Songjom: Groups, Agent, Rules, INPUT has DROP, Policies; Baakkalap: Protocols, Groups, Active); a host must match one ticked value in every column you ticked in, and the search box on top. Counts per value, *find…* box for long lists, *clear*; kept for the browser tab. The bulk-selection count and *select all* only take rows that are shown. No database change, agent stays 1.13.0 |
| **3.15.0** | 2026-12-03 | **Fix**: the filter box of the host checklist on a policy page (*Apply … on hosts*) and of the policy checklist on a host page did not hide anything (the rows are `d-flex`, which overrides a plain `display:none`); it now matches every typed word against name, IP and groups, *select all* ticks only the rows shown, and Enter in the box no longer submits the Apply form. **Interfaces column** on *Baak Songjom → Hosts*: number of network interfaces on the host (loopback not counted), physical ones by name (with state when not up), how many are virtual; hover for every interface with state and IPv4 addresses; sortable. Reported by **agent 1.13.0** with every sync (`status.interfaces`, from `/sys/class/net` and `ip -o -4 addr`); hosts with an older agent show `-` until it upgrades itself |
| **3.14.0** | 2026-12-03 | **Policies list search box** (any text: name, description, chain, host, source / destination IP, port, protocol, reference, creator). **Host page**: the applied policies link to their policy page only for users who may open that policy (others see the name only); the *Apply* list has an open-the-policy icon too. **Apply on hosts from the policy page**: under *Applied on hosts* a checklist (with filter and *select all*) of the hosts you may apply this policy on (`ruddho.apply`, or a scoped *apply* grant for that host and policy) → *Apply on selected hosts*; added at the end of each host's list, with the same approval handling as applying from a host page. No database change, agent stays 1.12.0 |
| **3.13.0** | 2026-12-03 | **Host page tools open in a popup** on the same page instead of a new tab: *Live iptables-save*, *iptables -nvL*, *ifconfig*, *route -n*, *ping -4*, *Run preset script*, *Run command* (Esc or ✕ closes it; the ↗ button or Ctrl+click still opens a new tab). The portal now sends `X-Frame-Options: SAMEORIGIN` (was `DENY`) so it can frame its own pages; other sites still cannot. **Preset scripts** (§10.2): new page *Baak Songjom → Preset scripts* to write scripts once (name, description, timeout, body; `#!` scripts run with their interpreter), and *Run preset script* on the host page to run one and see the output in the popup; new permissions `ruddho.scripts.manage` and `ruddho.scripts.run` (a role can run vetted scripts without being allowed arbitrary commands). *Run command* stays behind the role permission `ruddho.hosts.command`. New table `br_scripts`, column `br_host_commands.script_name`. Agent stays 1.12.0 |
| **3.12.0** | 2026-12-03 | **Bulk actions on list pages**: tick boxes on *Baak Songjom → Hosts* (delete, add to / remove from a host group), *Baak Songjom → Whitelist policies* (delete) and *Baakkalap → Hosts* (delete, add to / remove from a host group, set default protocol). The header box ticks every row the search box shows; *Apply to selected* asks before deleting. Same permissions and audit entries as the single actions (`ruddho.hosts.manage`, `ruddho.access.manage`, `ruddho.profiles.delete`, `sutra.hosts.manage`, `sutra.access.manage`). The Policies list is sortable too. No database change, agent stays 1.12.0 |
| **3.11.0** | 2026-12-03 | **Duplicate** in Baak Songjom (§10.5a): *Duplicate* on a policy page makes a new policy with the same description and rules (not applied anywhere, editors not copied; a new chain id, `_2`, `_3` … when the name's first 18 characters match another policy); a copy button on every rule puts a copy right below it and opens it for editing; *Duplicate* on a host page makes a new host (name + IP) with the same description, host groups, baseline and policies in the same order, on/off and rule versions, with its own enrollment command. **Sortable host lists**: click any column header on *Baak Songjom → Hosts* (Name, Groups, IP, Agent, Rules, INPUT has DROP, Policies, Last seen) and *Baakkalap → Hosts* (Name, Address, Protocols, Groups, Active); again to reverse; IP addresses sort by value; the last sort is kept in the browser. No database change, agent stays 1.12.0 |
| **3.10.0** | 2026-12-03 | **Policy order on the host = order on the iptables host** (§10.1): the agent now keeps the policy jumps in each parent chain (INPUT, OUTPUT, …) in exactly the order of the host page list (first = jumped to first), also when you move a policy up or down later; before, only a newly added jump followed that order. Your own existing rules stay where they are and the policies come after them, above the drop point; a jump that has to move is first added at its new place and then removed from the old one, so it is never missing. **Run command** on the host page (§10.2): run any shell command as root on the host (`/bin/sh -c`, timeout 10 s – 10 min) and see its output and exit code; history of the last 25 commands per host; new permission `ruddho.hosts.command` (superadmins have it; tick it on a role to give it to others) plus manage access to the host; every command goes to the audit log and the host's events; a command not picked up within 10 minutes never runs; `"allow_commands": false` in a host's `/etc/baakruddho/agent.conf` refuses commands on that host. New table `br_host_commands`. **Agent 1.12.0** |
| **3.9.0** | 2026-12-03 | **Host page network tools** (Baak Songjom, §10.2a): next to *Live iptables-save* and *iptables -nvL* new buttons **ifconfig** (`ifconfig -a`, or `ip addr` where ifconfig is not installed) and **route -n** (`route -n`, `ip route` or `netstat -rn`), both taken on the host by the agent on request and shown with the time they were taken, and **ping -4** (4 ICMP echoes from the Baak SHOILI server to the host's IP, sent by the `sysmon` container, output like `ping -4`). **Baakkalap buttons on the host page**: *SSH*, *RDP*, *VNC*, *WinBox* (the ones you may use) open the Baakkalap console for the Baakkalap host with the same IP in a new tab; when the IP is not in Baakkalap yet, *Add it to Baakkalap* opens the add form filled in. **Search & book column order per user** (Baak Boraddo, §20.2): *Columns* button under the table, drag or arrows to reorder, untick to hide, *Reset to default*; saved on your user (`users.prefs_json`), other users keep their own. **Agent 1.11.0** (1.9.0+ agents upgrade themselves) |
| **3.8.0** | 2026-12-03 | **Bulk agent install from a Windows workstation** (§8.5). New page **Baak Songjom → Hosts → Bulk enrollment** (`/ruddho/bulk-enroll`): tick hosts (default: every host you manage that is *awaiting agent*, or *Tick from CSV…* with the CSV you imported), *Download enrollment CSV* gives one new 24 h one-time token per host (`name, ip, token, expires_utc, ssh_port, ssh_user`, audit `host.enroll_token_bulk`). New tool **`tools/ruddho-bulk-agent/`** (`baak-bulk-agent.py`, Python 3 + paramiko, Windows / Linux / macOS): SSHes into every host with your sudo account (ports tried in order, e.g. `78,22`; per-host `ssh_port` / `ssh_user` columns), copies the agent files it downloaded once from the portal, installs and enrolls the agent and starts it, 8 hosts in parallel, `--check` dry run, results CSV + log. **The hosts do not need to reach the portal during the install**: when a host cannot, the workstation enrolls it and writes `/etc/baakruddho/agent.conf`; `--agent-url` sets the portal address the agents use, `--open-route` opens a temporary iptables ACCEPT for the portal on hosts that block it. No database change, agent stays 1.10.0 |
| 3.7.0 | 2026-12-03 | **Dashboard**: every module card is titled *Module - Widget* (e.g. *BAAK SONGJOM - Host groups*) with the module's colour on its left edge. **Baakkalap**: *New session* has a **Port** (the host's port for that protocol, changeable for this session; SSH, RDP, VNC, WinBox); **SSH without a saved login**: leave user name and / or password empty and the terminal asks *login as:* and *password:* like PuTTY (3 tries, keyboard-interactive too). **One host list for Baak Songjom and Baakkalap** (*Settings → Hosts*): matched by IP, same name in both modules (default), or also add missing hosts both ways; groups, policies and access stay per module. **Baak Boraddo**: new fields **CDR name, Rate, Date, Address, Credit limit, History** (search columns and filters, bulk change, approval form, number page, CSV columns `cdr_name, rate, date, address, credit_limit, history`, backup); CSV header `date` is now the new *Date* field (the status date stays `on`). **Baak Boraddo API sources** (*API sources* page): the server pulls JSON or CSV from another system every N minutes, maps its fields to the number fields and updates the numbers directly (recorded as an approved request `api:<name>`) or as change requests for the approvers; *Test* shows what would change first |
| 3.6.0 | 2026-12-03 | **Push notifications on Android** (app **1.1.0**, `baaksal-1.1.0.apk`, §21.7). The app registers the phone once per signed-in user (`POST /api/app/device` from `static/app.js`, answers a device token signed with `BAAKNET_SECRET_KEY`); its background check asks `GET /api/app/notifications?after=<id>` (`Authorization: Bearer`) for new unread bell notifications and shows them as Android notifications (channel *Critical and approvals* with sound, *Other notifications*), a tap opens the notification's page. Modes in the app menu (*Notifications on this phone…*): **Instant** (foreground service, every 30 s, a silent minimised notification shows it runs; Android asks to let the app ignore battery optimisation) or **every 15 minutes** (JobScheduler), or off; restarts after a phone restart. *Account* lists the user's phones (added, last check, IP) with *Remove* (stops that phone at once). No Google / Firebase services and no new database table (phones are kept in `settings` as `app_devices:<user id>`). New file `portal/app/app_api.py`; `base.html` gets `<meta name="baak-user">`. The app now compiles against the Android 14 framework (`android-all` from Maven Central) |
| **3.5.0** | 2026-12-03 | **Sidebar: one colour per module** (Baak Songjom red, Baakkalap blue, Baak Boraddo green, Administration purple; section header, icons and the active page), also in the dark themes. **Server widget: network interfaces** with every IP / CIDR (IPv4 and IPv6, from netlink), kind (physical, Docker bridge, container link, …), state, MAC, speed, traffic in / out; container links hidden behind a switch. **Docker widget: networks** (subnet, gateway, server bridge interface, container count) and **each container's IP / CIDR per network** plus published ports. **Baakkalap**: a failed SSH connection now says the likely cause (127.0.0.1 is the portal container itself, nothing listening on port 22, firewall / no answer) |
| 3.4.0 | 2026-12-03 | **Android app 1.0.0** (`android-app/`, APK `baaksal-1.0.0.apk`, §21): server address setup, WebView of the whole portal, Google sign-in through the phone's browser (`GET /auth/app/google` and `/auth/app/redeem`: one-time code signed with `BAAKNET_SECRET_KEY`, 3 minutes, single use, bound to a PKCE-style verifier only the app knows), trust-once certificate fingerprints, downloads to *Downloads/Baak SHOILI*, uploads, clipboard, full screen. **Portal on phones** (any browser): slide-in menu (Bootstrap `offcanvas-md`), compact navbar (icons only, About in the sidebar footer), wide tables scroll sideways; Baakkalap **key bar** for SSH and RDP / VNC / WinBox, finger as mouse on RDP / VNC (tap = click, long press = right click), phone keyboard for RDP / VNC (an invisible text box sends what you type, word suggestions included). `static/app.js` hands POST downloads and SFTP files to the app; the login page sends *Continue with Google* to the app and adds *Change server* |
| **3.3.0** | 2026-12-03 | **Dashboard: Server and Docker widgets**, live every 15 s, for the new permission `system.view` (built-in *Admin* gets it once). *Server*: OS and kernel, hostname, IP addresses, public IP, uptime, CPU (cores, model, use %), memory and root storage (total, used, use %), coloured against the alert levels. *Docker*: version, running / stopped count, every container with state, CPU (share of the server), memory and storage (written data + image size). The data comes from the new small container **`sysmon`** (read-only host root and Docker socket, no port). **Server resource alerts**: critical bell + email when CPU (1-minute average), memory or root storage reaches its % (default 80 each, 0 = off), repeated every 60 minutes while it lasts, info notice when it is back below (*Settings → Server monitor*). **Baak Boraddo CSV import**: the error for a refused number now lists the prefixes this server allows (or says that none is set), and *Import / export CSV* shows the allowed prefixes or a warning when there is none |
| 3.2.0 | 2026-12-03 | **Baak Boraddo**: every number of an allowed prefix is now **generated as a Free row** as soon as the prefix is added (about a minute per million, *Generated* column on *Prefixes & approvers*; the worker fills in anything missing, e.g. after an upgrade or a restore). Search, counts and export of a generated pool run in the database (count + page with an index), filters included. New numeric **Shortcode** field before *Remarks* (search column and filter, bulk change, approval form, CSV column `shortcode`, backup). Removing a prefix deletes only its plain Free rows. Backups leave the plain Free rows out (they are generated again) |
| 3.1.0 | 2026-12-03 | **Baak Boraddo**: every number has a numeric **Channel** field (search column with its own filter, bulk change, approval form, CSV column `channel`, backup). **CSV import** accepts numbers without the leading 0 (`9609000100` for prefix `09609`; also in the search fields) and now works in two steps: *Check file* shows every number whose current information would be overridden as **current → new** (and the new values of free numbers), then *Confirm and send for approval*; overriding needs an extra tick. The dry-run box is gone (step 1 is the dry run) |
| 3.0.0 | 2026-12-03 | **New module 3: Baak Boraddo (Search, Book, Allot)**, number pool booking for an ANS operator (§20). Allowed prefixes with their number length (e.g. `09609` + 11 digits = 1,000,000 numbers) under *Prefixes & approvers*. **Search** with prefix, field 1 and field 2: both = range, one = numbers containing those digits (whole or partial), result per number with status **Free / Prebooked / Allotted / Discontinued**, client name, by, on (date of status), remarks, a filter box over every column, status counts, paging up to 500 per page. **Bulk change** of one, many or all results (any field except the number) becomes a **change request** for the approvers (default role *Number Approver*; roles / user groups / emails / domains, plus permission `boraddo.approve`): email with the approval link and a red bell notification. The approver can **edit the values**, then approve or reject; the requester and the approver each get an email and a notification. Numbers in a pending request are locked. History per number, **CSV import** (ranges allowed, becomes one request, dry run) and **export** (any search, or every booked number). New permissions `boraddo.*`, roles *Number Booking User* and *Number Approver*, dashboard card, backup section `boraddo`. `install.sh` now lets you pick **any mix of the three modules** (e.g. `1,3`) |
| 2.4.0 | 2026-12-03 | **Module 2 renamed: Baak Sutra → Baakkalap** (display name only; URLs, permission keys `sutra.*`, CSV kinds, the folder `sutra-logs` and backups stay the same, so nothing has to be changed on existing servers or in roles). **Notification bell** at the top right: firewall alerts, agent offline, approval requests and decisions, many-sessions warnings, coloured by severity (critical and approval requests red, warning amber, info blue, success green), unread counter, *Mark all read*, a full list page `/notifications` (kept 90 days). **About (i) button** in the navbar (and the sidebar version) shows version, installed modules, how to check it on the server and *Developed by* GitHub /engr-shahriar and LinkedIn /engrshahriar. **SSH console**: selecting text with the mouse copies it to the clipboard; the right mouse button pastes. **Server memory per console tab** (and a *Server RAM* column on *Sessions & logs*): RDP / VNC / WinBox show the real memory of their guacd connection process (plus the WinBox desktop), SSH an estimate. `install.sh` now writes the real version to `BAAKNET_VERSION` in `.env` (it stayed `1.0.0` before) and `/healthz` reports it. README: new §18 *Check the version* and §19 *Docker / container operations* |
| 2.3.0 | 2026-12-03 | **Baakkalap: WinBox for MikroTik routers in the browser.** New protocol **WINBOX** next to SSH / RDP / VNC. A new container `winbox` (Compose profile `winbox`, asked by `install.sh` together with Baakkalap) runs MikroTik's **WinBox for Linux** on a private virtual screen per session and shares it over VNC to guacd, so WinBox shows in a console tab with the same tabs, idle timeout, leave-and-come-back, terminate and session history as RDP / VNC. WinBox itself is downloaded from mikrotik.com when the gateway starts (newest `WinBox_Linux.zip`, checked daily; or pin `WINBOX_URL`, or copy the zip in by hand). Hosts get a **WinBox port** (0 = not a MikroTik; choosing WinBox as default protocol sets 8291); the WinBox button shows only on MikroTik hosts and only with the gateway on. Grants, CSV (`winbox_port` column; older CSVs keep the value) and portal backups include it. Hosts page shows whether the gateway is ready |
| 2.2.0 | 2026-12-03 | **Look**: the top-left logo is now a small copy of the login logo (black box, red বাক between pulsing waves, SAL and *SECURE, ACCESS & LOG*). The favicon is as big as the icon allows, and its waves cycle through colours while pulsing (static icons regenerated: `favicon.svg/.ico`, `favicon-32.png`, `apple-touch-icon.png`, `icon-512.png`). **Baakkalap**: before the portal closes an SSH session (idle timeout, *Terminate*, tab closed) it now types Ctrl+C and **`exit`** into the shell, so the host records a normal logout; after 4 s it cuts the connection anyway. **Alert when one user has 10+ sessions open at once**: email to everyone with `sutra.sessions.manage`, audit entry `sutra.session.many`, warning on *Sessions & logs* (Settings → *Baakkalap*: limit, 0 = off; once per run, again after the user went below the limit). **Host and group names** may now contain any letters (also Bangla), digits, space and `. _ - ( ) [ ] @ # + , : / & '` (max 64, starting with a letter or digit; `;` and `|` are not allowed because they separate names in CSV); CSV import says why a name was refused. **Hosts page → SSH / RDP / VNC button**: the new-session window shows that host as chosen (*Change host* opens the list) |
| 2.1.0 | 2026-12-02 | **Baakkalap: sessions survive leaving the console.** Going to another page (or reloading) no longer ends SSH / RDP / VNC sessions: they keep running on the server, detached, until the idle timeout, and the console shows them again as tabs when you come back (SSH replays the last 256 KB of screen, RDP / VNC rejoin the same desktop). Closing a tab with ✕ still ends the session; opening the console in a second browser tab moves the sessions there (the first tab offers *Show it here*). **Idle timeout per session** from the console status bar (5 min to 8 h), new permission `sutra.sessions.idle` (given once to *Admin* and *Remote Access User*). **SFTP panel** starts collapsed at the right edge (click the *SFTP* handle to open it) and sorts by **Name / Size / Modified** (click a column header, again to reverse; folders first). New-session dialog: **Record a session log for this session** switch. *Sessions & logs* shows whether a live session is on screen or in background. **Sidebar**: after login all sections are folded when the user has more than one module (*Administration* is always folded), except the section of the current page; sections you open stay open while you browse |
| 2.0.1 | 2026-12-02 | Fix: SSH sessions closed at once with *Connection closed (1006)* on upgraded servers. `install.sh` ended with `chown -R root` over `/opt/baaknet`, which also took `sutra-logs` (and `backups`) away from the portal user (uid 10001); it now gives both back to uid 10001. If the log folder is not writable, a session now opens with a warning and no log, or is refused with a clear message when logging is mandatory; before, it crashed. `install.sh` recreates the nginx container on every run, so a new `nginx/*.conf` (here: the WebSocket rule for `/sutra/ws/`) takes effect |
| 2.0.0 | 2026-12-02 | **New module 2: Baakkalap (Accessing Remote Host)**: browser SSH (xterm.js, `xterm-256color`, asyncssh) with an SFTP side panel (on by default), RDP and VNC through Apache Guacamole (`guacd` container, guacamole-common-js), several sessions in **tabs** (selected tab in the brand colour, others grey), **idle timeout** (default 15 min), **session logs** `<host>-<YYYYmmdd-HHMMSS>.log` (portal time, UTC+6) with view / download / zip export and rotation by days and count, **active sessions** list and count with *Terminate*, **My credentials** (password or SSH key, AES-GCM per user, never visible to anyone else, not in backups), SSH host keys trusted on first use and checked afterwards, Hosts / Host groups & access / CSV import and export, dashboard card, Settings section, backup section `sutra`. **Modules**: collapsible sidebar sections *Baak Songjom*, *Baakkalap*, *Administration*; roles grouped per module; `install.sh` asks every run which modules to run (all / Baak Songjom / Baakkalap / none) and writes `BAAKNET_MODULES`. **Baak Songjom**: *Profile* is now **Policy** everywhere in the UI (*Whitelist policies*; role *Profile Editor* renamed *Policy Editor*, grants follow); CSV exports say `policy` / `policies` (old headers still import); **search box on the Hosts page** (any text). nginx passes WebSockets for `/sutra/ws/`. The built-in *Admin* role gets the new `sutra.*` permissions once. Agent unchanged (1.10.0) |
| **1.10.0** | 2026-12-02 | **Certificate**: new `letsencrypt.sh` replaces the self-signed certificate with a browser-trusted Let's Encrypt one (HTTP check on port 80 with automatic renewal from cron, or DNS TXT check without opening ports), `--revert` puts the old one back; `/portal-cert.crt` downloads the current certificate (to trust the self-signed one in a browser, §6.1). Agents 1.10.0 verify the portal with the pinned certificate **or** the OS CA store and switch automatically when the certificate changes (event `portal_cert_changed`); new agent installs do not pin a CA-issued certificate. **User groups** (Administration → User groups): members, optional role (members get its permissions too), usable as `group:` in grants, approvers and profile editors; renaming a group updates them; included in backups. **Who-pickers** with roles / user groups / domains / users and *Custom…* on host, host group and profile access cards, the access page, profile editors and role approvers. **Rename** button next to the profile name for everyone allowed to edit the profile (role permission, profile editors, user groups, edit grants). **iptables -nvL** page per host (agent 1.10.0 sends it on request; older agents: built from iptables-save without counters), with highlighting and a filter box. **Firewall events search** box. **Animated favicon** with audio-wave bars (static icon when reduced motion is on). **Agent 1.10.0** (1.9.0 agents upgrade themselves) |
| 1.9.0 | 2026-12-02 | **Agent self-upgrade**: every sync tells the agent which agent version the portal serves and its sha256; a newer one is downloaded, checked, test-run, installed (old file kept as `.prev`) and the agent restarts in place (same PID, no `agent_stopped` alert). If the new version fails to start 3 times or fails 3 check cycles in a row it is rolled back and reported (`agent_upgrade_failed`, emailed as WARNING); the same file is not retried for 6 hours. New setting *agent_auto_upgrade* (default on); the host page shows *x.y.z available* when an agent is behind. Events `agent_upgrading` / `agent_upgraded`. **Profile rename** (profile page → Name): the slug and the `BR_<SLUG>_*` chains on the hosts stay the same, so nothing is re-applied; logged as `profile.rename`. **Reference is required** for every new or edited rule (CSV rows without one get `CSV import by <user>`). **Agent 1.9.0** (one last manual upgrade, §9) |
| 1.8.0 | 2026-12-02 | **Emails rebuilt**: one template for alerts, portal changes and approvals; subject `[Baak SHOILI] INFO: <host>` / `WARNING:` / `CRITICAL:` (one thread per host and severity); the body starts with **EVENT / WHO / ACTION / LINK** (HTML: coloured banner, *What to do* box, *Open in Baak SHOILI* button), then details, **Changes** (+ green / - red), **Current managed rules** and **Requested managed rules**. Email on **every** portal change (new setting *notify_portal_changes*), on approval requests (to approvers and requester), and on approve / reject / discard (to requester, approvers and alert recipients). Saved templates that equal the old default switch to the new one automatically. **Approvals**: *Disable / enable everywhere* by a role under approval now becomes a held change on each host (it was refused before), drafts are submitted after 1 quiet minute (was 5). **Time zone**: all portal times in the Settings time zone (default Asia/Dhaka, shown as `(UTC+6)`). **Favicon** without the dark tile. Agent unchanged (1.7.0) |
| 1.7.0 | 2026-12-02 | **Approval workflow**: Roles → *Approvers* (`role:`, `email:`, `domain:` lines). Changes by members of such a role that reach a host (apply, remove, enable, disable, reorder, push, baseline, auto-push of profiles they edited, CSV import) are held in a **change request**; the host keeps its last approved rules. *Submit for approval* (or automatic after 5 quiet minutes) emails the approvers the changes, the iptables diff and the full expected `iptables-save`, with a link that opens the request after sign-in. Approve → the agent applies; Reject / Discard → the host is put back. New page *Approvals*, permission `ruddho.approvals.manage`, setting *approval_submit_minutes*. **Per-object access**: *Who can access* card on each host, host group (new group page) and profile page, with **view only** / apply / edit. **In / out interface** per rule (`-i`, `-o`, `+` wildcard; agent 1.7.0 needed, older agents skip interface rules). **`baaknet-admin.sh mail-test --to ...`** walks DNS, TCP, EHLO, TLS, AUTH, MAIL FROM, RCPT TO and explains relay errors. Login returns to the requested page. Links in HTML emails are clickable. README: technology stack. **Agent 1.7.0** |
| 1.6.0 | 2026-12-02 | **CSV import / export** (*Import / export CSV* page): hosts (with groups and applied profiles, `!` = disabled), host groups (members) and profiles (one row per rule); export all, a selection or a group's hosts; import in *add only* or *add and update* mode with a dry run; respects scoped access. **Backup & restore** (*Administration → Backup & restore*, permission `backup.manage`): choose sections (settings, roles, users, allowlist, profiles, hosts, groups, grants, events, audit), with or without secrets, download or store on the server; restore an upload or a stored file, all or some sections, *merge* or *replace*, dry run, automatic `baaksal-pre-restore` safety copy. **Automatic backups** by the worker every N hours (default 24, keep 14) into `/opt/baaknet/backups`. **Server scripts** `backup.sh` (MariaDB dump + `.env` + certificates + stored backups, `--install-cron HH:MM`) and `restore.sh` (whole server, `--db-only`, `--config-only`). nginx upload limit 100 MB. The SMTP test explains *Relay access denied* and *Connection refused*. Agent unchanged (1.5.0) |
| 1.5.0 | 2026-12-02 | **Scoped RBAC**: host groups and access grants (role / email / domain → view, apply or edit → all hosts, a host group or one host → all profiles or one profile, optional *manage host*), new page *Host groups & access* and permission `ruddho.access.manage`. **Disable a profile** on one host or everywhere without removing it. **Auto-push** of edited profiles after *N* quiet minutes (default 5, Settings). **Per-user dashboard** with widgets (summary, hosts, host groups, events, profiles; scope, filter, width, order). **Email**: connection security drop-down, SMTP HELO name, HTML or plain text, "Retry failed" button, the test shows host:port. The agent **always** allows the portal (option removed) and keeps the last known portal IP when DNS fails. Install / reconfigure logs go to the real user's home even after `sudo su -`. Login page chips: Centralized FW, Agent watchdog, IPAM, Cron, Script, Subscriber Management |
| 1.4.0 | 2026-12-02 | **Baseline lands right after an agent upgrade**: the agent asks for the full desired state at every start and applies it when its content changed even if the revision did not, so hosts enrolled before 1.2 now get `BR_BASE_TOP_IN` (portal IP, lo, RELATED,ESTABLISHED) and the default DROP automatically. **Alerts within seconds**: the agent checks iptables every 3 s and sends flush / change / tamper / no-DROP events at once. **Who did it**: every alert carries the login user and command, from auditd (installed by the agent installer), sudo logs, or the logged-in users. **Agent stopped / disabled**: `systemctl stop` or `kill` makes the agent report `agent_stopped` (with who) before it exits; `systemctl disable` gives `agent_disabled`; a reboot is reported as a warning. **Email templates**: Settings → subject and body with placeholders, and a time zone. **বাক favicon**. **Themes** per user: System, Light, Dark, Midnight (navbar → Theme). Unit file: `TimeoutStopSec=20` |
| 1.3.1 | 2026-12-02 | Agent: profile jumps are now **appended** to INPUT/OUTPUT/FORWARD in apply order (a new profile goes after the existing ones) instead of inserted at the top. They always stay above the first rule that stops traffic: INPUT's own catch-all DROP/REJECT, the baseline default DROP, or a jump into a chain ending in DROP (e.g. a hooked `ISSABEL_INPUT`). A jump found below such a rule is moved up. README: upgrade fix for *local changes would be overwritten*, agent behind NAT |
| 1.3.0 | 2026-12-02 | Renamed the portal **বাক SHOILI — Secure, Access & Log**. Login logo: বাক and the sound waves are exactly as tall as the 3 text lines; clickable GitHub/LinkedIn line; "Baak — Network Management"; *Centralized FW* links to the repo. Navbar shows বাক SHOILI. The README is now a full handbook |
| 1.2.1 | 2026-12-01 | *Auto* default DROP looks only at INPUT itself; drops inside other chains (e.g. an unhooked `ISSABEL_INPUT`) and narrow drops (`-s x -j DROP`) don't count. **Portal unlock rule**: the agent resolves the portal domain and allows it first in INPUT, opens OUTPUT to it, and re-resolves when the IP changes. No more false "no DROP" alert at agent start |
| 1.2.0 | 2026-12-01 | Per-host **baseline** (`BR_BASE_TOP_IN`: loopback, RELATED,ESTABLISHED, ICMP; `BR_BASE_END_IN`: default DROP kept last; modes Auto/Always/Off). SSH lockout warning. **Apply from the host page** with checkboxes, select-all and a filter. The profile page lists its hosts |
| 1.1.1 | 2026-12-01 | Agent: DROP/REJECT in sub-chains reached from INPUT counts as protected (Issabel, ufw, fail2ban) |
| 1.1.0 | 2026-12-01 | `reconfigure.sh` (public domain / NAT / certificate). Local password users and superadmins (`baaknet-admin.sh`, Users page, Account page), login rate limit. Dark two-panel login page. Automatic DB column migration |
| 1.0.1 | 2026-12-01 | `install.sh` waits for the apt lock (Mint update manager / unattended-upgrades) instead of failing |
| 1.0.0 | 2026-12-01 | First release: portal, Google login + allowlist, RBAC, hosts, whitelist profiles, agent, watchdog, installer |

Check the running versions: see [§18](#18-check-the-version) (portal: the **i** button in the navbar, or `curl -sk https://127.0.0.1:<port>/healthz` on the server; agent: `python3 /opt/nirbaak/nirbaak-agent.py version`).

## 3. Architecture and technology stack

```
                    ┌─────────────────────── server (docker compose, /opt/baaknet) ───────────────────────┐
 Browser ──HTTPS──► │ web: nginx (port you chose) ─► portal: FastAPI + Jinja2 ─► db: MariaDB (volume)     │
   (pages + WSS)    │                                   ▲   │   │    worker: emails, offline, log rotation│
                    │                                   │   │   └─► guacd (Baakkalap, RDP / VNC gateway) │
                    └───────────────────────────────────┼───┼─────────────┼───────────────────────────────┘
                                                        │   │ SSH / SFTP  │ RDP 3389 / VNC 5900
        client host: NirBAAK-agent (systemd, root) ──┘   └──────►  remote hosts (Baakkalap) ◄──┘
        HTTPS pull every 15 s: status + events up, desired rules down (Baak Songjom)
```

- **Baakkalap** connects **from the server** to the remote hosts: the portal container opens SSH, the `guacd` container opens RDP / VNC. The browser only talks to the portal (HTTPS and secure WebSockets under `/sutra/ws/`), so the remote hosts need no agent and need not be reachable from users' PCs.

- **sysmon** (server monitor, 3.3.0) is a small container from the portal image that runs as root with the host network, the host's `/` mounted **read-only** at `/hostroot` and the Docker socket mounted read-only. It opens **no port**: every 5 s (Docker every 15 s) it writes one JSON snapshot that the portal (dashboard widgets, `GET /api/sysinfo`) and the worker (resource alerts) read over a unix socket in the volume `baaknet_sysmon_run`. Its only outside connection is the public-IP lookup (`https://api.ipify.org` every 30 minutes; change it with `SYSMON_PUBLIC_IP_URL=` in `.env`). Note: read access to the Docker socket still allows Docker API calls, so the container runs only our own standard-library code and is reachable by nothing else.

- The **Android app** (§21) is a WebView of the same portal plus a small bridge (`window.BaakSALApp`): it talks to nginx like a browser (HTTPS and WSS), so the server needs nothing extra. Only Google sign-in takes a detour through the phone's browser.

- **Baak Boraddo** runs entirely inside the portal and the database (no extra container, no agent, no outside connection); its emails go through the worker like every other email.

- **Baak Shutro** also runs inside the portal and the database. The worker (every 20 s) opens due reminders (bell + email), sends scheduled task lists and pulls stakeholder API sources; the browser polls `/shutro/api/reminders` every 30 s for the reminder box.

- Agents **only connect out** to the portal. Nothing listens on a client host, so it needs no inbound port.
- The agent is a single Python 3.6+ standard-library file, so it needs no pip on client hosts.
- The portal stores what each host *should* have. The agent makes it so, watches the host, and reports back.

### Technology stack

| Layer | Technology | Version / notes |
|---|---|---|
| Portal language | **Python** | 3.12 (`python:3.12-slim` image). No PHP anywhere |
| Web framework | **FastAPI** on **Uvicorn** (ASGI) | 0.115 / 0.34 |
| Pages | **Jinja2** server-side templates, **Bootstrap** 5.3.3, **Bootstrap Icons** 1.11.3, small vanilla JavaScript (`static/app.js`), Google Font *Noto Sans Bengali* for বাক | no JS framework, no build step |
| Database | **MariaDB** | `mariadb:lts` container, database `baaknet`, Docker volume |
| ORM / driver | **SQLAlchemy** 2 + **PyMySQL** | schema created and migrated by `migrate.py` (no Alembic) |
| Web server / TLS | **nginx** | `nginx:stable-alpine` reverse proxy, TLS termination, 100 MB upload limit |
| Background jobs | the same Python image as `worker` | emails, offline detection, auto-push, approval auto-submit, automatic backups, Baakkalap log rotation |
| SSH / SFTP (Baakkalap) | **asyncssh** | 2.18.0, in the portal; PTY type `xterm-256color` |
| Browser terminal | **xterm.js** (`@xterm/xterm`) + **fit addon** | 5.5.0 / 0.10.0, shipped in `static/vendor/` (MIT) |
| Notifications (bell) | MariaDB table `notifications` + browser polling every 30 s | no extra service or dependency (2.4.0) |
| Per-session memory | Linux `/proc/<pid>/status` (`VmRSS`), guacd in the portal's PID namespace | Compose `pid: "service:portal"`, `init: true` (2.4.0) |
| WinBox (Baakkalap) | **MikroTik WinBox for Linux** on **Xvfb** + **matchbox-window-manager**, shared by **x11vnc** | Own image `baaknet/winbox-gw` (Compose profile `winbox`); WinBox downloaded from mikrotik.com at run time, not shipped |
| RDP / VNC (Baakkalap) | **Apache Guacamole**: `guacd` daemon + **guacamole-common-js** | `guacamole/guacd:1.5.5` container (Compose profile `sutra`), JS 1.5.0 shipped in `static/vendor/` (Apache-2.0) |
| Live sessions | **WebSockets** (Starlette / uvicorn `websockets`), nginx `Upgrade` pass-through | `/sutra/ws/ssh`, `/sutra/ws/guac` (Guacamole protocol) |
| Credential vault | **cryptography**: AES-256-GCM, key per user from HKDF-SHA256 | |
| Login | **Authlib** (Google OpenID Connect), local passwords hashed with **scrypt**, signed session cookie (**itsdangerous** / Starlette), CSRF token per form | |
| Email | Python **smtplib** | plain SMTP, STARTTLS or SSL, optional auth, HTML + text |
| Containers | **Docker Engine** + **Docker Compose v2** | services `db`, `portal`, `worker`, `web`, and `guacd` when Baakkalap is installed (`COMPOSE_PROFILES=sutra`) |
| Installers / scripts | **Bash** | `install.sh`, `reconfigure.sh`, `letsencrypt.sh`, `backup.sh`, `restore.sh`, `baaknet-admin.sh`, `uninstall.sh` |
| Certificates | **OpenSSL** (self-signed), **Let's Encrypt** via **certbot** (`certbot/certbot` container, run by `letsencrypt.sh`), or your own | agents pin a self-signed one, use the OS CA store for a trusted one |
| Client agent | **Python 3.6+**, standard library only | runs on CentOS 7 / Issabel, Debian, Ubuntu, Mint |
| Client firewall | **iptables** (legacy or nf_tables backend): `iptables`, `iptables-save`, `iptables-restore` | IPv4 |
| Client service / audit | **systemd** unit, **auditd** (who-did-it) | |
| Data formats | JSON (agent API, backups, gzip), CSV (import / export) | |
| Android app | **Java** (Android framework only, no libraries), Android **WebView** (Chromium), Chrome **Custom Tabs** for Google sign-in, MediaStore for downloads | min Android 7.0 (API 24), target API 34; built with `aapt2`, `javac`, `dx`, `zipalign`, `apksigner` by `android-app/build.sh` (no Gradle) |
| Windows app | **C#** WinForms on **.NET Framework 4.8**, Microsoft **Edge WebView2**, NSIS 3 installer | Windows 10 1903+ / 11; built on Linux with `dotnet build` + `makensis` by `windows-app/build.sh` |

## 4. Server (portal): new install

Supported: Ubuntu 20.04+, Debian 11+, Linux Mint 21+, other Debian/Ubuntu derivatives, and RHEL / Rocky / Alma / CentOS Stream 8+ / Fedora. You need root and internet access to download.docker.com, Docker Hub and PyPI.

```bash
git clone https://github.com/engr-shahriar/baaknet.git
cd baaknet
chmod +x *.sh agent/*.sh          # only needed if the repo was pushed from Windows without exec bits
sudo ./install.sh
```

What `install.sh` does, in order:

1. Starts a log at `/home/<your user>/baaknet-installation-<YYYYmmdd-HHMMSS>.log`. "Your user" is the sudo user, or the user you originally logged in as when you switched with `sudo su -` / `su -` (taken from `/proc/self/loginuid`); `/root` only when you really logged in as root. Secrets are never written to it.
2. Detects the OS family, architecture, RAM and free disk. Linux Mint maps to its Ubuntu base.
3. Installs `curl`, `openssl` and `ca-certificates`, waiting up to 10 minutes if apt is busy. If Docker or the Compose plugin is missing, it installs the latest Docker Engine from Docker's official repository.
4. Asks for: the **port**, the DNS name or IP, the superadmin email(s), an optional domain allowed for Google login, the TLS mode, optional Google OAuth credentials, optional SMTP settings, and **which modules to install** (1 Baak Songjom, 2 Baakkalap, 3 Baak Boraddo; e.g. `1,3`, `all` or `none`; the current choice is the default on an upgrade). It does **not** ask about the WinBox gateway: it comes with Baakkalap and a superadmin switches it on or off in the portal under **Administration → Settings → Modules**, where every installed module can also be switched on or off later (takes effect at once, no reinstall). `--modules ruddho,boraddo` answers the question on the command line; with `-y` (no questions) every module is installed. `.env` keeps `BAAKNET_MODULES` (installed modules) and `COMPOSE_PROFILES=sutra,winbox` (starts `guacd` and the WinBox gateway). Administration is always on.
5. Checks the port is free. Writes `/opt/baaknet/.env` (mode 600) with random secrets, and creates a self-signed certificate or installs yours.
6. Pulls nginx and MariaDB, builds the portal image, starts everything, waits for `/healthz`, and opens the port in ufw or firewalld if either is active.

Unattended example:

```bash
sudo ./install.sh -y --port 14135 --domain voicecloud.bol-online.com \
  --admin-email shahriar.kabir@bol-online.com --allowed-domain bol-online.com --modules all
```
`--modules` takes `all`, `none`, or one or more of `ruddho`, `sutra`, `boraddo` (comma separated, e.g. `--modules ruddho,boraddo`; numbers `1,3` work too). With `-y` and no `--modules`, an upgrade keeps the current choice and a new install takes `all`.

Run `sudo ./install.sh --help` for every flag, including `--tls custom --cert ... --key ...`, `--smtp-*` and `--bind`.

Afterwards, create your own superadmin (see [§7](#7-login-local-superadmins-and-google)) and sign in at the printed URL.

## 5. Server (portal): upgrade an existing install

```bash
cd ~/baaknet
git fetch origin
git reset --hard origin/main  # the checkout is a copy of GitHub; this also clears chmod-only "local changes"
chmod +x *.sh agent/*.sh
sudo ./install.sh            # detects /opt/baaknet/.env, copies the new code, rebuilds, keeps data
```

`git pull` can stop with *Your local changes to the following files would be overwritten by merge: reconfigure.sh ...*. That is only the exec bit you added with `chmod +x` while GitHub stores the file without it. `git reset --hard origin/main` above fixes it (your settings live in `/opt/baaknet/.env`, not in `~/baaknet`). To stop it for good, run `git config core.fileMode false` in `~/baaknet` once, and set the bit in the repo from Windows (§14).

- `.env`, certificates and the database volume are kept. New tables and columns are added automatically at start.
- **3.46.0**: just run `sudo ./install.sh` (portal code + Windows app 1.0.0 in `static/app/windows/`). Install the Windows app on PCs once (§24.1); later versions arrive by themselves.
- **3.45.0**: just run `sudo ./install.sh` (portal code + Android app 1.4.0; phones on app 1.3.0 update themselves, older phones install `<portal>/static/app/baaksal.apk` once by hand).
- **3.44.1**: just run `sudo ./install.sh` (only portal code).
- **3.44.0**: just run `sudo ./install.sh` (only portal code; the status list is created on first save).
- **3.43.3**: just run `sudo ./install.sh` (only portal code).
- **3.43.2**: just run `sudo ./install.sh` (only portal code).
- **3.43.1**: just run `sudo ./install.sh` (only portal code).
- **3.43.0**: run `sudo ./install.sh` and press Ctrl+F5 once. The new table and columns are created on start; no agent change. The worker container must run (it makes and emails the reports).
- **3.42.0**: run `sudo ./install.sh` (compose and the `certs` folder change; the web container is recreated). Then Ctrl+F5.
- **3.41.1**: just run `sudo ./install.sh`. Existing numbers are re-marked once in the background.
- **3.41.0**: just run `sudo ./install.sh` and press Ctrl+F5 once. The new column is added on start and the existing numbers are marked once in the background (a few seconds per million numbers).
- **3.40.0**: just run `sudo ./install.sh` and press Ctrl+F5 once (new `app.js`). The four new columns are added on start; no agent change.
- **3.39.1**: just run `sudo ./install.sh` and press Ctrl+F5 once. Only knowledge base files changed.
- **3.39.0**: just run `sudo ./install.sh` and press Ctrl+F5 once (new `app.js`). No database or agent change.
- **3.37.1**: just run `sudo ./install.sh` and press Ctrl+F5 once. Only knowledge base files changed.
- **3.38.0**: just run `sudo ./install.sh` and press Ctrl+F5 once. The table `sh_task_coleads` is created when the portal starts. *My dashboard* now shows Widgets above Tasks; each user can switch it under *Customize*.
- **3.37.0**: just run `sudo ./install.sh` and press Ctrl+F5 once. New tables / columns are added on start. Afterwards: give every *Login allowlist* entry a **Group on first login** (pencil; old entries show *not set* and still work as before); note that access grant changes by non-superadmins now wait for approval.
- **3.36.0**: just run `sudo ./install.sh`. No database change.
- **3.35.0**: just run `sudo ./install.sh`. The column `sutra_hosts.telnet_port` (default 23) is added when the portal starts. Press Ctrl+F5 once for the new console script. Scoped Baakkalap grants made before this version do not include TELNET: tick it on *Host groups & access* where wanted.
- **3.34.0**: just run `sudo ./install.sh`. The new table `br_host_mutes` is created when the portal starts; nothing else to do.
- **3.33.0**: just run `sudo ./install.sh`. No database change. Press Ctrl+F5 once so the browser loads the new `kb-player.js` and styles. Old links to `/kb/admin/sign-in`, `/kb/admin/account`, `/kb/admin/bell` and `/kb/admin/dashboard-widgets` are now under `/kb/start/`.
- **3.32.0**: just run `sudo ./install.sh`. The two policy group tables are created automatically; nothing else changes until you make a policy group. No agent change.
- **3.31.0**: just run `sudo ./install.sh`; the new table and column are added automatically. *Number Approver* and *Admin* get `boraddo.status_all` once. If one of your own roles must request Allotted / Discontinued, tick `boraddo.status_all` for it under *Roles*.
- **3.30.0**: just run `sudo ./install.sh`. No database change, agents stay 1.21.0. The built-in *Admin* role gets `ruddho.baseline.global` and `ruddho.baseline.override` once; give them to other roles under *Roles* if needed (superadmins always have them). Nothing changes on the hosts until you add a global rule. Ctrl+F5 once.
- **3.29.0**: just run `sudo ./install.sh`. No database change. The guides and pictures are part of the image; press Ctrl+F5 once if the *? Help* menu does not show.
- **3.28.0**: just run `sudo ./install.sh`; the new columns are added automatically. A subject that used `{lead}` now shows only the name.
- **3.27.4**: just run `sudo ./install.sh`.
- **3.27.3**: just run `sudo ./install.sh`.
- **3.27.2**: just run `sudo ./install.sh`. Existing sources keep *every N minutes* until you choose *every X days at a time*.
- **3.27.1**: just run `sudo ./install.sh`. If a 3.27.0 *Run now* hung the portal, see §13 (*504 Gateway Time-out after Run now*) first.
- **3.27.0**: just run `sudo ./install.sh`. Existing API sources keep working unchanged; to use IPTSP see §20.4c (numbers) and §22.6 (stakeholders).
- **3.26.0**: just run `sudo ./install.sh`; press Ctrl+F5 once in the browser if the old logo or favicon still shows (cached).
- **3.25.3**: just run `sudo ./install.sh`; the phone app picks up the fix after it reloads (no app update needed).
- **3.25.2**: just run `sudo ./install.sh`. The portal now serves Android app 1.3.0; install it once by hand on phones with an older app (`<portal>/static/app/baaksal.apk`), later versions arrive by themselves (§21.8).
- **3.25.1**: just run `sudo ./install.sh`. The module question now answers itself with **all** after 5 seconds (Enter = all too); type e.g. `1,3` within 5 seconds for fewer.
- **3.25.0**: just run `sudo ./install.sh` (same answers). Agents upgrade themselves to 1.21.0. Nothing changes until you switch the *Docker guard* on for a host; before you do, put the ports that must stay public (on the portal server at least the portal port, e.g. `14135/tcp`) in *Open to everyone*.
- **3.24.4**: just run `sudo ./install.sh` (same answers). Updates, field changes and completions now ring the bell (and the phone app) of the lead and the creator by default; untick *Bell / phone app* per event on *Baak Shutro → Emails & schedules* if you do not want that, and choose the team roles there.
- **3.24.3**: just run `sudo ./install.sh` (same answers). Nothing changes until you fill in Settings → *Email per module* (every module keeps the SMTP From and the `[Baak SHOILI]` prefix). A host email subject template you changed yourself keeps `{app}`; replace it with `{prefix}` to use Baak Songjom's prefix.
- **3.24.2**: just run `sudo ./install.sh` (same answers). From now on policy edits are pushed at once (switch it off under Settings → Notifications if you prefer to push by hand); policies with unpushed edits are pushed by the worker within a minute after the upgrade.
- **3.24.1**: just run `sudo ./install.sh` (same answers). At start, rule sources / destinations stored as `0.0.0.0` become `0.0.0.0/0`; the hosts get the corrected rule on their next poll.
- **3.24.0**: just run `sudo ./install.sh` (same answers). One column is added at start (`br_profile_rules.target`, ACCEPT for all existing rules, so nothing changes on the hosts). Agents upgrade themselves to **1.20.0**; until a host has it, policies with DROP / REJECT / RETURN rules are not sent to it (yellow note on the host page) and RETURN / `BR_BASE_TOP_OUT` baseline rules are left out. The policies CSV has a new column `action` (empty = ACCEPT; older files still import). Ctrl+F5 once.
- **3.23.2**: just run `sudo ./install.sh` (same answers). One column is added at start (`br_hosts.base_rules_json`, empty = the usual baseline). Agents upgrade themselves to **1.19.0**; the order and your own baseline rules reach a host only from then on (the host page says so). Ctrl+F5 once.
- **3.23.1**: just run `sudo ./install.sh` (same answers). One column is added at start (`br_hosts.base_top`, on for every host, so nothing changes until you switch it off). Agents upgrade themselves to **1.18.0**; switch `BR_BASE_TOP_IN` off only after the host shows 1.18.0 (older agents keep the chain). Ctrl+F5 once.
- **3.23.0**: run `sudo ./install.sh`. The module question now has **4) Baak Shutro**; a server that ran 1, 2 and 3 gets `1,2,3,4` as the default (answer `1,2,3` to leave it out; with `-y` every module is installed). New tables `sh_*` and two columns (`email_outbox.cc_addrs`, `bcc_addrs`) are added at start. Only Admin has the Baak Shutro permissions at first: give users the new **Task User** or **Task Manager** role (Users page). The task pages load the date picker (flatpickr) and drag and drop (SortableJS) from cdn.jsdelivr.net, like Bootstrap. Ctrl+F5 once. Agents stay 1.17.0; the Android app needs no update (reminders come as bell notifications).
- **3.22.2**: just run `sudo ./install.sh`. Agents upgrade themselves to **1.17.0** and then move to the service name `NirBAAK-agent` (§9.1); each host reports *agent_renamed* in its events. From now on use `systemctl status NirBAAK-agent` and `journalctl -u NirBAAK-agent`. If you use the Windows bulk installer, use the copy from this release (`tools/ruddho-bulk-agent`).
- **3.22.1**: just run `sudo ./install.sh`. Agents upgrade themselves to **1.16.1**; a host that kept failing with *Bad argument `5'* applies its rules after that (press *Push* on it if you do not want to wait for the next change).
- **3.22.0**: run `sudo ./install.sh`; it asks which modules to install again (Enter keeps the current ones). Two columns are added at start (`email_outbox.html`, `br_script_runs.email_mode`). Agents upgrade themselves to **1.16.0**; let them do that before you ever change the portal's name (§6.2). The agent service was still `baakruddho-agent` in 3.22.0 (renamed to `NirBAAK-agent` in 3.22.2). Ctrl+F5 once (new logo and login page). The Android app keeps working unchanged; it still shows its old name until its next build.
- **3.21.1**: just run `sudo ./install.sh`. No database or agent change.
- **3.21.0**: just run `sudo ./install.sh`. One table (`br_geo_lists`) and one column (`br_profile_rules.src_geo`) are added at start. Agents upgrade themselves to **1.15.0**. Only hosts that will get GeoIP rules need `ipset`: `apt-get install -y ipset` (Debian/Ubuntu/Mint) or `yum install -y ipset` (CentOS/Issabel/RHEL); you can push that as a preset script to many hosts at once. The portal server must reach the GeoIP list address (default `https://www.ipdeny.com`) over HTTPS, or upload the lists on the GeoIP countries page. Ctrl+F5 once.
- **3.20.0**: just run `sudo ./install.sh` (no module question any more). All modules are installed; ones this server did not run before stay switched off: switch them on under **Settings → Modules** if you want them. Agents upgrade themselves to **1.14.0**; CPU / memory / storage appear on the host page after their next sync. Ctrl+F5 once.
- **3.19.0**: just run `sudo ./install.sh` (same answers). New tables and one column are added at start; agents stay 1.13.0. Ctrl+F5 once. Existing roles are kept (each user's role becomes the first of their roles).
- **3.18.0**: just run `sudo ./install.sh` (same answers). No database change, agents stay 1.13.0. Ctrl+F5 once.
- **3.17.0**: just run `sudo ./install.sh` (same answers). No database change (the settings go in the existing `users.prefs_json`), agents stay 1.13.0. Ctrl+F5 once.
- **3.16.0**: just run `sudo ./install.sh` (same answers). No database change, agents stay 1.13.0. Ctrl+F5 once.
- **3.15.0**: just run `sudo ./install.sh` (same answers). No database change. Agents upgrade themselves to **1.13.0**; the *Interfaces* column fills in after their next sync. Ctrl+F5 once.
- **3.14.0**: just run `sudo ./install.sh` (same answers). No database change, agents stay 1.12.0. Ctrl+F5 once.
- **3.13.0**: just run `sudo ./install.sh` (same answers). The table `br_scripts` and the column `br_host_commands.script_name` are added automatically. No role gets the new permissions `ruddho.scripts.manage` / `ruddho.scripts.run` automatically (superadmins always have them): tick them under *Roles*. Ctrl+F5 once. If your own reverse proxy adds `X-Frame-Options: DENY`, change it to `SAMEORIGIN` or the popups stay empty.
- **3.12.0**: just run `sudo ./install.sh` (same answers). No database change, agents stay 1.12.0. Ctrl+F5 once for the new `app.js` (bulk selection).
- **3.11.0**: just run `sudo ./install.sh` (same answers). No database change, agents stay 1.12.0. Ctrl+F5 once so the browser loads the new `app.js` (sortable lists).
- **3.10.0**: just run `sudo ./install.sh` (same answers). The table `br_host_commands` is created automatically. Agents upgrade themselves to **1.12.0**; on their first apply they re-sort the policy jumps into the host page order (check *iptables -nvL* afterwards if the order on a host was different). *Run command* needs agent 1.12.0 and the new permission `ruddho.hosts.command`, which no role gets automatically (superadmins always have it).
- **3.9.0**: just run `sudo ./install.sh` (same answers). The column `users.prefs_json` and the columns `hosts.diag_json` / `hosts.diag_wanted_json` are added automatically. Agents upgrade themselves to **1.11.0** within a poll interval; *ifconfig* and *route -n* need 1.11.0 (older agents: the page says so). *ping -4* runs in the `sysmon` container (rebuilt by the installer); it needs no agent.
- **3.8.0**: just run `sudo ./install.sh` (same answers). No database change, agents stay 1.10.0. The bulk installer runs on your workstation from the repository folder `tools\ruddho-bulk-agent` (§8.5); nothing is installed on the server for it.
- **3.7.0**: just run `sudo ./install.sh` (same answers). New columns on `boraddo_numbers` (`cdr_name`, `rate`, `rec_date`, `address`, `credit_limit`, `history`) are added automatically. **Host list**: with both Baak Songjom and Baakkalap installed the default is *same IP = same name*, so on the first worker cycle Baakkalap hosts that share an IP with a Baak Songjom host take the Baak Songjom name (switch it off under *Settings → Hosts* before upgrading if you do not want that). The phone app needs no update.
- **3.6.0**: just run `sudo ./install.sh` (same answers). No database change. Install `baaksal-1.1.0.apk` over the old app on the phones (same signing key, data and login stay), open it once and allow notifications.
- **3.5.0**: just run `sudo ./install.sh` (same answers). No database change. `sysmon` is rebuilt with the new image and lists interfaces and Docker networks at once.
- **3.4.0**: just run `sudo ./install.sh` (same answers). No database change, no new container. Then install the Android app on phones (§21). Google sign-in in the app uses the same Google redirect URI as before (`<public URL>/auth/google/callback`), so nothing changes in the Google console.
- **3.3.0**: just run `sudo ./install.sh` (same answers). It adds the container `sysmon` and the volume `baaknet_sysmon_run`. The built-in *Admin* role gets `system.view` once; for custom roles tick it under *Roles* (Administration card) so they see the Server and Docker widgets and get the resource alerts. Alert levels are under *Settings → Server monitor* (80 % each by default). If the dashboard says *the server monitor is not running*: `sudo docker compose up -d sysmon` and `sudo docker compose logs sysmon`.
- **3.2.0**: just run `sudo ./install.sh`. The column `boraddo_numbers.shortcode` is added automatically, and right after start the portal creates every number of your existing prefixes as a Free row (1,000,000 rows take about a minute and some 100 MB in MariaDB; watch *Generated* on *Prefixes & approvers*, or `sudo docker compose logs worker | grep generated`).
- **3.1.0**: just run `sudo ./install.sh` (same answers). The column `boraddo_numbers.channel` is added automatically. CSV files exported by 3.0.0 import fine (no `channel` column = channels unchanged).
- **3.0.0**: run `sudo ./install.sh` and answer the module question with `all` (or e.g. `1,2,3`) to add Baak Boraddo; the default is what you had. New tables `boraddo_numbers`, `boraddo_requests`, `boraddo_request_items` are created automatically. The built-in *Admin* role gets the `boraddo.*` permissions once, the new roles *Number Booking User* and *Number Approver* are created; custom roles get nothing (tick them under *Roles*, Baak Boraddo card). Then add your prefix under **Baak Boraddo → Prefixes & approvers** (§20.1). Nothing changes for Baak Songjom, Baakkalap or the agents.
- **2.4.0**: just run `sudo ./install.sh` (same questions). The table `notifications` is created automatically, `.env` gets the real `BAAKNET_VERSION=2.4.0` (so the images are now tagged `baaknet/portal:2.4.0`; free the old `1.0.0` images with `sudo docker image prune`). The stack is recreated once because `portal` now runs with `init: true` and `guacd` shares the portal's process list (`pid: "service:portal"`), needed for the per-tab memory. Ctrl+F5 once in browsers for the new console script and bell.
- **2.3.0**: `sudo ./install.sh` asks one more question after the modules: *enable the WinBox gateway?* (default yes; `--winbox yes|no` for scripts). It writes `BAAKNET_WINBOX`, a random `BAAKNET_WINBOX_TOKEN` and `COMPOSE_PROFILES=sutra,winbox` to `.env`, builds the `baaknet/winbox-gw` image (Debian packages Xvfb, x11vnc, matchbox) and waits until WinBox is downloaded. The server needs HTTPS access to `mikrotik.com` and `download.mikrotik.com`; without it, see §17.6. The database gets the column `sutra_hosts.winbox_port` automatically. Then set *WinBox port* 8291 on your MikroTik hosts (or choose WinBox as their default protocol).
- **2.2.0**: just run `sudo ./install.sh`. Nothing to migrate; the new setting *alert limit* starts at 10. Ctrl+F5 once for the new logo and icons (browsers keep favicons for a while).
- **2.1.0**: just run `sudo ./install.sh` (answer the module question as before). Database and agents are unchanged. The built-in *Admin* and *Remote Access User* roles get `sutra.sessions.idle` once; tick it for custom roles if their users may change the idle timeout from the console. Browsers: Ctrl+F5 once so the new console script loads.
- **2.0.1**: just run `sudo ./install.sh` (answer the module question as before). Without upgrading, the same fix by hand: `sudo chown -R 10001:10001 /opt/baaknet/sutra-logs /opt/baaknet/backups && cd /opt/baaknet && sudo docker compose up -d --force-recreate web`.
- **2.0.0**: the installer now asks which modules to run (answer `1` for both). It adds `BAAKNET_MODULES` and `COMPOSE_PROFILES` to `.env`, creates `/opt/baaknet/sutra-logs` (uid 10001), pulls `guacamole/guacd:1.5.5` and rebuilds the portal (new Python package `asyncssh`). The built-in *Admin* role gets the `sutra.*` permissions once; **custom roles get none**: tick them under *Roles* (Baakkalap card). The role *Profile Editor* is renamed *Policy Editor* (grants, approvers and editor lists that named it follow). Agents stay 1.10.0. If you use your own nginx in front, it must pass WebSocket upgrades for `/sutra/ws/` (the bundled nginx does).
- **1.10.0**: agents 1.9.0 upgrade themselves to 1.10.0 within a minute (check the Hosts page). **Let them reach 1.10.0 before switching to a Let's Encrypt certificate** (§6.1): older agents pinned the self-signed one and would have to be re-enrolled. New menu *User groups* (permission `users.manage`). Browsers cache favicons: Ctrl+F5.
- **1.9.0**: upgrade the **agents by hand one last time** (§9): agents 1.9.0+ then upgrade themselves after every future portal upgrade. Existing rules without a reference keep working; the form asks for one when you edit them.
- **1.8.0**: portal only, agents stay 1.7.0. If you customised the email subject or body, compare them with the new defaults (Settings → Notifications; clear a field to get the default). Browsers cache favicons: reload with Ctrl+F5 if the old icon stays.
- **1.7.0**: upgrade the **agents** too (§9): interface rules need agent 1.7.0, older agents skip them (the host page warns). Existing *Admin* roles do not get `ruddho.approvals.manage` automatically. Approval (§10.8) is off until you name approvers on a role (Roles → edit → *Approval of firewall changes*).
- **1.6.0**: `install.sh` creates `/opt/baaknet/backups` (owned by the portal user, uid 10001) and mounts it in the portal and worker. Existing *Admin* roles do not get `backup.manage` automatically (superadmins always have it): add it under *Roles* if needed. Optional nightly server backup: `sudo /opt/baaknet/backup.sh --install-cron 02:30`. No agent upgrade is needed (agent stays 1.5.0).
- **1.5.0**: existing *Admin* roles do not get the new permission `ruddho.access.manage` automatically (superadmins always have it). Add it under *Roles* if admins should manage host groups and grants.
- The agent program is served by the portal. Agents 1.9.0 or newer pick up a newer agent by themselves within a poll interval (Settings → *Agents upgrade themselves automatically*); older agents need the manual upgrade in [§9](#9-client-hosts-agent-upgrade).

Rollback: check out the previous tag or commit in `~/baaknet` and run `sudo ./install.sh` again. Added columns stay in the database and older versions ignore them.

## 6. Public address, NAT and certificates

Example: the server is `10.1.1.138:14135` on the LAN, and the router DNATs `voicecloud.bol-online.com:14135` (103.129.247.213) to it.

```bash
sudo ./reconfigure.sh --domain voicecloud.bol-online.com --public-port 14135 --extra-san 10.1.1.138
```

The script backs up `.env`, sets `BAAKNET_PUBLIC_URL`, issues a self-signed certificate for the domain and the LAN IP, restarts the stack, and prints the Google redirect URI. Its log is `~/baaknet-reconfigure-<timestamp>.log`.

After changing the address:
- Agents **1.16.0+** follow the change by themselves when you use the two steps in **§6.2**. Older agents, or a change made in one step with a self-signed certificate, need **re-enrolling** (host page → *Re-enroll agent*): they still point to the old URL and pin the old certificate.
- LAN hosts that can't reach the public name (no NAT hairpin on the router) need `10.1.1.138 voicecloud.bol-online.com` in their `/etc/hosts`.
- For a trusted certificate see §6.1 below.

### 6.1 Remove the "Not secure" warning (trusted certificate)

Browsers say *Not secure* because the installer's certificate is **self-signed**: it encrypts, but no public authority vouches for it. Three ways to fix it, best first:

**A. Let's Encrypt (free, trusted everywhere, automatic).** On the server, after every agent shows **1.10.0** on the Hosts page:
```bash
# HTTP check: needs TCP port 80 of the public IP of voicecloud.bol-online.com forwarded to this server
sudo /opt/baaknet/letsencrypt.sh --email you@bol-online.com
# or, without opening port 80: DNS check (add the TXT record it prints, then press Enter)
sudo /opt/baaknet/letsencrypt.sh --email you@bol-online.com --method dns
```
- The script runs certbot in a container (`certbot/certbot`), installs the certificate in `/opt/baaknet/certs`, reloads nginx and keeps the old certificate (`--revert` puts it back). Add `--staging` for a dry run against Let's Encrypt's test CA.
- **HTTP check** (default): ask the network team for a DNAT of public **TCP 80** → `10.1.1.138:80`, like the existing 14135. Nothing else listens on port 80 here. Renewal runs twice a day from `/etc/cron.d/baaksal-letsencrypt` (log `/var/log/baaknet-letsencrypt.log`), so leave the forward in place.
- **DNS check**: needs whoever runs the bol-online.com DNS to add `_acme-challenge.voicecloud.bol-online.com TXT <value>`. Let's Encrypt certificates last 90 days; repeat the command every ~60 days (the cron job reminds in its log).
- Agents 1.10.0 notice the new certificate on their next sync and switch to the OS CA store by themselves (event `portal_cert_changed`). Old CentOS 7 hosts need an up-to-date `ca-certificates` package (`yum update ca-certificates`) to know Let's Encrypt's root. An agent older than 1.10.0 cannot follow: re-enroll it.

**B. Your company's certificate** (e.g. a `*.bol-online.com` wildcard). A wildcard certificate covers every sub-domain one level below it, so a certificate for `*.bol-online.com` is fine for `voicecloud.bol-online.com` (not for `a.voicecloud.bol-online.com`, and not for the bare IP). Agents 1.10.0 follow it the same way as Let's Encrypt.
- **Where the files go.** The portal runs in containers, but you do not copy certificates into a container: they live in the **`certs` folder on the server** (`/opt/baaknet/certs/`), which is mounted into the `portal` and `web` (nginx) containers as `/certs`. nginx reads `portal.crt` (the certificate **followed by its intermediate certificates**, i.e. the *fullchain*) and `portal.key` (the private key, PEM, no password).
- **Which files from your certificate bundle.** From a set like `STAR_bol-online_com.crt`, `SectigoPublicServerAuthenticationCADV R36.crt`, `..._USERTrust.crt`, `bol-online_com_fullchain.pem`, `bol-online_com_private_key.txt`: use **`bol-online_com_fullchain.pem`** (certificate + chain) and **`bol-online_com_private_key.txt`** (the private key; the `.txt` name does not matter). The `.csr` file and the root `.crt` are not needed; the `.crt` files alone are not enough without the intermediate (Android and old Linux then say *not trusted*).
- **Easiest, from the browser (3.42.0):** *Administration → Settings → HTTPS certificate* (superadmin): choose the certificate file(s) and the key file, *Install certificate*. The portal checks that the key matches, that it has not expired, whether it covers the portal's name, puts the chain in order, and nginx reloads it within about 20 seconds. *Back to the previous certificate* undoes it. The first time after upgrading to 3.42.0 run `sudo ./install.sh` once (it makes the `certs` folder writable for the portal and lets nginx reload by itself).
- **From the shell:** `sudo ./reconfigure.sh --domain voicecloud.bol-online.com --public-port 14135 --cert bol-online_com_fullchain.pem --key bol-online_com_private_key.txt` (also changes the address; it recreates the containers).
- Renew the same way every time the certificate is renewed. Do not use Let's Encrypt (A) and your own certificate together: `letsencrypt.sh --renew` would replace yours.

**C. Keep the self-signed certificate and trust it on your PCs** (no network change; only for your own computers):
- Download it: `https://voicecloud.bol-online.com:14135/portal-cert.crt`.
- Windows (Chrome / Edge): double-click the file → *Install Certificate* → *Local Machine* → *Place all certificates in* → **Trusted Root Certification Authorities**, or as admin: `certutil -addstore -f Root baak-shoili-portal.crt`. Restart the browser.
- Linux Mint (Chrome): `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n baak-shoili -i baak-shoili-portal.crt` (package `libnss3-tools`); Firefox: Settings → Certificates → Import. The name in the address bar must be one of the certificate's names (`reconfigure.sh --extra-san` adds more).

### 6.2 Change the server's domain later without losing the agents (3.22.0)

Agents only ever connect **out** to the portal: they keep its address in `/etc/nirbaak/agent.conf` (`url`) and, with the self-signed certificate, trust exactly the certificate in `/etc/nirbaak/portal-ca.crt`. A new name usually means a new certificate, which an agent would refuse. Agent **1.16.0** handles this when you move in two steps:

1. Check every host shows agent **1.16.0** on the Hosts page (they upgrade themselves; filter the *Agent* column).
2. **Announce** the move (nothing changes for users yet):
   ```bash
   cd ~/baaknet && sudo ./reconfigure.sh --domain NEW.bol-online.com --public-port 14135 --extra-san 10.1.1.138 --prepare
   ```
   This makes the coming self-signed certificate (`/opt/baaknet/certs/portal-next.crt`, for the new name **and the old one** and `--extra-san`) and puts the new address in `.env` as `BAAKNET_AGENT_URLS`. On their next sync (≈ 15 s) agents add the coming certificate to `portal-ca.crt` (event **portal_trust_updated**) and remember the new address as a fallback. Check on a host: `grep -c BEGIN /etc/nirbaak/portal-ca.crt` gives `2`.
3. Point the new name at the server (DNS / NAT), then **switch**:
   ```bash
   sudo ./reconfigure.sh --domain NEW.bol-online.com --public-port 14135 --extra-san 10.1.1.138
   ```
   The portal now uses the prepared certificate and the new URL; the old URL becomes the agents' fallback (`BAAKNET_AGENT_URLS`). Each agent checks the new address (`/healthz`) and moves to it (event **portal_address_changed**, `agent.conf` updated), and re-applies its baseline so the new portal IP is allowed. If the new address is not reachable from a host yet, the agent keeps using the old one (it still works, the certificate covers both names) and tries again every 5 minutes. If the old address stops working first, the agent moves to the new one on its next failed sync.
4. When every host shows the new address (`grep url /etc/nirbaak/agent.conf`), you can retire the old name. Keep `BAAKNET_AGENT_URLS` as it is, or remove the line from `/opt/baaknet/.env` and run `cd /opt/baaknet && sudo docker compose up -d portal`.

With **your own or a Let's Encrypt certificate** for the new name (`--cert/--key`, or `letsencrypt.sh` afterwards), agents 1.10.0+ already switch to the OS certificate store by themselves (§6.1); step 2 then only announces the address. Google sign-in: add the new redirect URI that `reconfigure.sh` prints. Agents older than 1.16.0 and hosts that were offline during step 2 need *Re-enroll agent* after the switch.

## 7. Login: local superadmins and Google

**Local accounts** (no Google needed) sign in with email + password on the login page.

```bash
cd ~/baaknet
sudo ./baaknet-admin.sh create-superadmin --email shahriar.kabir@bol-online.com --name "Shahriar"   # asks for the password twice
sudo ./baaknet-admin.sh set-password --email someone@bol-online.com
sudo ./baaknet-admin.sh list-users
```

In the portal:
- **Administration → Users → Add local user** takes an email, password, role and an optional Superadmin tick. The same page has the key button to set or reset a password, and *Make / Revoke superadmin*.
- Every user can change their own password under **Account**.
- Passwords need at least 10 characters and must mix letters with digits or symbols. They are stored as scrypt hashes.
- After 8 failed logins, an account is locked for 10 minutes. After 30 failed logins, a client IP is locked for 10 minutes.

**Break-glass admin.** The user `admin` gets a random password, stored in `/opt/baaknet/.env` (`BAAKNET_LOCAL_ADMIN_PASSWORD`). To disable it once you have a named superadmin, set `BAAKNET_LOCAL_ADMIN_ENABLED=false`, then run `cd /opt/baaknet && sudo docker compose up -d`.

**Google sign-in** (optional):
1. In Google Cloud Console, go to APIs & Services → OAuth consent screen and add the scopes `openid email profile`.
2. Go to Credentials → OAuth client ID → Web application.
   - Origin: `https://voicecloud.bol-online.com:14135`
   - Redirect URI: `https://voicecloud.bol-online.com:14135/auth/google/callback`
   Google needs a real DNS name; a bare IP won't work.
3. Put the ID and secret in `/opt/baaknet/.env` as `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, then run `sudo docker compose up -d`.
4. Allow who may use Google under **Administration → Login allowlist**. An entry is an exact email or a domain (`bol-online.com`, or `*.bol-online.com` to include sub-domains), each with the **user group** a new user joins on first login (required since 3.37.0) and an optional role (*None* = only the group's roles, *Default role* from Settings, or a role). The pencil on an entry changes both; it affects first logins from then on. Emails in `BAAKNET_SUPERADMIN_EMAILS` and superadmins granted in the portal are always allowed.

**Default roles** (all editable under Roles):

| Role | Can |
|---|---|
| Admin | everything except the login allowlist |
| Network Operator | Baak Songjom: manage hosts, create and edit policies, apply them |
| Policy Editor | Baak Songjom: create and edit policies, no apply (was *Profile Editor*) |
| Viewer | read only (Baak Songjom hosts and policies, Baakkalap host list) |
| Remote Access User | Baakkalap: see every remote host and open SSH / RDP / VNC sessions |

## 8. Client hosts (agent): new install

1. In the portal, go to **Baak Songjom → Hosts → Add host** and enter a name and IP. The portal shows a one-time command, valid for 24 hours.
2. Run it on the client as root:
   ```bash
   curl -fsSLk 'https://voicecloud.bol-online.com:14135/agent/install.sh?token=…' | sudo bash
   ```
   This installs `python3`, `iptables` and `curl` if missing. It **pins the portal certificate** to `/etc/nirbaak/portal-ca.crt`, enrolls the agent, and starts the `NirBAAK-agent` service. The `-k` is only for that first download from a self-signed portal.
3. The host turns **online**. On its page:
   - Review the **Baseline**, and make sure SSH is whitelisted before you enable the default DROP.
   - Tick policies and click **Apply selected policies**.

Client files:

| Path | What it is |
|---|---|
| `NirBAAK-agent` | **the systemd service** of the agent (since 3.22.2 / agent 1.17.0; before that `baakruddho-agent`, which moves itself, §9.1): `systemctl status NirBAAK-agent`, `systemctl restart NirBAAK-agent`, `journalctl -u NirBAAK-agent -f`. Unit file `/etc/systemd/system/NirBAAK-agent.service` |
| `/opt/nirbaak/nirbaak-agent.py` | the agent |
| `/opt/nirbaak/uninstall.sh` | the uninstaller |
| `/etc/nirbaak/agent.conf` | portal URL, agent id and key (mode 600); since 1.16.0 also `urls` (the portal's other addresses, §6.2) |
| `/etc/nirbaak/portal-ca.crt` | pinned portal certificate (two during a move, §6.2) |
| `/var/lib/nirbaak/state.json` | revision, cached desired state, queued events |
| `/var/lib/nirbaak/last_good.rules` | last good iptables snapshot, used by auto-restore |
| `/var/lib/nirbaak/last_seen.rules` | baseline used to diff outside changes |

To uninstall: `sudo /opt/nirbaak/uninstall.sh`. Add `--remove-chains` to also delete every `BR_*` chain.

Many hosts at once (e.g. after a CSV import): use the bulk installer from your workstation, §8.5.

### 8.5 Bulk install from a Windows workstation (3.8.0)

For hosts you can SSH into from your workstation with a sudo account, but where running the one-line command on each host is too much work.

**What has to reach what**

| Connection | Needed for | Notes |
|---|---|---|
| Workstation → hosts, SSH (e.g. port 78 or 22) | the install | your sudo user and password (or a key) |
| Workstation → portal, HTTPS | the install | downloads the agent files once and checks the tokens; enrolls hosts that cannot reach the portal themselves |
| Host → portal, HTTPS (outgoing from the host) | **the running agent** | the agent *pulls* every 15 s; nothing connects *into* the host, so the portal does **not** have to be whitelisted for inbound traffic. Once the agent has synced, its baseline keeps the portal open in INPUT and OUTPUT by itself (`BR_BASE_TOP_IN` / `BR_BASE_TOP_OUT`, §10.3) |

So the install works even if a host cannot reach the portal yet. Such a host is reported *installed, offline* and turns online as soon as its route is open. The usual reasons and fixes:
- **The address is not reachable from the host** (e.g. the NAT name `voicecloud.bol-online.com` only works from outside): give the address the hosts can reach with `--agent-url https://10.1.1.138:14135`. With the self-signed certificate that address must be in it (the installer puts the domain, `localhost` and the server's IP in it; check with `openssl x509 -in /opt/baaknet/certs/portal.crt -noout -ext subjectAltName`, otherwise `reconfigure.sh`).
- **The host's own iptables drops the portal's replies** (INPUT DROP without a `RELATED,ESTABLISHED` rule) or **OUTPUT is DROP**: add `--open-route`. On such hosts the tool inserts `iptables -I INPUT 1 -s <portal IP> -j ACCEPT` and `iptables -I OUTPUT 1 -d <portal IP> -p tcp --dport <port> -j ACCEPT` (comment *Baak SHOILI portal (bulk installer)*). They are not saved, the agent's baseline takes over after the first sync. Remove them later with `sudo iptables -D …` (same rule) if you like.
- **A firewall between host and portal**: open TCP to the portal port there; the tool cannot fix that.

**Once on the workstation**
1. Install Python 3 from python.org (tick *Add python.exe to PATH*).
2. In the repository folder (e.g. `E:\NewDocuments20261019\GitProjects\baaknet\tools\ruddho-bulk-agent`) double-click `run-windows.bat` once; it installs `paramiko` for your user. Or: `py -m pip install -r requirements.txt`.

**Every run**
1. Portal: **Baak Songjom → Hosts → Bulk enrollment**. The hosts *awaiting agent* are ticked (or *Tick from CSV…* with the file you imported). **Download enrollment CSV** and save it in the tool folder. It holds one new token per host, valid 24 h, usable once, and is a **secret**: delete it after the run.
2. Test first (installs nothing, uses no token; shows SSH port, sudo, and whether each host can reach the portal):
   ```bat
   cd E:\NewDocuments20261019\GitProjects\baaknet\tools\ruddho-bulk-agent
   py baak-bulk-agent.py --portal https://voicecloud.bol-online.com:14135 --tokens nirbaak-enrollment-20261203-0900.csv --user shahriar --ports 78,22 --check
   ```
3. Install: the same command without `--check` (add `--agent-url …` / `--open-route` if the check said *CANNOT reach the portal*). The tool asks for the SSH password once (used for sudo too; `--ask-sudo` for a different one, `--key file` for a key) and for a confirmation (`-y` skips it).
4. Look at the summary, the `…-results.csv` and the Hosts page.

Double-click `run-windows.bat` with no options to be asked for everything. All options: `py baak-bulk-agent.py --help`.

| Option | Meaning |
|---|---|
| `--portal URL` | portal as **this computer** reaches it |
| `--agent-url URL` | portal as the **hosts' agents** reach it (default: the portal's public URL, the one in its one-line command) |
| `--tokens file.csv` | the enrollment CSV from the portal |
| `--hosts file.csv` | optional: your host CSV (e.g. the one imported into Baak Songjom) to limit the run to its hosts; its `ssh_port` / `ssh_user` columns are used too |
| `--only a,b` | optional: only these host names or IPs |
| `--user`, `--ports 78,22`, `--key`, `--ask-sudo` | SSH login; ports are tried in that order per host. Per host, the CSV columns `ssh_port` / `ssh_user` win |
| `--enroll auto\|host\|workstation` | who enrolls: `auto` = the host if it can reach the portal, else the workstation |
| `--open-route` | open the host's iptables for the portal when it blocks it (see above) |
| `--check` | dry run: SSH, sudo, reachability only |
| `--workers 8`, `--timeout 10` | hosts in parallel, SSH connect timeout |
| `--portal-ca file`, `--portal-insecure` | how this workstation trusts the portal certificate. Without them, a self-signed certificate is shown with its SHA-256 fingerprint once and saved as `portal-ca.crt` after you accept it |
| `-y`, `-v` | no confirmation; print every line the hosts print |

**What happens on each host** (`remote-setup.sh`, mirrors `agent/install-agent.sh`): log in (first port that answers) → private temp folder `/tmp/baak-bulk.XXXXXX` → `sudo`: install `python3`, `iptables`, `auditd` if missing (needs the host's package repository) → copy the agent, unit and uninstaller to `/opt/nirbaak`, pin the portal certificate → test HTTPS to the portal from the host → enroll (`nirbaak-agent.py enroll` on the host, or the workstation calls `/api/agent/enroll` and writes `/etc/nirbaak/agent.conf`, mode 600) → enable and start `NirBAAK-agent` → delete the temp folder. The result is the same as the one-line command.

**Statuses in the results**: `installed` (online within a few seconds), `installed, offline` (agent runs, host cannot reach the portal: see above), `installed, service not running` (see `journalctl -u NirBAAK-agent` on the host), `skipped` (token expired or used: download a new CSV), `failed` (reason in the *detail* column), `checked` (`--check`).

**Safety**: the SSH password is only held in memory. SSH host keys are remembered in `known_hosts.baak` the first time (your `~/.ssh/known_hosts` is honoured too); a changed key stops that host. If the workstation enrolled a host but the run broke before the agent started, the agent key is kept in `baak-bulk-agent-state.json` and the next run finishes that host without a new token (the file is deleted when nothing is left in it). Generating a new token for a host that already has an agent does not cut it off; the old agent stops only when a new one enrolls. `tools/ruddho-bulk-agent/.gitignore` keeps the CSV, logs, state, `known_hosts.baak` and `portal-ca.crt` out of Git.

## 9. Client hosts (agent): upgrade

**Automatic (agent 1.9.0 or newer).** Nothing to do. On every sync the portal tells the agent the version and sha256 of the agent program it serves (`/agent/files/nirbaak-agent.py`). When that version is newer and Settings → *Agents upgrade themselves automatically* is on, the agent:

1. downloads the file over the pinned TLS connection and checks the sha256 the portal sent;
2. test-runs it (`python3 <new file> version` must print the new version);
3. keeps the running file as `/opt/nirbaak/nirbaak-agent.py.prev`, puts the new one in place and restarts itself in place (`exec`, same PID, so systemd and the portal see no stop);
4. reports `agent_upgrading`, then `agent_upgraded` (from X to Y) after its first successful sync.

If the new version fails to start 3 times (systemd restarts it) or fails 3 check cycles in a row, it puts the `.prev` file back, restarts into it and reports `agent_upgrade_failed` (WARNING email). That file is not tried again for 6 hours. A failed download, hash mismatch or test run also gives `agent_upgrade_failed` and the agent keeps running its version. The host page shows *x.y.z available* while an agent is behind. Turn the setting off to upgrade hosts by hand, one at a time. Check a host: `python3 /opt/nirbaak/nirbaak-agent.py version` and `journalctl -u NirBAAK-agent | grep -i upgrad`. The systemd unit file is not changed by a self-upgrade (it has not changed since 1.4.0); if a release changes it, the version log says so.

**Manual (agents older than 1.9.0, or with auto-upgrade off).** After upgrading the portal, run this on each client as root:

```bash
PORTAL=https://voicecloud.bol-online.com:14135
for f in nirbaak-agent.py NirBAAK-agent.service; do
  curl -fsS --cacert /etc/nirbaak/portal-ca.crt $PORTAL/agent/files/$f -o /opt/nirbaak/$f
done
install -m 644 /opt/nirbaak/NirBAAK-agent.service /etc/systemd/system/NirBAAK-agent.service
# optional but recommended (who-did-it): CentOS/Issabel/RHEL: yum install -y audit ; Debian/Ubuntu/Mint: apt-get install -y auditd
systemctl enable --now auditd 2>/dev/null || true
systemctl daemon-reload && systemctl restart NirBAAK-agent
python3 /opt/nirbaak/nirbaak-agent.py version
```

Note: restarting the agent for the upgrade sends one `agent_stopped` alert (that is the old or new agent reporting the restart) followed by `agent_started`.

⚠️ From 1.4.0 the agent pulls the per-host **baseline** on its first sync. With the Baseline card on *Auto* (the default) and no DROP in INPUT, the default DROP is added at once. **Before upgrading, make sure the host's profiles allow SSH (your admin IPs + port) and every service source** (SIP trunks, RTP range, web UI), or set the host's Baseline to *Off* first. Open sessions survive through RELATED,ESTABLISHED.

If the portal's address or certificate changed, click **Re-enroll agent** on the host page and run the new install command instead. Enrolling again keeps the host's profiles.

### 9.1 From baakruddho-agent to NirBAAK-agent (3.22.2, agent 1.17.0)

Up to 3.22.1 the agent was installed as service `baakruddho-agent` in `/opt/baakruddho`, `/etc/baakruddho` and `/var/lib/baakruddho`. Since 3.22.2 it is **`NirBAAK-agent`** in `/opt/nirbaak`, `/etc/nirbaak` and `/var/lib/nirbaak`. Nothing to do by hand:

1. The host's agent upgrades itself to 1.17.0 as usual (it still runs as `baakruddho-agent`, with the old folders).
2. After its next good sync it starts a one-off script outside its own sandbox (`systemd-run`, unit `nirbaak-rename-<time>`), because the service may not write `/etc`. The script copies the program, `agent.conf` (key, portal URL, `urls`) and `portal-ca.crt` and the state to the new folders, installs `/etc/systemd/system/NirBAAK-agent.service`, stops `baakruddho-agent` (reported as *agent_renaming*, not as a stop), starts `NirBAAK-agent` and waits until it really runs.
3. Then it removes the old service and folders. The new agent reports **agent_renamed** and re-applies the rules (the comments change to the new names; the rules do not).
4. If `NirBAAK-agent` does not start within 60 s, the script puts `baakruddho-agent` back; the host reports **agent_rename_failed** with the script's log, and tries again a day later.

Check on a host: `systemctl status NirBAAK-agent`, `sudo cat /var/lib/nirbaak/rename.log` (after a failure: `sudo cat /var/lib/baakruddho/rename/rename.log`). To force it right away, run the host's install command again (*Re-enroll agent*): the installer removes the old service after the new enrollment works. Hosts without `systemd-run` keep running as `baakruddho-agent` (the portal still serves the old file names for them).

## 10. How Baak Songjom works

In the portal a whitelist **profile** is called a **policy** since 2.0 (*Whitelist policies*). Code, URLs (`/ruddho/profiles`), permission keys (`ruddho.profiles.*`), chain names and the CSV kind `profiles` keep the old word; this section uses both.

### 10.1 From policy (profile) to iptables
- A **profile** is an ordered list of rules, each with an **action** (3.24.0): `ACCEPT` (default), `DROP` (discard silently), `REJECT` (discard and tell the sender; filter table INPUT / FORWARD / OUTPUT only) or `RETURN` (stop this policy's chain for that packet and continue in the parent chain, e.g. after the next policy). Order matters: the first matching rule decides. DROP is not allowed in the nat table. Agents before 1.20.0 do not get a policy that has a non-ACCEPT rule (it would become ACCEPT there). Rules are grouped by table and chain, and each group becomes one chain, `BR_<SLUG>_<IN|OUT|FWD|PRE|POST>`. The slug is the profile name in capitals, at most 18 characters, because iptables limits names to 28.
- **Applying** a profile to a host freezes a *snapshot* of its rules for that host. Editing the profile later shows "vN available" on those hosts. Since 3.24.2 every edit is **pushed right away** to all hosts of the policy (setting *Push policy edits to all hosts of the policy right away*, on by default); with that setting off, nothing changes on a server until someone clicks **Push** (per host, or *Push to all hosts* on the profile) or the quiet-minutes auto-push runs.
- Every change raises the host's **desired revision**.
- **Order in the parent chain** (e.g. INPUT): `BR_BASE_TOP_IN` first, then your own existing rules, then the profile jumps **appended in the order of the host page list** (first in the list = first jump; a newly added profile goes to the end of the list; *up* / *down* (and since 3.23.1 *top* / *bottom* and the position box) on the host page reorder the jumps on the next poll, agent 1.12.0+: `order_jumps()`), then `BR_BASE_END_IN` (default DROP) last. A profile jump is never placed below a rule that stops traffic (a catch-all DROP/REJECT in INPUT, or a jump into a chain that ends in DROP such as a hooked `ISSABEL_INPUT`); if it is found there, the agent moves it up.

- **Several rules at once** (3.40.0): on a policy page, fill in a rule, then click **+ Another rule** for the next one (table, chain, protocol, action, date and reference are copied, the addresses and ports are blank). Click **Submit N rules** to save them all as one new policy version (one push to the hosts). They are appended in the order of the form. If any rule is wrong (bad IP, missing reference, ...), *no* rule is saved: the message names the rule (*Rule 3: ...*) and the form comes back with every rule filled in. Editing an existing rule still edits that one rule (*Save*).
- **Search the rules of a policy** (3.39.0): a policy with two or more rules has a search box above its rules table. It matches IPs, ports, protocol, chain, action, comment, reference, date and who created the rule; separate several values with a comma to see rules matching any of them (`10.5.0., 5060`). *Filter by* adds drop-downs for *Table / chain*, *Proto* and *Action*. The search and ticks are kept while you edit rules in the same browser tab. Positions (#) stay the real positions in the chain.

### 10.2 Agent cycle (local check every 3 s, sync every `agent_poll_seconds`, default 15 s)
Urgent events (flush, change, tamper, no DROP, any critical event) are sent to the portal right away instead of waiting for the next poll. At every start the agent asks for the full desired state (`want_desired`) and applies it if its content differs from the cached copy, even with the same revision.

1. **Inspect** with `iptables-save` (counters stripped). Chains matching the ignore regex (Docker, Kubernetes, CNI, fail2ban by default) are left out of change detection.
2. **Detect** problems:
   - `managed_tampered`: a `BR_*` chain or jump differs from what the agent applied.
   - `flushed`: no rules left and every policy is ACCEPT.
   - `ruleset_changed`: any other outside change, with a diff.
   - `no_drop`: no catch-all DROP is reachable from INPUT.
3. **Sync**: POST `/api/agent/sync` with status, events and (when it changed) the full ruleset. The response carries the current settings, plus the desired state when the revision differs.
4. **Apply** when the revision changed:
   - Snapshot first.
   - Re-validate everything: IPs, ports, protocols and chain names. A tampered portal can't inject iptables arguments.
   - One `iptables-restore --noflush` per table.
   - Add jumps, then remove chains of profiles that are no longer applied.
   - On error, roll back to the snapshot and report `apply_failed`.
5. **Auto-restore**: if INPUT has had no catch-all DROP for `drop_grace_minutes` (default 10), the agent restores the **filter table** from `last_good.rules`, so Docker's nat rules aren't touched, re-applies the managed chains, and reports `auto_restored`. If no snapshot exists and the baseline DROP is enabled, it appends the default DROP instead.

**Who did it.** For every change event the agent looks at, in order: auditd records (the agent adds rules with key `nirbaak` that log runs of iptables, iptables-restore, nft, firewall-cmd, ufw, systemctl and service by *interactive* users; the login user is kept even after `sudo su -`), then sudo log lines (journal, `/var/log/secure`, `/var/log/auth.log`), then the users logged in at that moment (`who`). The best match becomes the event's **Who** (shown in the portal and emails); all evidence goes into the details. If auditd is present and has no record, the change was made by a service, cron job or script.

**Stop / disable.** On SIGTERM/SIGINT (`systemctl stop`, `kill`) the agent sends `agent_stopped` with who before exiting (8 s timeout). During shutdown/reboot the same event is a warning. `systemctl disable`/`mask` is detected within a minute (`agent_disabled`). `kill -9` or a crash cannot be reported by the agent: the portal marks the host `offline` after *offline_minutes* (default 3).

**ifconfig, route -n, ping -4 (3.9.0).** The host page has a button for each. *ifconfig* and *route -n* work like *iptables -nvL*: opening the page marks the view as wanted (`hosts.diag_wanted_json`), the next sync answer carries `want_diag: ["ifconfig"]`, the agent (1.11.0+) runs `ifconfig -a` (fallback `ip addr show`) or `route -n` (fallback `ip route show`, `netstat -rn`) and sends the text in its following sync (`diag`), the portal keeps the last copy per view in `hosts.diag_json` with the time, and the page reloads by itself. A copy younger than 10 s is shown without asking again. *ping -4* is not run on the host: the portal asks the `sysmon` container (root, host network) to send 4 ICMP echoes to the host's IP, so it shows whether the Baak SHOILI server reaches the host. **Baakkalap buttons**: the strip *Baakkalap:* on the host page looks up the Baakkalap host with the same address (same name first when several share it) and shows a button per protocol you may open there (`/sutra/console?host=<id>&protocol=<p>`, new tab).

**Run command (3.10.0).** *Run command* on the host page (permission `ruddho.hosts.command` and manage access to the host) stores the command in `br_host_commands` and writes the audit log and a host event `command`. The next sync answer hands it to the agent once (`run_commands`, marked `sent_at`, never handed out twice); only commands younger than 10 minutes are handed out, so a host that comes back online later does not run old commands. The agent (1.12.0+) runs it in a background thread with `/bin/sh -c` as root, a standard `PATH`, no input, its own process group (killed at the timeout), and sends exit code and output (stdout + stderr, at most 512 KB) with its next sync (`command_results`; a finished command makes that sync happen at once). The page polls `/ruddho/hosts/<id>/command-state/<cid>` and shows the output. States: waiting, running, done (exit code), not picked up (expired), no answer (picked up but no result within timeout + 5 min, e.g. the agent restarted). To forbid commands on one host put `"allow_commands": false` in its `/etc/nirbaak/agent.conf` and restart the agent.

**Preset scripts (3.13.0).** *Baak Songjom → Preset scripts* (`/ruddho/scripts`, table `br_scripts`): users with `ruddho.scripts.manage` add, edit (*Save as new* copies), delete scripts; users with `ruddho.scripts.run` see the list. On a host they may manage, *Run preset script* opens the popup with the script list (description, timeout, *Show the script*) and *Run*. It goes through the same queue as *Run command* (`br_host_commands` with `script_name`, audit `ruddho.host.script`, host event `script`, agent 1.12.0+, 10-minute pickup window). A script that does not start with `#!` runs with `/bin/sh -c`; one that does is written on the host to a private temp file (`mktemp`, mode 700), run with its interpreter and deleted (`script_command()`). Results show in the popup's history; *Run command* lists script runs too, by script name.

**Popups (3.13.0).** The tool buttons on the host page (`a[data-popup]`) open the page in a Bootstrap modal with an iframe; a page inside a frame gets the class `in-frame` on `<html>` (set in `base.html`) and `app.css` hides the navbar, sidebar and `.frame-hide` elements; Esc inside the frame closes the popup (`postMessage` from `app.js`). Closing the popup blanks the frame, which stops its polling.

**iptables -nvL.** Opening a host's *iptables -nvL* page asks the agent (1.10.0+) for `iptables -t <table> -nvL --line-numbers` of every table that has rules; it arrives with the agent's next sync (within *agent_poll_seconds*) and the page reloads by itself. For older agents the page is built from the last `iptables-save` (same layout, no counters).

**Portal certificate.** The agent verifies the portal with the certificate pinned at enrollment (`/etc/nirbaak/portal-ca.crt`), or with the OS CA store when the portal has a publicly trusted certificate. When verification fails with one, it tries the other, keeps the one that works (`trust` in `agent.conf`) and reports `portal_cert_changed`. Host names are always verified.

**Self-upgrade.** After each sync the agent compares the portal's `agent.version` with its own and, when newer and `agent.auto_upgrade` is true, upgrades itself (§9). State key `upgrade` (`from`, `to`, `starts`) tracks a fresh upgrade until the first successful sync; `upgrade_failed` (`sha256`, `at`) blocks retrying the same file for 6 hours.

If the portal is unreachable, monitoring and auto-restore keep running locally, and events are queued (up to 500) until the agent can send them.

### 10.3 Baseline (per host)
```
INPUT   BR_BASE_TOP_IN   -s <portal IP> ACCEPT · -i lo ACCEPT · RELATED,ESTABLISHED ACCEPT · [icmp ACCEPT]
        BR_<PROFILE>_IN  ... whitelist profiles, in the order shown on the host page ...
        (other firewalls' chains, e.g. ISSABEL_INPUT, stay where they are)
        BR_BASE_END_IN   DROP                        <- always moved back to the LAST position
OUTPUT  BR_BASE_TOP_OUT  -d <portal IP> -p tcp --dport <portal port> ACCEPT
DOCKER-USER BR_BASE_DOCKER   (3.25.0, switch "Docker guard", off by default)
        replies / not DNAT-ed / from docker0 or br-* -> RETURN (Docker carries on)
        --ctorigdstport <open port> ACCEPT · -s <portal IP> ACCEPT · BR_BASE_TOP_IN own rules
        -j BR_<PROFILE>_IN ... (each INPUT policy) · DROP
```

**Docker guard** (3.25.0, agent **1.21.0**): a port that Docker publishes (`ports: "14135:8080"` in compose, `docker run -p`) is DNAT-ed in nat PREROUTING and then goes through filter **FORWARD**, not INPUT, so neither the policies nor the default DROP apply to it. Docker itself only accepts it. With the switch on, the agent keeps `BR_BASE_DOCKER` as the first rule of `DOCKER-USER` (it creates `DOCKER-USER` when Docker has not yet; Docker keeps it and hooks it into FORWARD when it starts). A connection to a published port gets through only when: its host port is listed under *Open to everyone* (matched with `--ctorigdstport`, the port before DNAT, e.g. `14135/tcp, 5060/udp, 10000:20000/udp`), it comes from the portal, or a `BR_BASE_TOP_IN` own rule or an INPUT policy accepts it. **Careful:** inside a policy, a rule with a destination port meets the packet after DNAT, so it matches the **container** port (`8080` for `14135:8080`); source-only rules (an office IP for everything) work as expected, and for public ports use *Open to everyone*. Traffic the host only routes, container-to-container traffic and replies are not touched. On the portal server put the portal's own port (e.g. `14135/tcp`) in *Open to everyone*, or the portal becomes reachable only from the policies' sources.

| Default DROP mode | Behaviour |
|---|---|
| **Auto** (default) | Adds the DROP unless **INPUT itself** has a DROP policy or a catch-all `-j DROP`. Drops inside other chains are ignored, because their owner can unhook them, as Issabel can |
| Always | Always keeps `BR_BASE_END_IN` last |
| Off | Never adds a DROP. The watchdog still alerts and restores |

**Switching the chains off** (3.23.1, host page → *Baseline*): the `BR_BASE_END_IN` switch is the same as mode *Off*. The `BR_BASE_TOP_IN` switch (agent **1.18.0**) removes the top chain: loopback, RELATED,ESTABLISHED and ICMP are then **not** accepted by Baak Songjom, so your policies or another firewall must allow them (else replies to the host's own connections and local services are dropped). The agent still makes sure it can reach the portal: the portal IP is accepted inside `BR_BASE_END_IN` just before its DROP, and when no `BR_BASE_END_IN` is placed (mode *Off*, or *Auto* with INPUT dropping by itself) `BR_BASE_TOP_IN` stays with only the portal rule. Older agents ignore the switch and keep the chain.

**`BR_BASE_TOP_OUT`** (3.24.0, agent 1.20.0) takes your own rules too, after the fixed portal rule (interface = `-o`); a rule that drops everything is refused there as in `BR_BASE_TOP_IN`. Baseline rules can also use **RETURN**.

**Editing the rules of the baseline chains** (3.23.2, agent **1.19.0**): under the switches, the host page lists the rules of `BR_BASE_TOP_IN` and `BR_BASE_END_IN`. Every rule has a position box and ⤒ ↑ ↓ ⤓ and an on / off switch; *Add a rule to a baseline chain* adds your own (chain, action ACCEPT / DROP / REJECT, protocol, source / destination IP, in interface, source / destination ports, comment; default comment *Baak Songjom baseline*), ✏️ edits it, 🗑 deletes it. Fixed on purpose: the portal rule is always the first rule of `BR_BASE_TOP_IN` (the agent must reach the portal), the default DROP is always the last rule of `BR_BASE_END_IN`, and a rule that drops everything is refused in `BR_BASE_TOP_IN` (it would stop every policy). Rules in `BR_BASE_END_IN` only take effect while that chain is placed (default DROP on). The list is stored in `br_hosts.base_rules_json` (`portal/app/modules/ruddho/baseline.py`); the loopback / RELATED,ESTABLISHED / ICMP switches are also kept in the old columns, so agents before 1.19.0 still follow those three.

**Moving rules and policies** (3.23.1): the first column of the rules table (policy page) and of *Applied whitelist policies* (host page) is a position box: type a number and press Enter (or leave the box) to move that line there. ⤒ / ⤓ move it to the top / bottom, ↑ / ↓ one place. A rule move raises the policy version (push it to the hosts); a policy move on a host is applied on the agent's next poll, as before.

- The **portal IP** comes from resolving the portal URL's host name with DNS or `/etc/hosts`. When it changes, the rule updates and a `portal_ip_changed` event is sent.
- ⚠️ **Lockout**: with the DROP active, NEW SSH sessions are only accepted from whitelisted sources. Open sessions survive through RELATED,ESTABLISHED. The host page warns when no profile allows tcp/22.

### 10.3a Global baseline rules (3.30.0)

*Baak Songjom → Global baseline* (`/ruddho/baseline`; a card on *Administration → Settings* links to it) holds rules that every host gets in its baseline chains:

```
INPUT   BR_BASE_TOP_IN   portal ACCEPT · GLOBAL rules (in the global order) · loopback · RELATED,ESTABLISHED · ICMP · own rules
OUTPUT  BR_BASE_TOP_OUT  portal ACCEPT · GLOBAL rules · own rules
```

- **Add a global rule**: chain (`BR_BASE_TOP_IN` or `BR_BASE_TOP_OUT`), action ACCEPT / DROP / REJECT / RETURN, protocol, source / destination IP, interface (`-i` in, `-o` out), ports, comment; the same checks as a host's own baseline rule (a rule that drops everything is refused). *Add to all hosts* saves it and gives every host a new desired revision, so each agent applies it on its next poll (about 15 s). The same happens on edit, on / off (off = removed from every host), delete and reorder.
- **New hosts** get the global rules from the start: they are not copied into hosts, the portal merges them in whenever it builds a host's rules (`baseline.load()`).
- **Enforced position**: on every host the global rules sit right after the portal rule, in the order of the Global baseline page. A host's own baseline rules cannot be moved above them (the move buttons stop there).
- **Per host override** (host page → *Baseline*, permission **`ruddho.baseline.override`** plus manage access to the host): a global row (blue *global* badge) can be switched off (*off on this host*) or moved (*moved here*; moving one pins the order of all global rules of that chain on that host). It cannot be edited or deleted there. Without the permission the switch and move buttons are greyed out.
- **Enforce on all hosts**: the Global baseline page shows, per rule, on how many hosts it was switched off or moved (with links). *Enforce on all hosts* drops those host changes: the rule is on again and back in the global position everywhere.
- **Approvals**: global changes are made by the holders of `ruddho.baseline.global` and are not held for approval. A host held in a change request keeps its last approved rules, but the global change is written into those approved rules too, so it is enforced there as well; a pending request may then show *changed since submit*.
- **Agents**: no agent change. The agent receives a global rule as an ordinary own baseline rule, so it needs agent **1.20.0+** (older agents leave baseline own rules out; the page names such hosts).
- Every global change writes one audit entry (`baseline.global`), a `baseline` event on each host and, when *Email every change made in the portal* is on, one email to the alert recipients.
- Storage: setting `ruddho_global_base` (JSON `{"top": [...], "out": [...]}`, part of the *Settings* backup section). A host keeps only its overrides in `br_hosts.base_rules_json` as `{"kind": "global", "gid", "on", "pinned"}`.

### 10.4 Events and emails

| Event | Severity | Emailed |
|---|---|---|
| `apply_ok` / `apply_failed` | info / critical | if *Email when profiles are applied* is on (failures always) |
| `managed_tampered`, `flushed`, `auto_restored`, `baseline_drop_added`, `offline`, `agent_stopped`, `agent_disabled` | critical | yes |
| `agent_stopped` during shutdown / reboot | warning | yes |
| `ruleset_changed` | warning | if *Email on ANY iptables change* is on |
| `no_drop` | warning | yes |
| `online`, `drop_back`, `managed_restored`, `portal_ip_changed`, `agent_started`, `enrolled` | info | no |

Portal-side emails (no agent event):

| Email | Severity | To |
|---|---|---|
| `CHANGE: <ACTION> ... on <host>` (apply, remove, enable, disable, reorder, push, baseline, auto-push, CSV import) | INFO | alert recipients, if *Email every change made in the portal* is on |
| `APPROVAL NEEDED #n: <who> requests <ACTION> ... on <host>` | WARNING | the approvers and the requester |
| `APPROVED #n` | INFO | requester, approvers, alert recipients |
| `REJECTED #n` / `DISCARDED #n` | INFO | requester and approvers |

Recipients of alerts are the addresses in Settings → *Extra notification emails*, plus every active user whose role has `alerts.receive`, plus (3.19.0) whoever a **notification rule** matches.

**Notification rules (3.19.0)**, Settings → *Notification rules*. Each rule is one row of the matrix *who × severity × hosts × channel*:
- **Who**: a role (also users who get it through a user group), a user group, a user (email), or a domain.
- **Severities**: any of critical, warning, approval, info, success (agent alerts are critical / warning / info; firewall changes info; approval requests approval).
- **Hosts**: all hosts, the hosts of some host groups, or some hosts.
- **Channel**: bell, email or both. An email address that is not a portal user gets email only.

`core.rule_targets(db, host, severity)` returns (bell, email) addresses; `core.queue_host_mail()` adds them to every host email and sends the bell to the rule's people (once per person). To use the rules only, switch off *Also email every user whose role has alerts.receive* and *Bell notification for every user whose role has alerts.receive*. Rules can be paused or deleted; changes are in the audit log.

**Send a message (3.19.0)**, Settings → *Send a message*: pick roles, user groups and users (Ctrl+click), a title, text, severity, optional link, and *Bell*, *Email* or *Bell + email*. Emails go in groups of up to 50 addresses; the sender's name is added at the end; logged as `message.send`.
 The worker sends queued mail every 20 s and retries up to 10 times.

**Email layout** (same for every email, so they are easy to scan):
```
EVENT    : APPROVAL NEEDED #6: noc@company.com requests DISABLE profile Customer SIP on softswitch-1
WHO      : noc@company.com
ACTION   : Approve or reject request #6 with the button / link below (sign in first) ...
LINK     : https://portal:14135/ruddho/approvals/6
Host / Severity / Time (in the Settings time zone, e.g. Asia/Dhaka (UTC+6))
<details: requested changes, event details, who>
Changes (- current, + requested):      <- only the managed lines that change
Current managed rules:                 <- Baak Songjom chains as the agent last reported them
Requested managed rules:               <- what the portal wants on the host
```
In HTML emails the first four lines become a coloured banner (blue INFO, orange WARNING, red CRITICAL); an email whose EVENT starts with *RESOLVED* gets a green banner (*RESOLVED (was CRITICAL)*) and a green box (3.43.3), a yellow *What to do* box and an **Open in Baak SHOILI** button; `+` lines are green and `-` lines red. *Requested* = the portal's desired state (for a held host: the approved state for alerts, the new state for approval emails).

**Templates** (Settings → Notifications): *Email subject* and *Email body*. Placeholders: `{prefix}` (Baak Songjom subject prefix, 3.24.3) `{app}` `{severity}` `{host}` `{ip}` `{hostname}` `{title}` (= `{summary}` = `{event}`) `{actor}` `{action}` `{time}` `{link}` `{events}` `{changes}` `{current_rules}` `{requested_rules}`. Empty field = default. Default subject `{prefix} {severity}: {host}`: keep changing text out of the subject so mail clients keep one thread per host.

**From address and subject prefix per module (3.24.3)**: Settings → *Email per module: From and subject prefix*. Every email is queued with its module (`email_outbox.module`: `core`, `ruddho`, `sutra`, `boraddo`, `shutro`); the worker sends it with that module's From (`mail_from_<module>`, empty = *SMTP → From*) and the subject starts with the module's prefix (`mail_prefix_<module>`, default `[Baak SHOILI]`, empty = none, `{app}` = Baak SHOILI). Host emails (alerts, portal changes, approvals) belong to Baak Songjom and put the prefix where the template has `{prefix}`. Baak Shutro managers can set Shutro's two values on *Baak Shutro → Emails & schedules* without the Settings permission. Check a module with *Send test email* (choose the module next to the button).

**Time zone**: Settings → *Time zone for portal pages and emails* (default `Asia/Dhaka`). Every time in the portal is shown in it with its offset, e.g. `2026-12-02 15:43 (UTC+6)`; the database keeps UTC.

**Resolved alerts (3.40.0)**: when an agent alert reports a problem that a later event shows to be fixed, the portal tells the same people in the same mail thread.

| Problem event | Fixed by |
|---|---|
| `offline` | `online` |
| `agent_stopped` | `agent_started`, `online` |
| `agent_disabled` | `agent_started` |
| `no_drop` | `drop_back`, `baseline_drop_added`, `auto_restored`, `apply_ok` |
| `flushed`, `managed_tampered` | `auto_restored`, `managed_restored`, `managed_enforced`, `apply_ok` |
| `apply_failed` | `apply_ok` |
| `auto_restore_failed`, `restore_unavailable` | `auto_restored`, `drop_back`, `apply_ok` |
| `agent_upgrade_failed` / `agent_rename_failed` | `agent_upgraded` / `agent_renamed` |

- Every warning / critical problem event that was alerted gets `alert_ref` (`a<first event id>`); the bell notifications of that alert get the same `ref`.
- When a fixing event arrives (within 30 days), the problem events get `resolved_at` / `resolved_by`, and one email per original severity goes out: subject = the normal alert subject (`{prefix} {severity}: {host}`, so a WARNING problem is resolved in the WARNING thread and a CRITICAL one in the CRITICAL thread), `EVENT: RESOLVED: <TYPE>: <message>`, the time raised, the time fixed (and after how long) and the fixing event. Recipients are the same as for the alert (extra emails, `alerts.receive`, notification rules; mutes apply). The fixing info event is then not emailed again on its own.
- When **every** problem of that alert is fixed, its bell notifications turn **green** (severity `success`, title `RESOLVED · ...`, a *Resolved ... by ...* line on top). An alert that also had a problem with no fixer (e.g. `ruleset_changed` warnings) keeps its colour; the email still goes out for the fixed part.
- Settings → Notifications → *Email when an alerted problem is fixed* (`notify_resolved`, default on) switches the RESOLVED email off; the bell still turns green.
- On the events page and the host page an alerted event shows **open** (red) or **resolved** (green, hover for when and by what).

### 10.4b Host report: CSV by email (3.43.0)

*Baak Songjom → Host report* (`/ruddho/reports`).
1. **Which hosts**: tick *online*, *offline* and / or *pending* (awaiting agent). Optionally pick host groups and / or single hosts (search boxes as in §10.6); nothing picked = every host you can see. Picked groups and hosts are added together, then the status ticks filter them.
2. **Columns**, one per item, in the order of the page. *all* next to a block heading ticks the block; *All*, *None*, *Default* (Host, IP, Status, Hostname, OS, Agent version, INPUT policy, INPUT has DROP, Total rules, Last seen, Applied whitelist policies). Your last report's columns and addresses are pre-filled next time.

| Block | Columns |
|---|---|
| Host | Host, IP, Description, Status, Host groups, Last seen, Enrolled, Added (by), Muted, Open alerts (alerted problems not resolved, last 30 days, §10.4) |
| Agent | Hostname, OS, Agent version, Newer agent (the version the portal serves, when newer), Rules state (in sync rN / pending), Held for approval |
| Firewall | INPUT policy, INPUT has DROP (and the chain), Managed chains (intact / modified), Total rules, Last good snapshot, Last change by |
| Policies | Applied whitelist policies (in order, with version; *disabled* / *vN available* marks), Policy count, Policies with a newer version |
| System | Interfaces (count), Interfaces (name, state if down, IPv4s), CPU cores, CPU use, Load, Memory, Memory used, Swap (used), Storage, Storage used, Disks (mount, size, used %) |
| Baseline for filter | BR_BASE_TOP_IN (on / off + every rule, `[off]` and `[global]` marked), BR_BASE_END_IN (auto / always / off + own rules), BR_BASE_TOP_OUT, Baseline switches (portal, loopback, established, ICMP), BR_BASE_DOCKER (on / off + open ports) |

3. **Send to**: one or more email addresses (comma between), then *Generate and email*.

The page stores the request (`br_host_reports`, status *queued*) with the host ids the requester may see **at that moment**. The worker (every 20 s) builds the CSV from what the portal already has (the last sync of each agent, the host's baseline, its policies; nothing is asked from the agents), marks it *done*, queues one Baak Songjom email `Host report #N: X host(s)` with the CSV attached (`songjom-host-report-<N>-<YYYYMMDD-HHMM>.csv`, UTF-8 with BOM so Excel shows Bangla / special characters, one host per line, multi-value cells joined with `; ` or ` | `) and puts a green bell notification for the requester. *Recent reports* lists the last 50 (everyone's for `ruddho.hosts.view` holders, else your own) with a **CSV** download; reports older than 30 days are deleted. Each request is in the audit log as `host.report` (who, which hosts, columns, addresses). Pending hosts have no agent data, so their agent / firewall / system columns are empty; system columns need agent 1.14.0+, interfaces 1.13.0+.

### 10.4a Mute a host's notifications (3.34.0)

Host page → **Mute notifications** (anchor `#mute`). Who may use it: anyone who may edit the host, i.e. the role permission `ruddho.hosts.manage` or a scoped access grant with *manage host* (§10.6). Users who can only view the host see the current mutes but no buttons.

- **Mute for**: *Me*, *Another user* (pick from the active users) or *Everyone*. **For**: 1 hour, 4 hours, 8 hours, 1 day (default), 3 days, 1 week, or *Until switched off*. Optional **reason** (e.g. maintenance window). Muting again for the same person replaces the old mute.
- **What stops**: every email and bell notification about that host that goes through `core.queue_host_mail()` / `core.queue_alert()`: agent alerts (tampered, flushed, offline, stopped ...), apply results, `CHANGE`, `APPROVED`, `REJECTED` / `DISCARDED` mails, and people added by notification rules. Muted for everyone = nothing is sent for that host.
- **What does not stop**: host events are still recorded and listed on the host page and on *Events*; `APPROVAL NEEDED` mails and bells to approvers (`approvals.submit`, `mutable=False`) so changes don't stall; the bell telling a requester their own request was approved / rejected; Settings → *Send a message*.
- **Ends**: at the chosen time (the mute is deleted the next time that host notifies or the page is opened) or with **Unmute**. A bell-slash badge marks muted hosts on the host page and in the hosts list (*all* = everyone, *you* = you).
- Audit `host.mute` / `host.unmute` (Baak Songjom), with who, until when and the reason.

### 10.5f GeoIP: source countries in a rule (3.21.0)
- **Rule**: on a policy page fill **Source countries** with two-letter ISO codes, comma between (`BD, SG`; at most 20). Allowed in INPUT and PREROUTING (source match). *Source IP* still applies: `0.0.0.0/0` = any address in those countries, `103.4.0.0/16` = only that range and only if it is in one of the countries. Blank = any country (as before). The policy list shows the codes as badges and the search finds them.
- **Lists** (`portal/app/modules/ruddho/geoip.py`, table `br_geo_lists`): the worker downloads every country that a rule uses and has no list yet, and refreshes lists older than *Refresh every* days (setting `geoip_refresh_days`, default 7, 0 = never), at most 3 per 20 s cycle; a failed download is retried after an hour and its error is shown on **Baak Songjom → GeoIP countries**. Address: setting `geoip_url` with `{cc}` (default `https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone`); any text file with one IPv4 network per line works. *Upload a country list* stores a file instead (for a portal without internet). Audit `geoip.update`, `geoip.upload`, `geoip.settings`.
- **Hosts**: on each sync the portal sends agents 1.15.0+ `geo: {cc: sha256}` for the countries in the host's applied policies. When a hash differs from what the agent loaded, the agent fetches `POST /api/agent/geo {"cc": "BD"}` (only countries this host uses) and loads the networks into ipset `brgeo_bd` atomically (temporary set + `swap`). Before applying rules it creates every set the rules name (empty until the list arrives, so such a rule matches nothing rather than everything). Each country becomes its own iptables rule: `-s 0.0.0.0/0 -p udp --dport 5060 -m set --match-set brgeo_bd src -m comment --comment "On …, by …, CR-1 [BD]" -j ACCEPT`. Sets no rule uses any more are destroyed after the next apply. After a reboot the sets are empty until the first sync (seconds). A failed load raises the event `geoip_failed` (warning).
- **Agents older than 1.15.0** do not receive GeoIP rules (the rest of the policy is applied); the GeoIP countries page marks those hosts in yellow. A host without the `ipset` program fails the apply (`apply_failed`: *GeoIP rules need the 'ipset' program*) and keeps its previous rules: install `ipset` and press *Push*.

### 10.5a Duplicate a policy, a rule or a host (3.11.0)
- **Policy** (permission `ruddho.profiles.create`): policy page → *Duplicate* → name → *Create copy*. Same description and rules in the same order; it is not applied to any host and has no extra editors (you created it, so you can edit it). Its chain id comes from the new name; when that is taken (two names with the same first 18 characters) `_2`, `_3` … is added. Audit `profile.duplicate`.
- **Rule** (editors of the policy): the copy button in the rule's row inserts a copy right below it and opens the copy in the rule form; change what differs and save. Like any rule change it raises the policy version (push to deploy). Audit `rule.duplicate`.
- **Host** (permission `ruddho.hosts.manage`): host page → *Duplicate* → name and IP → *Create copy*. The new host gets the same description, host groups, baseline (default DROP mode, loopback, RELATED/ESTABLISHED, ICMP) and the same policies in the same order with the same on/off state and the same frozen rule versions. Nothing of the agent is copied: the page shows its own enrollment command. Audit `host.duplicate`.

### 10.5e Preset scripts on several hosts (3.19.0)
Baak Songjom → *Preset scripts* → *Run scripts on several hosts* → *Choose…*: tick scripts, host groups and / or hosts, choose the email options, *Run on the selected hosts*. Permission: `ruddho.scripts.run` and manage access to each host (hosts you may not manage are left out, hosts whose agent is older than 1.12.0 or not enrolled are skipped and named). Each host × script becomes one queued command (`br_host_commands.run_id` = the run); several scripts run one after the other on each host. The results page `/ruddho/scripts/runs/<n>` reloads until every host has answered; the starter and users with `ruddho.scripts.manage` can open it. The worker (`modules/ruddho/scriptruns.finish_runs`) closes a run when nothing is waiting or running any more (pick-up window 10 minutes, or 3 hours at most), then queues the email(s) and a bell notification for the starter.

- **Comparison email** (3.22.0): choose *one email, comparison table (script x host)*. The email has a table with a row per script and a column per host; each cell shows the exit code (green 0, red otherwise, or *NOT RUN* / *NO ANSWER*) and the output, cut at 4,000 characters per cell (the results page has everything). The text part of the email has the same as blocks. The results page has a **List / Compare** switch with the same table.
- **Import / export** (3.22.0): Preset scripts → *Import / export*: all scripts, the ones shown by the search, or the ticked ones, as CSV `name,description,timeout,script` (the whole script in one quoted cell, line breaks kept). Import needs `ruddho.scripts.manage`; several files at once; *add only* or *add and update*; a timeout that is not offered (10, 30, 60, 120, 300, 600 s) becomes the nearest one.
### 10.5d New policy from a host page (3.18.0)

On a host page, *Applied whitelist policies* → **Add new policy** → name → *Create*. The form posts to `POST /ruddho/profiles` with `for_host=<host id>`; the portal remembers in the login session (`policy_for_host`: policy id → host id, last 20) that the policy was made for that host. While that policy is not yet on the host, its page shows a *Created for host …* banner with **Apply on <host>** (shown once the policy has rules) and pre-ticks the host in *Apply … on hosts*. The banner's button posts to `POST /ruddho/profiles/{pid}/apply` with `return_host`, which applies exactly like a host page would (approvals, scoped grants) and goes back to the host page. Who sees the button: `ruddho.profiles.create` plus the right to apply on that host.

### 10.5c Apply a policy from its own page (3.14.0)
A policy's page lists, under *Applied on hosts*, every host you may apply it on and that does not have it yet (hosts you can see, with `ruddho.apply` or a scoped grant at level *apply* covering that host and this policy). Tick hosts (filter by name, IP or group; *select all*) → *Apply on selected hosts*. Each host gets the policy at the end of its list (evaluated last; reorder on the host page), the frozen rule version is the current one, and a role that needs approval holds the change per host as usual. Empty or disabled policies cannot be applied. On a host page, a policy name links to the policy only when you may open it.

### 10.5b Bulk actions (3.12.0)
Tick hosts (or policies) in the list, choose the action above the table and click *Apply to selected*. The box in the header ticks every row the search box currently shows, so *search → tick all → delete* clears a whole set. **Hosts**: *Delete* (`ruddho.hosts.manage`; uninstall the agents on those hosts afterwards), *Add to host group* / *Remove from host group* (`ruddho.access.manage`). **Policies**: *Delete* (`ruddho.profiles.delete`; their chains are removed from every host; with a role that needs approval, policies still applied somewhere are skipped and listed). Baakkalap hosts have the same (§17.2). Every host / policy gets its own audit entry, as with the single buttons.

### 10.5 Disabling, removing and auto-push
- **Disable on a host** (host page → *Disable*): the profile's chains are removed from that host, the assignment, its order and snapshot are kept. *Enable* restores it.
- **Disable everywhere** (profile page → *Disable everywhere*): removed from every host that has it; rules and assignments are kept.
- **Remove**: deletes the assignment from the host. **Delete profile**: deletes it and removes it from all hosts.
- **Auto-push**: Settings → *Auto-push edited profiles after (minutes)*. The worker pushes a profile whose rules changed and that nobody edited for that many minutes to every host using it (`applied_by` shows `(auto-push)`). `0` = only the manual *Push* buttons.

### 10.6 Access model (RBAC + scoped grants)
0. **User groups** (Administration → User groups) collect users. A group can carry one or more **roles** (3.37.0: tick list, table `user_group_roles` besides `user_groups.role_id`): members get those roles' permissions on top of their own role (a user's permissions = own role ∪ roles of their groups). Grants, approvers and profile editors can name a group (`group:IPT-Team`); `role:X` also matches users who get role X through a group. If any of a user's roles needs approval, their changes need approval (the approvers of all such roles are asked).
1. **Role permissions** (Roles page) work on **everything**: `ruddho.hosts.view`, `ruddho.hosts.manage`, `ruddho.profiles.view/create/edit/edit_all/delete`, `ruddho.apply`, `ruddho.access.manage`, `ruddho.baseline.global` (3.30.0: the global baseline list), `ruddho.baseline.override` (3.30.0: switch off / move a global baseline rule on a host the user may manage).
2. **Profile editors** (profile page) let roles / user groups / emails / domains edit (and rename) one profile.
3. **Access grants** (*Host groups & access*) add rights on a subset. A grant = **who** (role, user group, email or domain, chosen from a drop-down or typed with *Custom…*) + **hosts** (all, a host group, one host) + **profiles** (all, a policy group (3.32.0) or one) + **level**:

| Level | Allows on the hosts × profiles in scope |
|---|---|
| view | see those hosts (status, events, ruleset) and profiles |
| apply | view + apply, remove, enable / disable, reorder, push |
| edit | apply + edit the profile's rules |
| + manage host | also host name/IP, baseline, re-apply all, re-enroll (not add / delete hosts) |

A user's rights are the union of their role and all matching grants. Example for "operators who must not edit hosts but may manage the *Customer SIP* profile on softswitches": a role with **no** Baak Songjom permissions, plus a grant *role Field Ops → group Softswitches → profile Customer SIP → edit*. Users with only grants see the Baak Songjom menu, only their hosts, profiles and events, and a dashboard limited to them.

**Per object**: the host page, the host group page (*Host groups & access* → group name) and the profile page each have a **Who can access** card (shown to users with `ruddho.access.manage`). It lists the grants that cover that object (*inherited* = set on a wider scope) and adds a grant scoped to it. Typical setup for "the NOC may look at host X and every profile on it, but change only profile *Customer SIP*":
1. Host X → Who can access → role *NOC*, **View only**, *on all profiles of this host*.
2. Profile *Customer SIP* → Who can access → role *NOC*, **Edit rules + apply**, *only on host X*.

### 10.6b Grant scope "none", editing and approval of grants (3.37.0)
- Forms send `host_choice` (`""` = none, `all`, `g<id>` host group, `h<id>` host) and `profile_choice` (`""` = none, `all`, `pg<id>` policy group, `p<id>` policy); `routes.grant_values()` turns them into `AccessGrant` columns (`host_scope` / `profile_scope` may now be `none`; `access._covers_host/_covers_profile` treat it as nothing). Both none is refused.
- **What "none" gives**: hosts X + policies none = see host X (and *manage host* if ticked), no policy rights; policies Y + hosts none = view / edit policy Y itself, on no host.
- **Edit**: the pencil fills the form (`static/app.js`, `data-grant-edit`), which posts `grant_id`.
- **Approval**: `grant_requests.request_change()` stores a `GrantRequest` (`action` add / edit / delete, `values_json`, `before_json`) unless the user is a superadmin (applied at once, logged as approved). Approvers = role approvers of the requester + `ruddho.approvals.manage` (superadmins if nobody else); never the requester. One pending request per grant. Decide on *Approvals → Access grant changes* (`POST /ruddho/grant-requests/<id>/approve|reject|cancel`). Audit `grant.request`, `grant.approved`, `grant.rejected`, `grant.cancelled`.

### 10.6a Policy groups (3.32.0)

A **policy group** collects whitelist policies (a policy can be in several groups), so rights can be given on all of them with one grant, the same way host groups work for hosts.

- **Make one**: *Baak Songjom → Host groups & access* → card **Policy groups** → *New policy group* (name, description, policies: click to tick, search box above the list) → *Create policy group*. ✏️ edits it in place; the group name opens its own page `/ruddho/policy-groups/<id>` with the members and a *Who can access policy group X* card.
- **From a policy**: the policy page shows *Policy groups: …*; access managers click **Change**, tick the groups, *Save groups*.
- **Give rights**: *Access grants* → *Policies* = **A policy group** → pick it, with *Who*, *Hosts* (all, a host group, one host) and *Level* (view, apply, edit rules + apply). Example: role *Voice NOC*, all hosts, policy group *Voice*, **edit** → that role sees, applies and edits every Voice policy and nothing else. The compact access card on a host or host group page offers *on policy group X* as well.
- **Membership is live**: rights are worked out from the group's members at every check, so adding a policy to the group gives the grant's people access at once and taking it out removes it. *Duplicate* on a policy page copies its groups.
- **Delete**: deleting a group deletes the grants on it (like host groups); its policies stay.
- **Who may**: `ruddho.access.manage` (as for host groups and grants). No new permission.
- **Find**: *Whitelist policies* shows group badges after each name, a **policy group** filter beside the search box, and the search also matches group names.
- **Storage**: `br_policy_groups` (name, description), `br_policy_group_members` (group_id, profile_id), grant `profile_scope = "group"` with `profile_ref` = the group id. Backups export them by name (section *groups*: `policy_groups`; *grants*: `profile` = the group name).

- **Long host / policy lists** (3.39.0): the pick lists of host groups and policy groups have a search box (comma = any of several), *selected only*, *select shown*, *clear shown* and a *N selected of M* count. Click an entry to tick or untick it; entries hidden by the search keep their tick and are saved with the group.

### 10.7 In / out interface per rule
A rule can name an **in interface** (`-i`, allowed in INPUT, FORWARD, PREROUTING) and / or an **out interface** (`-o`, allowed in OUTPUT, FORWARD, POSTROUTING). Blank means any interface. Names like `eth0`, `ens192`, `bond0.100`; a trailing `+` is a wildcard (`ppp+` = every ppp interface). The portal and the agent both validate the name. Agents older than 1.7.0 would ignore the interface and accept on **every** interface, so the portal does not send interface rules to them (the host page shows how many were held back) until the agent is upgraded.

### 10.8 Approval of changes
1. **Who needs approval**: Roles → edit a role → *Approval of firewall changes*: one approver per line, `role:Admin`, `email:noc.lead@company.com` or `domain:company.com`. Empty = members change hosts directly. Superadmins never need approval.
2. **What is held**: anything a member does that changes what reaches a host: apply, remove, enable / disable on a host, reorder, push, baseline, CSV import of host profiles, and the **auto-push** of a profile they edited. Rule edits themselves are saved on the profile (visible on the profile page) but reach hosts only through an approved push. *Disable / enable everywhere* on the profile page becomes a held disable / enable on each host they may apply on (one request per host). They cannot delete an applied profile.
3. **Holding**: the first held change opens a **change request** for that host (draft) and freezes what the agent receives: it keeps getting the last approved desired state until the request is decided. Later changes on the same host, by anyone, join the same request. The host page shows a yellow banner with a link.
4. **Submit**: *Submit for approval* on the request page, or automatically after *approval_submit_minutes* quiet minutes (Settings, default 1; 0 = button only). The approvers (role members, the listed emails, active users of a listed domain; superadmins if nobody matches) get one email with: the change list, the **difference** between the live ruleset and the result, the **complete expected `iptables-save`** (live ruleset with the Baak Songjom chains replaced, same placement rules as the agent), and the link `https://<portal>/ruddho/approvals/<id>`. The link opens the login page first and returns to the request.
5. **Decide**: an approver opens the request and clicks **Approve** (optional note) or **Reject** (reason). Nobody approves their own request; `ruddho.approvals.manage` and superadmins can approve any. If the request changed after the page was opened, Approve asks to review again. Approve → the hold is lifted, the revision goes up and the agent applies on its next poll (≈15 s). Reject → the host's profiles and baseline are restored exactly as before. The requester can **Discard** a request. The requester gets an email with the decision. Everything is in the audit log (`approval.*`).
6. Menu **Approvals** lists open and past requests; *you can approve* marks the ones waiting for you. Since 3.37.0 the menu is shown only to approvers (superadmins, `ruddho.approvals.manage`, anyone named as approver on a role; pseudo-permission `ruddho.approver`); others opening `/ruddho/approvals` see only their own requests. The page also lists **Access grant changes** (§10.6b). Decision emails start with *Requested by* / *Approved by* (or *Rejected by*) with times, and the subject says both.

The expected `iptables-save` is computed by the portal from the ruleset the agent last reported; the agent still decides the final placement on the host, so treat it as a very close preview. The live result is visible afterwards with *Live iptables-save*.

### 10.9 Security model
- Agent key: random, stored hashed (SHA-256) in the database. The enrollment token is one-time and expires after 24 hours.
- TLS: nginx terminates TLS, and agents pin the portal certificate.
- Sessions: a signed cookie that is HttpOnly, SameSite=Lax, Secure under https, and lasts 8 hours. Every form carries a CSRF token.

## 11. Developer guide: where everything is

### 11.1 Repository map

| Path | Purpose |
|---|---|
| `install.sh` | Server installer and upgrader: OS/Docker checks, `.env`, certificate, compose up, install log |
| `reconfigure.sh` | Change the public URL / port and re-issue the certificate on an installed server |
| `letsencrypt.sh` | Let's Encrypt certificate: issue (`--method http` / `dns`), `--renew` (cron), `--revert`; certbot state in `/opt/baaknet/letsencrypt` |
| `baaknet-admin.sh` | Wrapper for `docker compose exec portal python -m app.cli ...` (superadmins, passwords) |
| `uninstall.sh` | Stop the stack. `--purge` deletes data |
| `backup.sh` | Whole-server backup: MariaDB dump, `.env`, certificates, compose file, portal backups → one `.tar.gz`; `--install-cron` / `--remove-cron` (§16) |
| `restore.sh` | Restores a `backup.sh` archive (all, `--db-only` or `--config-only`), after dumping the current DB to a safety file |
| `docker-compose.yml` | Services `db` (MariaDB LTS), `portal`, `worker` (same image), `web` (nginx), `guacd` (profile `sutra`), `winbox` (WinBox gateway, profile `winbox`, volume `winbox_app`). `./backups` → `/backups` and `./sutra-logs` → `/sutra-logs` in portal and worker |
| `nginx/https.conf`, `nginx/http.conf` | Reverse-proxy configs, chosen by `BAAKNET_TLS_MODE`. `location /sutra/ws/` passes WebSocket upgrades (1 h timeouts) |
| `.env.example` | Every setting the stack reads. The real `.env` lives in `/opt/baaknet` |
| `portal/Dockerfile`, `portal/requirements.txt` | Portal image (python:3.12-slim, non-root user) |
| `winbox-gw/Dockerfile`, `winbox-gw/gateway.py` | WinBox gateway image (python:3.12-slim-bookworm + Xvfb, x11vnc, matchbox, Qt/X libraries; user 10002). `gateway.py` (standard library only): WinBox download / update (`ensure_winbox`, `WINBOX_URL`, hand-copied zip), `start()` (display :20 and up, VNC port 5900 + display, one-time VNC password via `-passwdfile rm:`), `stop()`, `reaper()` (ends desktops whose WinBox or x11vnc exited), HTTP API `/health`, `/start`, `/stop` with header `X-Token`. `WINBOX_CMD` runs another program instead of WinBox (tests) |
| `agent/` | Client-side files the portal serves to hosts (see 11.4) |
| `tools/ruddho-bulk-agent/` | Workstation tool, not deployed (§8.5): `baak-bulk-agent.py` (CLI: reads the enrollment CSV, checks tokens via `/agent/install.sh`, downloads `/agent/files/*` once, SSH with paramiko, thread pool, `Job` per host, `HostKeyBook` trust-on-first-use, results CSV, state file), `remote-setup.sh` (runs on the host as root in phases `prepare`, `enroll`, `conf`, `start`, `cleanup`; prints `@@KEY value` lines the tool reads; keep it in step with `agent/install-agent.sh`), `run-windows.bat`, `requirements.txt`, `hosts-example.csv` |
| `tools/kb-screens/` | Picture tool for the knowledge base (§23.4), not deployed: `capture.py` signs in to a **test** portal with Playwright, creates the demo data through the real pages, takes every guide's screenshots and saves clean WebP pictures plus a `<slug>.json` with each step's control (position, kind, example value) into `portal/app/static/kb/` (3.33.0; before, the marks were drawn into the pictures) |
| `windows-app/` | The Windows 10/11 app (§24.4): `BaakShoili.csproj`, `src/*.cs` (WinForms + WebView2), `installer/BaakShoili.nsi` (NSIS), `build.sh` (builds app + installer, `PUBLISH=1` copies to `portal/app/static/app/windows/`) |
| `portal/app/static/app/windows/` | `BaakSHOILI-Setup.exe` + `version.json`: the Windows installer the portal serves for downloads and app self-updates (3.46.0) |
| `android-app/` | The Android app (§21.6): `AndroidManifest.xml`, `res/` (icons, theme), `src/com/baak/sal/*.java`, `build.sh` (builds and signs the APK) |

### 11.2 Portal backend (`portal/app/`)

| File | Responsibility |
|---|---|
| `main.py` | Creates the FastAPI app, session middleware, security headers and error handlers. Includes the routers **of the installed modules only** (`if "ruddho" in config.modules` / `"sutra"`), registers **NAV** menu entries with a `section` (`ruddho`, `sutra`, `admin`), runs `migrate()`, role seeding and (Sutra) `mark_stale_ended()` at start. `/healthz`, `/favicon.ico` |
| `config.py` | Reads environment variables into `config` (URLs, secrets, Google, break-glass, SMTP defaults, version, **`installed_modules`** from `BAAKNET_MODULES`, **`modules`** = installed minus the setting `modules_off` (3.20.0, cached 5 s; `winbox_gateway` likewise follows `winbox_enabled`), `main._gate()` answers *switched off* on a module's pages, `guacd_host` / `guacd_port`, `sutra_log_dir`) |
| `kb/model.py`, `kb/catalog.py`, `kb/sops_<module>.py`, `kb/routes.py` (3.29.0) | Knowledge base (§23). `model.py`: `SOP` (module, slug, title, summary, perms, steps, pages, need, result, tips, related, level) and `Shot` (url, `do` actions, `marks` = step number → CSS selector or `nav:/url`, `then`, size, login, caption) plus the action helpers `click`, `fill`, `select`, `check`, `goto`, `wait`, `js`, `press`. `sops_admin.py`, `sops_ruddho.py`, `sops_sutra.py`, `sops_boraddo.py`, `sops_shutro.py`: the guides' text and how each picture is taken. `catalog.py`: `SOPS`, `BY_KEY`, `MODULE_ORDER`, `GETTING_STARTED`, `capture_order()`. `routes.py`: `/kb`, `/kb/<module>`, `/kb/<module>/<slug>`, `player_data()` / `load_meta()` (3.33.0, the animated player's data), module `start` = Getting started for everyone (3.33.0), visibility (`can_see`: module on and any of the SOP's permissions in `nav_perms`), `module_perms()` for the sidebar links, `here()` for the Help menu, the `kbmd` filter (`**bold**`, `*italic*`, `` `code` ``) |
| `db.py` | SQLAlchemy engine, `SessionLocal`, `Base`, `get_db` dependency |
| `models.py` | All tables. Core: `User` (3.19.0: `role` + `extra_roles` through table `user_roles`; `own_roles` = direct roles; properties `roles`, `role_names`, `group_names`), `UserGroup` + `user_group_members`, `Role` (incl. `approvers_json`), `AccessRule`, `Setting`, `AuditLog`, `EmailOutbox` (3.43.0: `attach_name`, `attach_data`), `Notification` (3.40.0: `ref` = host alert it reports). Ruddho: `Host` (incl. `held_desired_json`), `Profile`, `ProfileRule` (incl. `in_iface`, `out_iface`), `ProfileEditor`, `HostProfile` (frozen snapshot), `HostEvent` (3.40.0: `alert_ref`, `resolved_at`, `resolved_by`), `HostGroup`, `AccessGrant`, `ChangeRequest`; `NotifyRule` (`notify_rules`, 3.19.0); Baak Songjom `ScriptRun` (`br_script_runs`, 3.19.0), `HostReport` (`br_host_reports`, 3.43.0) |
| `migrate.py` | `create_all` plus `ADDED_COLUMNS`. **When you add a column to an existing table, add it here too** |
| `rbac.py` | `MODULES` (key → title, subtitle, icon: `ruddho`, `sutra`, `boraddo`, `admin`), `PERMISSIONS` catalogue (`key: (module, description)`), `module_enabled()`, `enabled_permissions()`, `DEFAULT_ROLES`, `seed_roles()` (also the one-time renames / upgrades), `user_permissions()` (own role ∪ user-group roles) |
| `web.py` | Jinja `templates`, `render()`, `current_user` / `require(perm)` dependencies, CSRF (`form_data`, `form_with_files` for uploads), `flash`, `NAV` list |
| `auth.py` | `/login`, password login (local users and break-glass), Google OAuth, allowlist matching, `login_user()`, Android app sign-in (`/auth/app/google`, `/auth/app/redeem`), `/logout` (also removes the app device of that login, 3.45.0) |
| `app_api.py` | Apps (Android, Windows): `POST /api/app/device` (device token), `device_from_token()`, `GET /api/app/notifications` (push), `POST /auth/app/resume` (stay signed in, 3.45.0), `forget_session_device()`, `GET /api/app/version` (self-update; `?platform=windows` for the Windows app, 3.46.0), `app_downloads()` (Account page download buttons), Account page phone / PC list |
| `passwords.py` | scrypt hashing, password rules, in-memory login rate limiters |
| `apiclient.py` | (3.27.0) Shared HTTP client for API sources (Boraddo numbers, Shutro stakeholders), written to the IPTSP API guide: `seal()` / `unseal()` (AES-GCM, credentials in `src["secret"]`), `conn_from_form()` (credential, filter, paging, retry, health fields; blank = keep; hidden `sealed` keeps typed values across Test), `check_url()` (no credentials in URLs), `headers_of()` (Basic + `X-API-Key`), `with_params()`, `request()` (retries for network / 5xx only, `_explain()` for HTTP errors and HTML pages), `parse_json()` (`success: false`), `health()`, `fetch_pages()`, `IPTSP_PRESET`; 3.27.1 `fetch_page()`; 3.27.2 schedule helpers `now_local()`, `sched_from_form()`, `anchor()`, `days_due()`, `sched_label()` (Jinja global). Form parts: `templates/_api_conn.html`, `templates/_api_sched.html` |
| `core.py` | Settings store and defaults (`SETTING_DEFAULTS`, `upgrade_settings()`), `audit()`, alert recipients, email outbox and SMTP sending (3.24.3: `MAIL_MODULES`, `mail_from()`, `mail_prefix()`, `queue_email(..., module=, attach=)` (3.43.0: one text attachment, `email_outbox.attach_name` / `attach_data`, cleared once sent), `smtp_send(..., sender=)`), `queue_host_mail()` (the one builder for every host email), `queue_alert()` (agent events, `ACTION_HINTS`), `html_body()` (banner / button / coloured diff), time zone helpers `display_tz()`, `to_local()`, `fmt_ts()` (Jinja filter `ts`). **Who** helpers used everywhere: `SUBJECT_KINDS`, `subject_matches_user()` (role / group / email / domain), `parse_subject()` (reads the picker), `subject_choices()` (Jinja global for the picker lists) |
| Notifications | `models.Notification` (user, severity, module, title, body, link, read_at). `core.notify(db, emails, severity, title, body, link, module)` adds one per user (links stored relative), `core.notify_perm(db, perm, ...)` to everyone with a permission (`users_with`). Callers: `queue_alert` (firewall / offline alerts → `alerts.receive`), `approvals.submit / approve / reject`, `live.py` many-sessions warning. Routes in `core_routes.py`: `GET /api/notifications` (unread count + latest 15, polled every 30 s by `app.js`), `POST /notifications/read` (one id or all), page `GET /notifications`. Pruned after 90 days by `worker.prune_notifications()`. Colours: `.sev-<severity>` in `app.css` |
| `dashboard.py` | Per-user dashboard: widget types, default layout, data per widget (respects scoped access). Layout JSON in `users.dashboard_json` |
| `prefs.py` | Per-user page settings (3.9.0): `get_pref()` / `set_pref()` on `users.prefs_json` (JSON object). Used for the Search & book column order (`boraddo_cols`) and, since 3.17.0, the column settings of every other list page (`cols`: `{"<table key>": {"order": [...], "hidden": [...]}}`, saved by `POST /account/columns` in `core_routes.py`, handed to the page by `web.render()` as `col_prefs` → `<script id="baakCols">` in `base.html`) |
| `templates/_brand.html` | 3.26.0: the বাক brand as vector SVG (glyph path + 9 wave bars `.cc-wv1`..`.cc-wv9`). `baak_mark(cls)`: mark only (navbar `.nb-mark`, About); `baak_logo(cls)`: full login logo (SHOILI, by line, rule, tagline). Wave pulse CSS in `app.css` and `login.css`; the favicon (`favicon.svg`, `favicon-anim.js`) uses the same glyph path |
| `core_routes.py` | Dashboard (+ customize routes, Baakkalap card, Server / Docker widgets and `GET /api/sysinfo` = sysmon snapshot + alert levels, permission `system.view`), login allowlist, users (local accounts, passwords, superadmin), **user groups** (`/admin/groups`, renames update grants / editors / approvers), roles, settings, test email, account, audit log |
| `worker.py` | Background loop: offline detection, auto-push, closing multi-host script runs (`scriptruns.finish_runs`, 3.19.0), host reports (`reports.run_reports`, 3.43.0), approval auto-submit (only with Baak Songjom), `rotate_sutra_logs()` hourly (only with Baakkalap), Boraddo `generate_pools()`, **`check_server()`** (resource alerts from the sysmon snapshot: thresholds `sys_alert_cpu / _mem / _disk`, repeat `sys_alert_repeat_minutes`, active alerts kept in the setting `sys_alert_state`), email sending, automatic backups (`auto_backup`) |
| `hostsync.py` | **One host list** for Baak Songjom and Baakkalap (3.7.0): `sync(db)` matches `hosts.ip` and `sutra_hosts.address` by IP; setting `host_sync` (off / names / full), last synced names in `host_sync_names`, problems in `host_sync_skipped` (shown in Settings). Called by the worker every cycle when both modules are installed |
| `sysmon.py` | **Server monitor** (container `sysmon`, `python -m app.sysmon`), standard library only. `interfaces()` (3.5.0): netlink `RTM_GETADDR` dump for every IPv4 / IPv6 address with prefix length + `/sys/class/net` (state, MAC, MTU, speed, bridge master, traffic, kind); `docker_info()` also returns `networks` (`/networks`: subnet, gateway, bridge name) and per container `networks` (IP / CIDR, gateway, MAC) and `ports`. `host_info()`: OS (`/hostroot/etc/os-release`), hostname, IPv4 per interface (`SIOCGIFADDR`, skips `lo`, `veth*`, `br-*`, `docker*`), public IP (cached 30 min), CPU % from `/proc/stat` + 1-minute average, memory from `/proc/meminfo` (MemAvailable), root storage from `statvfs(/hostroot)`. `docker_info()`: Docker API over the unix socket (`/version`, `/containers/json`, one-shot `/stats` per running container in parallel; CPU % from the previous sample; sizes `SizeRw` / `SizeRootFs` every 5 min). `collect_loop()` + a tiny HTTP server on the unix socket `SYSMON_SOCKET` (`/` snapshot, `/ping?ip=&count=` 3.9.0: `ping()` raw-socket ICMP echo, output like `ping -4`). **Client**: `ping_via_monitor()` (host page *ping -4*) and `read()` used by the portal and worker (`BAAKNET_SYSMON_SOCKET`), marks the snapshot `stale` after 2 minutes |
| `backup.py` | Portal backup format (`baaksal-backup`, version 1): `export()` per section, `dumps`/`loads` (gzip), `restore()` in merge / replace mode with a `Report`, files in `BACKUP_DIR` (`/backups`). Rows are matched by names (host name, profile name, email), never ids. **When you add a table or column that should survive a restore, add it to `export()` and `restore()`** |
| `backup_routes.py` | `/admin/backup`: create (download / save), list, download and delete stored files, restore (upload or stored file, dry run, safety copy) |
| `procmem.py` (in `modules/sutra/`) | see §11.3a |
| `cli.py` | `create-superadmin`, `set-password`, `list-users`, `mail-test` (SMTP step by step) |

### 11.3 Module 1: `portal/app/modules/ruddho/`

| File | Responsibility |
|---|---|
| `rules.py` | Validates rule input (`validate_rule`, `norm_iface`), `agent_supports_iface()`, `expected_save()` (expected iptables-save for approvals), `managed_lines()` / `managed_compare()` (current vs requested managed rules for emails), `desired_hash()`,, names (`make_slug`, `chain_name`), comment format (`rule_comment`), snapshots, **`build_desired(host)`** (the JSON the agent receives, including the baseline), `preview_commands`, `ssh_allowed` |
| `routes.py` | Pages and actions: hosts (add, edit, delete, enroll token, **apply**, remove, **disable / enable**, reorder, push, resync, **baseline**), events (with free-text search `q`), **iptables -nvL page** (`/ruddho/hosts/<id>/listing` + `.json` poll), **network views** (3.9.0, `NET_VIEWS`: `/ruddho/hosts/<id>/net/<ifconfig|route|ping>` + `/net-state/<view>` poll; ping through `sysmon.ping_via_monitor()`), `_remote_access()` (Baakkalap buttons on the host page), **apply from the policy page** (3.14.0: `POST /ruddho/profiles/<id>/apply` with `host_ids[]`, reuses `_apply_profiles()`), **duplicate** (3.11.0: `POST /ruddho/hosts/<id>/duplicate`, `POST /ruddho/profiles/<id>/duplicate` with `_unique_slug()`, rule action `duplicate`; copied rule fields in `RULE_COPY_FIELDS`), **preset scripts** (3.13.0: `/ruddho/scripts` GET / POST save-delete-duplicate, `/ruddho/hosts/<id>/script` GET / POST run, `script_command()`, `_queue_command()` shared with Run command), **Run command** (3.10.0: `/ruddho/hosts/<id>/command` GET page / POST run, `/command-state/<cid>` poll, `_command_host()` checks `ruddho.hosts.command` + manage access), profiles (create, **rename**, rules CRUD and order, editors ACL, push to all, **disable everywhere**, delete), **host groups and access grants** (`/ruddho/access`). `can_edit_profile()` holds the profile editor ACL ; 3.32.0 **policy groups**: `pgroup_save()` / `pgroup_delete()` (`/ruddho/access/policy-groups`), `profile_groups()` (`/ruddho/profiles/<id>/groups`), `pgroup_detail()` (`/ruddho/policy-groups/<id>`, template `ruddho/policy_group_detail.html`), `grant_add()` accepts `profile_scope=group` + `pgroup_id` (compact form `profile_choice=pg<id>`), `_grant_ctx(pgroup=)` |
| `global_baseline.py` | 3.30.0 **Global baseline** page `/ruddho/baseline` (template `ruddho/baseline_global.html`): `global_page()`, `global_rule_save()` (add / edit), `global_rule_action()` (toggle, delete, move, `enforce` = drop every host's override of that rule), `push_all()` (new desired revision on every host, host event `baseline`, audit `baseline.global`, one email; `_patch_held()` writes the change into `held_desired_json` of hosts held for approval), `overrides()` (which hosts switched off / moved which rule). Permissions `ruddho.baseline.global` (manage) and `ruddho.baseline.override` (host page, checked in `routes.baseline_rule_action`) |
| `resolve.py` | 3.40.0 **resolved alerts**: `FIXED_BY` (problem event type → event types that fix it), `mark_alerted(db, events)` (called by `core.queue_alert`: sets `HostEvent.alert_ref`, returns the ref for the bell notifications only when every warning/critical event of the alert can be fixed), `resolve(db, host, new_events)` (called by `agent_api.sync` with every new event incl. `online`: marks `resolved_at` / `resolved_by`, turns `Notification.ref` rows green when the whole alert is fixed, sends the RESOLVED email per original severity through `core.queue_host_mail(..., bell_rules=False)`; returns the info fixers so sync does not email them twice). The session has autoflush off: flush before querying what you just changed |
| `reports.py` | 3.43.0 **Host report**: `COLUMNS` (key, label, block, `fn(host, ctx)`; add a column = one line here), `DEFAULT_COLUMNS`, `reports_page()` / `reports_queue()` (`/ruddho/reports`, validates, stores `HostReport` with the visible host ids, audit `host.report`), `report_download()` (`/ruddho/reports/<id>.csv`), `build_csv()` and `run_reports()` (called by `worker.py` every cycle when Baak Songjom is on: builds, emails with `core.queue_email(..., attach=(name, text))`, bell, deletes reports older than `REPORT_KEEP_DAYS`). Template `ruddho/reports.html` |
| `bulk_enroll.py` | **Bulk enrollment** (3.8.0): `/ruddho/bulk-enroll` page (hosts the user may manage, template `ruddho/bulk_enroll.html` with client-side *Tick from CSV*) and POST → CSV with a new token per ticked host (`new_enroll_token()` from `routes.py`), audit `host.enroll_token_bulk`. Its router is included after `routes.router` in `main.py` |
| `csvio.py` | CSV columns per kind, `export_csv()`, `import_csv()` (detects the kind from the header and `,` or `;` delimiter, add / update, dry run through the caller's rollback; `new_groups` lets a groups file fill groups that a hosts file of the same import created). Routes `/ruddho/export/<kind>.csv?ids=` and `/ruddho/import` (3.21.0: several `file` uploads, `return_to`, `IMPORT_ORDER` policies → hosts → groups, report in session `import_report`) live in `routes.py`; `_csv_ctx()` gives the list pages what the drop-down needs; `/ruddho/transfer` only redirects to Hosts since 3.21.0 |
| `scriptruns.py` | Multi-host script runs: `finish_runs()` (worker) emails the results by `ScriptRun.email_mode`: `all`, `host` or `compare` (3.22.0: `compare_grid()`, `compare_email()` builds the text and an own HTML table; `queue_email(..., html=)` stores it in `email_outbox.html`) |
| `geoip.py` | 3.21.0 GeoIP: `COUNTRIES` (code → name), `parse_networks()`, `store()`, `download()` (setting `geoip_url`), `used_codes()`, `host_geo(db, host)` ({cc: sha} for the agent), `refresh_due()` (worker). Page `/ruddho/geoip` (+ `/update`, `/upload`, `/settings`) in `routes.py`; `/api/agent/geo` in `agent_api.py`; `rules.py` has `norm_geo()`, `agent_supports_geo()`, `geo_expand()` and leaves geo rules out of `build_desired()` for agents older than 1.15.0 |
| `mutes.py` | 3.34.0 host mutes (table `br_host_mutes`, model `HostMute`: `host_id`, `user_email` NULL = everyone, `until` NULL = until switched off, `reason`, `by`): `active()` (drops expired), `keep(db, host, emails)` (used by `core.queue_host_mail()` and `core.queue_alert()`), `set_mute()`, `muted_hosts()` (hosts list badge), `DURATIONS`. Routes `POST /ruddho/hosts/{id}/mute` and `/unmute` in `routes.py` (need *manage* on the host) |
| `grant_requests.py` | 3.37.0 approval of access grant changes: `request_change()`, `decide()`, `apply()`, `can_decide()`, `approver_emails()`, `text()` / `summary()`, `pending()`; route `/ruddho/grant-requests/{id}/{approve,reject,cancel}`. Used by `routes.grant_add()` / `grant_delete()` |
| `approvals.py` | Change approval: `needs_approval()`, `begin_change()` (call **before** a change that reaches a host: opens the request and freezes `Host.held_desired_json`), `record_change()` (call **after**: logs it, or bumps the revision when not held), `submit()` / `approve()` / `reject()`, `auto_submit()` (worker), pages `/ruddho/approvals*`. Any new route that changes host assignments or baseline must call both |
| `access.py` | `Access(user, db)`: every "may this user see / apply / edit / manage X" question (3.32.0: `_covers_profile()` also understands `profile_scope == "group"` through `_profiles_of_group()`), combining role permissions and `AccessGrant` rows. Use it in every new route |
| `agent_api.py` | 3.22.2: `AGENT_FILES` maps served names to files (`nirbaak-agent.py`, `NirBAAK-agent.service`, `uninstall.sh`; the old names `baakruddho-agent.py` / `.service` stay served for agents ≤ 1.16 and old bulk installers, the latter from `agent/legacy-baakruddho-agent.service`). 3.22.0: `portal_info()` → `portal: {urls, ca}` in the sync answer for agents 1.16.0+ (urls = `BAAKNET_PUBLIC_URL` + `BAAKNET_AGENT_URLS`, ca = pinned certificate + `certs/portal-next.crt` from `reconfigure.sh --prepare`). `/agent/install.sh` (fills in URL, token and pinned certificate), `/agent/files/*`, `/api/agent/enroll`, `/api/agent/sync` (adds `agent: {version, sha256, auto_upgrade}` for self-upgrade), `agent_release()` (version + hash of the served agent file, cached by mtime), `agent_outdated(host)`, `listing_pending()` (asks agents 1.10+ for `iptables -nvL`), `_commands_for_agent()` / `command_state()` (3.10.0: `run_commands` out, `command_results` in, `br_host_commands`), `diag_pending()` / `diag_state()` (3.9.0: `want_diag` for agents 1.11+, stores `diag` in `hosts.diag_json`), `cert_is_self_signed()` (pin only a self-signed cert), `/portal-cert.crt`, agent settings, event → email batching |

### 11.3a Module 2: `portal/app/modules/sutra/`

| File | Responsibility |
|---|---|
| `routes.py` | Router `/sutra`: hosts (list, add, page, edit, forget SSH key, delete), CSV (`/sutra/export/<hosts\|groups>.csv`, `/sutra/import`), host groups & grants (`/sutra/access`), **My credentials** (owner only, the secret never leaves the server), `/sutra/hosts?add=1&name=&address=` opens the add form filled in (link from a Baak Songjom host page), **console** page, `POST /sutra/guac/ticket` (one-time, 60 s, carries the RDP / VNC login so it never goes in a URL), WebSockets `/sutra/ws/ssh?host=` and `/sutra/ws/guac?ticket=` (`_ws_user()` checks the session cookie and that Origin = Host); `?attach=<session id>` on both shows a running session of the **same user** again; sessions & logs (list, `/sutra/api/sessions`, `?mine=1` = the console's own live sessions to re-open, `POST /sutra/sessions/<id>/idle` (form `minutes`, one of `IDLE_CHOICES`), terminate, view / download / zip / delete logs) |
| `access.py` | `SutraAccess(user, db)`: `can_see_module`, `can_view`, `can_connect(host, protocol)`, `protocols(host)`, `can_manage`, `visible_hosts`. Role permissions cover all hosts; `SutraGrant` rows add view < connect < manage on all hosts / a group / one host, per protocol. `nav_hook` (menu for grant-only users), `dashboard_summary()` |
| `ssh_ws.py` | `run_ssh()`: first message = auth JSON, then an `SshSession` runs as its own task (it outlives the browser socket). `SshSession.run()` reads the shell output into the log and a 256 KB ring buffer and sends it to the attached tab, if any; `attach(ws)` connects a tab (a previous tab gets `closed` / `moved`, code 4409), replays the ring buffer on return and reads input; `{"t":"close"}` ends the session; `attach_ssh()` checks the owner. `_creds()` (typed login or the user's **own** saved credential), asyncssh connect (stored host key checked; first key trusted and saved), PTY `xterm-256color`, output as binary frames, input `{"t":"i"}`, resize `{"t":"r"}`, session log file, SFTP operations over the same socket (`_sftp`: home, ls, get in 256 KB chunks, put with offset, mkdir, rm, rmdir, rename; size limit from Settings; audited) |
| `winbox.py` | Client of the WinBox gateway: `start()` / `stop()` / `health()` (`BAAKNET_WINBOX_GATEWAY`, `BAAKNET_WINBOX_TOKEN`), `WinboxError` with a readable reason |
| `guac_ws.py` | `run_guac()`: for **WinBox** first `winbox.start()`, then guacd speaks VNC to the gateway (`target_host` / `target_port` / `vnc_password` in `_values()`), and the desktop is stopped with the session; Guacamole protocol to `guacd` (select → args → size / audio / video / image / timezone → connect → ready), connection values in `_values()` (hostname, port, login, RDP security / ignore-cert / display-update resize, VNC colour depth), then a `GuacSession` task stays connected to guacd. With no tab attached it answers guacd's `sync` and sends `nop` every 5 s, so guacd keeps the connection. A returning tab joins the same guacd connection (`select $<connection id>`) and gets the whole screen; the previous guacd user is let go 3 s later (guacd ends a connection whose last user leaves). Relays whole instructions (`Parser`) both ways; answers the browser's tunnel pings; `disconnect` from the tab ends the session; mouse / key input resets the idle timer. The session id is chosen in `guac_ticket()` so the console knows it |
| `telnet_ws.py` | 3.35.0 Telnet: `run_telnet()` (auth JSON like SSH, TCP connect, session log) and `TelnetProc` (telnet option negotiation: WILL TTYPE `XTERM-256COLOR`, NAWS, DO ECHO / SGA, refuses the rest once each; IAC escaping; CR -> CR LF; one-time answers to login / password prompts). `TelnetProc` looks like an asyncssh process + connection, so `ssh_ws.SshSession` runs it (log, ring buffer, attach, idle, logout). Websocket `/sutra/ws/ssh?proto=telnet` (`routes.ws_ssh`) |
| `live.py` | `LIVE` (sessions of this portal process), `Live` (DB row in `sutra_sessions`, `touch()`, `set_log()`, `request_close()` for terminate / idle / tab closed, `finish()`; `handler` = the `SshSession` / `GuacSession` a tab attaches to, `attached`, `idle_minutes` per-session override), `idle_limit()`, `idle_watch()` (override or Settings `sutra_idle_minutes`; runs whether a tab is attached or not), `many_sessions_alert()` (called for every new session: email + audit when one user reaches Settings `sutra_session_alert`; `ALERTED` keeps it to once per run), `mark_stale_ended()`. In `ssh_ws.py`, `SshSession._logout()` types Ctrl+C + `exit` and waits up to 4 s before the connection is cut |
| `vault.py` | `seal()` / `open_()`: AES-256-GCM with a key derived per user (HKDF-SHA256 of `BAAKNET_SECRET_KEY` + user id + email), owner id as associated data |
| `logs.py` | Log folder (`BAAKNET_SUTRA_LOG_DIR`, `/sutra-logs`), `new_log_name()` (`<host>-<YYYYmmdd-HHMMSS>.log`, portal time zone), `path_of()` (safe names only), `plain_text()` (strips colours / cursor codes, applies backspaces), `rotate(keep_days, keep_count)` |
| `procmem.py` | Server RAM per session. guacd runs in the portal's PID namespace (`pid: "service:portal"`), so the portal sees guacd's per-connection child processes in `/proc`: `claim_guacd()` picks the newest unclaimed one right after the guacd handshake, `rss(pid)` reads its `VmRSS`, `release()` frees it. SSH runs inside the portal process, so its figure is an estimate (`SSH_BASE` + ring buffer). `routes._session_mem()` combines it with `winbox.memory_of()` (gateway `/stats`) for the console tabs and *Sessions & logs* |
| `csvio.py` | CSV columns (`hosts`: name, address, protocol, ssh/rdp/vnc ports, rdp_security, description, groups; `groups`: name, description, hosts), `export_csv()`, `import_csv()` (add / update, dry run through rollback), `valid_address()` |

Tables (in `models.py`): `sutra_hosts`, `sutra_host_groups` + `sutra_host_group_members`, `sutra_access_grants`, `sutra_credentials` (owner_id, encrypted secret / passphrase), `sutra_sessions` (one row per session: who, host, protocol, login, client IP, start / end, status `active|ended|idle|killed|failed`, reason, log file, bytes).
Browser side: `templates/sutra/*.html` and `static/sutra-console.js` (tabs, new-session dialog, xterm.js terminal, SFTP panel (`makeSftp`: collapsed handle, sortable columns), Guacamole client with clipboard box, `idlePicker`, and on load `fetch('/sutra/api/sessions?mine=1')` → `reattach()` for every live session). Leaving the page only drops the sockets; ✕ sends `close` / `disconnect`. Sidebar folding: `templates/base.html` (which sections start open) (since 3.36.0 only the current page's section is open on every page; sections opened by hand fold again on the next page; `static/app.js` just clears the old `sessionStorage` key `navOpen`). Vendor files: `static/vendor/` (`xterm-5.5.0.js/.css`, `xterm-addon-fit-0.10.0.js`, `guacamole-common-1.5.0.min.js`, `LICENSES.txt`).

### 11.3b Module 3: `portal/app/modules/boraddo/`

| File | Responsibility |
|---|---|
| `tls_cert.py` | 3.42.0 **HTTPS certificate from Settings** (3.43.1: `_verify()` checks the chain against the system / certifi root store with `cryptography.x509.verification`, `force` skips it, `agent_url_warnings()`): `build(cert_blobs, key_blob)` (reads any number of PEM files, finds the leaf by the private key, orders the intermediates, drops the root, checks expiry / name; `CertError` with a plain message), `install()` (atomic write of `portal.key` then `portal.crt`, previous pair as `.bak`), `revert()`, `describe()` for the card, `can_write()`. Route `POST /admin/settings/certificate` in `core_routes.py`; nginx reload is done by the `web` service command in `docker-compose.yml` (checks the two files every 20 s, `nginx -t && nginx -s reload`) |
| `pool.py` | **Statuses (3.44.0)**: `STATUSES` / `STATUS_LABELS` / `STATUS_BADGES` are changed in place by `load_statuses(db)` (called from `prefixes()`, cached 5 s) from the setting `boraddo_statuses`; `status_items()`, `save_statuses()`, `parse_status()` also accepts a status label. Route `POST /boraddo/settings/statuses`; the superadmin has no request limit (`routes._max_req`, `changes.create`, `csvio.parse_import(unlimited=)`). **Category (3.41.0)**: `EXTRA` has `category`, `backfill_categories()` (once, setting `boraddo_category_v3411`, called by `generate_all`), `models.number_category()` / `_default_category` (column default, also used by bulk generation). **Generation**: `generate()` / `generate_all()` (missing numbers as Free rows, 20,000 per committed batch, marks the pool in `boraddo_generated`), `generate_in_background()` (thread in the portal after adding a prefix and at start), the worker's `generate_pools()` (10 batches per cycle). **Search on a generated pool**: `Search._where()` (prefix, length, range / `LIKE`, column filters, `_date_span()` for *on*) used by `_page_sql()`, `numbers()`, `iter_rows()`. Prefixes (`Prefix`: prefix, length, name; stored as JSON in the setting `boraddo_prefixes`; `check_prefix()` refuses overlaps and more than `MAX_SUFFIX` = 7 subscriber digits), value checks (`parse_status` with aliases like *alloted*, `parse_date`, `clean_value`), `values_of(row)` (Free defaults when there is no row), `locked()` (numbers in pending requests). **`Search`**: `_criterion()` turns field 1 / field 2 into `range` / `contains` (subscriber digits) / `full` (digits longer than the subscriber part); `candidates()` = the virtual pool part (a `range` object, or a cached list for contains: about 0.3 s for a 1,000,000 pool, then instant); `stored()` reads only the rows of that part; `result()` merges both and applies the column filters; `page()`, `numbers()`, `iter_rows()`; `pool_counts()` for the dashboard |
| `changes.py` | Change requests: approvers (`approver_subjects()` from the setting `boraddo_approvers`, `is_approver()`, `can_decide()` incl. self-approval, `approver_emails()`), `create()` (checks prefix, limit, locks; snapshots *before*; email + bell to the approvers), `compute_after()` (status change without by / on → requester's user name / approval date; Free without client → client cleared), `preview()`, `approve()` (approver's values replace the request's; writes rows, stores before / after per item; email + bell to requester and approver one by one), `reject()` (also *cancel*); 3.31.0: `allowed_statuses()` / `check_statuses()` (`boraddo.status_all`, else `REQUESTER_STATUSES`), `ask()`, `reply()`, `edit()`, `messages()` (`BoraddoRequestMessage`, `req.awaiting`), routes `POST /requests/{id}/decide` actions `ask` / `reply` / `edit` |
| `apisync.py` | **API sources** (3.7.0): `sources()` / `save_sources()` (setting `boraddo_api_sources`), `fetch()` (JSON dot path or CSV through `app/apiclient.py`, paging, size / record limits; `meta` gets pages / total), `mapped()` (source fields → cleaned number values, `status_map` via `value_map()`, `+880` → `0`, repeated numbers: agreeing values kept, disagreeing fields dropped and reported in `stats`), `api_routes.py` (`iptsp()` preset, `IPTSP_MAP`, actions `preset` / `health` / `test` (threadpool) / `run` / `resume` / `stop`), 3.27.1 jobs: `start()`, `stop()`, `step()` (page by page until a deadline, `_apply_direct()` one growing request, `_flush_approval()` buffered requests), `job()` / `save_job()` (setting `boraddo_api_job:<id>`), `run()` = Test (first `TEST_PAGES`), `run_due()` (worker, `TICK_SECONDS`), `run()` (diff against the current values; direct = one approved `BoraddoRequest` with source `api` + `changes.apply_values()`, approval = `changes.create()` in chunks), `run_and_record()`, `run_due()` (worker) |
| `api_routes.py` | Page `/boraddo/api`: list, add / edit form with field mapping, *Test* (dry run), *Run now*, remove |
| `csvio.py` | `export_rows()` (UTF-8 BOM), `template()`, `parse_import()` (header aliases, `,` or `;`, ranges `a-b`, missing leading 0 via `pool.fix_number()`, empty cell = keep, `-` = clear, unchanged rows skipped, duplicates and locked numbers reported) |
| `routes.py` | Router `/boraddo`: search page (column order per user: `COLUMNS`, `user_columns()`, `POST /columns`), `POST /requests` (selected numbers or `all=1` with the search), requests list / page / `items.csv` / `decide` (approve, reject, cancel), `/numbers/<number>` (history), `/export.csv` (search or `scope=booked`), `/template.csv`, `/transfer` + `/import` (step 1: parse, keep the file in `<tmp>/baaksal-boraddo-import/<token>`, preview current → new with `_import_preview()`) + `/import/confirm` (step 2: re-parse, require `confirm_override` when information is overridden, create the request), `/settings` (prefixes, approvers, self-approval, limit), `dashboard_summary()` |

Tables (in `models.py`): `boraddo_numbers` (one row per number somebody has set; no row = Free), `boraddo_requests` (`fields_json` = values for every number, `requested_fields_json` = what the requester asked), `boraddo_request_items` (per number: own values for imports, `before_json`, `after_json`). Templates: `templates/boraddo/*.html` (`search`, `requests`, `request`, `number`, `transfer`, `settings`); the selection / *select all results* / bulk-change dialog script is inline in `search.html`.

### 11.3c Module 4: `portal/app/modules/shutro/`

| File | Responsibility |
|---|---|
| `common.py` | Constants (`STATUSES`, `MATRIX` 1–4 with badges, `WEIGHTS`, `SNOOZE_MINUTES`, `FIELD_LABELS`, `EDIT_FIELDS`, `SORTS`, `GROUPS`), time helpers (`local()` / `to_utc()` in the portal time zone, `fmt_d()` = `DD-MMM-YY`, `fmt_dt()`, `parse_local()`, `default_start()` = next quarter hour + 15 min), access (`perms_of`, `can_see`, `can_edit` = `shutro.edit` or lead / creator, `can_delete`, `can_update`, `visible_query`), `snapshot()` / `value_text()` for the change log, `log_change()`, `sort_key()` |
| `mail.py` | Emails per event (`EVENTS`: `new_task`, `update`, `change`, `completed`, `reminder`), settings in the setting `shutro_mail` (JSON: on, cc, bcc, subject per event), `html_page()` / `text_page()` (two-column tables), `field_rows()`, `_send()`, and `digest_html()` for scheduled lists |
| `routes.py` | Router `/shutro`: dashboard (`board_columns()`, widgets), `/matrix`, `/tasks/new`, `POST /tasks`, `/tasks/<id>` (view / save, `apply_form()` validates and returns the diff, `after_save()` writes the history and sends the emails: completed → completed email; new lead → new-task email + bell), `/tasks/<id>/delete`, updates (`/tasks/<id>/updates`, `/updates/<id>`, `/updates/<id>/delete`), widgets (`POST /widgets`, `/api/widgets/<id>/size`, `/api/widgets/<id>/sort`), drag and drop `POST /api/move` (field matrix / status / lead / stakeholder + new order), reminders `GET /api/reminders` and `POST /api/reminders/<id>` (complete / snooze / dismiss), worker `fire_reminders()`, `dashboard_summary()` for the portal dashboard card |
| `admin.py` | Stakeholder Management (`/stakeholders`, CSV import / export, `POST /sources`: `parse_curl()` reads `-X -H -d/--data*/--json -u -k --url`, `fetch_names()` reuses Boraddo's `apisync.fetch()` (so credentials, filters, paging and retries work the same), `iptsp()` preset (`IPTSP_STAKE`: name `cdr_name`, description `address`, `status=active`), `view()` (form view without the secret), 3.27.2 day schedule via `apiclient.days_due()` (`last_sched`), 3.27.1 `start_pull()` / `step_pull()` / `run_due_sources()` (worker, page by page, setting `shutro_src_job:<id>`, sync switch-off at the end), `merge()`, `run_source()`, worker `run_due_sources()`; sources in the setting `shutro_sources`), email settings (`/settings`) and scheduled lists (`POST /digests`, `digest_tasks()`, `send_digest()`, worker `run_due_digests()`) |

Tables (in `models.py`): `sh_stakeholders`, `sh_tasks` (Taskid = `T-` + id with 5 digits; `reminder_state` "" waiting / open (box shown) / done; `position` = order in a board column), `sh_updates`, `sh_changes` (kind created / field / update_add / update_edit / update_del, old → new), `sh_widgets` (per user: group_by, scope, show_done, sort, width / height in px), `sh_digests`. Templates `templates/shutro/*.html` (`dashboard`, `task`, `matrix`, `stakeholders`, `settings`, `_macros` with the card); `static/shutro.js` (flatpickr date fields, reminder follows start − 15 min until edited, SortableJS boards, widget resize saved by a ResizeObserver) and `static/shutro-reminder.js` (loaded on every page for users with a `shutro.*` permission: polls reminders, shows the box).

### 11.4 Agent (`agent/`)

| File | Responsibility |
|---|---|
| `../portal/app/modules/ruddho/baseline.py` (portal, 3.23.2) | Baseline rules per host: `load()` (from `base_rules_json` or the old flags; 3.30.0: merges the global rules in with `_merge_global()`, kind `global`), `load_global()` / `save_global()` (setting `ruddho_global_base`), `enforced_count()` (portal + enforced global rows, where own rules may start), `save()` (keeps the flags in step; stores only the overrides of global rows), `validate_custom()`, `is_catch_all()`, `text()`, `for_agent()` (`top_rules` / `end_rules` in the desired state), `find()`, `move()`. Routes `POST /ruddho/hosts/<id>/baseline/rules` (add / edit) and `/baseline/rules/<rule id>/<toggle, delete, top, up, down, bottom, move>` in `routes.py` |
| `nirbaak-agent.py` | Everything client-side. `base_rule_args()` (1.19.0: one baseline rule, own rules validated like policy rules). Key functions: `inspect()` (status), `setup_audit()` / `who_changed()` (who did it: auditd, sudo logs, `who`), `place_jump()` (append above the drop point), `input_drop_chain()` (finds catch-all DROP), `validate_desired()` / `baseline_chains()` (desired state → safe iptables args), `docker_chain()` (1.21.0: `BR_BASE_DOCKER` in `DOCKER-USER`), `apply_chains()` (restore, jumps, top/end placement, stale cleanup), `restore_filter_table()`. Class `Agent` runs `check()` (detection, watchdog), `sync()`, `apply()`, `auto_restore()`, `check_enabled()`, `on_stop()` (reports `agent_stopped`), `loop()` (3 s watch, urgent sync), `iptables_listing()` (-nvL on request), `net_interfaces()` (1.13.0: interfaces except `lo` with state, virtual flag, IPv4, sent in `status.interfaces`), GeoIP (1.15.0): `rule_args()` (one rule per country with `-m set --match-set brgeo_<cc> src`), `geo_codes()`, `geo_ensure()`, `geo_load()` (ipset restore + swap), `geo_cleanup()`, `Agent.geo_sync()` (fetches `/api/agent/geo` when the portal's hash differs), portal move (1.16.0): `Agent._call()` (falls back to the other addresses in `conf["urls"]` on a connection / certificate error, never on an HTTP error), `move_to()`, `portal_info()` (takes `portal: {urls, ca}` from the sync answer, rewrites `portal-ca.crt`, moves to the preferred address when `/healthz` answers), `order_jumps()` (3.10.0: policy jumps in host page order above the drop point), `run_command()` + `Agent.start_command()` (3.10.0: pushed commands in a thread, results in `cmd_results`), `diag_output()` (3.9.0: `DIAG_COMMANDS` ifconfig / route with fallbacks, on request), `Agent._open()` (pinned / system CA trust with automatic switch), `maybe_rename()` + `RENAME_SCRIPT` (1.17.0: a copy running as `baakruddho-agent` moves itself to `NirBAAK-agent`; `LEGACY` picks the old paths when the program runs from `/opt/baakruddho`), `ipt_wait()` (1.16.1: `-w 5`, `-w` or nothing, as the host's iptables accepts),  `baseline_chains()` 1.18.0: `top: false` (no BR_BASE_TOP_IN; portal rule moved into BR_BASE_END_IN, or a `fallback` top chain with only the portal rule when no END chain is placed, see `apply_chains()`), **self-upgrade**: `maybe_upgrade()` (download, sha256, test run, `.prev`, raises `RestartAgent`), `restart_self()` (`os.execv`), `upgrade_guard()` (runs first in `run`, counts starts), `rollback_upgrade()`, `upgrade_done()`. Bump `VERSION` for every agent change: that is what triggers the upgrade on the hosts |
| `install-agent.sh` | Template served by the portal: installs dependencies, pins the certificate, enrolls, installs the systemd unit |
| `NirBAAK-agent.service` | systemd unit (`Restart=always`, sandboxed: writes only `/var/lib/nirbaak`, `/etc/nirbaak`, `/run`) |
| `legacy-baakruddho-agent.service` | The pre-3.22.2 unit, served as `baakruddho-agent.service` to old bulk installers only (the agent then moves itself) |
| `uninstall.sh` | Removes the agent (`NirBAAK-agent`, and an old `baakruddho-agent`), and the `BR_*` chains with `--remove-chains` |

### 11.5 Templates and static files (`portal/app/templates`, `static`)
- `base.html`: the layout (navbar with বাক SHOILI, sidebar built from `NAV`, flashes) and the macros `csrf_field`, `post_button` and `sev_badge`.
- `login.html` + `static/login.css`: the standalone dark login page. The logo sizes are tuned so the বাক glyph and waves match the 3-line text block. If you change the logo font sizes, re-measure.
- Core pages: `dashboard`, `access`, `users`, `user_groups`, `roles`, `role_edit`, `settings`, `audit`, `account`, `error`.
- `base.html` sidebar: each module's section and links sit in `.mod-group.mod-<module>`; the colour is the CSS variable `--mod` set per module at the end of `static/app.css` (a new module needs one line there). One collapsible section per module (`.sidebar-section` button + `#nav-<module>`), state kept in `localStorage.navFolded` by `app.js`. Pages can add `{% block head %}` and `{% block scripts %}`.
- `static/app.js` bulk selection (3.12.0): `<table data-bulk="#formId">` with `input.bulk-sel` (value = id) per row and `input.bulk-all` in the header; on submit the form gets one hidden `ids` per ticked row; `[data-bulk-count]` shows the count, the submit button is enabled only with a selection, elements with `data-bulk-for="<action> …"` show only for those actions, an `<option data-confirm="… {n} …">` asks first. Routes: `POST /ruddho/hosts/bulk`, `POST /ruddho/profiles/bulk`, `POST /sutra/hosts/bulk`.
- `static/app.js` also makes tables sortable (3.11.0): `<table data-sortable id=…>`; a cell's `data-sort` wins over its text, IPv4 addresses and numbers sort by value, empty cells last, `<th data-nosort>` stays fixed, the last sort is kept in `localStorage` (`sort:<table id>`). Used on both Hosts pages.
- Column chooser (3.17.0, top of `static/app.js`): add `data-columns="<key>"` to a list `<table>` (key unique per table, e.g. `ruddho-hosts`) and it gets a *Columns* button. Each header cell is named by its `data-col` or, if absent, its text (`Last seen` → `last-seen`); header cells without text (tick box, buttons) stay put. The script moves the cells of every full row (rows with `colspan` are left alone) and hides columns with the `.col-off` class, before the search / sort / bulk code runs. It sets `data-col` on every header cell; the sort (`localStorage` `sort:<table id or key>`) and the *Filter by* ticks are stored by that name. Renaming a header's text therefore resets that column's saved position for users, so give a renamed column a fixed `data-col`.
- `static/app.js` several rules at once (3.40.0): `ruleChainFill(block)` fills a block's chain drop-down from its table; the multi-rule part clones the first `.rule-block` of `#ruleForm` for **+ Another rule** with field names suffixed `__N` (`src__2`, ...), copies table / chain / protocol / action / date / reference, renumbers, and sets the button text. `window.RULE_DRAFT` (from `request.session["rule_draft_<pid>"]` after a failed submit) refills the blocks. Server side: `routes._rule_blocks()` reads the suffixed fields (at most 50), `rule_save()` validates all, then saves all with one `bump_profile()`.
- `static/app.js` pick-list search (3.39.0, end of the file): add `data-pick-filter="placeholder text"` to a `<select multiple>` and it gets a search bar (hides non-matching `<option>`s, *selected only*, *select shown* / *clear shown*, count) and plain-click toggling. Used for the host / policy lists of host groups and policy groups.
- `static/app.js` also has a generic table filter: an input with `data-table-filter="#tableId"` hides rows that match none of the comma-separated values (each value: every word must be in the row text or its `data-search` attribute); `data-filter-count` shows *n / total*. Since 3.16.0 a header cell with `data-facet` gets a multi-select drop-down, built into `[data-facets="#tableId"]`, from the cells' `data-facet` values (`|` between several, else the cell text). Search text and ticks are kept in `sessionStorage` per page.
- `kb/index.html` (cards with thumbnails, search box, *advanced* badge; one page per module or all) and `kb/sop.html` (3.33.0: the animated player `#kbPlayer` fed by `<script id="kbpData">` and run by `static/kb-player.js`, styles `.kbp-*`; then *All steps at a glance* with the marks drawn as `.kb-mark` boxes over the clean pictures; breadcrumb, *Open the page*, *Print / PDF*, *Who can do this*, *Before you start*, one picture per section with its numbered steps, result, tips, related, previous / next). Styles `.kb-*` at the end of `static/app.css` (print rules hide the sidebar). `base.html` has the navbar **? Help** menu (`#kbHelp`, filled from `kb_here`, set in `web.render()` by `_kb_here()`). Pictures: `static/kb/<module>/<slug>-<n>.webp` (§23.4).
- `shutro/*` (3.23.0): see §11.3c. Colour of the module: `.mod-shutro` (`#ef6c00`) in `static/app.css`, with the board / matrix styles (`.sh-*`).
- `sutra/*`: `hosts`, `host_detail`, `access`, `credentials`, `console` (tab bar + panes, data in `#sutraData`), `sessions`.
- `ruddho/*`: `hosts`, `host_detail` (status, apply checklist, baseline, preview, events, change-request banner), `profiles`, `profile_detail`, `events`, `access`, `group_detail`, `_grants` (the *Who can access* card included on host, group and profile pages), `listing` (iptables -nvL view), `net` (ifconfig / route -n / ping -4 view, 3.9.0), `command` (Run command and, with `mode = 'script'`, Run preset script page, 3.10.0 / 3.13.0), `scripts` (Preset scripts list and editor, 3.13.0), `approvals`, `approval_detail`, `transfer`, `_macros`.
- Themes: `base.html` sets `data-bs-theme` (Bootstrap light/dark) and `data-theme` (system/light/dark/midnight) from `users.theme`; a small inline script follows the OS for *system*. Colours are CSS variables at the top of `static/app.css` (one block per theme). The navbar *Theme* menu posts to `/account/theme` (`core_routes.py`).
- `_subject_picker.html`: macro `subject_picker()` (roles / user groups / domains / users + *Custom…*); posts `subject` = `kind:value` or `custom` + kind/value fields, read by `core.parse_subject()`.
- Top-left logo: `templates/base.html` (`.nb-logo`, a small copy of the login logo) styled in `static/app.css` (`.nb-*`).
- Favicon: `static/favicon.svg` (বাক in red between full-height audio-wave bars in six colours, Noto Sans Bengali 800 converted to paths and stretched to fill the icon, CSS-animated bars; links carry `?v=4` to beat browser caches), `static/favicon-anim.js` (animates the tab icon on a canvas: reads the glyph path from `favicon.svg`, redraws 8×/s, bars pulse and cycle through the colour wheel every 6 s; off with reduced motion), `favicon-32.png`, `favicon.ico`, `apple-touch-icon.png`, `icon-512.png`.
- `static/sysmon-widgets.js`: fills the interface table (switch *show container links*, remembered in `localStorage.sysVeth`), the Docker networks table and container IPs; it also fills the dashboard's Server and Docker cards from `/api/sysinfo` every 15 s (paused while the tab is hidden). Bars are green, amber within 10 % of the alert level, red at it.
- `static/app.js`: copy buttons, the table → chain select, select-all / filter on the apply list, the who-picker (*Custom…* toggle, *Add* to the approvers list).

- **Phones and the Android app (3.4.0)**: `base.html` turns the sidebar into a slide-in panel below 768 px (`offcanvas-md`, button `.nb-menu`); the phone rules are in `static/app.css` (`@media (max-width: 767.98px)`). `static/app.js` (end of file) runs only inside the app (`window.BaakSALApp`): POST forms whose action ends in `/export` or `/download` and `blob:` / `data:` links are fetched and handed to the app in 384 KB base64 pieces (`downloadBegin` / `downloadChunk` / `downloadEnd`), and an app-menu button is added to the navbar. `static/sutra-console.js`: `keyBar()` and `BAR_KEYS` (shown on touch screens and in the app), SSH sticky Ctrl / Alt in `withMods()`, RDP / VNC `Guacamole.Mouse.Touchscreen` and the invisible `.sutra-ime` text box (diffs what the phone keyboard typed into key presses). `copyText()` / `readText()` use the app's clipboard when there is one.

### 11.6 Common changes
- **New permission**: add it to `rbac.PERMISSIONS`, then use `Depends(require("x.y"))` in a route.
- **New setting**: add it to `core.SETTING_DEFAULTS` and to `core_routes.SETTINGS_FORM`. If agents need it, add it to `agent_api.agent_settings()` and the agent's `DEFAULT_SETTINGS`.
- **New column**: add it to `models.py` **and** `migrate.ADDED_COLUMNS`.
- **New module**: add it to `rbac.MODULES` (title, subtitle, icon) and its permissions to `PERMISSIONS` with that module key; create `portal/app/modules/<name>/` (`routes.py`, `access.py`); in `main.py` include the router and `NAV.extend([...])` with `"section": "<name>"` inside `if "<name>" in config.modules`; add the key to `config.modules`' allowed list, to the sidebar loop in `base.html`, to the role page order in `core_routes.py` and to the installer menu (`normalize_modules` in `install.sh`). Tables go in `models.py` with a `<prefix>_` table name. A Settings section of a module goes in `SECTION_MODULE` in `core_routes.py` so it hides with the module.
- **New or changed screen**: update its guide in `portal/app/kb/sops_<module>.py` (text and selectors) and rebuild its pictures (`--only <module>/<slug>`, §23.4). A new module gets a `sops_<module>.py`, an entry in `catalog.MODULE_ORDER` / `SOPS` and its colour in the `.kb-*` styles.
- **Agent change**: bump `VERSION` in `nirbaak-agent.py` (agents 1.9.0+ upgrade themselves to it after the portal upgrade), keep it standard-library only and Python 3.6-compatible, and make sure `nirbaak-agent.py version` still works without root (the self-upgrade test-runs it). Never rename `upgrade_guard()` out of the `run` path: it is what rolls back a broken release.

### 11.7 Run locally (Linux Mint or any Linux)
```bash
cd portal && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
BAAKNET_LOCAL_ADMIN_PASSWORD=dev uvicorn app.main:app --reload      # SQLite, http://localhost:8000, login admin / dev
python -m app.cli create-superadmin --email me@example.com          # local superadmin on the dev DB
```
To test the agent safely, use a throwaway network namespace: `sudo unshare --net bash`, then run the agent's functions. That keeps your real firewall untouched.

## 12. Logs

**Apps**: Windows app `%APPDATA%\BaakSHOILI\app.log` (§24.5); Android app status under *App menu → Notifications on this phone… → Status* (§21.7).

**Server (portal)**
```bash
cd /opt/baaknet
sudo docker compose ps                         # container health
sudo docker compose logs -f portal             # web app (logins, errors, agent syncs)
sudo docker compose logs portal | grep ' /kb'   # knowledge base page requests (403 = guide not allowed for that user)
sudo docker compose logs -f worker             # emails, offline detection, auto-push, approval auto-submit
sudo ./baaknet-admin.sh mail-test --to you@company.com   # SMTP step by step
sudo docker compose logs -f web                # nginx access / TLS
sudo docker compose logs --tail=200 db         # MariaDB
ls -lt ~/baaknet-installation-*.log ~/baaknet-reconfigure-*.log ~/baaknet-letsencrypt-*.log
sudo docker compose logs portal | grep '/api/app/'   # app pushes, self-update checks (?platform=windows), resume
sudo tail -30 /var/log/baaknet-letsencrypt.log  # Let's Encrypt renewals (cron)
echo | openssl s_client -connect 127.0.0.1:$(grep ^BAAKNET_PORT /opt/baaknet/.env | cut -d= -f2) 2>/dev/null | openssl x509 -noout -subject -issuer -enddate   # certificate in use
ls -lt /opt/baaknet/backups/                   # portal backups (manual, auto, pre-restore)
sudo docker compose logs worker | grep -i backup   # automatic backup runs
sudo tail -50 /var/log/baaksal-backup.log      # nightly backup.sh (cron)
grep -E '^(BAAKNET_MODULES|COMPOSE_PROFILES)=' /opt/baaknet/.env   # installed modules
sudo docker compose logs -f portal | grep -i sutra   # Baakkalap: SSH / guacd handshake problems
sudo docker compose logs -f guacd              # RDP / VNC gateway (connection refused, security, auth)
ls -lt /opt/baaknet/sutra-logs | head          # SSH session logs (<host>-<YYYYmmdd-HHMMSS>.log)
sudo less -R /opt/baaknet/sutra-logs/<file>.log  # replay a session log with its colours
sudo docker compose logs worker | grep -i rotated  # session log rotation
sudo docker compose logs worker | grep -i shutro   # Baak Shutro: reminders sent, scheduled task lists, stakeholder API pulls
ls -lt /var/backups/baaknet/                   # backup.sh archives and restore.sh safety dumps
```
In the portal: **Firewall events** (per host and global), **Audit log** (Baakkalap actions are `sutra.*`, incl. every SFTP upload / download / delete), **Baakkalap → Sessions & logs**, and **Settings → Email delivery** (outbox, status and last error).

**Bulk installer (workstation, §8.5)**: next to the enrollment CSV, `baak-bulk-agent-<date-time>.log` (every step and every line the hosts printed) and `baak-bulk-agent-<date-time>-results.csv` (one row per host: SSH port, status, enrolled by, portal reachable, service, hostname, OS, detail). Add `-v` to see host output live.

**Client host (agent)**
```bash
systemctl status NirBAAK-agent                       # the agent's service (was baakruddho-agent before 3.22.2)
sudo cat /var/lib/nirbaak/rename.log                 # how this host moved from baakruddho-agent (3.22.2)
journalctl -u NirBAAK-agent -f                       # live log
journalctl -u NirBAAK-agent | grep -E 'portal_(address_changed|trust_updated)'   # 1.16.0: moved to a new portal address / took the new certificate
sudo grep -E '"(url|urls)"' /etc/nirbaak/agent.conf  # portal address in use and its other addresses
journalctl -u NirBAAK-agent --since "1 hour ago"
sudo python3 /opt/nirbaak/nirbaak-agent.py status # local inspection + state (JSON)
sudo iptables -S ; sudo iptables -nvL --line-numbers    # current rules
sudo iptables-save | grep -E '^:BR_|BR_'                # only Baak Songjom chains
sudo ausearch -k nirbaak -ts today -i | tail -40     # who ran iptables/systemctl (auditd)
sudo auditctl -l | grep nirbaak                      # audit rules the agent installed
sudo grep -E 'COMMAND=.*(iptables|systemctl)' /var/log/secure /var/log/auth.log 2>/dev/null | tail   # sudo history
```

## 13. Troubleshooting

**504 Gateway Time-out after *Run now* on a big API source, the portal stops answering (3.27.0 only).** In 3.27.0 the run happened inside the web request and blocked the portal until it finished. Restart the portal container to end it (nothing was written, a direct-mode run commits only at the end): `cd /opt/baaknet && sudo docker compose restart portal worker`. Then open *Baak Boraddo → API sources*, edit the source and switch **Enabled** off so the schedule does not start it again, and upgrade to 3.27.1, which runs sources page by page in the worker (Stop / Continue).

**IPTSP / API source errors (3.27.0).** *401*: the API key is wrong or missing (type it again in *Credentials*). *403* or *HTML page*: the Basic user / password is wrong, or the API's firewall blocks this portal server's public IP; ask the API owner to allow it (`curl -s ifconfig.me` on the server shows the IP). *422*: a filter value is wrong or *Per page* is above 200. *cannot reach the API*: DNS / outbound HTTPS from the portal container, test with `docker compose exec portal python -c "import urllib.request;print(urllib.request.urlopen('https://iptsp.entrysystembd.com/api/health.php').status)"` (401/403 there still proves the network works). *Saved credentials cannot be opened* in `docker compose logs portal`: `BAAKNET_SECRET_KEY` changed, type the password and key again.

| Symptom | Check / fix |
|---|---|
| *Submit N rules* saved nothing (3.40.0) | One rule was wrong: the red message says which (*Rule 2: ...*); all rules are still in the form. Fix that one and submit again. Nothing is saved until every rule is valid. |
| A host report email does not arrive (3.43.0) | *Recent reports* shows the state: *being made…* = the worker is not running (`docker compose ps`, `docker compose logs worker`); *failed* = hover for the error; *N host(s)* = it is made: check Settings → SMTP and the email outbox (Administration → Email). The CSV can always be downloaded from the page. |
| A host report column is empty (3.43.0) | Pending hosts have no agent yet; CPU / memory / storage need agent 1.14.0+, interfaces 1.13.0+ (agents upgrade themselves). Values are from the agent's last sync. |
| No RESOLVED email after a host came back (3.40.0) | Only alerts sent with 3.40.0 or later can be resolved (older events have no `alert_ref`). Check Settings → *Email when an alerted problem is fixed*, host mutes (§10.4a) and that the fixing event is one of the §10.4 table (e.g. `online` for `offline`). The bell turns green only when every problem of that alert is fixed. |
| The RESOLVED email is not in the same thread (3.40.0) | It uses the alert's subject template; mail clients thread by subject. If the subject template contains changing text (`{title}`, `{time}`), remove it: default `{prefix} {severity}: {host}`. |
| A host or policy I ticked in a group list "disappeared" (3.39.0) | The search box above the list hides entries that do not match; they stay ticked and are saved. Clear the search or tick *selected only* to see every ticked entry. |
| A policy shows fewer rules than it has (3.39.0) | The rule search or a *Filter by* tick is still set (kept per browser tab). Clear the search box and the ticks; the count beside the box says *N of M rule(s)*. |
| A user does not see a policy although their role has a grant on its policy group (3.32.0) | Open the policy: *Policy groups* must list that group. Check the grant on *Host groups & access* (Policies = *policy group X*, the right level and hosts) and that *Who* matches the user (their role, a user group they are in, their email or domain). Rights follow membership at once; ask the user to reload the page. |
| A global baseline rule does not show on a host (3.30.0) | The host's agent is older than **1.20.0** (the Global baseline page lists such hosts; agents upgrade themselves when *agent automatic upgrade* is on), or the rule is switched off globally, or someone switched it off on that host (*off on this host* badge; the Global baseline page shows *changed on N hosts* → *Enforce on all hosts*). Check the host page → *Equivalent iptables commands* and `sudo iptables -S BR_BASE_TOP_IN` / `BR_BASE_TOP_OUT` on the host. |
| Cannot switch off / move a *global* row on a host page (3.30.0) | Needs the permission `ruddho.baseline.override` (Roles) and manage access to the host. Editing or deleting a global rule is only possible on *Baak Songjom → Global baseline* (permission `ruddho.baseline.global`). |
| An own baseline rule cannot be moved to position 2 (3.30.0) | Positions right after the portal belong to the enforced global rules. Move the global rule on that host (needs `ruddho.baseline.override`) if the host really needs its own rule first. |
| A user does not see *Knowledge base* or a guide (3.29.0) | Guides follow the permissions of the page they describe: the user's role (or a scoped grant) must allow that page, and the module must be on (*Settings → Modules*). The *Who can do this* box of the guide names the roles. Administration's knowledge base is visible to everyone, but each guide in it still needs its permission |
| A guide has no *Show me how* player (3.33.0) | Its `static/kb/<module>/<slug>.json` is missing (pictures taken with an older capture tool). Rebuild the guide (§23.4) and commit the `.webp` and `.json` files together. If the player shows but the pointer points at the wrong place, the page changed: rebuild the guide |
| A guide shows its steps without a picture, or an old screen (3.29.0) | The WebP file is missing from `portal/app/static/kb/<module>/`, or the page changed after the pictures were taken. Rebuild that guide's pictures against a test portal (§23.4), commit them and run `sudo ./install.sh` |
| Portal (Docker) unreachable after `iptables -F` | `iptables -F` also empties Docker's chains and FORWARD (policy DROP); the agent restores only the `BR_` chains. Run `sudo systemctl restart docker && cd /opt/baaknet && sudo docker compose up -d`, then check `sudo iptables -S FORWARD` lists `-j DOCKER-USER` and `-j DOCKER-FORWARD`. Never flush on a Docker host without restarting Docker afterwards |
| SSH and the portal stop answering after a reboot of a host that runs its own agent | From the console: `sudo systemctl stop NirBAAK-agent; sudo iptables -I INPUT 1 -j ACCEPT; sudo iptables -I DOCKER-USER 1 -j ACCEPT` (temporary, gone at the next reboot). Then `sudo iptables -S INPUT`, `sudo iptables -S FORWARD`, `sudo journalctl -u NirBAAK-agent -b`. Typical causes: the address you connect from (e.g. a LAN IP like 10.1.1.x) is not in any policy, so the default DROP stops SSH; or FORWARD lost Docker's rules (row above). Add a policy / `BR_BASE_TOP_IN` own rule for your admin address, remove the two ACCEPT rules (`-D` instead of `-I 1`) and start the agent |
| A Docker container port (e.g. MySQL 3306) answers from anywhere although the host has a default DROP | Published ports bypass INPUT. Switch on the *Docker guard* (host page → *Baseline*, §10.3) and list only the public ports under *Open to everyone* |
| Docker guard on and a published service stopped answering | Its host port is not in *Open to everyone* and no policy accepts the source. A policy rule with a destination port matches the container port, not the host port. Check `sudo iptables -nvL BR_BASE_DOCKER` (counters of the DROP line) |
| Domain change: agent stays on the old address | It needs agent **1.16.0** (Hosts page, *Agent* column) and the new address must answer from the host: `curl -sv --cacert /etc/nirbaak/portal-ca.crt https://<new-name>:<port>/healthz`. The agent retries every 5 minutes and keeps using the old address meanwhile; `grep urls /etc/nirbaak/agent.conf` should list both (§6.2) |
| Domain change: host offline with *certificate verify failed* after the switch | The agent never received the new certificate (older than 1.16.0, or offline during `reconfigure.sh --prepare`). Use *Re-enroll agent* on the host page, or copy the portal's `/portal-cert.crt` to `/etc/nirbaak/portal-ca.crt` and `sudo systemctl restart NirBAAK-agent` |
| Preset scripts: comparison email is plain text only | The mail client blocks HTML; the text part has the same table. Cells are cut at 4,000 characters (full output on the results page, *Compare* view) |
| Host: *apply_failed … iptables -w 5 -t filter -S failed: Bad argument `5'* | The host's iptables is 1.4.20 / 1.4.21 (`iptables --version`), whose `-w` takes no seconds. Fixed in agent **1.16.1**: upgrade the portal to 3.22.1; the agent upgrades itself on the next sync (check the *Agent* column), then *Push* |
| Host shows *agent_rename_failed* | The move to `NirBAAK-agent` did not work; the host keeps running as `baakruddho-agent` and retries a day later. The event has the script's log (also `/var/lib/baakruddho/rename/rename.log`). Common causes: no `systemd-run`, a full disk, or `/etc/nirbaak` already existing from a manual test. Fix the cause, or run the host's install command again (*Re-enroll agent*) |
| CSV import: *Date '…' is not a date* | The `date` column has something that is not a date. Leave it empty (= today) or use `YYYY-MM-DD`. Since 3.21.1 the formats Excel writes (`12/5/2026`, `05-12-2026`, `5-Dec-26`) are read too |
| GeoIP: country shows *not downloaded* with a problem like *403 Forbidden* or *timed out* | The portal server cannot reach the list address. Test: `cd /opt/baaknet && docker compose exec portal python3 -c "import urllib.request;print(len(urllib.request.urlopen('https://www.ipdeny.com/ipblocks/data/aggregated/bd-aggregated.zone').read()))"`. Allow HTTPS out from the server, set another address on the GeoIP countries page, or upload the list there |
| GeoIP: host shows *apply_failed: GeoIP rules need the 'ipset' program* | Install it on the host (`apt-get install -y ipset` / `yum install -y ipset`) and press *Push*. Check the sets: `ipset list -n` and `ipset list brgeo_bd | head` |
| GeoIP: rule is on the host but traffic from the country is dropped | `ipset list brgeo_<cc> | grep entries` shows 0: the list is not loaded yet (see the GeoIP countries page and events `geoip_failed`). Check the source address is in the list: `ipset test brgeo_bd 103.4.145.10` |
| Bulk installer: *SSH failed (78: … timed out; 22: login refused …)* | Each port tried is listed with its error. *timed out / Unable to connect*: wrong port or the host's firewall does not allow your workstation on it. *login refused*: user / password (or `PasswordAuthentication no` on that host: use `--key`) |
| Bulk installer: *sudo refused* | The user is not in sudoers on that host, or the sudo password differs from the SSH one (`--ask-sudo`). Hosts with `requiretty` are handled automatically |
| Bulk installer: *installed, offline* / *host CANNOT reach the portal* | The agent runs but cannot pull from the portal. Test on the host: `curl -sv --cacert /etc/nirbaak/portal-ca.crt https://<portal>:<port>/healthz`. Wrong address → run again for those hosts with `--agent-url` (or fix `url` in `/etc/nirbaak/agent.conf` and `sudo systemctl restart NirBAAK-agent`); dropped by the host's iptables → `--open-route`; *hostname mismatch* → the address is not in the portal certificate (§8.5) |
| Bulk installer: *skipped: token invalid, expired or already used* | Tokens last 24 h and work once. Download a fresh CSV on *Bulk enrollment* (tick those hosts). A host that shows *online* is already done |
| Bulk installer: *SSH host key … CHANGED* | The host was reinstalled or something sits in between. If you trust it, delete its line from `tools/ruddho-bulk-agent/known_hosts.baak` (and `~/.ssh/known_hosts`) |
| *HTTPS certificate* card says the portal cannot write (3.42.0) | Run `sudo ./install.sh` once from the new release (it makes `/opt/baaknet/certs` writable for the portal and recreates the web container). Check: `ls -ld /opt/baaknet/certs` shows owner `10001` |
| Certificate installed in Settings but the browser still shows the old one (3.42.0) | nginx reloads within ~20 s: wait, then Ctrl+F5. If not: `docker compose logs web` (a failing `nginx -t` keeps the old one) and make sure the web container was recreated by the 3.42.0 install (`docker inspect baaknet-web-1 --format '{{.Config.Cmd}}'` shows the watcher loop) |
| All agents offline after installing a certificate (3.43.1) | First press *Back to the previous certificate* (Settings → HTTPS certificate): the old pinned certificate works again within a minute. Then, on one host: `sudo journalctl -u NirBAAK-agent -n 30 --no-pager`, `grep url /etc/nirbaak/agent.conf`, `echo \| openssl s_client -connect NAME:PORT -servername NAME 2>/dev/null \| grep -i verif`. Causes: the agent's URL is an IP address or a name the certificate does not cover; the host's CA store lacks the issuer (update `ca-certificates`); an incomplete chain (upload the fullchain file) |
| *The private key does not belong to any uploaded certificate* | Use the key made with that certificate request (`*_private_key.txt`), not the `.csr`; for a renewed certificate with a new key use the new key |
| Bulk installer: *portal certificate is not trusted* | Accept the fingerprint when asked (compare with `sudo openssl x509 -in /opt/baaknet/certs/portal.crt -noout -fingerprint -sha256`), or download `<portal>/portal-cert.crt` and pass `--portal-ca` |
| Bulk installer: *could not install python3 iptables* | The host has no reachable package repository. Install them there by hand (or from a local mirror) and run the tool again for that host |
| `install.sh`: *Could not get lock /var/lib/apt/lists/lock* | Another package tool is running (Mint `mint-refresh-cache`, unattended-upgrades). The installer waits 10 minutes. If the process is stuck: `ps -o pid,etime,cmd -p <PID>`, then `sudo kill <PID>` |
| `sudo: ./x.sh: command not found` / *Permission denied* | Exec bit lost (repo pushed from Windows): `chmod +x *.sh agent/*.sh`. Permanent fix in §14 |
| App: *Could not connect* on the first screen | Type the address exactly as in a browser, with the port (e.g. `https://voicecloud.bol-online.com:14135`). From inside the office, the LAN address works too (`https://10.1.1.138:14135`). Open `<address>/healthz` in the phone's browser: it must show `"status":"ok"` |
| App: *Certificate not trusted* | Normal for the self-signed certificate. Compare the fingerprint with `sudo openssl x509 -in /opt/baaknet/certs/portal.crt -noout -fingerprint -sha256` on the server, then *Trust*. After a new certificate (`reconfigure.sh`, `letsencrypt.sh`) the app asks again. A Let's Encrypt certificate (`letsencrypt.sh`, §6.1) needs no question at all |
| App: *Continue with Google* shows *redirect_uri_mismatch* or a certificate warning in the browser | Google always returns to the public URL (`BAAKNET_PUBLIC_URL`), so the phone must reach that address. With the self-signed certificate the phone's browser shows a warning once: *Advanced → Proceed*. *The app sign-in expired or was already used*: start it again within 3 minutes |
| App: Google sign-in ends in the browser instead of the app | The browser must be allowed to open the app (link `baaksal://auth`): use Chrome or another browser with Custom Tabs, and say *Open* if it asks. Password sign-in always works |
| App: SSH / RDP sessions do not connect but pages work | WebSockets need the nginx `location /sutra/ws/` (present since 2.0.0). With the self-signed certificate, *Trust* it in the app first (sessions use the same trust) |
| App: download does nothing / *Allow storage* | Android 7–9 asks once for storage permission: allow it and download again. Files are in *Downloads/Baak SHOILI* (*Files* app) |
| App: *App not installed* on update | The new APK must be signed with the same key as the installed one (§21.6). Uninstall the old app once if the key was lost |
| Baakkalap: SSH to **the Baak SHOILI server itself** fails | The connection comes from the portal **container** (e.g. 172.18.0.5), not from the server: **127.0.0.1 / localhost means the container**, so use the server's LAN address (e.g. `10.1.1.138`) or the Docker gateway `172.18.0.1`. Then on the server: `sudo systemctl status ssh` (Linux Mint desktop has **no SSH server by default**: `sudo apt install openssh-server`), `sudo ss -ltnp \| grep sshd` (must listen on `0.0.0.0:22` or that address), and for root logins `sudo sshd -T \| grep permitrootlogin` (default `prohibit-password` = root only with a key; use a normal user or a key). Test from the container: `sudo docker compose exec portal python -c "import socket; print(socket.create_connection(('10.1.1.138', 22), 5).recv(64))"` must print the `SSH-2.0-OpenSSH…` banner. The firewall is only a cause if INPUT drops traffic from `172.16.0.0/12` |
| Dashboard: *the server monitor (container sysmon) is not running* | `sudo docker compose ps sysmon`; start it with `sudo docker compose up -d sysmon`, see `sudo docker compose logs sysmon`. The Server and Docker widgets show only for roles with `system.view` |
| Docker widget: *Docker socket not mounted* / *Permission denied* | The compose file mounts `/var/run/docker.sock` into `sysmon` (runs as root). With rootless Docker or another socket path, change that volume line in `docker-compose.yml` |
| Public IP shows *unknown* | The server cannot reach `https://api.ipify.org` (firewall / proxy). Set another service with `SYSMON_PUBLIC_IP_URL=https://…` in `/opt/baaknet/.env`, then `sudo docker compose up -d sysmon` |
| Too many / no resource alerts | *Settings → Server monitor*: alert % per resource (0 = off) and the repeat interval. CPU uses the 1-minute average, so short peaks do not alert. Alerts go to the bell of `system.view` users and to the alert email recipients |
| Boraddo import: *is not a number of an allowed prefix* | The message lists the prefixes this server allows. Add yours under *Baak Boraddo → Prefixes & approvers* with the right **number length** (e.g. prefix `09609`, length `11`); `9609…` without the 0 is accepted for it |
| Port already in use | `sudo ss -ltnp 'sport = :14135'`. Choose another port, or stop the other service |
| Portal not healthy | `sudo docker compose ps` and `logs portal`. `db` must be *healthy*. Check free disk with `df -h` |
| Browser warns about the certificate | Expected with self-signed. Use `reconfigure.sh --cert/--key` with a trusted certificate |
| Google: *Error 400: redirect_uri_mismatch* | Google Cloud Console → APIs & Services → Credentials → your OAuth client → **Authorized redirect URIs** must contain exactly `BAAKNET_PUBLIC_URL/auth/google/callback`, with scheme and port, e.g. `https://portal.example.com:14135/auth/google/callback`; **Authorized JavaScript origins**: `https://portal.example.com:14135`. Check the URL the portal uses: `grep PUBLIC_URL /opt/baaknet/.env` (change it with `reconfigure.sh`). Google can take a few minutes to apply the change |
| Restore: *Not a Baak SHOILI backup file* | The page restores portal backups (`.json` / `.json.gz`). Server archives from `backup.sh` (`.tar.gz`) are restored with `sudo /opt/baaknet/restore.sh FILE` |
| *Backup saved* fails / no automatic backups | `/opt/baaknet/backups` must be writable by uid 10001: `sudo chown 10001:10001 /opt/baaknet/backups` (install.sh does this) |
| Upload of a big backup fails with *413* | nginx allows 100 MB (`client_max_body_size` in `nginx/*.conf`). Restore larger ones with `restore.sh`, or leave events/audit out |
| Restored hosts show *pending* | The backup had no secrets (no agent keys) or the host was never enrolled: use **Re-enroll agent** on the host page. Hosts restored with secrets keep working; their agents re-apply on the next poll |
| "x is not allowed to sign in" | Add the email or domain under Login allowlist, or create a local user |
| Locked out after failed logins | Wait 10 minutes, or reset with `sudo ./baaknet-admin.sh set-password --email ...` |
| No emails | Run `cd /opt/baaknet && sudo ./baaknet-admin.sh mail-test --to you@company.com` (add `--send` for a real message). It uses the portal's saved settings and prints each step (DNS, TCP, EHLO, STARTTLS, AUTH, MAIL FROM, RCPT TO) with the server's answer and the last failed outbox rows. Settings → *Send test email* and *Retry failed* work from the browser |
| A change is not reaching the host / host shows *Change request #n* | The user's role needs approval (§10.8). Open the request: *Submit for approval*, then an approver approves. Pending requests are listed under *Approvals* |
| Approvers get no approval email | `mail-test` (above); check the role's approver lines resolve to users with real emails (local `@local` accounts get none); without matches the superadmins are emailed |
| Host page: *N rule(s) with an in/out interface are not applied* | The agent is older than 1.7.0. Upgrade it (§9) |
| Host page shows *x.y.z available* and the agent does not upgrade | Agents older than 1.9.0 cannot upgrade themselves: upgrade once by hand (§9). Otherwise check Settings → *Agents upgrade themselves automatically*, the host's events for `agent_upgrade_failed` (reason in the details) and `journalctl -u NirBAAK-agent \| grep -i upgrad`. A failed file is retried after 6 hours, or at once after `systemctl restart NirBAAK-agent` once the cause is fixed |
| `agent_upgrade_failed`: *did not work here; rolled back* | The new agent crashed on this host and the previous one was put back. Send `journalctl -u NirBAAK-agent --since -1h` to the developer. The broken file is not retried for 6 hours |
| Browser: *Not secure* / `NET::ERR_CERT_AUTHORITY_INVALID` | Self-signed certificate. Get a trusted one with `letsencrypt.sh` or trust the portal certificate on your PCs (§6.1) |
| `letsencrypt.sh`: *Timeout during connect (likely firewall problem)* / *Connection refused* on port 80 | Let's Encrypt could not reach `http://<name>/.well-known/...`: public TCP 80 is not forwarded to this server. Ask for the forward, or use `--method dns` |
| `letsencrypt.sh`: *port 80 is in use* | Another web server listens on 80 here; stop it while issuing or use `--method dns` |
| Agents offline / `CERTIFICATE_VERIFY_FAILED` after changing the certificate | The agent is older than 1.10.0 (cannot follow a certificate change), or the host's CA bundle is too old for Let's Encrypt (`yum update ca-certificates` / `apt-get install --only-upgrade ca-certificates`). Re-enroll, or `sudo /opt/baaknet/letsencrypt.sh --revert` |
| The popup on the host page stays empty | A reverse proxy in front of the portal sends `X-Frame-Options: DENY` or a CSP `frame-ancestors 'none'`; allow same-origin framing (the bundled nginx does not add it). Ctrl+click the button to open the tool in a new tab meanwhile |
| *Run command* stays at *waiting for the agent* | The agent is offline or older than 1.12.0; after 10 minutes the command is dropped (*not picked up*) and never runs. *no answer from the agent*: it was picked up but no result came (agent restarted while running it); check on the host |
| Run command says *refused: allow_commands is false* | That host's `/etc/nirbaak/agent.conf` forbids commands on purpose |
| *ifconfig* / *route -n* page keeps "Asking the agent…" | The agent is offline or older than 1.11.0 (it upgrades itself within a poll interval when *Agents upgrade themselves* is on). The last copy stays visible with the time it was taken |
| *ping -4* says the server monitor is not running, or every packet is lost | `sudo docker compose up -d sysmon`; 100% loss means the Baak SHOILI server does not reach the host (routing, or the host drops ICMP: ping is answered by the host's INPUT chain like any other packet) |
| *iptables -nvL* page keeps "Asking the agent…" | The agent is offline or older than 1.10.0; the page then shows the copy built from iptables-save (no counters) |
| A user does not get the rights of their user group | The group needs a role (User groups → Edit → *Role for members*), or a grant / editor entry naming `group:<name>`. The user sees their roles under *Account* |
| *Reference is required* when saving a rule | Every rule needs a reference (ticket, change request or reason); it becomes part of the iptables comment |
| A module's emails still come from the old address or keep `[Baak SHOILI]` | Settings → *Email per module*: an empty From falls back to *SMTP → From*; clear the prefix field for no prefix. Emails queued before the change keep their subject. A customised host subject template must use `{prefix}` instead of `[{app}]` |
| Emails of one module fail with `553`/`550 ... sender address rejected` or `not owned by user` | The mail server does not accept that module's From address (with SMTP authentication many servers allow only the login's own address and its aliases). Add the address as an alias on the mail server or use one it accepts; *Send test email* with that module shows the error |
| Emails fail with `454 4.7.1 ... Relay access denied` | The mail server answered but refuses to relay for **this server's IP**. Relays like Postfix only forward mail for addresses in their `mynetworks` (the Zabbix server is in it; the Baak SHOILI server is not yet). The From address does not matter (it need not be a real mailbox). Fix one of: ask the mail admin to add the Baak SHOILI server's outgoing IP to the relay allow list (Postfix: `mynetworks`); or use an SMTP account (username + password, usually port 587 + STARTTLS); or relay through a host already allowed. Find the IP the mail server sees in its log (`grep 'Relay access denied' /var/log/maillog`). Test: `cd /opt/baaknet && sudo docker compose exec portal python -c "import smtplib;s=smtplib.SMTP('mx.example.com',25,timeout=10);s.ehlo('example.com');print(s.mail('alert@example.com'));print(s.rcpt('you@example.com'))"` (rcpt must return 250) |
| Emails fail with `[Errno 111] Connection refused` | Nothing listens on that host:port, usually the default port **587**. For a relay like Zabbix's (`mx.example.com`, port 25, no security, no auth): SMTP host `mx.example.com`, port `25`, Connection security **None**, HELO `example.com`, username empty, From `IPT Alert <iptalert@example.com>`, format HTML. Check reachability from the container: `cd /opt/baaknet && sudo docker compose exec portal python -c "import smtplib;print(smtplib.SMTP('mx.example.com',25,timeout=10).noop())"` |
| A user sees no hosts | They need a role with `ruddho.hosts.view`, or an access grant (*Host groups & access*) that matches their email, domain or role |
| Agent install: *invalid or expired enrollment token* | Tokens are one-time and last 24 hours. Generate a new one with **Re-enroll agent** |
| Agent: `CERTIFICATE_VERIFY_FAILED` | The portal certificate changed (`reconfigure.sh`). Re-enroll the agent |
| Host has profile chains but no `BR_BASE_TOP_IN` / `BR_BASE_END_IN` (no RELATED,ESTABLISHED, no default DROP) | The agent or the portal is older than 1.2.0. Upgrade the portal (§5), then the agent (§9), and check `python3 /opt/nirbaak/nirbaak-agent.py version`. Then check the Baseline card on the host page |
| Alert says *Who: unknown* | Install auditd on the host (`yum install -y audit` or `apt-get install -y auditd`, then `systemctl enable --now auditd` and restart the agent). Changes made from a root shell opened before auditd ran have no login user |
| No `agent_stopped` email when the agent was stopped | The agent is older than 1.4.0, or it was killed with `kill -9` (then expect `offline` after *offline_minutes*) |
| Agent behind NAT | Works: the agent only makes outgoing HTTPS calls to the portal, and the portal never connects to the agent. The host only needs to resolve and reach `BAAKNET_PUBLIC_URL`. The host's IP in the portal is a label; the portal sees the NAT's public IP |
| Agent can't reach portal | `curl -v --cacert /etc/nirbaak/portal-ca.crt https://<portal>/healthz` from the client. For LAN hosts behind the same NAT, add an `/etc/hosts` entry (§6) |
| Host stays *pending r5 (has r4)* | Agent offline, or apply failing: check the host's events for `apply_failed` and `journalctl -u NirBAAK-agent`. It retries every 5 minutes |
| `managed_tampered` alerts after another firewall restarts (Issabel, firewalld, ufw reload) | That tool rebuilt iptables and removed `BR_*` chains. Click **Re-apply all** on the host, or enable Settings → *Re-apply Baak Songjom chains automatically* |
| Too many `ruleset_changed` emails (e.g. Docker) | Add the chain pattern to Settings → *Ignore changes in chains matching*, or turn off *Email on ANY iptables change* |
| Locked out of SSH after enabling the DROP | Use the console, or a session that is still open: `sudo iptables -D INPUT -j BR_BASE_END_IN`. Whitelist your SSH port in a profile, then Save baseline again |
| Emergency: remove everything on a client | `sudo /opt/nirbaak/uninstall.sh --remove-chains` |
| A module is missing from the menu | It is switched off: **Administration → Settings → Modules** (superadmin). If it is not listed there it is not installed: `grep BAAKNET_MODULES /opt/baaknet/.env`, re-run `sudo ./install.sh` (installs all). Or the user's roles lack its permissions (Roles → that module's card) |
| Baakkalap: SSH tab says *Connection closed (1006)* at once, RDP / VNC *Connection failed* | 1. nginx still has the old config: `cd /opt/baaknet && sudo docker compose exec web nginx -T 2>/dev/null \| grep -A4 sutra/ws` must print the WebSocket block; if empty, `sudo docker compose up -d --force-recreate web`. 2. The real error is in `sudo docker compose logs --since 5m portal \| grep -v healthz \| tail -60` (e.g. `PermissionError ... /sutra-logs/...` → `sudo chown -R 10001:10001 /opt/baaknet/sutra-logs`, fixed in 2.0.1). 3. An own reverse proxy / load balancer in front must pass `Upgrade` / `Connection` headers for `/sutra/ws/` (see `nginx/https.conf`). Browser: F12 → Network → *WS* shows the socket's status (101 = open) |
| Baakkalap: *Warning: no session log, the log folder is not writable* | `sudo chown -R 10001:10001 /opt/baaknet/sutra-logs` (re-running `install.sh` does it too) |
| SSH: *Cannot connect: ... timed out / refused* | The **server** (portal container) must reach the host's SSH port: `cd /opt/baaknet && sudo docker compose exec portal python -c "import socket;socket.create_connection(('10.0.0.11',22),5);print('ok')"`. If the host runs Baak Songjom, whitelist the portal server's IP for port 22 in a policy |
| SSH: *The host key of this server CHANGED* | The host was reinstalled or the address now points to another machine, or something is in the middle. If the change is expected: host page → *Forget key* (needs manage rights); the next connection trusts and saves the new key |
| SSH: *Login failed* with a saved key | The key needs its passphrase (edit the credential), or the server does not allow that key / password login (`PasswordAuthentication`, `authorized_keys`) |
| RDP / VNC: *the remote-desktop gateway (guacd) is not reachable* | `guacd` is not running: `sudo docker compose ps guacd`. `COMPOSE_PROFILES=sutra` must be in `.env` (install.sh writes it), then `sudo docker compose up -d` |
| RDP: *Server refused connection (wrong security type?)* | Change the host's *RDP security* (any / NLA / TLS / RDP) to what the Windows server allows; NLA needs the right user, password and domain. Check `sudo docker compose logs guacd` |
| RDP / VNC: black screen or *Authentication failure* | VNC usually wants only a password (leave the user name empty); some VNC servers allow one viewer at a time |
| Host import: *invalid name 'X'* | Names: max 64 characters, start with a letter or digit, then letters (any language), digits, space and `. _ - ( ) [ ] @ # + , : / & '`. Not allowed: `;` `|` (CSV name separators), `"` `<` `>` `\`, emoji. The message says which rule failed (from 2.2.0; 2.1 and older allowed only A-Z, 0-9, space, `. _ -`) |
| Many-sessions alert email never arrives | SMTP must work (Settings → *Send a test email*), and the session administrators need a real address (not `@local`); the warning on *Sessions & logs* and the audit entry appear anyway |
| WinBox: *WinBox is not available yet: ...* / Hosts page *WinBox gateway not ready* | The gateway could not download WinBox: `cd /opt/baaknet && sudo docker compose logs winbox \| tail -20`. The server needs HTTPS to mikrotik.com and download.mikrotik.com, or copy the zip in by hand (§17.6). It retries every 10 minutes |
| WinBox: *the WinBox gateway is not reachable* | `sudo docker compose ps winbox`; `COMPOSE_PROFILES` must contain `winbox` and `BAAKNET_WINBOX=true` (re-run `install.sh`, answer yes) |
| WinBox tab opens but shows *Could not connect* / login error inside WinBox | The router must accept WinBox (TCP 8291 or the host's WinBox port) from the portal server's IP: `/ip service print`, its *available-from* list, firewall / Baak Songjom policy. Wrong user or password shows WinBox's own message; type it there again |
| No WinBox button on a MikroTik host | Set its *WinBox port* (8291) or choose WinBox as default protocol; the user needs a grant with protocol WINBOX (or `sutra.connect`); the gateway must be on |
| Console: sessions are gone after coming back | They ended meanwhile: idle timeout, terminated, the remote side closed, or the portal restarted (an upgrade or `docker compose restart portal` ends all sessions). *Sessions & logs* → history shows the reason |
| Console: *This session is now shown in another browser tab* | The console was opened in another browser tab or window; the session runs on there. Click *Show it here* to take it back |
| RDP desktop keeps its old size after coming back | After a rejoin guacd may keep the desktop size the session was opened with; the picture is then scaled to fit the pane. Close the tab and connect again for a new size |
| Sessions end after 15 minutes | Idle timeout without keyboard / mouse input: Settings → *Baakkalap: remote sessions* (0 = never) |
| No session logs / *Log not found (it may have been rotated away)* | Logging was off for that session, or rotation removed it (Settings: keep days / count). `/opt/baaknet/sutra-logs` must be owned by uid 10001 |
| Saved credentials fail with *InvalidTag* after moving the server | Credentials are encrypted with `BAAKNET_SECRET_KEY` and the user's id and email: a new secret key, or a user deleted and created again, makes old credentials unreadable. Users save them again (they are never in backups by design) |
| Tab memory shows *n/a* for RDP / VNC | guacd must share the portal's process list: `docker-compose.yml` has `pid: "service:portal"` under `guacd`; re-run `install.sh` (or `sudo docker compose up -d --force-recreate portal guacd`) |
| SSH: selecting text does not copy | Browsers allow clipboard writes only on HTTPS (or localhost). On plain HTTP the portal falls back to the old copy command; if that is blocked too, use the browser menu (Edit → Copy). Right-click paste needs clipboard *read* permission: allow it when the browser asks, or use Ctrl+Shift+V |
| The bell stays empty | Notifications go to users, not addresses: firewall alerts to users whose role has `alerts.receive`, approval requests to the approvers, many-sessions warnings to `sutra.sessions.manage`. Check the user's role |
| Baak Boraddo: *Generating the numbers …* stays below 100 % | The worker continues it every 20 s: `cd /opt/baaknet && sudo docker compose logs worker \| grep -i boraddo`; also `sudo docker compose restart portal` starts it again |
| Baak Boraddo: *No number prefix is set yet* | Add the prefix under **Baak Boraddo → Prefixes & approvers** (permission `boraddo.settings`) |
| Baak Boraddo: nobody gets the approval email | Approvers come from *Prefixes & approvers* (default `role:Number Approver`) plus users with `boraddo.approve`; the request page lists who was asked. They need a real email address and working SMTP; the bell works without SMTP. The requester is never asked to approve their own request unless *self-approval* is on |
| Baak Boraddo: *N number(s) are already in a pending request* | A number can be in one pending request at a time. Open the request (red lock badge in the search), let it be decided, or cancel it (requester or an approver) |
| Baak Boraddo: *at most 10,000 per request* | Narrow the search, split the CSV, or raise *Most numbers in one request* in Prefixes & approvers |
| Baak Boraddo: a search says *For a range give the N subscriber digits* | With two fields, type the digits after the prefix (e.g. `111000` and `111999`) or full numbers (`09609111000`) in both |
| A multi-host script run stays *waiting* | The agent picks commands up on its next poll; offline hosts are shown *expired* after 10 minutes and the run closes then (email sent). Agents older than 1.12.0 are skipped when you start the run |
| Someone gets too many / no host notifications | Check Settings → *Notification rules* (who × severity × hosts × channel) and the two *alerts.receive* switches above it; a user can see their roles on *Users* |
| A list page shows columns in an odd order, or the *Columns* button is missing | Open *Columns* → *Default* to clear your saved layout for that list. No button: press Ctrl+F5 once after an upgrade (old `app.js` in the browser cache). If *Columns* turns red, the save failed (session expired): reload and save again |
| Baak Shutro: no reminder box | The box is for the task's **lead** only and opens within 30 s after the worker reaches the reminder time (`docker compose logs worker \| grep -i reminder`). A reminder time that is already past when you save the task is not fired. A completed task gets no reminder. Closing the box with ✕ asks again after 5 minutes; *Postpone* sets a new reminder time |
| Baak Shutro: the date fields are plain text boxes, or cards cannot be dragged | The browser could not load flatpickr / SortableJS from cdn.jsdelivr.net (same as Bootstrap): allow that site, then Ctrl+F5. Dates can still be typed as `2026-12-06 09:30` |
| Baak Shutro: an email did not come | Administration → Settings → *Email delivery* for SMTP errors; Baak Shutro → *Emails & schedules*: the event must be ticked. Update / change emails go to the lead and the creator, not to the person who made the change unless cc'd |
| Baak Shutro: a scheduled task list did not go | It goes on the ticked days at the time set (portal time zone), at most 2 hours late (e.g. after a restart); a list made after its time today first goes the next day. *Save and send now* sends at once |
| Baak Shutro: a user cannot see a task | Without `shutro.view` a user sees only the tasks they lead or created. Give the *Task User* / *Task Manager* role |
| A rule shows packets 0 and its source is `0.0.0.0` in `iptables -nvL` | `0.0.0.0` without `/0` is one single address, so the rule never matches. Since 3.24.1 the portal turns it into `0.0.0.0/0` (any); before that, edit the rule's source to `0.0.0.0/0` and push |
| Packets not matched in `BR_BASE_TOP_IN` | A chain without a matching rule returns to INPUT by itself (no RETURN rule needed), so the packet goes on to the policy chains and then `BR_BASE_END_IN`. Watch the *pkts* counters of `iptables -nvL` to see where packets stop |
| `docker compose` says *no configuration file provided* | Run it from `/opt/baaknet` (`cd /opt/baaknet`) or add `-f /opt/baaknet/docker-compose.yml` |
| A user cannot open sessions though they see the host | Seeing needs `sutra.hosts.view` or a *view* grant; opening needs `sutra.connect` or a *connect* grant that includes that protocol |

**A host's alerts stopped coming (3.34.0).** Open the host page: a bell-slash badge / the *Mute notifications* card shows who muted it, for whom and until when. Press **Unmute**, or check the audit log for `host.mute`. Only people who may edit the host can unmute.

## 14. Publishing changes from Windows (Git Bash)

```bash
cd /e/NewDocuments20261019/GitProjects/baaknet
tar -xzf ~/Downloads/baaknet-<version>.tar.gz --strip-components=1 -C .
git update-index --chmod=+x install.sh uninstall.sh reconfigure.sh baaknet-admin.sh backup.sh restore.sh agent/install-agent.sh agent/uninstall.sh agent/nirbaak-agent.py
git add -A && git commit -m "v<version>" && git push
```
`.gitattributes` keeps LF line endings, so the scripts run on Linux. Keep `git config --global core.autocrlf false`.

## 15. Design decisions and assumptions

1. **nginx** is the web-server container, not Apache, because it is lighter as a TLS reverse proxy. The stack is Python (FastAPI) and MariaDB, so it has no PHP.
2. Profile rules **ACCEPT** by default; since 3.24.0 a rule can also DROP, REJECT or RETURN (leave the policy's chain and go on with the next rule of the parent chain). The catch-all blocking still comes from the baseline DROP or the host's own policy.
3. **IPv4 only** for now. ip6tables is a candidate for a later version.
4. Chain names carry a direction suffix, so one profile can cover INPUT and OUTPUT.
5. The pull model means agents never accept inbound connections.
6. The UI loads Bootstrap, Bootstrap Icons and Google Fonts from CDNs, so browsers need internet access. Agents don't. The Baakkalap console libraries (xterm.js, guacamole-common-js) ship inside the portal (`static/vendor/`).
8. **Modules are switched by configuration, not by separate images**: every server gets the same code; `BAAKNET_MODULES` decides which routers, menus, permissions, settings and background jobs are active. Data of a switched-off module stays in the database.
9. Baakkalap keeps live sessions in the portal process (`uvicorn` runs one process), so *Terminate* and the active list see every session. Running several portal processes would need a shared registry.
10. Saved credentials are for convenience, not a password vault: they are encrypted per user and only usable by their owner through the portal. Anyone with root on the server **and** `.env` could in theory decrypt them, as with any server-side secret.
7. The server's install path stays `/opt/baaknet` across renames. The agent moved once, in 3.22.2, from `baakruddho-agent` (`/opt/baakruddho`) to `NirBAAK-agent` (`/opt/nirbaak`), by itself (§9.1).

## 16. Backup, restore and CSV import / export

There are five ways to keep or move data. Pick by what you need:

| Need | Use | Where it lands |
|---|---|---|
| Edit or bulk-add hosts, groups or profiles in a spreadsheet; copy profiles to another portal | **CSV** (Baak Songjom → *Import / export* button on Hosts, Whitelist policies, Host groups) | your PC |
| Copy all or part of the portal (settings, users, roles, profiles, hosts...) to a file, or roll back a change | **Portal backup** (Administration → *Backup & restore*) | download, or `/opt/baaknet/backups` |
| Have a recent copy without thinking about it | **Automatic portal backup** (worker, Settings → *Agent monitoring*) | `/opt/baaknet/backups` |
| Rebuild the whole server (database, `.env`, certificates) after a disk failure or move to a new machine | **`backup.sh` / `restore.sh`** on the server | `/var/backups/baaknet` (or `--dir`) |
| A client host must survive without the portal | The **agent** keeps `/var/lib/nirbaak/last_good.rules` | each host |

Copy backups off the server (NAS, another host) — a backup on the same disk does not survive a disk failure.

### 16.1 CSV import / export

Permission: what you can see is what you can export. Importing hosts needs `ruddho.hosts.manage`, profiles needs profile create / edit rights, groups need `ruddho.access.manage`.

| File | Columns | Notes |
|---|---|---|
| `hosts.csv` | `name,ip,description,groups,policies,baseline_drop,accept_established,accept_loopback,accept_icmp` | `groups` = `Softswitches;Dhaka` (created if missing; setting groups needs `ruddho.access.manage`). `policies` (`profiles` in files from before 2.0, still accepted) = `Web Servers;!Customer SIP` in apply order, `!` = applied but disabled; profiles are added, never removed by an import. `baseline_drop` = `auto`/`always`/`off`, the others `yes`/`no`. Only `name` and `ip` are required. New hosts appear *pending* with an enrollment command on their page |
| `groups.csv` | `name,description,hosts` | `hosts` = `web-01;web-02`; in *update* mode the list replaces the members |
| `profiles.csv` | `policy,description,enabled,table,chain,src,src_countries,sport,dst,in_iface,out_iface,protocol,dport,action,date,reference` | `action` (3.24.0) = ACCEPT, DROP, REJECT or RETURN (blank = ACCEPT; `target` also works as header). `src_countries` (3.21.0) = GeoIP country codes `BD;SG` (blank = any; files without the column still import). One row per rule; repeat the policy name (column `profile` in older files also works). Same validation as the rule form; a row without `reference` gets `CSV import by <user>`; `in_iface` / `out_iface` blank = any (files without these columns still import). `date` = `YYYY-MM-DD` (empty = today; since 3.21.1 also `12/5/2026`, `05-12-2026`, `5-Dec-2026` as spreadsheets save them). In *update* mode the file's rules replace the profile's rules; hosts receive them by auto-push or *Push* |
| `scripts.csv` (3.22.0) | `name,description,timeout,script` | Preset scripts. Needs `ruddho.scripts.manage` to import (`ruddho.scripts.run` is enough to export). `timeout` in seconds is set to the nearest allowed value (with a note); `script` is the whole script, line breaks kept inside the quoted cell. *add* skips names that exist, *update* replaces them |

- **Preset scripts from files** (3.22.2): the Import on *Preset scripts* also takes `.sh`, `.txt`, `.md`, `.py`... files: each file is one script named after the file (without extension), described by its first comment line (`.md`: its title), stop after 60 s; a `.md` gives its first ``` code block. Only `.csv` files are read as tables. The script editor has *Load from file* too.
- **Where** (3.21.0): the **Import / export** button at the top of **Hosts**, **Whitelist policies**, **Host groups & access** and (3.22.0) **Preset scripts** (the separate menu page is gone).
- **Export**: *All …*, *The rows shown* (what the search box and column filters leave on the page) or *The ticked rows* (tick boxes in the first column; the header box ticks all shown). The number next to each tells how many rows it will export. Direct links also work: `/ruddho/export/hosts.csv?group=<id>`, `/ruddho/export/profiles.csv?ids=3,5`.
- **Import**: *Import CSV file(s)…* opens a dialog; you can pick **several files at once** (Ctrl/Shift-click), even of different kinds. They are imported together in the order policies → hosts → host groups, so a hosts file can name a policy from the policies file and a groups file can fill a group the hosts file created. Choose *Add new only* or *Add new and update existing*, keep **Dry run** ticked first and read the report (line-by-line errors), then untick and import. The kind is detected from the header; `,` and `;` delimiters (Excel in some locales) and UTF-8 with or without BOM are accepted. A file with errors imports the valid lines and lists the rest.

### 16.2 Portal backup and restore (web)

Administration → **Backup & restore** (permission `backup.manage`).

- **Sections**: `settings`, `roles`, `users`, `allowlist`, `profiles` (policies), `hosts` (baseline, applied policies with their snapshots and order, enabled flag, agent identity), `groups`, `grants`, `shutro` (Baak Shutro tasks with the same Taskid, their updates and history, stakeholders, boards, scheduled lists; leads matched by email), `sutra` (Baakkalap hosts with their trusted SSH keys, host groups, grants; never users' saved credentials or session logs), `boraddo` (stored numbers and all number change requests; prefixes and approvers are in `settings`), `events`, `audit`. Events and audit can be large and are limited to the last *N* days (0 = all).
- **Secrets** (off by default): SMTP password, users' password hashes and agent keys. With secrets, restored hosts keep talking to the portal without re-enrolling and local users keep their passwords. Treat such a file like a password.
- **Download** (`.json.gz` or `.json`) or **Save on server** (`/opt/baaknet/backups`, listed on the page with download / delete).
- **Restore**: upload a file or choose a stored one; tick sections (none = all in the file).
  - *Merge*: add what is missing, update what exists (matched by name / email), keep everything else.
  - *Replace*: delete the current rows of the chosen sections first, then load the file. Your own account and `@local` break-glass accounts are never deleted; roles in use are kept; the **audit log is never deleted** (restored entries are appended, duplicates skipped).
  - **Dry run** (ticked by default) shows the counts and warnings and saves nothing.
  - Before a real restore the current state (all sections, with secrets) is saved as `baaksal-pre-restore-<time>.json.gz`, so a restore can itself be undone by restoring that file.
  - Every restored host gets a new revision, so its agent re-applies the restored profiles on its next poll.
- Backups restore into a newer portal version. Files are matched by names, so they also move data between two installations.

**Automatic backups**: Settings → *Agent monitoring* → *Automatic backup every (hours)* (default 24, 0 = off) and *Keep* (default 14). The worker writes `baaksal-auto-<time>.json.gz` (all sections with secrets, events and audit of 30 days) and deletes the oldest beyond *Keep*.

### 16.3 Whole-server backup (`backup.sh`)

```bash
sudo /opt/baaknet/backup.sh                          # -> /var/backups/baaknet/baaksal-server-<time>.tar.gz
sudo /opt/baaknet/backup.sh --dir /mnt/nas/baaksal --keep 30
sudo /opt/baaknet/backup.sh --no-portal-backups      # leave /opt/baaknet/backups out
sudo /opt/baaknet/backup.sh --with-session-logs      # also the Baakkalap SSH session logs (sutra-logs/)
sudo /opt/baaknet/backup.sh --install-cron 02:30     # nightly at 02:30 (/etc/cron.d/baaksal-backup)
sudo /opt/baaknet/backup.sh --remove-cron
sudo tail /var/log/baaksal-backup.log                # cron runs
```
The archive holds `db.sql.gz` (consistent `mariadb-dump --single-transaction` of the `baaknet` database, taken inside the `db` container), `env` (the `.env`, **contains secrets**), `certs/`, `docker-compose.yml`, `portal-backups/`, `sutra-logs/` (only with `--with-session-logs`) and `BACKUP_INFO`. The database dump includes users' saved Baakkalap credentials, still encrypted: they work again only together with the same `BAAKNET_SECRET_KEY` from `env`. Archives are `chmod 600`. Copy them off the server, for example: `rsync -a /var/backups/baaknet/ backup@nas:/srv/baaksal/`.

### 16.4 Whole-server restore and disaster recovery (`restore.sh`)

```bash
sudo /opt/baaknet/restore.sh /var/backups/baaknet/baaksal-server-<time>.tar.gz   # database + config
sudo /opt/baaknet/restore.sh FILE --db-only       # only the database
sudo /opt/baaknet/restore.sh FILE --config-only   # only .env and certificates
# add --yes to skip the question
```
`restore.sh` first dumps the current database to `/var/backups/baaknet/pre-restore-<time>.sql.gz`, stops portal and worker, loads the dump, restores the config (keeping this server's DB passwords), restarts the stack and waits for `/healthz`.

**New server (disaster recovery)**:
1. Install the same or a newer version: `git clone https://github.com/engr-shahriar/baaknet.git ~/baaknet && cd ~/baaknet && chmod +x *.sh agent/*.sh && sudo ./install.sh` (same domain and port as before).
2. Copy the archive over and run `sudo /opt/baaknet/restore.sh baaksal-server-<time>.tar.gz`.
3. Point DNS / NAT to the new server if its IP changed. Agents reconnect by themselves (same certificate and agent keys). If you restored only a portal backup without secrets, or changed the certificate, re-enroll the agents.

Undo a server restore: `gunzip -c /var/backups/baaknet/pre-restore-<time>.sql.gz | sudo docker compose -f /opt/baaknet/docker-compose.yml exec -T db sh -c 'exec mariadb -uroot -p"$MARIADB_ROOT_PASSWORD"'`.

## 17. Baakkalap: remote access (module 2)

### 17.1 What a user does
1. **Baakkalap → Console → New session**: pick a host (filter box), a protocol (SSH, RDP or VNC, only those you may use), and a login: one of **My credentials** or a typed user name and password (SSH can also take a pasted private key). For SSH, *SFTP file browser* (on) and the switch **Record a session log for this session** (default from Settings; locked on when the administrator makes logging mandatory) are offered.
2. Every session opens in its own **tab** above the screen. Open as many as you like (also several to the same host). The selected tab is filled with the brand colour; others are grey; the dot shows yellow (connecting), green (live), grey or red (ended). Middle-click or ✕ closes a tab and **ends** that session (live sessions ask first).
   **Leaving the console does not end sessions**: go to another page, reload, even close the browser tab, and the sessions keep running on the server until the idle timeout. When you open *Console* again they come back as tabs (SSH shows the last screenful of output again; RDP / VNC rejoin the same desktop). Opening the console in a second browser tab moves the sessions there; the first one shows *Show it here*.
3. **SSH**: a full colour terminal (`xterm-256color`: `ls --color`, `htop`, `vim`, `mc` work). Select to copy, right-click / Ctrl+Shift+V to paste. The **SFTP** panel waits collapsed at the right edge: click the vertical *SFTP* handle (or *SFTP* in the status bar) to open or fold it; the first open lists the home folder. Click **Name**, **Size** or **Modified** above the list to sort (again to reverse; folders stay on top). double-click a folder to open it, a file to download it; buttons for parent, home, refresh, new folder, upload (or drop files on the panel); hover a row for download / rename / delete. The status bar shows the login, the idle timeout of this session and the log file name.
4. **RDP / VNC**: the remote desktop fills the pane and follows its size (RDP resizes the desktop, VNC is scaled). Click into it to type. Status bar: **Clipboard** (send text to the remote clipboard; text copied remotely appears there), **Ctrl+Alt+Del**, full screen.
5. A session ends when the user closes it, the remote side exits, an admin terminates it, or after **15 minutes without keyboard or mouse input** (Settings), whether a tab shows it or not. Users with `sutra.sessions.idle` can change the timeout of one session in its status bar (*idle N min*: 5 min to 8 h, until that session ends; audited as `sutra.session.idle`). The tab shows why a session ended and offers *Reconnect…*.
6. Hosts and host pages have *Open SSH / RDP / VNC* buttons that start the console with that host already chosen (shown in a box; *Change host* opens the list).
7. When the portal ends an SSH session (idle timeout, *Terminate*, ✕), it first sends Ctrl+C and `exit` to the shell and shows *[Baak SHOILI: ... Logging out with "exit".]*, so the host logs a normal logout (`last`, `/var/log/secure`); after 4 s it closes the connection regardless.
8. If one user has **10 or more sessions open at once** (Settings → *Baakkalap*, 0 = off), everyone with `sutra.sessions.manage` gets an email listing them, the audit log gets `sutra.session.many`, and *Sessions & logs* shows a warning.

### 17.2 Hosts, groups, access and roles
- **Hosts**: name (max 64 characters: letters of any language, digits, space and `. _ - ( ) [ ] @ # + , : / & '`, starting with a letter or digit; not `;` or `|`, which separate names in CSV), address (IP or DNS), default protocol, SSH / RDP / VNC ports, RDP security (any, NLA, TLS, RDP) and *ignore certificate*. Search box (any text), CSV export / import (same rules as Baak Songjom: dry run, add or update; no passwords).
- **Bulk actions** (3.12.0): tick hosts on the Hosts list → *Delete* or *Set default protocol* (`sutra.hosts.manage`; WinBox only on hosts with a WinBox port), *Add to* / *Remove from host group* (`sutra.access.manage`).
- **Host groups & access** (`sutra.access.manage`): groups of hosts, and grants: *who* (role, user group, domain or user, from the drop-down or *Custom…*) → *what* (all hosts, a group, one host) → *level* (**view**, **connect**, **manage** = connect + edit the host) → *protocols* (SSH / RDP / VNC). Host pages have the same card for that host.
- **Permissions** (Roles → Baakkalap card): `sutra.hosts.view` (see all hosts), `sutra.connect` (connect to all hosts, any protocol), `sutra.hosts.manage` (add / edit / delete / import hosts), `sutra.access.manage` (host groups and grants), `sutra.sessions.manage` (see and terminate everybody's sessions, change anyone's idle timeout), `sutra.sessions.idle` (change the idle timeout of own sessions from the console), `sutra.logs.view` (read everybody's session logs and delete logs). Default roles: *Remote Access User* (view + connect + idle), *Viewer* (view), *Admin* (all).
- Users see their own sessions and logs; `sutra.sessions.manage` / `sutra.logs.view` see everybody's.

### 17.3 My credentials (private)
- Saved per user: name, user name, password **or** SSH private key (+ passphrase), optional RDP domain.
- Encrypted with AES-256-GCM under a key derived from the portal secret and that user's id and email; no page or API ever returns the secret; only the owner's own sessions can use it (the server checks the owner on every use). Administrators and superadmins cannot list, see or use other users' credentials. They are **not** in portal backups.
- An RDP / VNC login is handed to the server through a one-time ticket (POST, 60 s) so it never appears in a URL or a log.

### 17.4 Session logs
- One file per SSH session with logging on: `/opt/baaknet/sutra-logs/<host>-<YYYYmmdd-HHMMSS>.log` (portal time zone, e.g. UTC+6). It starts with a header (host, user, login, client IP, start time) and ends with the end time and reason; between them is everything the terminal showed (what was typed is echoed by the shell).
- *Sessions & logs*: search the history, view (plain text), download plain text or raw (with colours: `less -R` / `cat` in a terminal replays it), tick several and **Export ticked logs** (zip).
- **Rotation** (worker, hourly): delete logs older than *N days* (default 90) and keep at most *N files* (default 2000). Settings → *Baakkalap: remote sessions*, where *Always log SSH sessions* makes logging mandatory.
- RDP / VNC sessions are listed in the history (who, when, how long) but their screen is not recorded.

### 17.5 Which VNC server on the host
Baakkalap speaks plain VNC (RFB) through guacd, with the classic **VNC password** (leave the user name empty). Port 5900 + display number (`:1` = 5901). Allow that port from the portal server's IP only.

| Host | Recommended server | Notes |
|---|---|---|
| Linux with a desktop, share the screen people see | **x11vnc** (`apt install x11vnc`; `x11vnc -storepasswd`; `x11vnc -display :0 -auth guess -rfbauth ~/.vnc/passwd -forever -shared`) | Shows the logged-in desktop (`:0`) |
| Linux, separate virtual desktop per user | **TigerVNC** (`tigervnc-standalone-server`; `vncpasswd`; `vncserver :1 -localhost no`) | Port 5901; `x0vncserver` from the same package shares `:0` instead |
| Ubuntu / Mint built-in desktop sharing | Works only with encryption off (GNOME: *Require encryption* off; Mint/Vino: `gsettings set org.gnome.Vino require-encryption false`) | Newer GNOME shares by **RDP**: use RDP instead |
| Windows | **TightVNC** or **UltraVNC** (service mode, set a VNC password) | RDP is better for Windows when it is available |
| Windows / Linux with RealVNC Server | Authentication *VNC password*, encryption *Prefer off* | RealVNC's own sign-in and its encryption are not supported by guacd |
| macOS | System Settings → Sharing → Screen Sharing → *VNC viewers may control screen with password* | |

### 17.6 MikroTik: WinBox in the browser (2.3.0)
WinBox is a desktop program with MikroTik's own protocol (TCP 8291), so a browser cannot run it. The **WinBox gateway** container does it for the browser:

1. *New session* → a MikroTik host → **WinBox** → RouterOS user name and password (typed or a saved credential).
2. The portal asks the gateway (`http://winbox:8080`, only inside the stack, shared token) to start a desktop: a private virtual screen (Xvfb) the size of your tab, a window manager that keeps WinBox full-screen (matchbox), **WinBox for Linux** started as `WinBox <address>[:port] <user> <password>` so it logs in by itself, and x11vnc on that screen with a one-time password.
3. guacd connects to that VNC screen and the tab shows it, exactly like a VNC session (tabs, idle timeout, leave and come back, Terminate, Sessions & logs; the screen is not recorded).
4. The desktop is removed when the session ends, when WinBox is closed, or if guacd never connects within 60 s. Each open WinBox session uses about 150–250 MB RAM on the server; at most `WINBOX_MAX_SESSIONS` (default 30).

Setup: answer *yes* to the WinBox question of `install.sh`; give MikroTik hosts a **WinBox port** (8291) or WinBox as default protocol; grant the `WINBOX` protocol in *Host groups & access* where needed (roles with `sutra.connect` have it everywhere). The router must accept WinBox from the **portal server's IP** (`/ip service winbox`, address list) and, if Baak Songjom guards it, a policy must allow TCP 8291 from the portal.

WinBox download: at start and then daily the gateway reads mikrotik.com/download/winbox and installs the newest `WinBox_Linux.zip` into the volume `winbox_app` (kept across upgrades). Pin a version with `WINBOX_URL=https://download.mikrotik.com/routeros/winbox/<version>/WinBox_Linux.zip` in `.env`. Without internet on the server: download `WinBox_Linux.zip` elsewhere, then `cd /opt/baaknet && sudo docker compose cp WinBox_Linux.zip winbox:/opt/winbox/ && sudo docker compose restart winbox`.
RouterOS CLI also works over **SSH** (`/ip service ssh`).

### 17.6c Port and login at connect time (3.7.0)
- *New session* shows a **Port** field filled with the host's port for the chosen protocol; change it to connect to another port for this session only (e.g. SSH on 78). The session log header records the port used.
- **SSH without a saved login**: leave *User name* and / or *Password* empty. The terminal then asks `login as:` and `<user>@<host>'s password:` (typing is not shown for the password, Backspace works, Ctrl+C cancels), like PuTTY. A wrong password is asked again up to 3 times; servers with keyboard-interactive login (OTP, PAM prompts) show their own prompts. A saved credential or a typed password / key still logs in at once.

### 17.6d One host list with Baak Songjom (3.7.0)
*Settings → Hosts: Baak Songjom and Baakkalap* (shown when both modules are installed):
- **Off**: each module keeps its own host list.
- **Same IP = same name** (default): a Baak Songjom host and a Baakkalap host with the same IP get the same name; a rename in either module follows in the other within 20 seconds (the first sync uses the Baak Songjom name).
- **Full**: same names, and a host added in one module is added to the other: Baak Songjom → Baakkalap as an SSH host on port 22; Baakkalap → Baak Songjom as a host waiting for its agent (*Generate enrollment command* on its page).
Only the host itself and its name are shared. Groups, policies, access grants, ports and credentials stay separate per module. Deleting is never synced. Hosts whose IP is used twice in one module, Baakkalap hosts with a DNS name, and names the other module does not allow (Baak Songjom: letters, digits, space, `._-`) are listed under the setting as *Not synced*. Renames and additions are in the audit log as `host sync`.

### 17.6b SSH to the Baak SHOILI server itself (3.5.0)
Baakkalap connects **from the portal container**, which has its own address on the Docker network `baaknet_backend` (172.18.0.x; see the Docker widget on the dashboard). For that container `127.0.0.1` is itself, so add the server with its LAN address (`10.1.1.138`) or the gateway of that network (`172.18.0.1`, the server's own address on the bridge). The server must run an SSH server (`openssh-server`, not installed on a Linux Mint desktop by default). When a connection fails, the console now says the likely cause; the troubleshooting table (§13) has the commands.

### 17.6a Copy / paste and memory per tab (2.4.0)
- SSH: select with the mouse → copied to your PC's clipboard (a short *Copied* note). Right mouse button → pastes the clipboard into the terminal. The browser may ask once to allow clipboard access for the portal.
- RDP / VNC / WinBox: use the *Clipboard* box of the tab as before (the remote desktop's own copy / paste stays inside it).
- Each tab shows the RAM its session uses **on the portal server** (refreshed every 15 s; hover for the detail). RDP / VNC: the real memory of that connection's guacd process. WinBox: guacd plus the gateway's virtual desktop and WinBox. SSH: an estimate (about 2 MB plus the replay buffer), because SSH runs inside the portal process. *Sessions & logs* shows the same in the *Server RAM* column.

### 17.7 Security notes
- SSH host keys: the first key a host shows is trusted and saved; afterwards a different key is refused (*possible man-in-the-middle*) until someone with manage rights clicks *Forget key*.
- WebSockets accept only the signed-in portal session and only from the portal's own origin (no cross-site use).
- Every host change, grant, credential save / delete (never the secret), session terminate, log export / delete and SFTP upload / download / rename / delete is in the Audit log (`sutra.*`).
- If remote hosts run Baak Songjom, whitelist the **portal server's IP** for SSH (22), RDP (3389), VNC (5900+) or WinBox (8291) in a policy.
- WinBox gateway: reachable only inside the Docker network and only with the random `BAAKNET_WINBOX_TOKEN`; each desktop has its own one-time VNC password; the RouterOS password is passed to WinBox on its command line inside the gateway container only (never logged, never in a URL), and the desktop's home folder is deleted when the session ends.

### 17.7 Telnet (3.35.0)
For switches, routers, OLTs and old devices that only speak telnet.
1. Host: set **Telnet port** (default 23); optionally **Default protocol** = Telnet.
2. *New session* → host → **Telnet**. User name and password are optional: given (typed or a saved credential) the portal answers the first `login:` / `Username:` and `Password:` prompts of the first 60 s, once each; empty, you log in inside the terminal like in PuTTY.
3. The session is a normal terminal tab (xterm.js, `xterm-256color`, window size sent to the host with NAWS), with the same session log, idle timeout, replay when you come back, *Terminate* and history as SSH. Enter is sent as CR LF. No SFTP.
4. When the portal ends the session (idle, *Terminate*, ✕) it types Ctrl+C and `exit` first, as for SSH.
5. **Telnet is not encrypted**: the password and everything typed travel in clear text between the portal and the host. Use it only on management networks; prefer SSH where the device has it.
6. Who may use it: roles with `sutra.connect`, or a grant whose protocols include TELNET.

Troubleshooting: *Cannot connect* = port 23 closed / filtered from the portal server (`nc -vz <host> 23` on the server). Login not filled in = the device's prompt is not `login:` / `Username:` / `Password:`: leave user name and password empty and type them.

## 18. Check the version

**In the portal**: click the **i** button in the navbar (or the version text at the bottom of the sidebar). It shows the version, the installed modules and who developed it. The login page shows the version at the bottom left too.

**On the server (CLI)**:
```bash
grep -E '^BAAKNET_(VERSION|MODULES)=' /opt/baaknet/.env               # version written by install.sh (2.4.0+) and modules
curl -sk https://127.0.0.1:$(grep ^BAAKNET_PORT= /opt/baaknet/.env | cut -d= -f2)/healthz   # {"status":"ok","version":"3.0.0",...}
cd /opt/baaknet && sudo docker compose exec portal python -c "from app.config import config; print(config.version)"   # what the running code says
sudo docker compose images                                            # image tags = version (baaknet/portal:3.0.0)
grep -m1 'self.version' /opt/baaknet/portal/app/config.py             # the copied code, even when the stack is down
cd ~/baaknet && git log -1 --oneline                                  # the checkout you installed from
```
**Agent on a client host**: `python3 /opt/nirbaak/nirbaak-agent.py version` (the portal's Hosts page shows every agent's version as well).

## 19. Docker / container operations

Everything runs as one Docker Compose project called `baaknet` in `/opt/baaknet`. Run the commands **from `/opt/baaknet`** (`cd /opt/baaknet`) with `sudo`, or add `-f /opt/baaknet/docker-compose.yml`.

| Container (service) | What it is | Present when |
|---|---|---|
| `web` | nginx: HTTPS, the only published port (`BAAKNET_PORT`) | always |
| `portal` | FastAPI web app (pages, agent API, SSH, WebSockets) | always |
| `worker` | background jobs: emails, offline detection, auto-push, backups, log rotation, notification cleanup | always |
| `db` | MariaDB LTS (volume `baaknet_db_data`) | always |
| `guacd` | Apache Guacamole proxy for RDP / VNC / WinBox | Baakkalap installed (`COMPOSE_PROFILES` has `sutra`) |
| `winbox` | WinBox gateway (virtual desktops for MikroTik) | WinBox gateway enabled (`winbox` profile) |
| `sysmon` | server monitor for the dashboard widgets and resource alerts (host network, read-only `/` and Docker socket, no port) | always (3.3.0) |

**Versions**
```bash
docker version                       # Docker engine (client and server)
docker compose version               # Compose plugin
sudo docker compose images           # image and tag of every container (our tag = portal version)
sudo docker compose exec db mariadb --version
```

**Which and how many containers run**
```bash
sudo docker compose ps               # services of Baak SHOILI: state, health, ports
sudo docker compose ps --services --filter status=running | wc -l   # how many are running
sudo docker compose ps -a            # also stopped ones
sudo docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'  # every container on the server
grep ^COMPOSE_PROFILES= .env         # optional containers switched on (sutra, winbox)
```

**Stop, start, restart, pause**
```bash
sudo docker compose stop  worker     # stop one service (keeps the container); several: stop worker guacd
sudo docker compose start worker     # start it again
sudo docker compose restart portal   # restart (ends open Baakkalap sessions)
sudo docker compose pause  winbox    # freeze processes (keeps memory, no CPU), e.g. while debugging
sudo docker compose unpause winbox
sudo docker compose stop             # stop the whole portal (agents keep enforcing their last rules)
sudo docker compose up -d            # start everything as configured (also recreates changed containers)
sudo docker compose down             # remove the containers (data volumes stay); up -d brings them back
sudo docker compose up -d --force-recreate portal   # recreate one container from its image
```
Do not use `docker compose down -v`: `-v` deletes the database volume.

**Resources per container**
```bash
sudo docker stats                    # live CPU %, memory use / limit, network and disk I/O per container
sudo docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}'
sudo docker compose top              # processes inside each container (guacd shows one child per RDP / VNC session)
sudo docker system df                # disk used by images, containers, volumes, build cache
sudo docker system df -v | grep baaknet   # per volume (db_data, winbox_app)
sudo du -sh /opt/baaknet/sutra-logs /opt/baaknet/backups
sudo docker image prune              # remove old, unused images after upgrades
```

**Communication between the containers**

Compose creates two networks: `baaknet_frontend` (`web` ↔ `portal`) and `baaknet_backend` (`portal`, `worker`, `db`, `guacd`, `winbox`). Containers reach each other by service name; only `web` publishes a port on the server.

| From → to | Port | Used for |
|---|---|---|
| browser → `web` | `BAAKNET_PORT` (HTTPS) | pages, agent API, WebSockets `/sutra/ws/` |
| `web` → `portal` | 8000 | HTTP / WebSocket proxy |
| `portal`, `worker` → `db` | 3306 | database |
| `portal` → `guacd` | 4822 | RDP / VNC / WinBox sessions |
| `portal` → `winbox` | 8080 | gateway API (token) |
| `guacd` → `winbox` | 5900+ | VNC of the WinBox desktops |
| `portal` → remote hosts | 22 / 8291… | SSH / SFTP (Baakkalap) |
| `guacd` → remote hosts | 3389 / 5900… | RDP / VNC |

```bash
sudo docker network ls | grep baaknet
sudo docker network inspect baaknet_backend --format '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{"\n"}}{{end}}'   # who is on it, with IPs
sudo docker compose exec portal python -c "import socket; [print(h, p, socket.create_connection((h, p), 3) and 'open') for h, p in [('db', 3306), ('guacd', 4822)]]"   # can the portal reach db and guacd?
sudo docker compose exec portal python -c "import urllib.request; print(urllib.request.urlopen('http://winbox:8080/health', timeout=3).read())"   # WinBox gateway alive?
sudo docker compose exec portal python -c "import socket; socket.create_connection(('10.0.0.5', 22), 3); print('ok')"   # can the server reach a remote host's SSH?
sudo docker compose logs -f --tail=50 portal guacd   # follow several containers' logs together
sudo docker compose exec portal sh   # a shell inside a container (exit to leave); db: docker compose exec db mariadb -u baaknet -p baaknet
```

**Health and restarts**
```bash
sudo docker inspect --format '{{.Name}} {{.State.Health.Status}} restarts={{.RestartCount}}' $(sudo docker compose ps -q)
sudo docker compose events           # live start / stop / die / health events of the stack (Ctrl+C to stop)
```
All containers have `restart: unless-stopped`: they come back after a reboot or a crash, but not after you stopped them by hand (start them again).

## 20. Baak Boraddo: number pool booking (module 3)

Baak Boraddo (বাক বরাদ্দ, *Search, Book, Allot*) keeps the booking status of every subscriber number of the operator's allowed prefixes.

### 20.1 Setup
1. Install it: `sudo ./install.sh`, modules `all` (or e.g. `1,3`).
2. **Baak Boraddo → Prefixes & approvers** (permission `boraddo.settings`): add the allowed **prefix** and the **number length**. Example: `09609` and `11` give `09609000000` – `09609999999`, 1,000,000 numbers. Add more prefixes the same way (up to 7 digits after a prefix per pool; use several prefixes for bigger blocks). Every number starts **Free**.
3. **Approvers**: who approves number changes, one per line: `role:Number Approver` (default), `group:<user group>`, `email:<address>` or `domain:<domain>`. Users with the permission `boraddo.approve` can always approve. Tick *An approver may approve their own request* if that is allowed in your process.
4. **Roles** (Administration → Roles, *Baak Boraddo* card): give people *Number Booking User* (search, request, import) or *Number Approver* (search, approve), or tick the permissions on your own roles:

| Permission | Allows |
|---|---|
| `boraddo.view` | Search, number history, change requests, export |
| `boraddo.request` | Request changes (single or bulk) |
| `boraddo.import` | CSV import (becomes a change request) |
| `boraddo.approve` | Approve / reject any request |
| `boraddo.settings` | Prefixes, approvers, limits |

### 20.2 Search
**Search & book**: choose the prefix, then
- **field 1 and field 2**: every number from field 1 to field 2 (e.g. `111000` and `111999` → `09609111000` – `09609111999`). Full numbers work too, the order does not matter.
- **one field**: numbers whose subscriber digits contain it, a whole or partial match (e.g. `777` → every number with 777 after the prefix; a full number finds exactly that number).
- **no field**: the whole pool.
- **Sort** (3.27.3): click any column header to sort the whole result by it (again = reverse). Numbers sort as numbers, Status Free → Prebooked → Allotted → Discontinued, empty values last; the sort stays while you filter, page or export. On a 1,000,000-number pool a sort by a column other than Number takes about a second per page.

Each number shows **Status** (Free / Prebooked / Allotted / Discontinued), **Channel** (a number), **Client name**, **By** (user name of the status change), **On** (date of the status), **Shortcode** (a number) and **Remarks**. The line above the table counts each status in the searched part; click one to filter. The second header row has a **filter box per column** (number digits, status incl. *not Free*, channel, client, by, on as `2026`, `2026-12` or `2026-12-03`, shortcode, remarks; Enter to apply). Click a number for its **history**. *Export this search* downloads all results with the filters.

**Columns (3.9.0).** The *Columns* button under the table sets the order of the columns (drag a row, or the arrows) and hides the ones you do not need (*Number* always stays). It is saved on your user, so it follows you to any browser and other users keep their own order; *Reset to default* brings back the standard order. A filter typed in a column you then hide stays active (clear it with *clear filters*). New fields of a later version appear at the end.

### 20.3 Book, allot, release (change requests)
1. Tick numbers (or the header box for the page, or **Select all N results** for the whole search), then **Change selected…**.
2. Tick the fields to change and give the values: status, channel (digits only), client name, by, on, shortcode (digits only), remarks (any field except the number). Untouched fields keep each number's own value. Not ticked *By* / *On* with a status change = your user name / the approval date. Setting **Free** without a client clears the client.
3. **Send for approval**: a pending request is created. The numbers are **locked** (red lock badge) until the decision; nothing changes in the pool yet. Every approver gets an **email with the approval link** and a **red notification** in the bell.
4. The approver opens the link, sees every number *now → after approval*, may **change the values** (e.g. correct the client name), adds a note and clicks **Approve** or **Reject**.
5. On approval the change is saved. The **requester and the approver each get an email and a notification** (the email says if the approver changed the requested values). On rejection both are notified and the numbers are free to be requested again. The requester (or an approver) can **cancel** a pending request.

**Status limit (3.31.0).** Without `boraddo.status_all` a requester can request only *Free* or *Prebooked* (Number Booking User); approvers set *Allotted* / *Discontinued* when approving.

**Questions and edits before the decision (3.31.0).** An approver presses **Ask the requester**, writes the question and sends it: the requester gets an email and a bell, the request shows *question to the requester*. The requester opens the request and **Replies**, or changes it in *Your request is waiting for approval* (values for all numbers, note, tick *Remove* on numbers to take them out, **Save changes**); a CSV-import request keeps its per-number values (note and removing numbers only). Every reply and edit goes to the approvers by email and bell and is listed under *Questions and changes before the decision*. Once the request is approved, rejected or cancelled it cannot be changed. The approver can approve at any time, also while a question is open.

*Change requests* lists pending, own and all requests (since 3.37.0 the menu is only for approvers; others opening it see only their own requests and can open only their own request pages); every request has a CSV of its numbers (before / after). Everything is in the audit log (`boraddo.*`).

### 20.4 CSV import / export
- **Export**: any search (*Export this search*), *every number that is not Free*, or a whole pool, from *Import / export CSV*. Columns `number, status, channel, client, by, on, shortcode, cdr_name, rate, date, address, credit_limit, history, remarks, updated_by`.
- **Import** (permission `boraddo.import`): header `number` plus any of `status, channel, client, by, on, shortcode, cdr_name, rate, date, address, credit_limit, history, remarks` (only those columns change; *client name*, *status date*, *remark*, *ch*, *short code*, *cdr name*, *credit limit* also accepted, `,` or `;`). Since 3.7.0 `date` is the *Date* field; the status date is `on`. Rate and Credit limit are numbers (`0.45`, `5,000` → `5000`), Date is YYYY-MM-DD or DD/MM/YYYY, History is free text. `number` may be a range: `09609000100-09609000199`. A **missing leading 0 is added** (`9609000100` → `09609000100`, which Excel produces when it treats the column as a number). An empty cell keeps the current value, `-` clears it. Rows that change nothing are skipped. A number outside every allowed prefix is refused with a message that lists the allowed prefixes (or says that no prefix is set); the page shows them above the upload form.
  1. **Check file**: shows line problems, numbers locked by pending requests, every number whose **current information would be overridden as current → new** (red section; changed values highlighted), and the new values of free numbers. Nothing is sent yet.
  2. **Confirm and send for approval**: when numbers would be overridden you must tick *I checked the list: override …* first (logged in the audit as `boraddo.import.override`). The import becomes **one change request** for the approvers, like a bulk change. *Cancel* forgets the upload (unconfirmed uploads are deleted after a day).

### 20.4a Number fields (3.7.0)
Status, Channel (digits), Client name, **Category** (3.41.0: *Generic* by default; *Special* when the variable part after the prefix is a repeated pair XXYYZZ; *Prime* for XXXYYY, XYZXYZ, XXXXYY or YYXXXX; you can also type your own text, empty = automatic again), By, **Updated On** (status date, called *On* before 3.27.4), Shortcode (digits), **CDR name** (text, 128), **Rate** (number), **Act. Date** (activation date, called *Date* before 3.27.4; CSV column `date`), **Address** (text, 255), **Credit limit** (number), **History** (free text, e.g. earlier owners; the automatic *Change history* of every request stays on the number page), Remarks. All of them can be searched and filtered, changed in bulk (approval), imported / exported and pulled from an API source.

### 20.4b API sources (3.7.0)
*Baak Boraddo → API sources* (permission `boraddo.settings`): the server pulls number data from another system on a schedule.
1. **Add API source**: name, URL, GET or POST (with a body), request headers (e.g. `Authorization: Bearer …`; stored on the server and never shown again), answer format JSON or CSV, every N minutes.
2. **Where the records are**: JSON dot path to the list (e.g. `data.items`; empty = the top level; an object keyed by number also works, its key is `__key__`). **Number is in field** (e.g. `msisdn`; a missing leading 0 is added).
3. **Field mapping**: for each number field, the source field that fills it (dot paths such as `customer.name`). Empty source values keep the current value unless you switch that off.
4. **Mode**: *Direct update* writes the changes at once and records them as an approved request `api:<name>` (number history, audit `boraddo.api.apply`); *Change request* sends them to the approvers like a CSV import (split by *Most numbers in one request*).
5. **Test** fetches and shows what would change (first 20 numbers, problems) without saving; **Run now** runs a saved source at once. The list shows the last run and its result.
Numbers outside the allowed prefixes, numbers in a pending request and values that do not validate are skipped and counted. The worker checks the sources every 20 seconds and runs the ones that are due. Limits: 50 MB and 500,000 records per run, 60 s timeout. The HTTPS certificate is checked unless you switch it off for a self-signed source.

### 20.4c IPTSP numbers API (3.27.0)
Built to the *IPTSP API Integration Guide* (base `https://iptsp.entrysystembd.com/api`, GET only, JSON). The same connection fields are used by Baak Shutro stakeholder sources (§22.6).

1. *Baak Boraddo → API sources → **Add IPTSP source*** (or **IPTSP preset** on an open form). It fills in: URL `…/numbers.php`, health URL `…/health.php`, records at `data`, number field `number`, *Read all pages* (page / per_page, **200 per page**, the API's maximum, until `pagination.total_pages`), 3 retries, and this field mapping:

   | IPTSP field | Number field |
   |---|---|
   | `status` | Status, through *Status values*: `active=allotted`, `inactive=discontinued` (edit to taste; `value=-` never changes the status; an empty status is skipped) |
   | `channel` | Channel |
   | `cdr_name` | CDR name |
   | `rate` | Rate |
   | `activation_date` | Date |
   | `address` | Address |
   | `credit_limit` | Credit limit |
   | `remarks` | Remarks |

   `null` values (client and rate fields may be empty) keep the number's current value. `updated_by` is the original author in IPTSP and is not mapped; map it to *By* yourself if you want it. A number sent as `+8809609…` is matched as `09609…`.
2. **Credentials** box: *Basic auth user*, *Basic auth password* and *API key* (sent as `Authorization: Basic …` and `X-API-Key: …`; the header name can be changed). The password and key are **encrypted** (AES-256-GCM, key derived from the portal secret `BAAKNET_SECRET_KEY`), are never shown again (the box says *saved: empty keeps it*), never go into the URL, a log, the audit trail or an error message. Leave them empty when editing to keep them; tick *Remove the saved password and API key* to delete them. A URL with `user:pass@` or `?api_key=` is refused. If the portal secret changes, type them again.
3. **Query filters** (optional, one per line): `status=active`, `number=09609` (prefix search), `cdr_name=Acme` (part of the name), `exact=09609000123`. Values are URL-encoded (`+` → `%2B`); an empty value is left out because the API rejects empty filters.
4. **Check connection** calls `health.php` (expected: *IPTSP PHP endpoint reachable*). **Test** reads every page and shows what would change, including how many numbers came more than once. **Save**, then *Run now* or let the worker run it every N minutes.

**Schedule (3.27.2):** *every N minutes* counts from the end of the previous run; **every X days at HH:MM** (portal time zone from *Settings → Time zone*) starts a run at that time every X days, the first one at the next such time after saving. For a big IPTSP pool, *daily at 02:00* (a quiet hour) is a good choice. *Run now* works at any time and does not move the schedule.

How a run works (3.27.1): *Run now* (or the schedule) hands the source to the **worker**, which reads **one page at a time**: it maps and applies that page and saves the next page number in the same commit, about 40 seconds per worker tick, then the portal's other work continues. The list shows *running: page N of M*, records and changes so far, and refreshes itself. **Stop** ends the run after the current page; **Continue from page N** carries on from there, *Run from page 1* starts again. A failed page (e.g. 503 after the retries) stops the run with its message, and *Continue* retries that page. A worker or server restart in the middle continues by itself. *Test* reads the first 5 pages only. A repeated number whose records fall on two different pages is applied twice (the later page wins); within one page it is handled as below.

How answers are handled:
- `{"success": false, "message": …}` and every HTTP error stop the run with a plain message: **401** wrong or missing API key, **403** user / password refused or this server's IP blocked (often an HTML page), **404** wrong URL / no such exact number, **405** not GET, **409** several records for an exact number (none is picked), **422** invalid filter (e.g. per_page above 200), **500 / 503** API or its database down. Nothing is changed by a failed run.
- Only network failures and 5xx answers are retried (1 s, 2 s, 4 s …, *Retries* 0–5); credential and validation errors are never retried.
- The list joins client and rate rows, so **one number can come more than once**. The values its records agree on are taken; a field whose records disagree (e.g. two different rates) is left unchanged for that number and listed under problems.
- The API has no snapshot, so a number that moves between pages during a run can be missed or read twice; the next run catches it.

### 20.5 How it is stored
When a prefix is added, **every number of it is created in `boraddo_numbers` with status Free** (in batches of 20,000, by the portal at once and by the worker for anything still missing; *Generated* on *Prefixes & approvers* shows the progress, the setting `boraddo_generated` lists the complete pools). Searches, counts and exports of a complete pool are database queries (index on `number`); while a pool is still being generated the search fills the gaps with virtual Free numbers, so it is never incomplete. Removing a prefix deletes its plain Free rows and keeps numbers that hold information. Requests keep the values of each number before and after approval (the number history). The section `boraddo` of the portal backup holds the numbers that hold information and all requests; plain Free rows are generated again after a restore.

## 21. Android app

The Android app shows your Baak SHOILI portal on a phone with everything it has: Baak Songjom, Baakkalap (SSH, SFTP, RDP, VNC, WinBox), Baak Boraddo, Administration, the dashboard widgets and the bell. It is the portal itself in a WebView, so every portal update reaches the app at once; the app adds what a WebView cannot do alone. Needs **portal 3.4.0** or newer (older portals: password sign-in works, Google sign-in and some downloads do not) and **Android 7.0** or newer.

### 21.1 Install on a phone
1. Copy `baaksal-1.4.0.apk` (or newer; also downloadable from your portal at `<portal>/static/app/baaksal.apk`) to the phone (email, Google Drive, USB, or a download link on your own server).
2. Open it on the phone. Android asks to allow installs from that app (Chrome, Files, Gmail …): *Settings → Allow from this source*, then *Install*. Play Protect may say the developer is unknown: *More details → Install anyway*.
3. Open **Baak SHOILI**, type the portal address, e.g. `https://voicecloud.bol-online.com:14135` (or `https://10.1.1.138:14135` inside the office), *Connect*.
4. With the self-signed certificate the app shows *Certificate not trusted* with the SHA-256 fingerprint. Compare it with the server's and tap *Trust*:
```bash
sudo openssl x509 -in /opt/baaknet/certs/portal.crt -noout -fingerprint -sha256
```
5. Sign in: email / user name and password, or *Continue with Google*.

### 21.2 Signing in with Google
Google does not allow its sign-in inside an app's WebView, so *Continue with Google* opens the phone's browser (a Chrome Custom Tab):
1. The app makes a random secret (verifier) and opens `<portal>/auth/app/google?challenge=<sha256 of the secret>`.
2. The portal moves to the public address if needed (Google returns only there), remembers the challenge and starts the normal Google sign-in.
3. After Google, `/auth/google/callback` checks the allowlist as always, then sends the browser to `baaksal://auth?code=…`, a one-time code signed with `BAAKNET_SECRET_KEY`, valid 3 minutes. The browser keeps no login.
4. Android opens the app with that link; the app loads `/auth/app/redeem?code=…&verifier=…`. The portal checks the signature, the age, that the code was not used before and that sha256(verifier) is the challenge, then signs the user in inside the app (audit: `login` / `app-google`).

Another app that catches the link gets nothing: without the verifier, which never leaves the app, the code is useless. Nothing changes in the Google console.

### 21.3 Using it
- **Menu**: the ☰ button (top left) opens the sidebar; the 📱 button (top right) has *Reload*, *Home*, *Change server*, *Sign out and clear app data* and *About*. Android *Back* goes to the previous page; twice on the first page leaves the app. Pinch to zoom wide pages.
- **Baakkalap**: the key bar under each session has the keys a phone keyboard lacks; scroll it sideways. SSH: ⌨ shows the keyboard, *Ctrl* / *Alt* apply to the next key (Ctrl then `c` = Ctrl+C), 📋 pastes the phone's clipboard; selecting text copies it. RDP / VNC / WinBox: your finger is the mouse (tap = click, long press = right click, tap and at once touch again and move = drag), ⌨ opens the phone keyboard (what you type is sent as keys, Backspace and Enter included), plus Win, Del, Enter, *Clipboard* and *Ctrl+Alt+Del* in the status bar. Turning the phone resizes an RDP session. Sessions keep running when you switch apps, until the idle timeout, like in a browser.
- **Downloads** (CSV exports, backups, session logs, SFTP files) go to *Downloads/Baak SHOILI*; a box offers *Open* and *Share*. **Uploads** (CSV import, backup restore, SFTP upload) open the phone's file picker.
- **Staying signed in**: from app 1.4.0 (portal 3.45.0) the app stays signed in until you sign out yourself (§21.9). In a browser the session still ends after `BAAKNET_SESSION_HOURS` (default 8) without use.

### 21.4 How it works
| Part | What it does |
|---|---|
| `SetupActivity` | First screen: normalises the address, calls `GET /healthz` (shows the portal version), asks to trust an unknown certificate, saves the address |
| `MainActivity` | The WebView: JavaScript, DOM storage and cookies on, file access off, user agent `… BaakSALApp/<app version>`. Links to the portal stay in the app, other sites open in the phone's browser, `accounts.google.com` and `/auth/google` start the Google flow (§21.2). Certificate errors: accepted only for the pinned fingerprint. Full screen (RDP / VNC), file picker, progress bar, error screen with *Try again* / *Change server* |
| `Tls` | Settings (`SharedPreferences`), SHA-256 fingerprints, pinned trust for the app's own connections (health check, downloads): system CAs first, else the pinned certificate (also when its name is an IP address) |
| `Downloads` | Saves to *Downloads/Baak SHOILI* (MediaStore on Android 10+, the folder plus `DownloadManager` on 7–9). Plain download links are fetched by the app with the WebView's login cookie; files made in the page and POST downloads arrive from `app.js` in pieces |
| Bridge `window.BaakSALApp` | `googleSignIn`, `changeServer`, `menu`, `toast`, `setClipboard`, `getClipboard`, `downloadBegin/Chunk/End/Fail`, `version`. Clipboard and downloads answer only while a page of the configured portal is shown |
| Portal side | `auth.py` (`/auth/app/google`, `/auth/app/redeem`, `/logout`), `app_api.py` (device token, push, `/auth/app/resume`, app version), `login.html` (Google button → app, *Change server*), `static/app.js` (downloads, app menu), `static/sutra-console.js` (key bar, touch, phone keyboard, clipboard), `base.html` + `app.css` (phone layout) |

### 21.5 Security notes
- The app stores only the portal address, pinned fingerprints and the WebView's cookies, all in its private storage (`allowBackup` off). Saved Baakkalap credentials stay on the server (§17.3).
- Plain `http://` portals work (for a lab) but send passwords unencrypted; use HTTPS.
- A pinned certificate is trusted for that address only. If the server certificate changes, the app warns that it is *not the one you trusted before*.

### 21.6 Build the APK (developers)
On Linux Mint / Ubuntu, without Android Studio or Gradle:
```bash
sudo apt-get install -y default-jdk-headless android-sdk-platform-23 aapt dalvik-exchange zipalign apksigner zip curl
cd android-app
PATH=$PATH:/usr/lib/android-sdk/build-tools/debian VERSION=1.1.1 ./build.sh     # -> build/baaksal-1.1.1.apk
```
- `build.sh`: downloads once the Android 14 framework jar (Robolectric `android-all-14`, about 140 MB, from Maven Central, to `~/.baaksal/android-all-14.jar`), `aapt2` compiles and links the resources against it (target API 34, minimum 24), `javac` with that jar plus the API 23 `android.jar` for the `java.*` classes, Java 8 syntax without lambdas (`dx` does not desugar them), `dx`, `zipalign`, `apksigner` (v2 + v3 signatures).
- **Signing key**: `~/.baaksal/baaksal-release.jks`, password in `~/.baaksal/keystore.pass` (override with `KEYSTORE=`, `PASSFILE=`). The first build makes a new key. **Keep the key and use it for every release**: Android installs an update only when it is signed with the same key. The key of the published 1.0.0 is kept outside the repository (never commit it; `*.jks` is in `.gitignore`).
- Bump `VERSION` for every release (the version code is derived from it, e.g. 1.0.1 → 10001), so phones accept it as an update.
- Calls newer than Android 7 (API 24) are guarded by `Build.VERSION.SDK_INT` (notification channels, `startForegroundService`, MediaStore downloads).
- The signing key of the published APKs is in `baaknet-release/android-signing/` of the project files: build with `KEYSTORE=<that>/baaksal-release.jks PASSFILE=<that>/keystore.pass`.
- Test the portal side in a desktop browser with the phone emulation of the developer tools: the key bar appears on touch screens, the app-only parts when `window.BaakSALApp` exists.

### 21.7 Push notifications (app 1.1.0+, portal 3.6.0+)

**App 1.2.0 (2026-12-06, no portal change, works with portal 3.6.0 and newer)**: with 1.1.0 some phones showed notifications (e.g. Baak Shutro reminders) only after the app was opened, because Android or the phone maker stopped the background check while the app was closed. 1.2.0 adds: a **watchdog alarm** (`WatchdogReceiver`, `AlarmManager.setAndAllowWhileIdle`, every 10 min, also while the phone sleeps) that checks the portal itself and restarts the check; a **restart one minute after the app is swiped away** (`PushService.onTaskRemoved` / `onDestroy`); the **15-minute job now also runs in Instant mode** as a second safety net and restarts the service; right **after the first sign-in the app asks once to switch off battery optimisation** (needed so Android lets it run and use the network while closed); and **Status** (app menu → *Notifications on this phone…* → *Status*) shows whether the service runs, the last check, battery optimisation and notification permission, with *Battery settings* and *App settings* buttons. The visible app name, setup screen and download folder are now **Baak SHOILI** (package `com.baak.sal`, link `baaksal://` and signing key unchanged, so it installs over 1.1.0 and keeps the login). Install: copy `baaksal-1.2.0.apk` to the phone and install over the old app, open it, answer *Allow* to the battery question.

Without Google's Firebase (it would need a Google project and its libraries), the phone itself asks the portal for news:
1. When a page of the portal opens in the app and the phone is not yet registered for the signed-in user, `static/app.js` calls `POST /api/app/device` (normal login and CSRF token, phone name e.g. *Samsung SM-A546E (Android 14)*). The portal adds the phone to the user's list (setting `app_devices:<user id>`, at most 10 phones, audit `app.device.add`) and answers a **device token** (signed user id + device id) and the newest notification id.
2. The app's background check calls `GET /api/app/notifications?after=<last id>` with `Authorization: Bearer <token>` and gets the user's unread notifications newer than that (at most 20 each time). Each becomes an Android notification: critical and approval requests in the channel *Critical and approvals* (sound, pops up), the rest in *Other notifications*; a tap opens the notification's link in the app. The bell in the portal still works as before; reading a notification there does not remove it from the phone.
3. **Modes** (app menu 📱 → *Notifications on this phone…*): **Instant** (default) runs a small foreground service that checks every 30 s; Android requires a visible notification for it (*Baak SHOILI notifications on*, minimised and silent; long-press it → turn off that category to hide it). The app asks once to be exempt from battery optimisation so the check keeps running. **Every 15 minutes** uses Android's job scheduler (may be later while the phone sleeps). **Off**. *Status* shows the last check. Both modes start again after a phone restart.
4. **Stop a phone**: *Account* (portal) → *Phones with the Baak SHOILI app* → 🗑 (audit `app.device.remove`); its next check gets 401 and the phone stops checking until the user signs in again. *Sign out and clear app data* and *Change server* in the app also stop it. A deactivated user's phones stop at once.

| Problem | Check |
|---|---|
| Notifications only when the app is opened | App 1.2.0 or newer. App menu → *Notifications on this phone…* → *Status*: *Battery optimisation* must say *off for this app*; tap *Battery settings* → *Allow*. Xiaomi / Redmi: *App settings* → *Autostart* on, *Battery saver* → *No restrictions*. Samsung: *Settings → Battery → Background usage limits*: Baak SHOILI must not be in *Sleeping* / *Deep sleeping* apps, add it to *Never sleeping apps*. Oppo / Vivo / Realme: *Allow background activity* and *Auto launch*. Huawei: *App launch* → *Manage manually*, all three on. Then open the app once |
| No notifications | App menu → *Notifications on this phone…* → *Status*: mode and last check. Android 13+: allow notifications (*Settings → Apps → Baak SHOILI → Notifications*). The phone must reach the portal address. Phones from some makers (Xiaomi, Huawei, Oppo, Vivo, Samsung "sleeping apps") stop background apps: allow *Autostart* / *No restrictions* for Baak SHOILI |
| Baak Shutro reminders (or other notifications) show only after opening the app | The portal makes the notification on time by itself (the worker, also with no browser open); the phone fetches it. Check *Account → Phones*: if *last seen* stops moving while the app is closed, the phone stopped its background check. Set the app's mode to *Instant*, and in Android settings give the app *Battery → Unrestricted* and, on Xiaomi / Oppo / Vivo / Huawei, *Autostart* on; do not swipe it away on phones that kill swiped apps |
| Notifications late | *Every 15 minutes* mode, or the phone was asleep: switch to *Instant* |
| *Account* shows an old phone | Remove it; it registers again when it signs in |

### 21.8 App self-update (app 1.3.0)
The portal serves the newest Android app, and phones update themselves from it, the same way agents do.

- **Portal side**: `portal/app/static/app/baaksal.apk` and `version.json` (`version`, `code`, `file`, `sha256`, `size`) are part of the portal image. `GET /api/app/version` (public, the APK is not secret) answers `{"version", "code", "sha256", "size", "url": "/static/app/baaksal.apk?v=<code>"}`, or 404 when the portal has no APK. A new app release therefore reaches phones with the normal portal upgrade (`sudo ./install.sh`). The APK can also be downloaded in a browser at `<portal>/static/app/baaksal.apk` for a first install.
- **App side** (`Updater.java`, `UpdateReceiver.java`): at every app start, and every 6 hours from the background check (§21.7), the app asks `/api/app/version`. When `code` is higher than its own version code, it downloads the APK (same certificate trust as the portal), checks the SHA-256 and installs it with Android's `PackageInstaller`. Android only accepts an APK signed with the same key, so a wrong or tampered file can never replace the app.
- **What the phone shows**: the **first** self-update asks once (*Allow from this source* for Baak SHOILI, then *Update*). If the app is closed then, the request arrives as the notification *Baak SHOILI x.y.z is ready, tap to install*. On **Android 12 and newer**, later updates install **without any question** (the app is then the installer of record). On Android 7–11, each update needs one tap. After an update, the notification *Baak SHOILI updated* shows, and sign-in, settings and notifications stay.
- **App menu → *App update…***: version, last check, last result, *Check now*.
- **Phones on app 1.2.0 or older** don't have the updater: install `baaksal-1.3.0.apk` on them once by hand (or from `<portal>/static/app/baaksal.apk`). From 1.3.0 on, updates are automatic.
- **Releasing a new app version (developers)**: `cd android-app && PATH=$PATH:/usr/lib/android-sdk/build-tools/debian VERSION=1.3.1 PUBLISH=1 KEYSTORE=... PASSFILE=... ./build.sh`. `PUBLISH=1` copies the APK to `portal/app/static/app/baaksal.apk` and writes `version.json`. Commit both with the portal release. Always raise `VERSION`, since phones update only to a higher version code, and always use the same signing key.

| Problem | Check |
|---|---|
| App does not update | App menu → *App update…* → *Check now*; the message tells why. *This portal has no app update*: the portal is older than this feature, or `static/app/version.json` is missing. *Checksum does not match*: the APK and `version.json` don't belong together (rebuild with `PUBLISH=1`). *Not installed: … conflicting / signatures*: the APK was signed with another key |
| Update waits for a tap | The first update and every update on Android 7–11 need one tap: open the notification *… is ready, tap to install*. If Android says *For your security, your phone is not allowed to install unknown apps from this source*, tap *Settings*, allow it for Baak SHOILI, then go back |

### 21.9 Staying signed in (app 1.4.0, portal 3.45.0)
The app's login is the portal's normal login cookie, which ends after `BAAKNET_SESSION_HOURS` (default 8) without use. From app 1.4.0 the app signs itself in again:

1. When a page opens in the app, the phone is registered once (§21.7) and holds a **device token** (signed user id + device id). The portal also remembers that device in the login (`session["app_dev"]`).
2. When the cookie has expired and the app lands on `/login`, `MainActivity.resumeIfSignedOut()` posts `token=<device token>` to **`POST /auth/app/resume`** (once a minute at most). No CSRF token is needed: there is no login yet, and the token is the secret.
3. The portal (`app_api.app_resume()`) checks the token with `device_from_token()`: valid signature, the phone is still in the user's list, the user is active. Then it signs the user in (`login_user(method="app-resume")`, audit `login`) and redirects to the page that was asked for (or the dashboard). A bad token answers `/login?app_resume=0`; the app then forgets its token and shows the normal sign-in. Failures count against the per-IP limit of the sign-in page.
4. **Signing out by hand is final**: `/logout` (`forget_session_device()`) removes the phone that the login came from (audit `app.device.signout`), so its token stops working; the app also forgets its token when it opens `/logout`. Push notifications stop with it until the next sign-in.

Other ways to sign a phone out: *Account → Phones with the Baak SHOILI app → 🗑*, or deactivate the user. Any app that holds a device token from `POST /api/app/device` can use `/auth/app/resume` (the Windows app uses the same design).

| Problem | Check |
|---|---|
| The app still signs out after some hours | App 1.4.0 or newer (app menu → *About*) and portal 3.45.0 or newer (login page footer). The phone must be listed under *Account → Phones*; if it is not, open any page once in the app so it registers again |
| *This device was signed out. Sign in again.* | The phone was removed from the list, the user signed out by hand on this phone, or the user was deactivated. Sign in once; the app stays signed in from then on |

## 22. Baak Shutro: tasks, tickets and workflow (module 4)

*Baak Shutro — Agile Task, Ticket & Workflow Tracker* (3.23.0). Install it with module **4** in `install.sh`, switch it on / off under Settings → Modules, give users a role (below).

### 22.1 Roles and who sees what

| Permission | Allows |
|---|---|
| `shutro.view` | See every task, the dashboard, the Eisenhower matrix and the history |
| `shutro.create` | Add tasks; edit / delete the tasks they created |
| `shutro.edit` | Edit any task (fields, lead, status, priority, drag and drop) |
| `shutro.delete` | Delete any task |
| `shutro.update` | Add updates to any task and edit / delete any update |
| `shutro.stakeholders` | Stakeholder Management (list, CSV, API sources) |
| `shutro.settings` | Emails & schedules |

Built-in roles: **Task User** (view, create, update) and **Task Manager** (all but settings); Admin has all. Without `shutro.view` a user sees only the tasks they lead or created. The lead and the creator of a task can always edit it, and the lead can always add updates.

### 22.2 A task

**New task** (sidebar or dashboard). Fields: **Stakeholder** (drop-down from Stakeholder Management; **Else Other (type it)…** at the end of the list opens a text box for a stakeholder that is not in the list; it is kept on the task only, add it under Stakeholders to offer it to everyone), **Agenda** (*Issue / Task / Purpose*), **Status** (Pending at first, In Progress, On Hold, Completed), **Priority matrix** (*Urgent & Important*, *Urgent & Less Important*, *Important & Less Urgent*, *Less Important & Less Urgent*, sorted in that order), **Priority weight** 1–5, **Lead** (any active user), **Details**, **Reference** (*TT No. / Email Sub / Any Source*), **Start time** (calendar; default today at the next quarter hour + 15 min), **Deadline** (calendar; default today), **Reminder** (date and time; default 15 minutes before the start time, and it follows the start time until you change it yourself). Dates show as `DD-MMM-YY` (`06-Dec-26`), times as `HH:MM`, in the portal time zone (UTC+6). On save the portal gives the **Taskid** (`T-00001`, `T-00002`, …) and records **Created time** and **Created by**.

**Updates**: on a task page, *Add update* opens a large text box. Each update keeps who added it and when; *Edit* / *Delete* on an update keeps who changed it last and when. There is no limit. **History** (bottom of the task page) lists every field change (previous → current), update added / edited / deleted, and postponed reminders.

### 22.3 Emails

Baak Shutro → **Emails & schedules** (`shutro.settings`): every event can be switched on / off and gets its own **Cc**, **Bcc** and subject (placeholders `{taskid}` `{agenda}` `{stakeholder}` `{status}` `{lead}`, and `{action}` for updates).

| Event | To | Body |
|---|---|---|
| New task, or the lead changed (drag to another lead too) | the lead | table *Field / Value* with every field that has a value |
| Update added / edited / deleted | lead + creator | *Update / Value*: *At (time) by (user)* and the text (old → new for an edit) |
| Field changed | lead + creator | *Field / Value*: `"previous" -> "current"` per changed field |
| Status set to Completed | lead + creator | every field with its value and all updates, in a clean table |
| Reminder time reached | the lead | agenda, stakeholder, start, deadline, priority |

**Scheduled task-list emails**: name, To / Cc / Bcc, which statuses, priorities, leads (none = everyone) and stakeholders, which days and at what time. *Save and send now* sends one at once. The worker sends each on its days at the set time (at most 2 hours late).

### 22.4 Reminders

At the reminder time the worker opens the reminder for the **lead**: a bell notification (which the Android app shows as a phone notification; tapping it opens the task) and an email. Every portal page the lead has open shows the **Reminder box** within 30 seconds: Taskid, status, Agenda, Stakeholder, start and deadline, with **Complete** (sets the task to Completed and sends the completed email) and **Postpone** by 5 / 10 / 15 / 30 min / 1 h / 3 h (15 min preselected); a postponed reminder comes back after that time. ✕ hides it for 5 minutes. A reminder time that is already past when you save the task does not fire.

### 22.5 Dashboard, boards and matrix

**My dashboard** (3.38.0: *Customize* picks the counters and whether Widgets or Tasks come first; Widgets first by default; clicking a counter filters the task list to its tasks; every widget has its own search box): counters, then the task list with the tasks you lead first (Taskid, Stakeholder, Agenda, Status, Priority, Lead, Start, Deadline; sortable, searchable, *Columns*; Open / Completed / All). **Add widget** adds a board: four columns by priority, or columns by lead, status or stakeholder; all tasks or only yours; with or without completed ones; sorted by any field. Drag a board's bottom-right corner to resize it (kept per user). Drag a card to another column to change its priority / lead / status / stakeholder (an email and a history line follow, as for an edit), or within a column to change the order. **Co-Lead** (3.39.0): optional, several users per task. Co-Leads get the same emails and bell notifications as the Lead (and the reminder box), have the Lead's rights on the task, and count as "mine" in widgets, the matrix and the *Mine* counters (`common.leads_task()`, `mail._leads()`). **Eisenhower matrix**: the four squares (*Do now*, *Schedule*, *Delegate*, *Eliminate*), with drag and drop between them; all tasks or only yours.

### 22.6 Stakeholder Management

Baak Shutro → **Stakeholders** (`shutro.stakeholders`): add / edit / switch off / delete (a stakeholder used by a task is switched off instead of deleted, and switched-off ones leave the drop-down). **CSV**: export, import (`name,description`; *add new only* or *add and update descriptions*). **API sources**: a URL (GET / POST, headers, body) or a pasted `curl` command (`-X`, `-H`, `-d` / `--data*` / `--json`, `-u`, `-k`, `--url` are read), JSON (records at a dot path such as `data.items`) or CSV, the name field and an optional description field, *Add new* or *Sync* (also switches off stakeholders of this source that disappeared), pulled with *Pull now* or every N minutes by the worker. *Test* shows the names it would get and saves nothing. The portal server must reach the API address.

**Descriptions and Additional Information (3.28.0).** Each stakeholder has *Description*, *Description 2* and *Description 3* (an API source fills them from *Description field*, *field2* and *field3*, e.g. `address`, `rate`, `credit_limit` for IPTSP). On a task, choosing the stakeholder fills **Additional Information** (after *Details*) with the non-empty descriptions, one per line; edit it freely, a stakeholder change only replaces it while you have not typed in it.

**IPTSP clients as stakeholders (3.27.0).** *IPTSP clients preset* (or the *IPTSP preset* button on an open form) fills in `https://iptsp.entrysystembd.com/api/numbers.php`, records at `data`, **name field `cdr_name`** (the client of each number), **description `address`**, the filter `status=active`, *Read all pages* with 200 per page and 3 retries, and the health URL `…/health.php`. Type the Basic auth user, password and API key in the *Credentials* box (same rules as in §20.4c), press *Check connection*, then *Test*, then *Save source*. Each client name comes once even if it has many numbers. Choose *Sync* to switch off clients that no longer have an active number.

## 23. Knowledge base: picture guides (SOPs) per module

Since 3.29.0 every module has a **Knowledge base**: short, step-by-step guides with real screenshots, made so that someone who has never used the portal can follow them. Since 3.33.0 each guide starts with an **animated walk-through** (§23.6); under it, *All steps at a glance* shows every picture with red numbered boxes and the numbered steps (this part is what *Print / PDF* prints).

### 23.1 Where to find it
- **Sidebar**: the last link of each module's section (*Baak Songjom → Knowledge base*, *Baakkalap → Knowledge base*, …) and *Administration → Knowledge base* (admin tasks, only for users with an Administration permission). **Getting started** (`/kb/start`: sign in, my account, the bell, dashboard widgets) is for every user: *? Help → Getting started* or the top of `/kb`.
- **Navbar → ? Help**: *Guides for this page* lists the guides that belong to the page you are on; *Knowledge base: all guides* opens the full list (`/kb`).
- Each list has a **search box** (title and summary). Guides marked *advanced* are for administrators.
- A guide has **Open the page** (goes straight to the real page) and **Print / PDF** (the browser's print dialog; choose *Save as PDF* to keep or email a copy).

### 23.2 Who sees which guide
- A guide is shown only when its **module is switched on** and the user's role holds **one of the permissions** the real page needs (for Baak Songjom and Baakkalap a scoped grant on a host or group counts too). No new permissions were added, so roles need no change.
- Each guide's **Who can do this** box lists the roles that may do the task, so a user can see whom to ask.
- **Administration** guides need the Administration permission of their page (e.g. *Add a user* needs `users.manage`); a user without any Administration permission sees no *Administration* knowledge base at all (3.33.0).
- Opening a guide you are not allowed to see shows *This guide is for roles that may use this feature*, with no content.

### 23.3 The guides (58)
| Module | Guides |
|---|---|
| Getting started (`/kb/start`, everyone) | Sign in, My account (password, theme), The bell, Dashboard widgets |
| Administration (`/kb/admin`) | Allow people to log in, Add a user, Create a role, User groups, Email settings, Send a message, Switch modules on / off, Backup and restore, Audit log |
| Baak Songjom (`/kb/ruddho`) | Add a host, Enroll the agent, Create a policy, Apply a policy to a host, Edit a policy, Check a host, Baseline, Global baseline, Request a change (approval), Approve a change, Firewall events, Mute a host's notifications, Run a command, Preset scripts, Give access to hosts, Policy groups, Host report (CSV by email), CSV import / export, Bulk enrollment, GeoIP countries |
| Baakkalap (`/kb/sutra`) | Add a host, Save a credential, Open an SSH session, Copy files (SFTP), RDP / VNC / WinBox / Telnet, End other people's sessions, Session logs, Give access |
| Baak Boraddo (`/kb/boraddo`) | Search numbers, Book or allot numbers, Ask the requester / reply / change a waiting request, Approve or reject a request, Number history, Import CSV, Export, Prefixes and approvers, API sources |
| Baak Shutro (`/kb/shutro`) | Stakeholders, Add a task, Add an update, Edit a task, Dashboard widgets, Eisenhower matrix, Reminders, Email settings |

### 23.4 Rebuild the pictures (developers)
The pictures are taken automatically from a **test portal**, never production: the tool creates demo users, hosts, policies, numbers and tasks through the real pages.
```bash
pip install playwright pillow        # once; then either: python -m playwright install chromium
                                     # or pass an installed Chrome with --chrome /usr/bin/google-chrome
cd ~/baaknet/portal && BAAKNET_LOCAL_ADMIN_PASSWORD=Admin12345 uvicorn app.main:app --port 8000   # empty test DB (§11.7)
cd ~/baaknet
python3 tools/kb-screens/capture.py --portal http://localhost:8000 --user admin --password Admin12345           # all guides (~10 min)
python3 tools/kb-screens/capture.py --portal http://localhost:8000 --password Admin12345 --only boraddo/book    # one guide
python3 tools/kb-screens/capture.py --portal http://localhost:8000 --password Admin12345 --only shutro         # one module
```
Options: `--out` (static folder, default `portal/app/static`), `--quality` (WebP, default 74), `--chrome`, `--cdn-dir` (offline copy of the npm packages for machines without internet), `--agent-version` (the version the simulated agents report), `--strict` (stop at the first failed step). At the end it lists every mark that found no element (a selector to fix). For every guide it writes the clean pictures `<slug>-<n>.webp` and `<slug>.json` (per picture its size and, per step, where the marked control is, its kind and the example value); both must be committed together. A guide without its `.json` shows only *All steps at a glance* (pictures without marks).
- Hosts in the pictures are **simulated agents** (the tool enrolls them through `/api/agent/enroll` and syncs them like a real agent); no firewall is touched.
- The SSH / SFTP pictures need an SSH server for host `web-01.lab` port 2222 with user `netops` (any test server; add `web-01.lab` to `/etc/hosts`). Without it, those pictures show a connection error.
- Start from an **empty database**: the guides use fixed demo names (web-01, SSH-Admins, 0960912…, T-00001) and the order in `catalog.capture_order()`.

### 23.5 Add or change a guide
1. Open `portal/app/kb/sops_<module>.py` and copy an existing `SOP(...)`. Give it a unique `slug`, a title that says the task (*Add a host*), a one-line summary, the `perms` of the real page and its `pages` (for the Help menu).
2. `steps` is a list: a `Shot(...)` starts a picture, the strings after it are its steps (numbered across the whole guide). In `marks`, give each step number the CSS selector of what to click (`nav:/ruddho/hosts` marks a sidebar link). `do` fills in the form before the picture; `then` runs after it (e.g. click Save) so the next picture shows the result.
3. Write steps in plain words: one action per step, button names in `**bold**`.
4. Run the tool with `--only <module>/<slug>`, check the picture, and commit the `.py` and the `.webp` files.

### 23.6 The animated walk-through (3.33.0)
**For users.** Press **Show me how** (or *Play*). For each step the pointer moves to the control, the picture zooms in on it and the rest dims, the step number appears on it, and the step text is shown underneath. Boxes are typed into, drop-downs open and show the chosen value, tick boxes are ticked and buttons are clicked, exactly as you will do it. *Pause* stops after the current step; ◀ / ▶ (or the arrow keys) go one step back or forward; a dot per step jumps there; *Slow / Normal / Fast* sets the speed; *Zoom in* off keeps the whole page in view. At the end: *Watch again* or *Try it now* (opens the real page). Users who set *reduce motion* on their device get the steps without the motion.

**For developers.** `kb/routes.py` `player_data()` turns the guide into `{shots: [{img, w, h, caption}], steps: [{n, html, shot, marks: [{x, y, w, h, kind, value, bg, fg, fs, pl, multi}]}], result}` from `kb/sops_<module>.py` and `static/kb/<module>/<slug>.json`, and `kb/sop.html` embeds it as `<script id="kbpData">`. `static/kb-player.js` plays it: per picture it blanks (with the control's own background colour) every text box, drop-down and tick box that a later step fills, then per step: camera (`.kbp-cam` CSS transform, zoom up to 1.6×), spotlight (`.kbp-spot`), pointer (`.kbp-cursor`) and the action by `kind` (`type`, `select`, `check`, `click`, `look`). The kind and value come from the real page at capture time (`ELEM_JS` in `tools/kb-screens/capture.py`), so a new guide needs nothing extra: put the control's selector in the Shot's `marks` and its example value in `do`.

## 24. Windows app

**Baak SHOILI for Windows 10 / 11** (app 1.0.0, portal 3.46.0+) is the desktop version of the Android app (§21): the whole portal (every module, Administration, dashboard, bell) in its own window. It keeps running next to the clock in the notification area (system tray) when you close or minimize the window, shows the bell's notifications as Windows notifications, stays signed in until you sign out, and updates itself from your portal.

### 24.1 Install on a PC

1. Download **`BaakSHOILI-Setup.exe`** from one of these:
   - GitHub: <https://github.com/engr-shahriar/baaknet/raw/main/portal/app/static/app/windows/BaakSHOILI-Setup.exe> (the file is in the repository at `portal/app/static/app/windows/BaakSHOILI-Setup.exe`)
   - your portal: *Account* (top right) → *Phones and PCs with the Baak SHOILI app* → **Windows 10/11 app**, or directly `https://<portal>/static/app/windows/BaakSHOILI-Setup.exe`
2. Run it. The installer is not code-signed, so Windows SmartScreen may say *Windows protected your PC*: click **More info → Run anyway** (once; self-updates are not asked again).
3. *Next → Install → Finish* (Start Baak SHOILI). It installs **for your Windows user only, without administrator rights**, into `%LOCALAPPDATA%\Programs\Baak SHOILI`, with a Start menu and a desktop shortcut and an entry in *Settings → Apps → Installed apps*.
4. On the first start type the **portal address** as in the browser, e.g. `https://voicecloud.bol-online.com:14135`, then sign in (password or *Continue with Google*).

Silent install for many PCs (e.g. by a login script): `BaakSHOILI-Setup.exe /S`. Uninstall: *Settings → Apps → Installed apps → Baak SHOILI → Uninstall* (asks whether to delete the app's settings and sign-in too), or silently `"%LOCALAPPDATA%\Programs\Baak SHOILI\Uninstall.exe" /S`.

Needs: Windows 10 (1903 or newer) or Windows 11, 64-bit or ARM64. It uses the **.NET Framework 4.8** and the **Microsoft Edge WebView2 Runtime**, both part of Windows 11 (on an old Windows 10 without WebView2 the app offers Microsoft's download page).

### 24.2 Using it

- **Window**: the portal as in a browser, with its own *App menu* button (window icon) next to the bell: *Reload, Home, Notifications page, Windows notifications (Instant / Every 5 minutes / Off, Check now, Status), Start with Windows, Close button keeps it running, App update…, Change server…, Sign out and clear app data, About the app, Quit*. The same menu opens with a right-click on the tray icon. `Ctrl` + mouse wheel zooms; downloads (CSV exports, backups, session logs, SFTP files) go to your *Downloads* folder as in Edge; uploads use the normal file dialog.
- **Notification area (tray)**: closing (X) or minimizing the window hides it next to the clock (the first time a notice says so); click the icon to open it again; *Quit Baak SHOILI* in the icon's menu really ends it. The icon's tooltip shows the unread count.
- **Start with Windows** (on by default): the app starts hidden in the notification area when you sign in to Windows (`HKCU\...\Run\BaakSHOILI` = `BaakSHOILI.exe --tray`), so notifications arrive without opening it. The page itself loads only when you open the window (saves memory).
- **Windows notifications**: every bell notification of the signed-in user pops up as a Windows notification (red icon for critical and approval requests, yellow for warnings); clicking it opens its page in the app. When several arrive at once, one notification lists them and opens *Notifications*. *Instant* checks every 30 seconds (default), *Every 5 minutes*, or *Off*. Windows *Do not disturb* / *Focus* holds them back as for every app. The PC is listed and removable under *Account*, named after the computer (e.g. `PC-ACCOUNTS (Windows 11)`).
- **Stays signed in** until you sign out in the app (*Sign out* in the portal or *Sign out and clear app data*), the PC is removed under *Account*, or the user is deactivated: when the portal session ends after `BAAKNET_SESSION_HOURS`, the app signs itself in again with its device token (`POST /auth/app/resume`, §21.9). The portal login is kept in the app's own WebView2 profile, also across restarts.
- **Google sign-in** opens in your default browser (Google blocks sign-in inside apps). After choosing the account the browser asks *Open Baak SHOILI?* → **Open** (tick *Always allow* once); the app finishes the sign-in with a one-time code (PKCE, same as Android, §21.2).
- **Self-signed certificate**: the app shows the certificate's SHA-256 fingerprint once; after *Yes* it accepts exactly that certificate for that address (also for notifications and updates). A changed certificate is asked again with a warning.
- **Several windows**: links that open a new tab on the portal (e.g. a Baakkalap console from a Songjom host page, session logs) open in a second app window with the same sign-in; links to other sites open in your default browser.
- **Self-update**: at every start (after 20 s) and every 6 hours the app asks the portal `GET /api/app/version?platform=windows`. When the portal offers a newer version it downloads the installer from the portal, checks its SHA-256 and size, shows *Baak SHOILI is updating*, runs it silently (`/S /UPDATE`) and opens again in a few seconds (hidden again if it was hidden). *App menu → App update…* shows the last result and checks at once. Nothing is asked and no administrator rights are needed.

### 24.3 How it works

- **App**: C# **WinForms** on **.NET Framework 4.8** with Microsoft **Edge WebView2** (`windows-app/`). One copy per Windows user (a named mutex); a second start, the installer (`--quit`) and the browser's `baaksal://auth?code=...` link hand their command line to the running copy over a named pipe that only that Windows user can open.
- **Bridge**: the app puts `window.BaakSALApp` into every page of the portal's address before the portal's own scripts run (`AddScriptToExecuteOnDocumentCreated`), with the same names as the Android app (`pushRegistered`, `pushRegister`, `deviceName`, `deviceId`, `version`, `googleSignIn`, `changeServer`, `menu`, `toast`) plus `desktop: true`, `platform: 'windows'`. Calls reach the app with `chrome.webview.postMessage`; the app only accepts them from pages of the configured portal address. `static/app.js` registers the PC for push notifications and adds the *App menu* button for both apps; the download hand-over stays Android only (WebView2 downloads by itself). The Baakkalap console keeps desktop keyboard and mouse handling in the Windows app (no phone key bar).
- **Push**: the same device token and endpoints as Android (`POST /api/app/device` once per signed-in user, then `GET /api/app/notifications?after=<id>` with `Authorization: Bearer <token>`), polled by a timer while the app runs, shown with the tray icon's Windows notification.
- **Settings**: `%APPDATA%\BaakSHOILI\app.ini` (server, device token, notification mode, trusted certificate fingerprints `pin:<host>:<port>`, window position); WebView2 profile (cookies, cache) in `%LOCALAPPDATA%\BaakSHOILI\WebView2`; log `%APPDATA%\BaakSHOILI\app.log`. `baaksal://` is registered per user under `HKCU\Software\Classes\baaksal` (by the installer and at every start).
- **Installer**: NSIS 3 (`windows-app/installer/BaakShoili.nsi`), per-user (`RequestExecutionLevel user`), closes a running copy first (`BaakSHOILI.exe --quit`, waits until the exe is free), and after a silent self-update starts the app again with `--updated`.
- **Portal**: `GET /api/app/version?platform=windows` reads `portal/app/static/app/windows/version.json` (the Android app keeps `?platform=android`, the default); *Account* lists the installers this portal serves with download buttons.

### 24.4 Build the installer (developers)

On Linux Mint 22 / Ubuntu 24.04 (no Windows needed; both packages are in apt):
```bash
sudo apt-get install -y dotnet-sdk-8.0 nsis
cd windows-app
VERSION=1.0.1 ./build.sh               # -> build/BaakSHOILI-Setup-1.0.1.exe
VERSION=1.0.1 PUBLISH=1 ./build.sh     # also copies it + version.json to portal/app/static/app/windows/
git add ../portal/app/static/app/windows && git commit -m "Windows app 1.0.1"
```
- `build.sh` runs `dotnet build` (target `net48`; the NuGet packages `Microsoft.Web.WebView2` and `Microsoft.NETFramework.ReferenceAssemblies` come from api.nuget.org on the first build), then `makensis`, and prints the SHA-256.
- **Bump `VERSION` for every release** (version code = major·10000 + minor·100 + patch, e.g. 1.0.1 → 10001): installed apps update only to a higher code. `PUBLISH=1` + a portal upgrade (`sudo ./install.sh`) is all it takes; every running app updates within 6 hours.
- The installer is not code-signed. With a code-signing certificate, sign `bin/Release/net48/BaakSHOILI.exe` and the setup exe with `osslsigncode` before publishing to avoid the SmartScreen question.
- Test the portal side in a desktop browser: define a fake `window.BaakSALApp = {desktop: true, ...}` with the developer tools before the page loads (the app menu button appears, `pushRegister` is called once after sign-in).

| File (`windows-app/`) | What it does |
|---|---|
| `BaakShoili.csproj` | Project: `net48` WinForms exe `BaakSHOILI.exe`, WebView2 SDK, icon, manifest; `AppVersion` is set by `build.sh` |
| `App.config` | .NET Framework 4.8 runtime, per-monitor DPI for sharp text on scaled screens |
| `res/app.manifest` | Runs as the user (no UAC), Windows 10/11 compatibility, DPI awareness |
| `res/baakshoili.ico` | App, tray and installer icon (from the Android launcher icon) |
| `src/Program.cs` | Start, one copy per user (mutex), named pipe for second starts / `baaksal://` / `--quit` / `--tray` / `--updated`, `app.log` |
| `src/MainForm.cs` | The window: WebView2 set-up, `window.BaakSALApp` script and messages, link routing (portal in the app, other sites in the browser, `/auth/google` → browser sign-in), stay signed in (`ResumeIfSignedOut`), certificate trust, pop-up windows, tray icon and menu, notifications, update flow, error screen |
| `src/SetupForm.cs` | Portal address dialog (first start, *Change server*) |
| `src/Push.cs` | Device token storage and the notification check (`/api/app/notifications`) |
| `src/Updater.cs` | Update check (`/api/app/version?platform=windows`), download, SHA-256 check, silent installer start |
| `src/Net.cs` | HTTP for background work with the trust-once certificate pins, JSON |
| `src/Settings.cs` | `%APPDATA%\BaakSHOILI\app.ini` |
| `src/Startup.cs` | Per-user registry: `baaksal://` link, *Start with Windows*, Windows version name |
| `installer/BaakShoili.nsi` | NSIS installer / uninstaller (per user, shortcuts, Apps entry, silent `/S`, self-update `/UPDATE`) |
| `build.sh` | Builds app + installer, `PUBLISH=1` copies them to the portal |

### 24.5 Troubleshooting

| Problem | Check / fix |
|---|---|
| *Windows protected your PC* when installing | The installer is not code-signed: *More info → Run anyway*. Self-updates are downloaded by the app and are not asked |
| No Windows notifications | App menu → *Windows notifications → Status*: mode not *Off*, a signed-in user is shown, last check is recent. The app must run (icon next to the clock; *Start with Windows* on). Windows *Settings → System → Notifications*: notifications on, *Baak SHOILI* allowed, *Do not disturb* off. The PC must be listed under *Account* on the portal; if not, open any page in the app once |
| The icon is not next to the clock | Windows 11 hides tray icons: *Settings → Personalization → Taskbar → Other system tray icons → Baak SHOILI* on, or drag it out of the `^` area |
| Google sign-in ends in the browser and nothing happens | The browser must be allowed to open *Baak SHOILI* (answer *Open*). Start the sign-in from the app (not from a browser tab) and finish it within 15 minutes. Restarting the app re-registers `baaksal://` |
| *The portal could not be opened* | Address (App menu → *Change server…*), network / VPN, portal running. Certificate refused: say *Yes* to the fingerprint question only for your portal's certificate |
| The app still signs out after some hours | Portal 3.45.0 or newer, and the PC listed under *Account*. Signing out by hand is final by design: sign in again |
| App does not update | App menu → *App update…* shows the last result. The portal must be 3.46.0+ and serve a higher version (`curl -s https://<portal>/api/app/version?platform=windows`) |
| Blank window / *page engine could not start* | Install or repair the *Microsoft Edge WebView2 Runtime* (<https://go.microsoft.com/fwlink/p/?LinkId=2124703>); Windows 11 has it built in |
| More details | `%APPDATA%\BaakSHOILI\app.log`; reset the app: quit it, delete `%APPDATA%\BaakSHOILI` and `%LOCALAPPDATA%\BaakSHOILI` |
