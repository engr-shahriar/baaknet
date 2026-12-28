"""Knowledge base: IlmAIS AccessHub (module key sutra), SSH / RDP / VNC / WinBox in the browser."""
from .model import SOP, Shot, check, click, fill, goto, js, select, wait  # noqa: F401

SHOW = "document.getElementById('{}').classList.add('show')"
ADD = "form[action='/sutra/hosts'] "
CRED = "form[action='/sutra/credentials/save'].cred-form "
NEW_SESSION = [goto("/sutra/console"), click("#sutraNew"), wait(500), fill("#sfHostFilter", "web-01"),
               js("(() => { const s = document.getElementById('sfHost'); const o = [...s.options].find(o => /web-01/.test(o.text)); "
                  "if (o) { s.value = o.value; s.dispatchEvent(new Event('change', {bubbles: true})); } })()"), wait(300)]

PICK_CRED = ("(() => { const s = document.getElementById('sfCred'); const o = [...s.options].find(o => /netops/.test(o.text)); "
             "if (o) { s.value = o.value; s.dispatchEvent(new Event('change', {bubbles: true})); } })()")

SOPS = [
    SOP("sutra", "add-host", "Add a remote-access host",
        "Register a server, PC or router that people may open with SSH, Telnet, RDP (Windows), VNC or WinBox (MikroTik).",
        perms=["sutra.hosts.manage"], pages=["/sutra/hosts"],
        need=["The host's **name**, its **address** (IP or DNS name) and which protocol it uses."],
        steps=[
            Shot("/sutra/hosts", do=[js(SHOW.format("addHost")), fill(ADD + "input[name=name]", "web-01"),
                                     fill(ADD + "input[name=address]", "web-01.lab"), select(ADD + "select[name=protocol]", "ssh"),
                                     fill(ADD + "input[name=ssh_port]", "2222"), fill(ADD + "input[name=description]", "Company web server")],
                 marks={1: ["nav:/sutra/hosts", "button[data-bs-target='#addHost']"], 2: ADD + "input[name=name]",
                        3: ADD + "input[name=address]", 4: ADD + "select[name=protocol]",
                        5: [ADD + "input[name=ssh_port]", ADD + "input[name=telnet_port]", ADD + "input[name=rdp_port]", ADD + "input[name=vnc_port]"],
                        6: ADD + "button.btn-baak"},
                 then=[click(ADD + "button.btn-baak"),
                       goto("/sutra/hosts"), js(SHOW.format("addHost")), fill(ADD + "input[name=name]", "win-ad01"),
                       fill(ADD + "input[name=address]", "10.10.2.10"), select(ADD + "select[name=protocol]", "rdp"),
                       fill(ADD + "input[name=description]", "Windows domain controller"), click(ADD + "button.btn-baak"), click("#hostOnlyHere"),
                       goto("/sutra/hosts"), js(SHOW.format("addHost")), fill(ADD + "input[name=name]", "core-rtr01"),
                       fill(ADD + "input[name=address]", "10.10.0.1"), select(ADD + "select[name=protocol]", "ssh"),
                       fill(ADD + "input[name=description]", "MikroTik core router"), click(ADD + "button.btn-baak"), click("#hostOnlyHere")]),
            "Open **IlmAIS AccessHub → Hosts** and click **Add host**.",
            "Type a short **Name**, e.g. *web-01*.",
            "Type the **Address**: IP address or DNS name.",
            "Pick the **Default protocol**: **SSH** for Linux / network devices, **Telnet** for old devices without SSH, **RDP** for Windows, **VNC** for desktops.",
            "Change a **port** only if the host does not use the standard one (SSH 22, Telnet 23, RDP 3389, VNC 5900). "
            "For a MikroTik router, type its **WinBox port** (usually 8291).",
            "Click **Add host**. If IlmAIS Fortify does not have this host yet, the portal asks whether to add it there too: **Yes, add to both** or **No, only IlmAIS AccessHub**.",
        ],
        result="The host is in the list. People with access can open it from **Console**.",
        tips=["Deleting a host asks the same way: the matching IlmAIS Fortify host (same IP or name) is deleted only if you confirm it.",
              "Import many hosts at once with **Import** (CSV). Export first to get the right columns.",
              "With *Settings → IlmAIS AccessHub → Shared host list*, a host added in IlmAIS Fortify can appear here automatically."],
        related=["ssh-session", "access"]),

    SOP("sutra", "save-credential", "Save your login (credential) privately",
        "Save a user name and password (or SSH key) once, so you do not type it at every connection. "
        "Your credentials are encrypted and private: nobody else, not even an administrator, can see or use them.",
        perms=["sutra.connect", "sutra.scoped"], pages=["/sutra/credentials"],
        steps=[
            Shot("/sutra/credentials", do=[js(SHOW.format("cred-new")), fill(CRED + "input[name=name]", "netops on lab servers"),
                                           fill(CRED + "input[name=username]", "netops"),
                                           js("(() => { const f = document.querySelector(\"form[action='/sutra/credentials/save'].cred-form\"); "
                                              "const p = f && f.querySelector('input[type=password]'); if (p) p.value = 'Demo@1234'; })()")],
                 marks={1: ["nav:/sutra/credentials", "button[data-bs-target='#cred-new']"], 2: CRED + "input[name=name]",
                        3: CRED + "input[name=username]", 4: CRED + "select[name=kind]", 5: CRED + "input[type=password]",
                        6: CRED + "button.btn-baak"},
                 then=[click(CRED + "button.btn-baak")]),
            "Open **IlmAIS AccessHub → My credentials** and click **New credential**.",
            "Give it a **Name** you will recognise, e.g. *root on lab servers*.",
            "Type the **User name** used on the host.",
            "Pick the **Type**: *Password* or *SSH key*.",
            "Type the password (or paste the private key).",
            "Click **Save**.",
        ],
        result="In the **New session** window, pick this credential under **Login** instead of typing.",
        related=["ssh-session"]),

    SOP("sutra", "ssh-session", "Open an SSH session in the browser",
        "Connect to a Linux server or network device in a browser tab, with colours, copy / paste and several tabs.",
        perms=["sutra.connect", "sutra.scoped"], pages=["/sutra/console"],
        steps=[
            Shot("/sutra/console", marks={1: ["nav:/sutra/console", "#sutraNew"]}),
            "Open **IlmAIS AccessHub → Console** and click **New session** (or press **Alt+N**).",
            Shot(None, do=[*NEW_SESSION, js(PICK_CRED), check("#sfLog")],
                 marks={2: ["#sfHostFilter", "#sfHost"], 3: "#sfProtos", 4: "#sfCred", 5: "#sfSftp", 6: "#sfLog", 7: "#sfGo"}),
            "Type part of the host name in the filter and click the **host**.",
            "Check the **Protocol** (SSH is ticked for SSH hosts) and the **Port**.",
            "Under **Login**, pick your saved credential, or type the **user name** and **password**.",
            "Leave **SFTP file browser** on if you want to move files.",
            "Switch **Record a session log** on if a log is needed (your administrator may have made it compulsory).",
            "Click **Connect**.",
            Shot(None, do=[click("#sfGo"), wait(3500), ("type", "uname -sr; uptime -p\r"), wait(1500)],
                 marks={8: ".sutra-tab", 9: ".sutra-statusbar"}),
            "The session opens in a **tab**. Open more sessions with **New session**: each gets its own tab. Click a tab to switch.",
            "The bar at the bottom shows the status, the idle timer, the log and buttons for **SFTP**, clipboard and full screen.",
            "To copy, select text with the mouse. To paste, **right-click** (or Ctrl+Shift+V).",
            "To end the session, type `exit` or click the **✕** on its tab.",
        ],
        result="Leaving the Console page does **not** end your sessions: come back and they are still there, until the idle timeout.",
        tips=["*Connection refused / timed out*: the host is not reachable from the portal server, or the port is wrong.",
              "*Authentication failed*: check the user name and password; some servers refuse root password login."],
        related=["save-credential", "sftp", "other-protocols"]),

    SOP("sutra", "sftp", "Upload and download files (SFTP)",
        "Move files between your computer and an SSH host from the session's file browser.",
        perms=["sutra.connect", "sutra.scoped"], pages=["/sutra/console"],
        need=["An open SSH session with **SFTP file browser** switched on."],
        steps=[
            Shot("/sutra/console", do=[wait(2500), click(".sftp-handle"), wait(1500)],
                 marks={1: ".sftp-handle", 2: ".sutra-sftp .sftp-path", 3: ".sutra-sftp .sftp-head .btn-group, .sutra-sftp .sftp-head .ms-auto", 4: ".sutra-sftp .sftp-list"}),
            "In the SSH session, click **SFTP** at the right edge (or in the bottom bar). The file browser slides in.",
            "Type a folder in the path box, or double-click folders to go in; the arrow goes up one level.",
            "Use the buttons on top to **upload** a file from your computer, make a **new folder** or **refresh**.",
            "Click a file's **download** button to save it on your computer. Click a column title to sort by name, size or time.",
        ],
        tips=["The biggest file size is set by the administrator (Settings → IlmAIS AccessHub → Sessions & emails)."],
        related=["ssh-session"]),

    SOP("sutra", "other-protocols", "Open Windows (RDP), VNC, WinBox or Telnet",
        "The same New session window opens Windows desktops (RDP), VNC screens, MikroTik WinBox and Telnet terminals.",
        perms=["sutra.connect", "sutra.scoped"], pages=["/sutra/console"],
        steps=[
            Shot(None, do=[goto("/sutra/console"), click("#sutraNew"), wait(500), fill("#sfHostFilter", "win"),
                           js("(() => { const s = document.getElementById('sfHost'); const o = [...s.options].find(o => /win-ad01/.test(o.text)); "
                              "if (o) { s.value = o.value; s.dispatchEvent(new Event('change', {bubbles: true})); } })()"), wait(300),
                           fill("#sfUser", "Administrator"), fill("#sfPass", "••••••••"), fill("#sfDomain", "BAAK")],
                 marks={1: "#sfHost", 2: "#sfProtos", 3: ["#sfUser", "#sfPass"], 4: "#sfDomain", 5: "#sfGo"}),
            "In **Console → New session**, pick the Windows / VNC host.",
            "Pick **RDP** (Windows) or **VNC**. For a MikroTik with a WinBox port, **WinBox** is offered too; **Telnet** for devices that only speak Telnet.",
            "Type the **user name** and **password** (or pick a saved credential).",
            "For Windows domain accounts, type the **Domain**.",
            "Click **Connect**. The desktop opens in the tab; it follows the size of your window.",
        ],
        tips=["**Ctrl+Alt+Del** and the clipboard are in the bottom bar.",
              "**Telnet is not encrypted**: the password crosses the network in clear text. Use it only where SSH is not possible. "
              "User name and password are optional for Telnet; empty, you type them in the terminal.",
              "WinBox must be switched on by an administrator (Settings → Modules on / off)."],
        related=["ssh-session"]),

    SOP("sutra", "terminate", "See and end other people's sessions",
        "Administrators see every open session (who, which host, since when, idle) and can end any of them.",
        perms=["sutra.sessions.manage"], pages=["/sutra/sessions"], level="advanced",
        steps=[
            Shot("/sutra/sessions", marks={1: "main .card:has-text('Active sessions') .card-header", 2: "form[action$='/terminate'] button"},
                 then=[click("form[action$='/terminate'] button"), wait(6000), goto("/sutra/sessions")]),
            "The top box of **Sessions & logs** lists every **active session** with user, host, protocol, start time and idle time.",
            "Click **Terminate** and confirm to disconnect that session right away.",
        ],
        tips=["Sessions end by themselves after the idle timeout (Settings → IlmAIS AccessHub → Sessions & emails, default 15 minutes)."]),

    SOP("sutra", "session-logs", "Find and download session logs",
        "Read what was typed and shown in a logged SSH session, and download logs as a ZIP.",
        perms=["sutra.connect", "sutra.scoped", "sutra.logs.view", "sutra.sessions.manage"], pages=["/sutra/sessions"],
        steps=[
            Shot("/sutra/sessions", marks={1: "nav:/sutra/sessions", 2: "input[name=q]", 3: ".log-tick",
                                           4: "form[action='/sutra/logs/export'] button.btn-baak"}),
            "Open **IlmAIS AccessHub → Sessions & logs**.",
            "Search the history by host, user, login, protocol or date.",
            "Click a log name to read it, or tick the logs you need.",
            "Click **Export ticked logs** to download them as one ZIP file.",
        ],
        tips=["You always see your own logs. Reading everyone's logs needs the permission *sutra.logs.view*.",
              "Log names are host name + time, e.g. *web-01-20261207-101530*."]),

    SOP("sutra", "access", "Let a team open only some hosts",
        "Make remote-access host groups and grant users, user groups or roles the right to connect to them.",
        perms=["sutra.access.manage"], pages=["/sutra/access"], level="advanced",
        steps=[
            Shot("/sutra/access", marks={1: "nav:/sutra/access", 2: "form[action='/sutra/access/groups/save']", 3: "form[action='/sutra/access/grants']"}),
            "Open **IlmAIS AccessHub → Host groups & access**.",
            "Under **Host groups**, make a group (e.g. *Lab servers*), tick its hosts and save.",
            "Under **Access grants**, choose **who** (user, user group, role), **which hosts** (all, a group or one host) and save.",
        ],
        result="Those people see and can connect to only the granted hosts (they need no *connect to ALL hosts* permission).",
        related=["add-host"]),
]
