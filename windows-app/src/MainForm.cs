using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Web;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace BaakShoili
{
    /// <summary>The app window: the portal in Microsoft Edge WebView2, plus window.BaakSALApp for the portal's pages
    /// (same names as the Android app: portal static/app.js, login.html, sutra-console.js), a notification-area (tray)
    /// icon, Windows notifications for the bell, Google sign-in in the default browser and self-update.</summary>
    sealed class MainForm : Form
    {
        public static readonly Icon AppIcon = LoadIcon();

        readonly WebView2 web = new WebView2();
        readonly NotifyIcon tray = new NotifyIcon();
        readonly Panel errorPanel = new Panel();
        readonly Label errorText = new Label();
        readonly Timer pushTimer = new Timer();
        readonly Timer updTimer = new Timer();
        CoreWebView2Environment env;
        string shimId, shimJs;
        bool quitting, ready, webStarted, pushBusy, updBusy, allowShow;
        string pendingCmd, pendingNav;
        string balloonLink = "/notifications";
        DateTime resumeAt = DateTime.MinValue;
        AlertPopup popup;
        readonly TaskCompletionSource<bool> webReady = new TaskCompletionSource<bool>();
        readonly HashSet<string> askingTrust = new HashSet<string>();

        static Icon LoadIcon()
        {
            try
            {
                using (var s = typeof(MainForm).Assembly.GetManifestResourceStream("baakshoili.ico"))
                    return s != null ? new Icon(s) : SystemIcons.Application;
            }
            catch (Exception) { return SystemIcons.Application; }
        }

        string Server => Settings.Server;

        public MainForm(string cmd)
        {
            // --tray: started at Windows sign-in; --updated: restarted by the installer after a self-update
            allowShow = !(cmd == "--tray" || (cmd == "--updated" && !Settings.GetBool("reopen_after_update", true)));
            pendingCmd = cmd.StartsWith("baaksal:", StringComparison.OrdinalIgnoreCase) ? cmd : null;
            Text = "Baak SHOILI";
            Icon = AppIcon;
            AutoScaleMode = AutoScaleMode.Dpi;
            MinimumSize = new Size(480, 360);
            StartPosition = FormStartPosition.Manual;
            var b = Screen.PrimaryScreen.WorkingArea;
            Bounds = SavedBounds(new Rectangle(b.X + b.Width / 10, b.Y + b.Height / 12, b.Width * 8 / 10, b.Height * 10 / 12));
            if (Settings.GetBool("maximized", false)) WindowState = FormWindowState.Maximized;
            BackColor = Color.FromArgb(15, 76, 92);

            web.Dock = DockStyle.Fill;
            web.DefaultBackgroundColor = Color.White;
            Controls.Add(web);
            BuildErrorPanel();
            BuildTray();

            pushTimer.Tick += (s, e) => CheckNotifications();
            updTimer.Interval = 30 * 60 * 1000;  // looks every 30 min whether the 6-hour update check is due
            updTimer.Tick += (s, e) => { if (Updater.Due) CheckUpdate(false); };
            Shown += async (s, e) => await EnsureWeb();
            var start = new Timer { Interval = 10 };  // runs once the message loop runs, also while the window stays hidden
            start.Tick += async (s, e) => { start.Stop(); start.Dispose(); await StartCore(); };
            start.Start();
        }

        // ------------------------------------------------------------------ window / tray
        static Rectangle SavedBounds(Rectangle def)
        {
            var p = Settings.Get("bounds").Split(',');
            if (p.Length == 4 && int.TryParse(p[0], out var x) && int.TryParse(p[1], out var y) && int.TryParse(p[2], out var w) && int.TryParse(p[3], out var h))
            {
                var r = new Rectangle(x, y, Math.Max(w, 480), Math.Max(h, 360));
                foreach (var s in Screen.AllScreens) if (s.WorkingArea.IntersectsWith(r)) return r;
            }
            return def;
        }

        protected override void SetVisibleCore(bool value)
        {
            // started hidden: stay in the notification area until the user opens the window (the page engine
            // starts only then; notifications are checked without it)
            if (!allowShow)
            {
                if (!IsHandleCreated) CreateHandle();
                value = false;
            }
            base.SetVisibleCore(value);
        }

        void SaveBounds()
        {
            if (WindowState == FormWindowState.Normal && Visible)
                Settings.Set("bounds", $"{Bounds.X},{Bounds.Y},{Bounds.Width},{Bounds.Height}");
            if (WindowState != FormWindowState.Minimized && Visible) Settings.Set("maximized", WindowState == FormWindowState.Maximized);
        }

        protected override void OnResizeEnd(EventArgs e) { base.OnResizeEnd(e); SaveBounds(); }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (WindowState == FormWindowState.Minimized && Settings.GetBool("minimize_to_tray", true) && Visible) HideToTray();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            SaveBounds();
            if (!quitting && e.CloseReason == CloseReason.UserClosing && Settings.GetBool("close_to_tray", true))
            {
                e.Cancel = true;  // X keeps the app running in the notification area (notifications go on)
                HideToTray();
                return;
            }
            tray.Visible = false;
            base.OnFormClosing(e);
        }

        void HideToTray()
        {
            Hide();
            if (!Settings.GetBool("tray_hint", false))
            {
                Settings.Set("tray_hint", true);
                tray.ShowBalloonTip(5000, "Baak SHOILI keeps running",
                    "It stays here next to the clock and shows the portal's notifications. Right-click the icon to quit.", ToolTipIcon.Info);
                balloonLink = null;
            }
        }

        public void ShowWindow()
        {
            allowShow = true;
            if (!Visible) Show();
            if (WindowState == FormWindowState.Minimized) WindowState = Settings.GetBool("maximized", false) ? FormWindowState.Maximized : FormWindowState.Normal;
            Activate();
            BringToFront();
            TopMost = true;  // Windows only brings a window forward this way when another app has the focus
            TopMost = false;
        }

        void Quit()
        {
            quitting = true;
            tray.Visible = false;
            Close();
            Application.Exit();
        }

        void BuildTray()
        {
            tray.Icon = new Icon(AppIcon, SystemInformation.SmallIconSize);
            tray.Text = "Baak SHOILI";
            tray.Visible = true;
            tray.DoubleClick += (s, e) => ShowWindow();
            tray.MouseClick += (s, e) => { if (e.Button == MouseButtons.Left) ShowWindow(); };
            tray.BalloonTipClicked += (s, e) =>
            {
                ShowWindow();
                if (balloonLink != null) Navigate(Server + balloonLink);
            };
            var m = new ContextMenuStrip();
            m.Opening += (s, e) => FillMenu(m, true);
            tray.ContextMenuStrip = m;
        }

        /// <summary>One menu for the tray icon (right-click) and the app button in the portal's top bar.</summary>
        void FillMenu(ContextMenuStrip m, bool fromTray)
        {
            m.Items.Clear();
            ToolStripMenuItem add(string text, Action a, bool check = false)
            {
                var i = new ToolStripMenuItem(text) { Checked = check };
                i.Click += (s, e) => a();
                m.Items.Add(i);
                return i;
            }
            if (fromTray) { add("Open Baak SHOILI", ShowWindow).Font = new Font(m.Font, FontStyle.Bold); m.Items.Add(new ToolStripSeparator()); }
            add("Reload", () => { ShowWindow(); if (ready) web.CoreWebView2.Reload(); });
            add("Home (dashboard)", () => { ShowWindow(); Navigate(Server + "/"); });
            add("Notifications page", () => { ShowWindow(); Navigate(Server + "/notifications"); });
            m.Items.Add(new ToolStripSeparator());
            var notif = new ToolStripMenuItem("Windows notifications");
            void mode(string label, string key)
            {
                var i = new ToolStripMenuItem(label) { Checked = Push.Mode == key };
                i.Click += (s, e) => { Settings.Set("push_mode", key); RestartPushTimer(); if (key != "off") CheckNotifications(); };
                notif.DropDownItems.Add(i);
            }
            mode("Instant (checks every 30 seconds)", "instant");
            mode("Every 5 minutes", "5min");
            mode("Off", "off");
            notif.DropDownItems.Add(new ToolStripSeparator());
            void flag(string label, string key)
            {
                var i = new ToolStripMenuItem(label) { Checked = Settings.GetBool(key, true) };
                i.Click += (s, e) => Settings.Set(key, !Settings.GetBool(key, true));
                notif.DropDownItems.Add(i);
            }
            flag("Pop-up in the middle of the screen (over all programs)", "popup");
            flag("Pop-up sound", "popup_sound");
            flag("Also in the Windows notification centre", "popup_toast");
            notif.DropDownItems.Add(new ToolStripSeparator());
            var now = new ToolStripMenuItem("Check now");
            now.Click += (s, e) => CheckNotifications(true);
            notif.DropDownItems.Add(now);
            var st = new ToolStripMenuItem("Status…");
            st.Click += (s, e) => MessageBox.Show(this, Push.Status(), "Windows notifications", MessageBoxButtons.OK, MessageBoxIcon.Information);
            notif.DropDownItems.Add(st);
            m.Items.Add(notif);
            add("Start with Windows (in the notification area)", () => Startup.StartsWithWindows = !Startup.StartsWithWindows, Startup.StartsWithWindows);
            add("Close button keeps it running", () => Settings.Set("close_to_tray", !Settings.GetBool("close_to_tray", true)), Settings.GetBool("close_to_tray", true));
            add("App update…", UpdateDialog);
            m.Items.Add(new ToolStripSeparator());
            add("Change server…", ChangeServer);
            add("Sign out and clear app data", ClearData);
            add("About the app", About);
            m.Items.Add(new ToolStripSeparator());
            add("Quit Baak SHOILI", Quit);
        }

        void ShowAppMenu()
        {
            var m = new ContextMenuStrip();
            FillMenu(m, false);
            m.Closed += (s, e) => BeginInvoke(new Action(m.Dispose));
            m.Show(Cursor.Position);
        }

        void About()
        {
            MessageBox.Show(this, "বাক SHOILI · System Hardening, Orchestration, Inventory & Lifecycle Integration\n"
                + "A Project of BUSINESS ADVANCED AUTOMATION KEYHOLDERS (BAAK)\n\n"
                + "Windows app " + Program.Version + "\nServer: " + Server
                + "\nPage engine: Microsoft Edge WebView2 " + (env != null ? env.BrowserVersionString : "?")
                + "\nData: " + Settings.Dir
                + "\n\nDeveloped by github.com/engr-shahriar · linkedin.com/in/engrshahriar",
                "About Baak SHOILI", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        // ------------------------------------------------------------------ error screen (portal unreachable)
        void BuildErrorPanel()
        {
            errorPanel.Dock = DockStyle.Fill;
            errorPanel.BackColor = Color.FromArgb(15, 76, 92);
            errorPanel.Visible = false;
            var title = new Label { Text = "বাক SHOILI", ForeColor = Color.White, Font = new Font("Segoe UI", 22f, FontStyle.Bold), AutoSize = true, Location = new Point(40, 40) };
            errorText.ForeColor = Color.White;
            errorText.Font = new Font("Segoe UI", 11f);
            errorText.Location = new Point(42, 100);
            errorText.Size = new Size(700, 110);
            var retry = new Button { Text = "Try again", Location = new Point(42, 220), Size = new Size(120, 34), BackColor = Color.White, FlatStyle = FlatStyle.Flat };
            retry.Click += (s, e) => { errorPanel.Visible = false; Navigate(web.CoreWebView2?.Source is string u && u.StartsWith("http") ? u : Server + "/"); };
            var change = new Button { Text = "Change server", Location = new Point(172, 220), Size = new Size(140, 34), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            change.Click += (s, e) => ChangeServer();
            errorPanel.Controls.AddRange(new Control[] { title, errorText, retry, change });
            Controls.Add(errorPanel);
            errorPanel.BringToFront();
        }

        void ShowError(string why)
        {
            errorText.Text = "The portal could not be opened.\n" + why + "\n\nServer: " + Server;
            errorPanel.Visible = true;
            errorPanel.BringToFront();
        }

        // ------------------------------------------------------------------ start-up
        /// <summary>Once at start, also when started hidden: server address, Windows sign-in entry, timers.</summary>
        async Task StartCore()
        {
            if (Server.Length == 0 && !AskServer(true)) { Quit(); return; }
            Startup.EnsureDefault();
            RestartPushTimer();
            updTimer.Start();
            var first = new Timer { Interval = 20000 };  // first update check soon after start
            first.Tick += (s, e) => { first.Stop(); first.Dispose(); if (Updater.Due) CheckUpdate(false); };
            first.Start();
            if (Push.Registered && Push.Mode != "off") CheckNotifications();
            if (Visible) await EnsureWeb();
        }

        /// <summary>Starts the page engine the first time the window is shown.</summary>
        async Task EnsureWeb()
        {
            if (webStarted || Server.Length == 0) return;
            webStarted = true;
            try
            {
                env = await CoreWebView2Environment.CreateAsync(null, Settings.WebDir, new CoreWebView2EnvironmentOptions());
                await web.EnsureCoreWebView2Async(env);
            }
            catch (WebView2RuntimeNotFoundException)
            {
                if (MessageBox.Show("Baak SHOILI needs the Microsoft Edge WebView2 Runtime (part of Windows 11). Open the download page?",
                        "Baak SHOILI", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
                    OpenExternal("https://go.microsoft.com/fwlink/p/?LinkId=2124703");
                Quit();
                return;
            }
            catch (Exception e)
            {
                Program.Log("webview2: " + e);
                MessageBox.Show("The page engine (WebView2) could not start:\n" + e.Message, "Baak SHOILI", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Quit();
                return;
            }
            var cw = web.CoreWebView2;
            cw.Settings.UserAgent = cw.Settings.UserAgent + " BaakSALApp/" + Program.Version + " BaakSHOILI-Windows/" + Program.Version;
            cw.Settings.AreDevToolsEnabled = Settings.GetBool("devtools", false);
            cw.Settings.IsStatusBarEnabled = true;
            cw.Settings.IsZoomControlEnabled = true;
            cw.Settings.IsPasswordAutosaveEnabled = true;
            cw.Settings.IsGeneralAutofillEnabled = true;
            Wire(cw);
            cw.WebMessageReceived += OnMessage;
            cw.NavigationCompleted += OnNavigated;
            cw.NewWindowRequested += OnNewWindow;
            cw.DocumentTitleChanged += (s, e) => Text = string.IsNullOrEmpty(cw.DocumentTitle) ? "Baak SHOILI" : cw.DocumentTitle;
            cw.ProcessFailed += (s, e) =>
            {
                Program.Log("webview process failed: " + e.ProcessFailedKind);
                if (e.ProcessFailedKind == CoreWebView2ProcessFailedKind.BrowserProcessExited) ShowError("The page engine (WebView2) stopped. Quit the app from its icon next to the clock and start it again.");
                else if (e.ProcessFailedKind == CoreWebView2ProcessFailedKind.RenderProcessExited || e.ProcessFailedKind == CoreWebView2ProcessFailedKind.RenderProcessUnresponsive) cw.Reload();
            };
            await InstallShim();
            ready = true;
            webReady.TrySetResult(true);
            string cmd = pendingCmd, nav = pendingNav;
            pendingCmd = pendingNav = null;
            if (cmd != null) Command(cmd);
            else Navigate(nav ?? Server + "/");
        }

        /// <summary>Handlers shared by the main window and pop-up windows (links with target=_blank).</summary>
        void Wire(CoreWebView2 cw)
        {
            cw.NavigationStarting += (s, e) => { if (Route(e.Uri, e.IsRedirected)) e.Cancel = true; };
            cw.FrameNavigationStarting += (s, e) =>
            {
                if (Uri.TryCreate(e.Uri, UriKind.Absolute, out var u) && u.Scheme.Equals("baaksal", StringComparison.OrdinalIgnoreCase)) e.Cancel = true;
            };
            cw.ServerCertificateErrorDetected += OnCertError;
            cw.PermissionRequested += (s, e) =>
            {
                if (!SameServer(e.Uri)) return;
                if (e.PermissionKind == CoreWebView2PermissionKind.ClipboardRead || e.PermissionKind == CoreWebView2PermissionKind.Notifications
                    || e.PermissionKind == CoreWebView2PermissionKind.MultipleAutomaticDownloads)
                    e.State = CoreWebView2PermissionState.Allow;
            };
        }

        void Navigate(string url)
        {
            if (!ready) { pendingNav = url; return; }
            errorPanel.Visible = false;
            try { web.CoreWebView2.Navigate(url); } catch (Exception e) { ShowError(e.Message); }
        }

        /// <summary>Second start / baaksal:// link / installer.</summary>
        public void Command(string cmd)
        {
            cmd = (cmd ?? "").Trim().Trim('"');
            if (cmd == "--quit") { Quit(); return; }
            if (cmd == "--tray") return;
            if (cmd == "--updated") { if (Settings.GetBool("reopen_after_update", true)) ShowWindow(); return; }
            if (!ready) { if (cmd.StartsWith("baaksal:", StringComparison.OrdinalIgnoreCase)) pendingCmd = cmd; ShowWindow(); return; }
            ShowWindow();
            if (cmd.StartsWith("baaksal:", StringComparison.OrdinalIgnoreCase) && Uri.TryCreate(cmd, UriKind.Absolute, out var u)) HandleAuth(u);
        }

        // ------------------------------------------------------------------ page <-> app (window.BaakSALApp)
        bool SameServer(string url) => Uri.TryCreate(url, UriKind.Absolute, out var u) && SameServer(u);

        bool SameServer(Uri u)
        {
            if (!Uri.TryCreate(Server, UriKind.Absolute, out var s)) return false;
            return u.Scheme == s.Scheme && string.Equals(u.Host, s.Host, StringComparison.OrdinalIgnoreCase) && u.Port == s.Port;
        }

        static string Js(object o) => Net.Json.Serialize(o).Replace("</", "<\\/");

        /// <summary>Runs before the portal's own scripts in every page of the portal's address. State the page asks
        /// synchronously (device id, signed-in user) is put into the script; it is renewed whenever it changes.</summary>
        async Task InstallShim()
        {
            var cw = web.CoreWebView2;
            if (cw == null) return;
            if (shimId != null) cw.RemoveScriptToExecuteOnDocumentCreated(shimId);
            var state = new Dictionary<string, object>
            {
                { "origin", Uri.TryCreate(Server, UriKind.Absolute, out var s) ? s.GetLeftPart(UriPartial.Authority) : "" },
                { "version", Program.Version },
                { "name", Environment.MachineName + " (" + Startup.WindowsName() + ")" },
                { "device", Settings.Get("push_device") },
                { "user", Push.Registered && Settings.Get("push_server") == Server ? Settings.Get("push_user") : "" },
            };
            string js = @"(function () {
  if (window.top !== window || window.BaakSALApp) return;
  var S = " + Js(state) + @";
  if (location.origin.toLowerCase() !== S.origin.toLowerCase()) return;
  var post = function (o) { try { window.chrome.webview.postMessage(o); } catch (e) { /* not in the app */ } };
  window.BaakSALApp = {
    desktop: true, platform: 'windows',
    version: function () { return S.version; },
    deviceName: function () { return S.name; },
    deviceId: function () { return S.device; },
    pushRegistered: function (u) { return !!(S.user && u && String(u).toLowerCase() === S.user.toLowerCase()); },
    pushRegister: function (token, device, user, last) {
      S.user = user || ''; S.device = device || '';
      post({ op: 'pushRegister', token: String(token), device: String(device), user: String(user || ''), last: String(last || '0') });
    },
    googleSignIn: function () { post({ op: 'googleSignIn' }); },
    changeServer: function () { post({ op: 'changeServer' }); },
    menu: function () { post({ op: 'menu' }); },
    toast: function (msg) { post({ op: 'toast', msg: String(msg) }); }
  };
})();";
            shimJs = js;
            shimId = await cw.AddScriptToExecuteOnDocumentCreatedAsync(js);
        }

        void OnMessage(object sender, CoreWebView2WebMessageReceivedEventArgs e)
        {
            if (!SameServer(e.Source)) return;
            Dictionary<string, object> d;
            try { d = Net.Json.Deserialize<Dictionary<string, object>>(e.WebMessageAsJson); } catch (Exception) { return; }
            switch (Net.Str(d, "op"))
            {
                case "pushRegister":
                    string token = Net.Str(d, "token");
                    if (token.Length == 0) return;
                    Push.Register(token, Net.Str(d, "device"), Net.Str(d, "user"), Net.Str(d, "last"));
                    _ = InstallShim();
                    RestartPushTimer();
                    break;
                case "googleSignIn": GoogleSignIn(); break;
                case "changeServer": ChangeServer(); break;
                case "menu": ShowAppMenu(); break;
                case "toast":
                    tray.ShowBalloonTip(3000, "Baak SHOILI", Net.Str(d, "msg"), ToolTipIcon.None);
                    balloonLink = null;
                    break;
            }
        }

        /// <summary>true = not loaded in the app.</summary>
        bool Route(string url, bool redirected)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return false;
            string scheme = u.Scheme.ToLowerInvariant();
            if (scheme == "baaksal") { HandleAuth(u); return true; }
            if (SameServer(u))
            {
                if (u.AbsolutePath == "/auth/google") { GoogleSignIn(); return true; }  // Google refuses sign-in inside an app
                if (u.AbsolutePath == "/logout") { Push.Forget(); _ = InstallShim(); }  // a sign-out by hand ends staying signed in
                return false;
            }
            if (scheme == "about" || scheme == "data" || scheme == "blob") return false;
            if (redirected && scheme == "https" && Uri.TryCreate(Server, UriKind.Absolute, out var s)
                && s.Scheme == "http" && string.Equals(s.Host, u.Host, StringComparison.OrdinalIgnoreCase))
            {
                // the portal moved the app from http:// to https:// on the same host: keep https from now on
                Settings.Set("server", u.GetLeftPart(UriPartial.Authority));
                _ = InstallShim();
                return false;
            }
            if (u.Host.EndsWith("accounts.google.com", StringComparison.OrdinalIgnoreCase)) { GoogleSignIn(); return true; }
            if (scheme == "http" || scheme == "https" || scheme == "mailto" || scheme == "tel") OpenExternal(u.AbsoluteUri);
            return true;
        }

        static void OpenExternal(string url)
        {
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
            catch (Exception e) { Program.Log("open " + url + ": " + e.Message); }
        }

        void OnNavigated(object sender, CoreWebView2NavigationCompletedEventArgs e)
        {
            var cw = web.CoreWebView2;
            if (!e.IsSuccess && e.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled
                && e.WebErrorStatus != CoreWebView2WebErrorStatus.ConnectionAborted && e.WebErrorStatus != CoreWebView2WebErrorStatus.Unknown)
            {
                if (SameServer(cw.Source) || cw.Source.StartsWith("about:")) ShowError(Describe(e.WebErrorStatus));
                return;
            }
            errorPanel.Visible = false;
            ResumeIfSignedOut(cw.Source);
        }

        static string Describe(CoreWebView2WebErrorStatus s)
        {
            switch (s)
            {
                case CoreWebView2WebErrorStatus.CannotConnect: case CoreWebView2WebErrorStatus.ConnectionReset: return "The server does not answer (is it running, is this PC on the network / VPN?).";
                case CoreWebView2WebErrorStatus.HostNameNotResolved: return "The server name is unknown (DNS). Check the address.";
                case CoreWebView2WebErrorStatus.Disconnected: return "This PC is offline.";
                case CoreWebView2WebErrorStatus.Timeout: return "The server took too long to answer.";
                case CoreWebView2WebErrorStatus.CertificateCommonNameIsIncorrect: case CoreWebView2WebErrorStatus.CertificateExpired:
                case CoreWebView2WebErrorStatus.CertificateIsInvalid: case CoreWebView2WebErrorStatus.CertificateRevoked:
                case CoreWebView2WebErrorStatus.ClientCertificateContainsErrors:
                    return "The server's certificate was not accepted.";
                default: return "Error: " + s;
            }
        }

        // ------------------------------------------------------------------ stay signed in (portal 3.45.0+)
        // The portal's login cookie ends after some hours. When the app lands on the sign-in page while it holds this
        // PC's device token, it signs itself in again with POST /auth/app/resume (README §21.9). Only a sign-out by hand
        // (/logout, "Sign out and clear app data") or removing the PC on the Account page ends that.
        void ResumeIfSignedOut(string url)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || !SameServer(u) || u.AbsolutePath != "/login") return;
            if (HttpUtility.ParseQueryString(u.Query)["app_resume"] == "0")  // the portal no longer knows this PC
            {
                Push.Forget();
                _ = InstallShim();
                return;
            }
            string token = Settings.Get("push_token");
            if (token.Length == 0 || Settings.Get("push_server") != Server) return;
            if (DateTime.Now - resumeAt < TimeSpan.FromMinutes(1)) return;  // a failing portal cannot loop
            resumeAt = DateTime.Now;
            var body = new MemoryStream(Encoding.UTF8.GetBytes("token=" + Uri.EscapeDataString(token)));
            var req = env.CreateWebResourceRequest(Server + "/auth/app/resume", "POST", body, "Content-Type: application/x-www-form-urlencoded");
            web.CoreWebView2.NavigateWithWebResourceRequest(req);
        }

        // ------------------------------------------------------------------ Google sign-in in the default browser
        static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        void GoogleSignIn()
        {
            var r = new byte[32];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(r);
            string verifier = B64Url(r);
            string challenge;
            using (var sha = SHA256.Create()) challenge = B64Url(sha.ComputeHash(Encoding.ASCII.GetBytes(verifier)));
            Settings.SetMany(new Dictionary<string, string> { { "verifier", verifier }, { "verifier_at", DateTime.UtcNow.Ticks.ToString() } });
            Startup.RegisterProtocol();
            OpenExternal(Server + "/auth/app/google?challenge=" + challenge);
        }

        /// <summary>baaksal://auth?code=... from the browser: sign in inside the app.</summary>
        void HandleAuth(Uri u)
        {
            string code = HttpUtility.ParseQueryString(u.Query)["code"];
            string verifier = Settings.Get("verifier");
            long at = Settings.GetLong("verifier_at");
            Settings.Remove("verifier", "verifier_at");
            if (string.IsNullOrEmpty(code) || verifier.Length == 0 || DateTime.UtcNow.Ticks - at > TimeSpan.FromMinutes(15).Ticks)
            {
                tray.ShowBalloonTip(5000, "Baak SHOILI", "That sign-in was not started here, or it is too old. Try again.", ToolTipIcon.Warning);
                balloonLink = null;
                return;
            }
            Navigate(Server + "/auth/app/redeem?code=" + Uri.EscapeDataString(code) + "&verifier=" + Uri.EscapeDataString(verifier));
        }

        // ------------------------------------------------------------------ certificates
        void OnCertError(object sender, CoreWebView2ServerCertificateErrorDetectedEventArgs e)
        {
            if (!Uri.TryCreate(e.RequestUri, UriKind.Absolute, out var u) || !SameServer(u)) return;  // other sites: refused
            string sha;
            string subject;
            try
            {
                var cert = e.ServerCertificate.ToX509Certificate2();
                sha = Net.Sha256Hex(cert.RawData);
                subject = cert.Subject + "\nIssued by: " + cert.Issuer + "\nValid until: " + cert.NotAfter.ToString("yyyy-MM-dd");
            }
            catch (Exception) { return; }
            if (Net.Pin(u) == sha) { e.Action = CoreWebView2ServerCertificateErrorAction.AlwaysAllow; return; }
            string hp = Net.HostPort(u);
            if (askingTrust.Contains(hp)) { e.Action = CoreWebView2ServerCertificateErrorAction.Cancel; return; }
            askingTrust.Add(hp);
            var deferral = e.GetDeferral();
            BeginInvoke(new Action(() =>
            {
                bool had = Net.Pin(u).Length > 0;
                var answer = MessageBox.Show(this,
                    (had ? "WARNING: the server's certificate CHANGED since you trusted it.\n\n" : "The server's certificate is not trusted by Windows (" + e.ErrorStatus + ").\n\n")
                    + "Server: " + hp + "\n" + subject + "\nSHA-256: " + sha
                    + "\n\nTrust this certificate for this server? Only say Yes when you know it is your portal's certificate.",
                    "Baak SHOILI - certificate", MessageBoxButtons.YesNo, had ? MessageBoxIcon.Warning : MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
                if (answer == DialogResult.Yes)
                {
                    Net.SetPin(u, sha);
                    e.Action = CoreWebView2ServerCertificateErrorAction.AlwaysAllow;
                }
                else e.Action = CoreWebView2ServerCertificateErrorAction.Cancel;
                deferral.Complete();
                askingTrust.Remove(hp);
            }));
        }

        // ------------------------------------------------------------------ pop-up windows (target=_blank on the portal)
        async void OnNewWindow(object sender, CoreWebView2NewWindowRequestedEventArgs e)
        {
            if (!SameServer(e.Uri))
            {
                e.Handled = true;
                Route(e.Uri, false);  // other sites open in the default browser
                return;
            }
            var deferral = e.GetDeferral();
            try
            {
                var pop = new Form { Text = "Baak SHOILI", Icon = AppIcon, StartPosition = FormStartPosition.Manual, AutoScaleMode = AutoScaleMode.Dpi };
                var r = Bounds;
                pop.Bounds = new Rectangle(r.X + 40, r.Y + 40, Math.Max(r.Width - 80, 600), Math.Max(r.Height - 80, 400));
                var pv = new WebView2 { Dock = DockStyle.Fill };
                pop.Controls.Add(pv);
                pop.Show();
                await pv.EnsureCoreWebView2Async(env);
                Wire(pv.CoreWebView2);
                pv.CoreWebView2.WebMessageReceived += OnMessage;
                if (shimJs != null) await pv.CoreWebView2.AddScriptToExecuteOnDocumentCreatedAsync(shimJs);
                pv.CoreWebView2.DocumentTitleChanged += (s, a) => pop.Text = pv.CoreWebView2.DocumentTitle;
                pv.CoreWebView2.WindowCloseRequested += (s, a) => pop.Close();
                pv.CoreWebView2.NewWindowRequested += OnNewWindow;
                e.NewWindow = pv.CoreWebView2;
                e.Handled = true;
            }
            catch (Exception ex) { Program.Log("popup: " + ex.Message); }
            finally { deferral.Complete(); }
        }

        // ------------------------------------------------------------------ server / data
        bool AskServer(bool first)
        {
            using (var f = new SetupForm(Server))
            {
                if (f.ShowDialog(first ? null : this) != DialogResult.OK) return false;
                if (f.Result != Server)
                {
                    Push.Forget(true);
                    Settings.Set("server", f.Result);
                }
                return true;
            }
        }

        void ChangeServer()
        {
            ShowWindow();
            if (!AskServer(false)) return;
            _ = InstallShim().ContinueWith(t => BeginInvoke(new Action(() => Navigate(Server + "/"))));
        }

        async void ClearData()
        {
            if (MessageBox.Show(this, "Sign out, stop notifications on this PC and clear the app's cookies and cache?", "Baak SHOILI",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            ShowWindow();
            if (await Task.WhenAny(webReady.Task, Task.Delay(30000)) != webReady.Task) return;
            Navigate(Server + "/logout");  // the portal removes this PC from the user's list
            await Task.Delay(2500);
            Push.Forget(true);
            await InstallShim();
            try { await web.CoreWebView2.Profile.ClearBrowsingDataAsync(); } catch (Exception e) { Program.Log("clear: " + e.Message); }
            Navigate(Server + "/login");
        }

        // ------------------------------------------------------------------ Windows notifications
        void RestartPushTimer()
        {
            pushTimer.Stop();
            if (Push.Mode == "off") return;
            pushTimer.Interval = Push.IntervalMs;
            pushTimer.Start();
        }

        async void CheckNotifications(bool byHand = false)
        {
            if (pushBusy) return;
            if (!Push.Registered)
            {
                if (byHand) MessageBox.Show(this, "This PC is not registered for notifications yet: sign in to the portal in the app once.", "Baak SHOILI");
                return;
            }
            pushBusy = true;
            Push.Result r;
            try { r = await Task.Run(() => Push.Check()); }
            finally { pushBusy = false; }
            if (r.Unregistered) { _ = InstallShim(); return; }
            if (!r.Ok)
            {
                if (byHand) tray.ShowBalloonTip(3000, "Baak SHOILI", "The portal did not answer.", ToolTipIcon.Warning);
                return;
            }
            tray.Text = r.Unread > 0 ? "Baak SHOILI - " + r.Unread + " unread" : "Baak SHOILI";
            ShowItems(r);
            if (byHand && r.Items.Count == 0) { tray.ShowBalloonTip(3000, "Baak SHOILI", "No new notifications (" + r.Unread + " unread).", ToolTipIcon.None); balloonLink = "/notifications"; }
            if (Updater.Due) CheckUpdate(false);
        }

        /// <summary>Windows shows one notification at a time from the notification-area icon: one for a single new
        /// item, a summary (newest first) for several. Clicking it opens the page in the app.</summary>
        void ShowItems(Push.Result r)
        {
            if (r.Items.Count == 0) return;
            if (Settings.GetBool("popup", true))  // 1.0.1: window in the middle of the screen, over every program
            {
                if (popup == null || popup.IsDisposed)
                {
                    popup = new AlertPopup(link => { ShowWindow(); Navigate(Server + link); });
                    popup.FormClosed += (s, e) => popup = null;
                }
                popup.Add(r.Items);
                if (!Settings.GetBool("popup_toast", true)) return;
            }
            var newest = r.Items[r.Items.Count - 1];
            bool alert = r.Items.Exists(i => i.Severity == "critical" || i.Severity == "approval");
            bool warn = r.Items.Exists(i => i.Severity == "warning");
            var icon = alert ? ToolTipIcon.Error : warn ? ToolTipIcon.Warning : ToolTipIcon.Info;
            string title, body;
            if (r.Items.Count == 1)
            {
                title = Trim(newest.Title, 60);
                body = newest.Body.Length > 0 ? newest.Body : (newest.Module.Length > 0 ? newest.Module : "Baak SHOILI");
                balloonLink = newest.Link;
            }
            else
            {
                title = r.Items.Count + " new notifications";
                var sb = new StringBuilder();
                for (int i = r.Items.Count - 1; i >= 0 && sb.Length < 220; i--) sb.Append("• ").Append(Trim(r.Items[i].Title, 70)).Append('\n');
                body = sb.ToString().TrimEnd();
                balloonLink = "/notifications";
            }
            tray.ShowBalloonTip(10000, title, Trim(body, 250), icon);
        }

        static string Trim(string s, int n) => string.IsNullOrEmpty(s) ? "" : s.Length <= n ? s : s.Substring(0, n - 1) + "…";

        // ------------------------------------------------------------------ self-update
        void UpdateDialog()
        {
            var a = MessageBox.Show(this, "Windows app " + Program.Version + "\n" + Updater.LastStatus
                + "\n\nThe app checks the portal for a new version at start and every 6 hours and installs it by itself.\n\nCheck now?",
                "App update", MessageBoxButtons.YesNo, MessageBoxIcon.Information);
            if (a == DialogResult.Yes) CheckUpdate(true);
        }

        async void CheckUpdate(bool byHand)
        {
            if (updBusy) return;
            updBusy = true;
            try
            {
                var info = await Task.Run(() => Updater.Check());
                if (info == null)
                {
                    if (byHand) MessageBox.Show(this, Updater.LastStatus, "App update", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                string file = await Task.Run(() => Updater.Download(info));
                if (file == null)
                {
                    if (byHand) MessageBox.Show(this, Updater.LastStatus, "App update", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                tray.ShowBalloonTip(5000, "Baak SHOILI is updating", "Version " + info.Version + " is being installed. The app opens again in a few seconds.", ToolTipIcon.Info);
                balloonLink = null;
                await Task.Delay(1500);
                if (Updater.Install(file))
                {
                    Settings.Set("reopen_after_update", Visible);
                    Quit();
                }
                else if (byHand) MessageBox.Show(this, Updater.LastStatus, "App update", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            catch (Exception e) { Program.Log("update: " + e); }
            finally { updBusy = false; }
        }
    }
}
