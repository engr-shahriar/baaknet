using System;
using System.Collections.Generic;
using System.Drawing;
using System.Media;
using System.Windows.Forms;

namespace BaakShoili
{
    /// <summary>App 1.0.1: the bell's new notifications (alerts, approvals, Baak Shutro reminders) in a window in the
    /// middle of the screen, on top of every other program, also while the app is hidden in the notification area.
    /// It does not take the keyboard away from what the user is typing, stays until closed, and collects what arrives
    /// meanwhile (newest first). A click on an entry opens its page in the app.</summary>
    sealed class AlertPopup : Form
    {
        const int MaxShown = 8;
        readonly Action<string> open;
        readonly List<Push.Item> items = new List<Push.Item>();
        readonly Panel header = new Panel();
        readonly Label headTitle = new Label();
        readonly FlowLayoutPanel list = new FlowLayoutPanel();
        readonly Label more = new Label();
        Point dragFrom;
        static readonly float F = Dpi() / 96f;

        static float Dpi() { try { using (var g = Graphics.FromHwnd(IntPtr.Zero)) return g.DpiX; } catch (Exception) { return 96f; } }

        /// <summary>Pixels at 100 % scaling -> pixels on this screen (fonts scale by themselves).</summary>
        static int S(int px) => (int)Math.Round(px * F);

        static Color SevColor(string s) =>
            s == "critical" || s == "approval" ? Color.FromArgb(220, 53, 69)
            : s == "warning" ? Color.FromArgb(224, 168, 0)
            : s == "success" ? Color.FromArgb(25, 135, 84)
            : Color.FromArgb(13, 110, 253);

        static int Rank(string s) => s == "critical" || s == "approval" ? 3 : s == "warning" ? 2 : 1;

        public AlertPopup(Action<string> open)
        {
            this.open = open;
            Text = "Baak SHOILI";
            Icon = MainForm.AppIcon;
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = true;   // can be found again if it ends up behind a full-screen program
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            AutoScaleMode = AutoScaleMode.None;  // sizes are scaled by S()
            Font = new Font("Segoe UI", 10f);
            BackColor = Color.White;
            Padding = new Padding(S(2));  // coloured frame (painted in OnPaint)
            Width = S(520);

            header.Dock = DockStyle.Top;
            header.Height = S(46);
            headTitle.Dock = DockStyle.Fill;
            headTitle.ForeColor = Color.White;
            headTitle.Font = new Font("Segoe UI", 12f, FontStyle.Bold);
            headTitle.TextAlign = ContentAlignment.MiddleLeft;
            headTitle.Padding = new Padding(S(12), 0, 0, 0);
            var close = new Label { Text = "✕", Dock = DockStyle.Right, Width = S(46), ForeColor = Color.White, Font = new Font("Segoe UI", 13f), TextAlign = ContentAlignment.MiddleCenter, Cursor = Cursors.Hand };
            close.Click += (s, e) => Close();
            header.Controls.Add(headTitle);
            header.Controls.Add(close);
            foreach (Control c in new Control[] { header, headTitle })  // drag the window by its title bar
            {
                c.MouseDown += (s, e) => { if (e.Button == MouseButtons.Left) dragFrom = e.Location; };
                c.MouseMove += (s, e) => { if (e.Button == MouseButtons.Left) Location = new Point(Left + e.X - dragFrom.X, Top + e.Y - dragFrom.Y); };
            }

            list.Dock = DockStyle.Fill;
            list.FlowDirection = FlowDirection.TopDown;
            list.WrapContents = false;
            list.AutoScroll = true;
            list.Padding = new Padding(S(8), S(6), S(8), 0);

            more.Dock = DockStyle.Bottom;
            more.Height = 0;
            more.ForeColor = Color.DimGray;
            more.Padding = new Padding(S(16), 0, 0, 0);
            more.TextAlign = ContentAlignment.MiddleLeft;

            var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = S(52), FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(S(8)) };
            var dismiss = new Button { Text = "Close", Width = S(110), Height = S(34) };
            dismiss.Click += (s, e) => Close();
            var all = new Button { Text = "Open notifications", Width = S(170), Height = S(34), BackColor = Color.FromArgb(15, 76, 92), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
            all.Click += (s, e) => { open("/notifications"); Close(); };
            buttons.Controls.Add(dismiss);
            buttons.Controls.Add(all);

            Controls.Add(list);
            Controls.Add(more);
            Controls.Add(buttons);
            Controls.Add(header);
            CancelButton = dismiss;
        }

        // shown on top without taking the keyboard focus from the program the user works in
        protected override bool ShowWithoutActivation => true;

        protected override CreateParams CreateParams
        {
            get
            {
                var cp = base.CreateParams;
                cp.ExStyle |= 0x00000008;  // WS_EX_TOPMOST
                cp.ClassStyle |= 0x00020000;  // CS_DROPSHADOW
                return cp;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (var p = new Pen(header.BackColor, 2)) e.Graphics.DrawRectangle(p, 1, 1, Width - 2, Height - 2);
        }

        public void Add(IList<Push.Item> news)
        {
            for (int i = 0; i < news.Count; i++) items.Insert(0, news[i]);  // newest first
            Rebuild();
            Place();
            if (!Visible) Show();
            else { TopMost = false; TopMost = true; }  // bring it back over windows opened meanwhile
            int rank = 1;
            foreach (var it in news) rank = Math.Max(rank, Rank(it.Severity));
            if (Settings.GetBool("popup_sound", true))
                (rank >= 3 ? SystemSounds.Exclamation : SystemSounds.Asterisk).Play();
        }

        void Rebuild()
        {
            string worst = "info";
            foreach (var it in items) if (Rank(it.Severity) > Rank(worst)) worst = it.Severity;
            header.BackColor = SevColor(worst);
            headTitle.Text = items.Count == 1 ? "Baak SHOILI · new notification" : "Baak SHOILI · " + items.Count + " new notifications";
            list.SuspendLayout();
            foreach (Control c in list.Controls) c.Dispose();
            list.Controls.Clear();
            int w = Width - Padding.Horizontal - list.Padding.Horizontal - SystemInformation.VerticalScrollBarWidth - S(8);
            for (int i = 0; i < items.Count && i < MaxShown; i++) list.Controls.Add(Entry(items[i], w));
            list.ResumeLayout();
            int extra = items.Count - MaxShown;
            more.Text = extra > 0 ? "… and " + extra + " more: Open notifications" : "";
            more.Height = extra > 0 ? S(26) : 0;
            int h = 0;
            foreach (Control c in list.Controls) h += c.Height + c.Margin.Vertical;
            int maxH = Screen.FromPoint(Cursor.Position).WorkingArea.Height * 7 / 10;
            Height = Math.Min(header.Height + h + list.Padding.Vertical + S(8) + more.Height + S(52) + Padding.Vertical, maxH);
            Invalidate();
        }

        Control Entry(Push.Item it, int width)
        {
            var box = new Panel { Width = width, Margin = new Padding(0, 0, 0, S(8)), Cursor = Cursors.Hand, BackColor = Color.FromArgb(248, 249, 250) };
            var bar = new Panel { Dock = DockStyle.Left, Width = S(5), BackColor = SevColor(it.Severity) };
            var title = new Label { UseMnemonic = false, Text = it.Title, Font = new Font("Segoe UI", 10.5f, FontStyle.Bold), AutoSize = false, Location = new Point(S(14), S(6)), Width = width - S(22) };
            title.Height = TextRenderer.MeasureText(title.Text, title.Font, new Size(title.Width, 1000), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPadding).Height + S(6);
            string bodyText = (it.Body ?? "").Replace("\r\n", "\n").Trim();  // whole text; the list scrolls when it is long
            var body = new Label { UseMnemonic = false, Text = bodyText, Font = new Font("Segoe UI", 10f), AutoSize = false, Location = new Point(S(14), title.Bottom + S(2)), Width = width - S(22), ForeColor = Color.FromArgb(33, 37, 41) };
            body.Height = bodyText.Length == 0 ? 0 : TextRenderer.MeasureText(bodyText, body.Font, new Size(body.Width, 1000), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPadding).Height + S(6);
            string metaText = (it.Module.Length > 0 ? it.Module + " · " : "") + it.At + "   Click to open";
            var meta = new Label { UseMnemonic = false, Text = metaText, AutoSize = false, Location = new Point(S(14), body.Bottom + S(2)), Width = width - S(22), Height = S(20), ForeColor = Color.DimGray, Font = new Font("Segoe UI", 8.5f) };
            box.Controls.Add(title);
            box.Controls.Add(body);
            box.Controls.Add(meta);
            box.Controls.Add(bar);
            box.Height = meta.Bottom + S(6);
            foreach (Control c in new Control[] { box, title, body, meta, bar })
            {
                c.Click += (s, e) => { open(it.Link); Remove(it); };
                c.MouseEnter += (s, e) => box.BackColor = Color.FromArgb(231, 241, 255);
                c.MouseLeave += (s, e) => box.BackColor = Color.FromArgb(248, 249, 250);
            }
            return box;
        }

        void Remove(Push.Item it)
        {
            items.Remove(it);
            if (items.Count == 0) { Close(); return; }
            Rebuild();
        }

        /// <summary>Middle of the screen the mouse is on.</summary>
        void Place()
        {
            var a = Screen.FromPoint(Cursor.Position).WorkingArea;
            Location = new Point(a.X + (a.Width - Width) / 2, a.Y + (a.Height - Height) / 2);
        }
    }
}
