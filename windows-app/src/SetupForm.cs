using System;
using System.Drawing;
using System.Windows.Forms;

namespace BaakShoili
{
    /// <summary>First start / "Change server": the portal's address.</summary>
    sealed class SetupForm : Form
    {
        readonly TextBox url = new TextBox();
        public string Result { get; private set; }

        public SetupForm(string current)
        {
            Text = "Baak SHOILI - server";
            Icon = MainForm.AppIcon;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(520, 190);
            Font = new Font("Segoe UI", 9.5f);
            var title = new Label { Text = "বাক SHOILI", Font = new Font("Segoe UI", 16f, FontStyle.Bold), ForeColor = Color.FromArgb(15, 76, 92), AutoSize = true, Location = new Point(18, 12) };
            var info = new Label
            {
                Text = "Portal address (as in the browser), for example https://voicecloud.bol-online.com:14135",
                AutoSize = false, Size = new Size(484, 40), Location = new Point(18, 54)
            };
            url.Location = new Point(18, 96);
            url.Width = 484;
            url.Text = string.IsNullOrEmpty(current) ? "https://" : current;
            var ok = new Button { Text = "Connect", DialogResult = DialogResult.None, Location = new Point(316, 140), Size = new Size(90, 30) };
            var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Location = new Point(412, 140), Size = new Size(90, 30) };
            ok.Click += (s, e) =>
            {
                string v = Normalize(url.Text);
                if (v == null)
                {
                    MessageBox.Show(this, "Type the portal address, e.g. https://portal.example.com:14135", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                Result = v;
                DialogResult = DialogResult.OK;
            };
            AcceptButton = ok;
            CancelButton = cancel;
            Controls.AddRange(new Control[] { title, info, url, ok, cancel });
        }

        /// <summary>"portal.example.com:14135" -> "https://portal.example.com:14135"; null when it is not an address.</summary>
        public static string Normalize(string s)
        {
            s = (s ?? "").Trim();
            if (s.Length == 0 || s == "https://" || s == "http://") return null;
            if (!s.Contains("://")) s = "https://" + s;
            if (!Uri.TryCreate(s, UriKind.Absolute, out var u) || (u.Scheme != "https" && u.Scheme != "http") || u.Host.Length == 0) return null;
            return u.GetLeftPart(UriPartial.Authority);
        }
    }
}
