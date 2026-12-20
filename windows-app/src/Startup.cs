using System;
using Microsoft.Win32;

namespace BaakShoili
{
    /// <summary>Per-user Windows registry entries (no administrator rights needed).</summary>
    static class Startup
    {
        const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string RunName = "BaakSHOILI";

        /// <summary>baaksal:// links (end of Google sign-in in the browser) open this app. Rewritten at each start so a
        /// moved install keeps working.</summary>
        public static void RegisterProtocol()
        {
            try
            {
                using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Classes\baaksal"))
                {
                    k.SetValue("", "URL:Baak SHOILI sign-in");
                    k.SetValue("URL Protocol", "");
                    using (var i = k.CreateSubKey("DefaultIcon")) i.SetValue("", "\"" + Program.ExePath + "\",0");
                    using (var c = k.CreateSubKey(@"shell\open\command")) c.SetValue("", "\"" + Program.ExePath + "\" \"%1\"");
                }
            }
            catch (Exception e) { Program.Log("protocol: " + e.Message); }
        }

        public static bool StartsWithWindows
        {
            get
            {
                try { using (var k = Registry.CurrentUser.OpenSubKey(RunKey)) return k?.GetValue(RunName) != null; }
                catch (Exception) { return false; }
            }
            set
            {
                try
                {
                    using (var k = Registry.CurrentUser.CreateSubKey(RunKey))
                    {
                        if (value) k.SetValue(RunName, "\"" + Program.ExePath + "\" --tray");
                        else k.DeleteValue(RunName, false);
                    }
                    Settings.Set("autostart", value);
                }
                catch (Exception e) { Program.Log("autostart: " + e.Message); }
            }
        }

        /// <summary>First start: on by default (notifications need the app running). Later the user's choice stays.</summary>
        public static void EnsureDefault()
        {
            if (Settings.GetBool("autostart", true)) StartsWithWindows = true; // also keeps the path current
        }

        public static string WindowsName()
        {
            var v = Environment.OSVersion.Version;
            string name = v.Major == 10 && v.Build >= 22000 ? "Windows 11" : v.Major == 10 ? "Windows 10" : "Windows " + v;
            return name;
        }
    }
}
