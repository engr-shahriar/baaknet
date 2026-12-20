using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace BaakShoili
{
    /// <summary>The app's own settings: %APPDATA%\BaakSHOILI\app.ini (key=value, one per line).
    /// Same keys as the Android app's preferences where they mean the same (push_token, push_last, ...).</summary>
    static class Settings
    {
        public static readonly string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "BaakSHOILI");
        /// <summary>WebView2 profile (cookies = the portal login, cache). Local, not roaming.</summary>
        public static readonly string WebDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BaakSHOILI", "WebView2");
        static readonly string FilePath = Path.Combine(Dir, "app.ini");
        static readonly object Lock = new object();
        static Dictionary<string, string> values;

        static Dictionary<string, string> Load()
        {
            if (values != null) return values;
            values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                if (File.Exists(FilePath))
                    foreach (var line in File.ReadAllLines(FilePath, Encoding.UTF8))
                    {
                        int i = line.IndexOf('=');
                        if (i > 0) values[line.Substring(0, i).Trim()] = Unescape(line.Substring(i + 1));
                    }
            }
            catch (Exception) { /* unreadable: start empty */ }
            return values;
        }

        static string Escape(string s) => (s ?? "").Replace("\\", "\\\\").Replace("\r", "\\r").Replace("\n", "\\n");

        static string Unescape(string s)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] == '\\' && i + 1 < s.Length)
                {
                    char c = s[++i];
                    sb.Append(c == 'n' ? '\n' : c == 'r' ? '\r' : c);
                }
                else sb.Append(s[i]);
            }
            return sb.ToString();
        }

        public static string Get(string key, string def = "")
        {
            lock (Lock) return Load().TryGetValue(key, out var v) ? v : def;
        }

        public static long GetLong(string key, long def = 0) => long.TryParse(Get(key), out var v) ? v : def;

        public static bool GetBool(string key, bool def) { var v = Get(key); return v == "" ? def : v == "1" || v == "true"; }

        public static void Set(string key, string value) => SetMany(new Dictionary<string, string> { { key, value } });

        public static void Set(string key, long value) => Set(key, value.ToString());

        public static void Set(string key, bool value) => Set(key, value ? "1" : "0");

        /// <summary>value null = remove.</summary>
        public static void SetMany(IDictionary<string, string> changes)
        {
            lock (Lock)
            {
                var d = Load();
                foreach (var kv in changes)
                {
                    if (kv.Value == null) d.Remove(kv.Key); else d[kv.Key] = kv.Value;
                }
                try
                {
                    Directory.CreateDirectory(Dir);
                    var sb = new StringBuilder();
                    foreach (var kv in d) sb.Append(kv.Key).Append('=').Append(Escape(kv.Value)).Append("\r\n");
                    string tmp = FilePath + ".tmp";
                    File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
                    if (File.Exists(FilePath)) File.Replace(tmp, FilePath, null); else File.Move(tmp, FilePath);
                }
                catch (Exception) { /* disk full / locked: keep in memory */ }
            }
        }

        public static void Remove(params string[] keys)
        {
            var d = new Dictionary<string, string>();
            foreach (var k in keys) d[k] = null;
            SetMany(d);
        }

        /// <summary>Portal address, e.g. https://portal.example.com:14135 (no trailing slash). "" = not set up yet.</summary>
        public static string Server => Get("server");
    }
}
