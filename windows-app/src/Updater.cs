using System;
using System.Diagnostics;
using System.IO;
using System.Net;

namespace BaakShoili
{
    /// <summary>Self-update from the portal (like the agent and the Android app): GET /api/app/version?platform=windows
    /// names the newest Windows installer the portal serves (portal/app/static/app/windows/, copied there by
    /// windows-app/build.sh PUBLISH=1). A higher version code is downloaded, its SHA-256 checked, and the installer runs
    /// silently (/S /UPDATE): it closes this app, replaces the files and starts the app again.</summary>
    static class Updater
    {
        public sealed class Info
        {
            public string Version = "", Sha256 = "", Url = "", Notes = "";
            public int Code;
            public long Size;
        }

        public static string LastStatus = "Not checked yet.";
        static readonly TimeSpan Every = TimeSpan.FromHours(6);

        public static bool Due => !DateTime.TryParse(Settings.Get("upd_checked"), out var t) || DateTime.Now - t > Every;

        /// <summary>Worker thread. null = nothing newer (LastStatus says why).</summary>
        public static Info Check()
        {
            string server = Settings.Server;
            if (server.Length == 0) return null;
            Settings.Set("upd_checked", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            var r = Net.GetJson(server + "/api/app/version?platform=windows");
            if (r.Key == 404) { LastStatus = "This portal has no Windows app to offer (portal older than 3.46.0?)."; return null; }
            if (r.Key != 200 || r.Value == null) { LastStatus = "The portal did not answer (" + (r.Key == 0 ? "offline" : "HTTP " + r.Key) + ")."; return null; }
            var info = new Info
            {
                Version = Net.Str(r.Value, "version"), Code = (int)Net.Long(r.Value, "code"), Sha256 = Net.Str(r.Value, "sha256").ToLowerInvariant(),
                Size = Net.Long(r.Value, "size"), Url = Net.Str(r.Value, "url"), Notes = Net.Str(r.Value, "notes"),
            };
            if (info.Code <= Program.VersionCode || info.Url.Length == 0 || info.Sha256.Length != 64)
            {
                LastStatus = "Up to date: app " + Program.Version + " (portal offers " + (info.Version == "" ? "?" : info.Version) + ").";
                return null;
            }
            LastStatus = "New version " + info.Version + " found.";
            return info;
        }

        /// <summary>Worker thread: downloads and checks the installer. Returns its path or null.</summary>
        public static string Download(Info info)
        {
            string dir = Path.Combine(Path.GetTempPath(), "BaakSHOILI-update");
            Directory.CreateDirectory(dir);
            string file = Path.Combine(dir, "BaakSHOILI-Setup-" + info.Version + ".exe");
            string url = info.Url.StartsWith("/") ? Settings.Server + info.Url : info.Url;
            if (!url.StartsWith(Settings.Server + "/")) { LastStatus = "Refused: the download is not on this portal."; return null; }
            try
            {
                var req = Net.Request(url);
                req.Timeout = 60000;
                using (var resp = req.GetResponse())
                using (var src = resp.GetResponseStream())
                using (var dst = File.Create(file))
                    src.CopyTo(dst);
                byte[] data = File.ReadAllBytes(file);
                if (Net.Sha256Hex(data) != info.Sha256 || (info.Size > 0 && data.Length != info.Size))
                {
                    File.Delete(file);
                    LastStatus = "Download of " + info.Version + " was damaged (SHA-256 differs); trying again later.";
                    return null;
                }
                return file;
            }
            catch (Exception e) when (e is WebException || e is IOException)
            {
                LastStatus = "Download failed: " + e.Message;
                return null;
            }
        }

        /// <summary>UI thread. The installer waits for this app to close.</summary>
        public static bool Install(string file)
        {
            try
            {
                Process.Start(new ProcessStartInfo(file, "/S /UPDATE") { UseShellExecute = true });
                return true;
            }
            catch (Exception e)
            {
                LastStatus = "Could not start the installer: " + e.Message;
                return false;
            }
        }
    }
}
