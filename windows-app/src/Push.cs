using System;
using System.Collections;
using System.Collections.Generic;

namespace BaakShoili
{
    /// <summary>Bell notifications on the desktop, same as the Android app (portal app_api.py): a signed-in page
    /// registers this PC once (POST /api/app/device, by app.js) and hands the device token to the app; the app then asks
    /// GET /api/app/notifications?after=&lt;last id&gt; with "Authorization: Bearer &lt;token&gt;" while it runs (also hidden in the tray).</summary>
    static class Push
    {
        public sealed class Item
        {
            public long Id;
            public string Severity, Module, Title, Body, Link, At;
        }

        public sealed class Result
        {
            public bool Ok;            // the portal answered
            public bool Unregistered;  // 401: token no longer valid (device removed / user signed out)
            public long Unread;
            public List<Item> Items = new List<Item>();
        }

        /// <summary>instant (30 s, default) | 5min | off</summary>
        public static string Mode => Settings.Get("push_mode", "instant");

        public static int IntervalMs => Mode == "5min" ? 5 * 60 * 1000 : 30 * 1000;

        public static bool Registered => Settings.Get("push_token").Length > 0;

        public static void Register(string token, string device, string user, string last)
        {
            long.TryParse(last, out var l);
            Settings.SetMany(new Dictionary<string, string>
            {
                { "push_token", token }, { "push_device", device }, { "push_user", user ?? "" },
                { "push_server", Settings.Server }, { "push_last", Math.Max(l, Settings.GetLong("push_last")).ToString() },
            });
        }

        /// <summary>Signed out / device removed: no more checks until a page registers again.</summary>
        public static void Forget(bool alsoDevice = false)
        {
            Settings.Remove("push_token");
            if (alsoDevice) Settings.Remove("push_device", "push_user", "push_last");
        }

        /// <summary>Runs on a worker thread.</summary>
        public static Result Check()
        {
            var res = new Result();
            string token = Settings.Get("push_token"), server = Settings.Get("push_server");
            if (token.Length == 0 || server.Length == 0 || server != Settings.Server) return res;
            long seen = Settings.GetLong("push_last");
            var r = Net.GetJson(server + "/api/app/notifications?after=" + seen, token);
            if (r.Key == 401)
            {
                Forget();
                res.Unregistered = true;
                return res;
            }
            if (r.Key != 200 || r.Value == null) return res;
            res.Ok = true;
            res.Unread = Net.Long(r.Value, "unread");
            long last = Net.Long(r.Value, "last");
            int count = 0;
            if (r.Value.TryGetValue("items", out var raw) && raw is ArrayList list)
            {
                foreach (var o in list)
                {
                    if (!(o is Dictionary<string, object> d)) continue;
                    count++;
                    var it = new Item
                    {
                        Id = Net.Long(d, "id"), Severity = Net.Str(d, "severity", "info"), Module = Net.Str(d, "module"),
                        Title = Net.Str(d, "title"), Body = Net.Str(d, "body"), Link = Net.Str(d, "link", "/notifications"), At = Net.Str(d, "at"),
                    };
                    if (!it.Link.StartsWith("/") || it.Link.StartsWith("//")) it.Link = "/notifications";
                    res.Items.Add(it);
                    seen = Math.Max(seen, it.Id);
                }
            }
            // all shown: continue after the newest id (also read ones); 20 = more waiting, continue after those
            if (count < 20) seen = Math.Max(seen, last);
            Settings.SetMany(new Dictionary<string, string> { { "push_last", seen.ToString() }, { "push_checked", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") } });
            return res;
        }

        public static string Status()
        {
            string mode = Mode == "off" ? "Off" : Mode == "5min" ? "Every 5 minutes" : "Instant (every 30 seconds)";
            string who = Registered ? Settings.Get("push_user") : "not registered yet (sign in once in the app)";
            return "Mode: " + mode + "\nSigned-in user: " + who + "\nLast check: " + Settings.Get("push_checked", "never")
                + "\n\nThe bell's notifications appear as Windows notifications while the app runs, also when it is hidden in the "
                + "notification area (next to the clock). Remove this PC under Account on the portal.";
        }
    }
}
