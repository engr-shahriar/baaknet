using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Web.Script.Serialization;

namespace BaakShoili
{
    /// <summary>HTTP for the background work (notifications, updates). A portal with a self-signed certificate is
    /// accepted only when the user trusted that exact certificate once (SHA-256 pin per host:port, like the Android app).</summary>
    static class Net
    {
        public static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 8 << 20 };

        static Net()
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; // + TLS 1.3
        }

        public static string Sha256Hex(byte[] data)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
        }

        public static string HostPort(Uri u) => u.Host.ToLowerInvariant() + ":" + u.Port;

        public static string Pin(Uri u) => Settings.Get("pin:" + HostPort(u));

        public static void SetPin(Uri u, string sha256) => Settings.Set("pin:" + HostPort(u), sha256);

        static bool Check(Uri u, X509Certificate cert, SslPolicyErrors errors)
        {
            if (errors == SslPolicyErrors.None) return true;
            if (cert == null) return false;
            string pin = Pin(u);
            return pin.Length > 0 && pin == Sha256Hex(cert.GetRawCertData());
        }

        public static HttpWebRequest Request(string url, string method = "GET")
        {
            var u = new Uri(url);
            var r = (HttpWebRequest)WebRequest.Create(u);
            r.Method = method;
            r.UserAgent = "BaakSHOILI-Windows/" + Program.Version;
            r.Timeout = 20000;
            r.ReadWriteTimeout = 30000;
            r.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            r.ServerCertificateValidationCallback = (s, cert, chain, errors) => Check(u, cert, errors);
            return r;
        }

        /// <summary>GET a JSON object. Returns (status, object); status 0 = no answer (offline).</summary>
        public static KeyValuePair<int, Dictionary<string, object>> GetJson(string url, string bearer = null)
        {
            var r = Request(url);
            r.Accept = "application/json";
            if (bearer != null) r.Headers["Authorization"] = "Bearer " + bearer;
            try
            {
                using (var resp = (HttpWebResponse)r.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    return new KeyValuePair<int, Dictionary<string, object>>((int)resp.StatusCode, Json.Deserialize<Dictionary<string, object>>(sr.ReadToEnd()));
            }
            catch (WebException e) when (e.Response is HttpWebResponse hr)
            {
                int code = (int)hr.StatusCode;
                hr.Dispose();
                return new KeyValuePair<int, Dictionary<string, object>>(code, null);
            }
            catch (Exception)
            {
                return new KeyValuePair<int, Dictionary<string, object>>(0, null);
            }
        }

        public static string Str(Dictionary<string, object> d, string k, string def = "") =>
            d != null && d.TryGetValue(k, out var v) && v != null ? Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) : def;

        public static long Long(Dictionary<string, object> d, string k, long def = 0) =>
            long.TryParse(Str(d, k), out var v) ? v : def;
    }
}
