using System;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace BaakShoili
{
    /// <summary>Start-up. One copy per Windows user: a second start (Start menu, baaksal:// link from the browser after
    /// Google sign-in, the installer's --quit) hands its command line to the running copy over a named pipe and ends.
    /// Command line: (none) = open the window; --tray = start hidden in the notification area (Windows sign-in);
    /// baaksal://auth?code=... = finish Google sign-in; --quit = close the running copy (installer); --updated = after a self-update.</summary>
    static class Program
    {
        public static readonly string Version = typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        public static int VersionCode
        {
            get
            {
                var p = Version.Split('.');
                int n(int i) => p.Length > i && int.TryParse(p[i], out var v) ? v : 0;
                return n(0) * 10000 + n(1) * 100 + n(2);
            }
        }

        static readonly string Id = "BaakSHOILI-" + Environment.UserName.Replace('\\', '_');
        public static string ExePath => Assembly.GetExecutingAssembly().Location;

        [STAThread]
        static void Main(string[] args)
        {
            string cmd = string.Join(" ", args).Trim();
            using (var mutex = new Mutex(true, "Local\\" + Id, out bool first))
            {
                if (!first)
                {
                    Send(cmd.Length == 0 ? "--show" : cmd);
                    return;
                }
                if (cmd == "--quit") return;
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += (s, e) => Log("ui error: " + e.Exception);
                Startup.RegisterProtocol();
                var form = new MainForm(cmd);
                new Thread(() => Listen(form)) { IsBackground = true, Name = "pipe" }.Start();
                Application.Run(form);
                GC.KeepAlive(mutex);
            }
        }

        static void Send(string cmd)
        {
            for (int i = 0; i < 10; i++)
            {
                try
                {
                    using (var c = new NamedPipeClientStream(".", Id, PipeDirection.Out))
                    {
                        c.Connect(1000);
                        var b = Encoding.UTF8.GetBytes(cmd);
                        c.Write(b, 0, b.Length);
                        return;
                    }
                }
                catch (Exception) { Thread.Sleep(300); }
            }
        }

        static void Listen(MainForm form)
        {
            while (true)
            {
                try
                {
                    var sec = new PipeSecurity();  // only this Windows user may talk to the running app
                    sec.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance, AccessControlType.Allow));
                    using (var s = new NamedPipeServerStream(Id, PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.None, 4096, 4096, sec))
                    {
                        s.WaitForConnection();
                        var ms = new MemoryStream();
                        var buf = new byte[4096];
                        int n;
                        while ((n = s.Read(buf, 0, buf.Length)) > 0 && ms.Length < 65536) ms.Write(buf, 0, n);
                        string cmd = Encoding.UTF8.GetString(ms.ToArray());
                        form.BeginInvoke(new Action(() => form.Command(cmd)));
                    }
                }
                catch (Exception e)
                {
                    Log("pipe: " + e.Message);
                    Thread.Sleep(1000);
                }
            }
        }

        public static void Log(string line)
        {
            try
            {
                Directory.CreateDirectory(Settings.Dir);
                string f = Path.Combine(Settings.Dir, "app.log");
                if (File.Exists(f) && new FileInfo(f).Length > 512 * 1024) File.Delete(f);
                File.AppendAllText(f, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + line + "\r\n");
            }
            catch (Exception) { /* ignore */ }
        }
    }
}
