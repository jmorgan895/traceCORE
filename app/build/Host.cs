// traceCORE.exe - the app. Sits at the root of the tool drive next to traceCORE\ (the app files) and Reports\.
//   traceCORE.exe                    the app window: the designed screens (traceCORE\ui) in Edge WebView2, connected
//                                    to the engine (traceCORE\UI-Bridge.ps1) that runs inside this process
//   traceCORE.exe --worker <script>  a long job (incident trace, preflight) with no window, so it keeps running
//                                    when the window closes; Task Manager shows it as traceCORE
//   traceCORE.exe --window <script>  one of the current windows (health check, usage, evidence, case timeline ...)
// On start it asks for administrator rights (continues with limited coverage if declined), keeps every temporary
// file on the drive, clears the downloaded-from-internet marker on its own files, and checks every app file against
// traceCORE\PACKAGE-SHA256.json; it does not start if one was changed. Nothing is installed on the computer.
// Built by build\Build-Release.ps1 (or on Linux with mcs) for .NET Framework 4.6.2+, C# 5.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

[assembly: AssemblyTitle("traceCORE")]
[assembly: AssemblyDescription("Portable IT health, usage and incident evidence tool")]
[assembly: AssemblyCompany("Elemental Enterprise")]
[assembly: AssemblyProduct("traceCORE")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Elemental Enterprise")]
[assembly: AssemblyVersion("7.5.0.0")]
[assembly: AssemblyFileVersion("7.5.0.0")]
[assembly: AssemblyInformationalVersion("7.5")]

namespace TraceCore
{
    internal static class Program
    {
        internal const string AppVersion = "7.5.0";   // keep in step with AssemblyVersion above and edition.json
        internal static string DataRoot;   // the drive root (traceCORE.exe, Reports, Cases, case)
        internal static string AppRoot;    // traceCORE\ (scripts, tools, ui)
        internal static string LogPath;
        internal static bool Hosted;       // 7.2.1: running inside Windows PowerShell (traceCORE\Launch-App.ps1), not as traceCORE.exe
        internal static string ExePath;    // traceCORE.exe on the drive (its icon, signature and internet marker)

        // Shared start-up for both ways in. Writes the first log line before anything else can fail.
        internal static void Init(string dataRoot)
        {
            // Keep a drive root as "E:\" (not "E:", which Windows reads as "the current folder on E:").
            DataRoot = Path.GetFullPath(dataRoot.EndsWith("\\") || dataRoot.EndsWith(":") ? dataRoot.TrimEnd('\\') + "\\" : dataRoot);
            AppRoot = Path.Combine(DataRoot, "traceCORE");
            if (!File.Exists(Path.Combine(AppRoot, "UI-Bridge.ps1")) && File.Exists(Path.Combine(DataRoot, "UI-Bridge.ps1"))) { AppRoot = DataRoot; }
            ExePath = Hosted ? Path.Combine(DataRoot, "traceCORE.exe") : Application.ExecutablePath;
            try { Directory.CreateDirectory(Path.Combine(DataRoot, @"Reports\_logs")); } catch (Exception ex) { Log("could not create Reports\\_logs: " + ex.Message); }
            LogPath = Path.Combine(DataRoot, @"Reports\_logs\traceCORE-app.log");
            Log("---- traceCORE " + AppVersion + " " + (Hosted ? "(inside Windows PowerShell)" : "(traceCORE.exe)") + " on " + Environment.MachineName + ", Windows " + Environment.OSVersion.Version + ", .NET " + Environment.Version + ", " + (Environment.Is64BitProcess ? "64" : "32") + "-bit, data " + DataRoot);
            AppDomain.CurrentDomain.AssemblyResolve += ResolveFromBin;
            // Any error the app does not handle is written to the log and shown, never a silent exit.
            AppDomain.CurrentDomain.UnhandledException += (s, e) => { Log("unhandled: " + e.ExceptionObject); Fail("traceCORE stopped because of an error:" + Environment.NewLine + Environment.NewLine + ((e.ExceptionObject is Exception) ? ((Exception)e.ExceptionObject).Message : "" + e.ExceptionObject) + Environment.NewLine + Environment.NewLine + "Details are in Reports\\_logs\\traceCORE-app.log."); };
            try { Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException); } catch { }
            Application.ThreadException += (s, e) => { Log("window error: " + e.Exception); Fail("traceCORE hit an error:" + Environment.NewLine + Environment.NewLine + e.Exception.Message + Environment.NewLine + Environment.NewLine + "Details are in Reports\\_logs\\traceCORE-app.log."); };
            try { NativeMethods.SetCurrentProcessExplicitAppUserModelID("ElementalEnterprise.traceCORE"); } catch { }
            // Sharp text on high-resolution screens (the signed Windows build also sets this in its manifest).
            try { if (!NativeMethods.SetProcessDpiAwarenessContext(new IntPtr(-4))) { NativeMethods.SetProcessDPIAware(); } } catch { try { NativeMethods.SetProcessDPIAware(); } catch { } }
            try { Application.EnableVisualStyles(); } catch { }
            try { Application.SetCompatibleTextRenderingDefault(false); } catch { }
        }

        // Entry used by traceCORE\Launch-App.ps1: the same app and screens, hosted by Windows PowerShell.
        internal static string LastError;
        internal static string RawRoot;    // the folder exactly as the launcher gave it (used by the log if Init fails)
        internal static int RunHosted(string dataRoot)
        {
            Hosted = true; RawRoot = dataRoot;
            string stage = "start-up";
            try
            {
                Log("hosted: called with \"" + dataRoot + "\"");
                stage = "start-up checks"; Init(dataRoot);
                stage = "opening the app"; return StartApp(true);
            }
            catch (Exception ex)
            {
                LastError = stage + ": " + ex.ToString();
                Log("failed during " + stage + ": " + ex);
                Fail("traceCORE could not start (" + stage + "):" + Environment.NewLine + Environment.NewLine + ex.GetType().Name + ": " + ex.Message + Environment.NewLine + Environment.NewLine + "Details are in Reports\\_logs\\traceCORE-app.log on the drive.");
                return 1;
            }
        }

        [STAThread]
        private static int Main(string[] args)
        {
            Init(AppDomain.CurrentDomain.BaseDirectory);

            string mode = args.Length > 0 ? args[0] : "";
            try
            {
                if (mode == "--worker" || mode == "--window")
                {
                    if (args.Length < 2) { return 2; }
                    string script = args[1];
                    if (!IsInside(script, AppRoot)) { Log("refused script outside the app folder: " + script); return 3; }
                    string[] rest = new string[args.Length - 2];
                    Array.Copy(args, 2, rest, 0, rest.Length);
                    return Engine.RunScript(script, rest, mode == "--window");
                }
                return StartApp(Array.IndexOf(args, "--limited") >= 0);
            }
            catch (Exception ex)
            {
                Log("failed: " + ex);
                Fail("traceCORE could not start: " + ex.Message);
                return 1;
            }
        }

        private static int StartApp(bool limited)
        {
            Log("start " + Environment.MachineName + " admin=" + IsAdmin() + " app=" + AppRoot);
            if (!IsAdmin() && !limited && !Hosted)
            {
                try
                {
                    ProcessStartInfo up = new ProcessStartInfo(Application.ExecutablePath);
                    up.UseShellExecute = true; up.Verb = "runas"; up.WorkingDirectory = DataRoot;
                    Process.Start(up);
                    Log("relaunched as administrator");
                    return 0;
                }
                catch (Win32Exception ex)
                {
                    Log(ex.NativeErrorCode == 1223 ? "administrator rights declined; limited coverage" : "elevation failed: " + ex.Message);
                }
            }
            if (!File.Exists(Path.Combine(AppRoot, "UI-Bridge.ps1"))) { Fail("The traceCORE folder is missing next to this program. Copy the whole package, not just traceCORE.exe."); return 3; }

            // Temporary files stay on the drive (one folder per session; folders older than two days are removed).
            string tempRoot = Path.Combine(DataRoot, @"Reports\_temp");
            Directory.CreateDirectory(tempRoot);
            Log("temp folder " + tempRoot);
            string[] olds = new string[0]; try { olds = Directory.GetDirectories(tempRoot); } catch { }
            foreach (string d in olds)
            {
                if (Path.GetFileName(d).Equals("webview2", StringComparison.OrdinalIgnoreCase)) { continue; }
                try { if (Directory.GetLastWriteTime(d) < DateTime.Now.AddDays(-2)) { Directory.Delete(d, true); } } catch { }
            }
            string temp = Path.Combine(tempRoot, "s" + Guid.NewGuid().ToString("N").Substring(0, 10));
            Directory.CreateDirectory(temp);
            Environment.SetEnvironmentVariable("RAR_ROOT", AppRoot.TrimEnd('\\') + "\\");
            Environment.SetEnvironmentVariable("RAR_DATA", DataRoot.TrimEnd('\\') + "\\");
            Environment.SetEnvironmentVariable("RAR_TMP", temp);
            // Hosted: jobs and the current windows run through Windows PowerShell too (UI-Bridge falls back when this is empty).
            Environment.SetEnvironmentVariable("RAR_HOST_EXE", Hosted ? null : Application.ExecutablePath);
            Environment.SetEnvironmentVariable("RAR_LAUNCHER", Hosted ? "app-powershell" : "app");
            Environment.SetEnvironmentVariable("RAR_PORTABLE", "1");
            Environment.SetEnvironmentVariable("TEMP", temp);
            Environment.SetEnvironmentVariable("TMP", temp);

            // 7.2.1: something on screen at once - the file check reads ~250 MB from the drive and takes a few seconds.
            SplashForm splash = null;
            try { splash = new SplashForm(); splash.Show(); splash.Activate(); splash.Set(2, "Starting"); }
            catch (Exception ex) { Log("splash: " + ex.Message); splash = null; }
            try { return StartChecked(splash); }
            finally { try { if (splash != null && !splash.IsDisposed) { splash.Close(); splash.Dispose(); } } catch { } }
        }

        private static int StartChecked(SplashForm splash)
        {
            int unblocked = 0;
            if (splash != null) { splash.Set(4, "Preparing the drive"); }
            foreach (string f in SafeFiles(AppRoot)) { unblocked += Unblock(f); }
            unblocked += Unblock(ExePath);
            Log("internet marker removed from " + unblocked + " files");

            string problem;
            Log("checking the app files");
            int verified = Integrity.Check(AppRoot, out problem, (done, total) => { if (splash != null) { splash.Set(8 + 72.0 * done / Math.Max(1, total), "Checking the app files (" + done + " of " + total + ")"); } });
            if (problem != null && Environment.GetEnvironmentVariable("RAR_ALLOW_CHANGED") != "1")
            {
                Log("integrity check failed: " + problem);
                try { if (splash != null) { splash.Hide(); } } catch { }
                Fail("traceCORE will not start because its own files do not match this build:" + Environment.NewLine + Environment.NewLine + problem + Environment.NewLine + Environment.NewLine +
                     "Copy the whole build onto the drive again (Reports, Cases and case on the drive are not affected). The list of files is in traceCORE\\PACKAGE-SHA256.json.");
                return 4;
            }
            string signer = Integrity.SignerOf(ExePath);
            Environment.SetEnvironmentVariable("RAR_VERIFIED", (signer != null ? "Signed by " + signer + " \u00B7 " : "Not signed (development build) \u00B7 ") + verified + " files verified");
            Log("verified " + verified + " files; signer " + (signer ?? "none"));

            Log("opening the window");
            if (splash != null) { splash.Set(84, "Opening the window"); }
            AppWindow w = new AppWindow(splash);
            Application.Run(w);
            return 0;
        }

        private static Assembly ResolveFromBin(object sender, ResolveEventArgs e)
        {
            try
            {
                string name = new AssemblyName(e.Name).Name + ".dll";
                string p = Path.Combine(Path.Combine(AppRoot, "bin"), name);
                if (File.Exists(p)) { return Assembly.LoadFrom(p); }
            }
            catch { }
            return null;
        }
        internal static bool IsInside(string path, string root)
        {
            try { return Path.GetFullPath(path).StartsWith(Path.GetFullPath(root).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase); } catch { return false; }
        }
        internal static bool IsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); } catch { return false; }
        }
        internal static IEnumerable<string> SafeFiles(string dir)
        {
            string[] files = new string[0], dirs = new string[0];
            try { files = Directory.GetFiles(dir); } catch { }
            try { dirs = Directory.GetDirectories(dir); } catch { }
            foreach (string f in files) { yield return f; }
            foreach (string d in dirs) { foreach (string f in SafeFiles(d)) { yield return f; } }
        }
        private static int Unblock(string file)
        {
            try { if (NativeMethods.DeleteFile(file + ":Zone.Identifier")) { return 1; } } catch { }
            return 0;
        }
        internal static void Fail(string text)
        {
            // Always in front (there may be no traceCORE window to sit on yet).
            try { MessageBox.Show(text, "traceCORE", MessageBoxButtons.OK, MessageBoxIcon.Error, MessageBoxDefaultButton.Button1, MessageBoxOptions.DefaultDesktopOnly); }
            catch { try { MessageBox.Show(text, "traceCORE", MessageBoxButtons.OK, MessageBoxIcon.Error); } catch { } }
        }
        // 7.2.1: never loses a line - the drive's log (even before start-up has worked out the folders), else the
        // computer's temp folder. Opened with sharing so the launcher or an antivirus scan holding it does not matter.
        internal static void Log(string text)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  [" + SafePid() + "] " + text + Environment.NewLine;
            List<string> targets = new List<string>();
            if (LogPath != null) { targets.Add(LogPath); }
            if (RawRoot != null) { try { targets.Add(Path.Combine(RawRoot, @"Reports\_logs\traceCORE-app.log")); } catch { } }
            try { targets.Add(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"Reports\_logs\traceCORE-app.log")); } catch { }
            foreach (string t in targets)
            {
                for (int i = 0; i < 3; i++)
                {
                    try
                    {
                        using (FileStream fs = new FileStream(t, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                        { byte[] b = Encoding.UTF8.GetBytes(line); fs.Write(b, 0, b.Length); }
                        return;
                    }
                    catch { Thread.Sleep(50); }
                }
            }
            try { File.AppendAllText(Path.Combine(Path.GetTempPath(), "traceCORE-app.log"), line); } catch { }
        }
        private static string SafePid() { try { return Process.GetCurrentProcess().Id.ToString(); } catch { return "?"; } }
    }

    // Every app file listed in PACKAGE-SHA256.json must be present and unchanged. Case inputs, settings and tools
    // the examiner links later are not part of the build and are not checked here (linked tools have their own checks).
    internal static class Integrity
    {
        internal static int Check(string appRoot, out string problem) { return Check(appRoot, out problem, null); }
        internal static int Check(string appRoot, out string problem, Action<int, int> progress)
        {
            problem = null;
            string man = Path.Combine(appRoot, "PACKAGE-SHA256.json");
            if (!File.Exists(man)) { problem = "PACKAGE-SHA256.json is missing."; return 0; }
            Dictionary<string, string> list = new Dictionary<string, string>();
            try
            {
                // A flat JSON object of "relative/path": "sha256" pairs, written by the build.
                foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(man), "\"((?:[^\"\\\\]|\\\\.)*)\"\\s*:\\s*\"([0-9a-fA-F]{64})\""))
                { list[Json.Unescape(m.Groups[1].Value)] = m.Groups[2].Value; }
                if (list.Count == 0) { problem = "PACKAGE-SHA256.json lists no files."; return 0; }
            }
            catch (Exception ex) { problem = "PACKAGE-SHA256.json could not be read: " + ex.Message; return 0; }
            List<string> bad = new List<string>();
            int ok = 0, seen = 0;
            foreach (KeyValuePair<string, string> kv in list)
            {
                seen++; if (progress != null && (seen % 4 == 0 || seen == list.Count)) { try { progress(seen, list.Count); } catch { } }
                string rel = kv.Key.Replace('/', '\\');
                if (Skip(rel)) { continue; }
                string p = Path.Combine(appRoot, rel);
                if (!File.Exists(p)) { bad.Add("missing: " + rel); continue; }
                if (!string.Equals(Sha256(p), kv.Value, StringComparison.OrdinalIgnoreCase)) { bad.Add("changed: " + rel); continue; }
                ok++;
            }
            if (bad.Count > 0) { problem = string.Join(Environment.NewLine, bad.GetRange(0, Math.Min(12, bad.Count)).ToArray()) + (bad.Count > 12 ? Environment.NewLine + "... and " + (bad.Count - 12) + " more" : ""); }
            return ok;
        }
        private static bool Skip(string rel)
        {
            string r = rel.ToLowerInvariant();
            return r == "settings.json" || r == @"addons\tools.local.json" || r.StartsWith(@"addons\tools\") || r.StartsWith(@"case\") || r.StartsWith(@"runtime\") || Path.GetFileName(r).StartsWith("._");
        }
        internal static string Sha256(string path)
        {
            using (SHA256 h = SHA256.Create())
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                return BitConverter.ToString(h.ComputeHash(fs)).Replace("-", "");
            }
        }
        internal static string SignerOf(string path)
        {
            try
            {
                System.Security.Cryptography.X509Certificates.X509Certificate c = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(path);
                System.Security.Cryptography.X509Certificates.X509Certificate2 c2 = new System.Security.Cryptography.X509Certificates.X509Certificate2(c);
                string n = c2.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false);
                return string.IsNullOrEmpty(n) ? null : n;
            }
            catch { return null; }
        }
    }

    // PowerShell inside this process: one runspace for the window's commands, one per worker or classic window.
    internal static class Engine
    {
        // 7.2.1: a small pool of engine runspaces, so a slow command (reading the Reports folder, starting a job) no
        // longer holds up the quick ones (progress, preflight status) - buttons answer at once. Each runspace loads
        // UI-Bridge.ps1; the commands keep no state between calls.
        private static readonly Stack<Runspace> idle = new Stack<Runspace>();
        private static int created;
        private const int PoolSize = 3;
        private static readonly object gate = new object();

        private static InitialSessionState NewState()
        {
            InitialSessionState iss = InitialSessionState.CreateDefault();
            iss.ExecutionPolicy = Microsoft.PowerShell.ExecutionPolicy.Bypass;
            return iss;
        }

        private static Runspace NewBridge()
        {
            Runspace rs = RunspaceFactory.CreateRunspace(NewState());
            rs.ApartmentState = ApartmentState.STA;
            rs.Open();
            using (PowerShell ps = PowerShell.Create())
            {
                ps.Runspace = rs;
                ps.AddScript("$ErrorActionPreference='Stop'; . '" + Path.Combine(Program.AppRoot, "UI-Bridge.ps1").Replace("'", "''") + "'; $null=Start-RarLog 'AppWindow'; Register-RarWindowErrors");
                ps.Invoke();
                if (ps.HadErrors) { Program.Log("bridge load: " + ErrorsOf(ps)); }
            }
            return rs;
        }

        private static Runspace Take()
        {
            lock (gate)
            {
                while (true)
                {
                    if (idle.Count > 0) { return idle.Pop(); }
                    if (created < PoolSize) { created++; break; }
                    Monitor.Wait(gate);
                }
            }
            try { return NewBridge(); }
            catch { lock (gate) { created--; Monitor.PulseAll(gate); } throw; }
        }
        private static void Give(Runspace rs, bool broken)
        {
            lock (gate)
            {
                if (broken) { try { rs.Dispose(); } catch { } created--; }
                else { idle.Push(rs); }
                Monitor.PulseAll(gate);
            }
        }

        // Started with the window so the first click does not wait for the engine to load.
        internal static void Warm() { try { Give(Take(), false); } catch (Exception ex) { Program.Log("engine warm-up: " + ex.Message); } }

        internal static string Call(string cmd, string argsJson)
        {
            Runspace rs = Take();
            bool broken = false;
            try
            {
                using (PowerShell ps = PowerShell.Create())
                {
                    ps.Runspace = rs;
                    ps.AddCommand("Invoke-UiCommand").AddParameter("Name", cmd).AddParameter("ArgsJson", argsJson ?? "{}");
                    var r = ps.Invoke();
                    if (r.Count > 0 && r[r.Count - 1] != null) { return r[r.Count - 1].ToString(); }
                    return "{\"ok\":false,\"error\":" + Json(ErrorsOf(ps) ?? "No answer from the engine.") + "}";
                }
            }
            catch { broken = rs.RunspaceStateInfo.State != RunspaceState.Opened; throw; }
            finally { Give(rs, broken); }
        }

        internal static int RunScript(string script, string[] rest, bool window)
        {
            using (Runspace rs = RunspaceFactory.CreateRunspace(NewState()))
            {
                rs.ApartmentState = ApartmentState.STA;
                rs.ThreadOptions = PSThreadOptions.UseCurrentThread;
                rs.Open();
                using (PowerShell ps = PowerShell.Create())
                {
                    ps.Runspace = rs;
                    ps.AddCommand(script);
                    for (int i = 0; i < rest.Length; i++)
                    {
                        string a = rest[i];
                        if (a.StartsWith("-") && a.Length > 1)
                        {
                            string name = a.Substring(1);
                            if (i + 1 < rest.Length && !rest[i + 1].StartsWith("-")) { ps.AddParameter(name, rest[i + 1]); i++; }
                            else { ps.AddParameter(name, true); }
                        }
                        else { ps.AddArgument(a); }
                    }
                    try { ps.Invoke(); }
                    catch (Exception ex) { Program.Log((window ? "window " : "worker ") + Path.GetFileName(script) + " stopped: " + ex.Message); if (window) { Program.Fail(ex.Message); } return 1; }
                    string err = ErrorsOf(ps);
                    if (err != null) { Program.Log((window ? "window " : "worker ") + Path.GetFileName(script) + " errors: " + err); }
                    return 0;
                }
            }
        }

        private static string ErrorsOf(PowerShell ps)
        {
            if (ps.Streams.Error.Count == 0) { return null; }
            StringBuilder sb = new StringBuilder();
            foreach (ErrorRecord e in ps.Streams.Error) { if (sb.Length > 0) { sb.Append(" | "); } sb.Append(e.ToString()); if (sb.Length > 2000) { break; } }
            return sb.ToString();
        }
        internal static string Json(string s) { return TraceCore.Json.Quote(s); }
    }

    // The window: the designed screens in WebView2. Messages from the page are {id, cmd, args}; answers go back with the same id.
    // 7.2.1: the loading screen - icon, name, a real progress bar (fed by the file check) and what it is doing.
    internal sealed class SplashForm : Form
    {
        private double pct; private string note = "";
        private Image art; private float k = 1f;
        internal SplashForm()
        {
            try { using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) { k = Math.Max(1f, g.DpiX / 96f); } } catch { }
            FormBorderStyle = FormBorderStyle.None; StartPosition = FormStartPosition.CenterScreen; ShowInTaskbar = true; Text = "traceCORE";
            BackColor = Color.White; DoubleBuffered = true;
            Size = new Size((int)(440 * k), (int)(330 * k));
            try { Icon = Icon.ExtractAssociatedIcon(Program.ExePath); } catch { }
            try { string png = Path.Combine(Program.AppRoot, @"ui\img\tc-icon.png"); if (File.Exists(png)) { using (FileStream fs = new FileStream(png, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) { art = Image.FromStream(fs); } } } catch { }
            if (art == null) { try { art = Icon.ExtractAssociatedIcon(Program.ExePath).ToBitmap(); } catch { } }
        }
        internal void Set(double percent, string text)
        {
            pct = Math.Max(pct, Math.Min(100, percent)); note = text ?? "";
            if (IsDisposed) { return; }
            Invalidate(); Update(); Application.DoEvents();
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics; g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias; g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
            int W = ClientSize.Width, H = ClientSize.Height; float s = k;
            using (Pen border = new Pen(Color.FromArgb(214, 214, 220), 1f)) { g.DrawRectangle(border, 0, 0, W - 1, H - 1); }
            int ic = (int)(112 * s);
            if (art != null) { g.DrawImage(art, (W - ic) / 2, (int)(34 * s), ic, ic); }
            using (Font f1 = new Font("Segoe UI Semibold", 17f)) using (Font f2 = new Font("Segoe UI", 8.5f)) using (Font f3 = new Font("Segoe UI", 9f))
            using (SolidBrush ink = new SolidBrush(Color.FromArgb(28, 28, 30))) using (SolidBrush grey = new SolidBrush(Color.FromArgb(99, 99, 102)))
            {
                StringFormat c = new StringFormat(); c.Alignment = StringAlignment.Center;
                float y = 34 * s + ic + 12 * s;
                g.DrawString("traceCORE", f1, ink, new RectangleF(0, y, W, 40 * s), c);
                g.DrawString("by Elemental Enterprise", f2, grey, new RectangleF(0, y + 34 * s, W, 20 * s), c);
                float bx = 48 * s, bw = W - 96 * s, by = H - 58 * s, bh = 6 * s;
                using (SolidBrush track = new SolidBrush(Color.FromArgb(229, 229, 234))) { FillRound(g, track, bx, by, bw, bh); }
                using (SolidBrush fill = new SolidBrush(Color.FromArgb(10, 108, 219))) { if (pct > 0) { FillRound(g, fill, bx, by, (float)Math.Max(bh, bw * pct / 100.0), bh); } }
                g.DrawString(note, f3, grey, new RectangleF(bx, by + 12 * s, bw, 20 * s), c);
            }
        }
        private static void FillRound(Graphics g, Brush b, float x, float y, float w, float h)
        {
            using (System.Drawing.Drawing2D.GraphicsPath p = new System.Drawing.Drawing2D.GraphicsPath())
            {
                float r = h; p.AddArc(x, y, r, r, 90, 180); p.AddArc(x + w - r, y, r, r, 270, 180); p.CloseFigure(); g.FillPath(b, p);
            }
        }
    }

    internal sealed class AppWindow : Form
    {
        private WebView2 web;
        private string statePath;

        private SplashForm splash;
        private bool revealed;
        internal AppWindow() : this(null) { }
        internal AppWindow(SplashForm sp)
        {
            splash = sp;
            // 7.2.1: the window stays invisible until the page has drawn, so the loading screen hands over to a
            // finished screen instead of a white box (8 s safety net).
            if (splash != null) { Opacity = 0; System.Windows.Forms.Timer t = new System.Windows.Forms.Timer(); t.Interval = 8000; t.Tick += (s2, e2) => { t.Stop(); Reveal(); }; t.Start(); }
            Text = "traceCORE";
            try { Icon = Icon.ExtractAssociatedIcon(Program.ExePath); } catch { }
            // 7.2.1: sized in screen-independent units (a 1320-pixel window was only 880 wide at 150% scaling, which
            // squeezed the screens). Opens the way it was last left; the first time it opens maximized on laptop-size
            // screens and at 1400 x 900 on large ones.
            StartPosition = FormStartPosition.CenterScreen;
            Rectangle wa = Screen.PrimaryScreen.WorkingArea;
            float scale = 1f; try { using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) { scale = Math.Max(1f, g.DpiX / 96f); } } catch { }
            Size = new Size(Math.Min((int)(1400 * scale), wa.Width - 40), Math.Min((int)(900 * scale), wa.Height - 40));
            MinimumSize = new Size((int)(960 * scale), (int)(640 * scale));
            statePath = Path.Combine(Program.DataRoot, @"Reports\_logs\window-state.txt");
            bool max = wa.Width < 1600 * scale || wa.Height < 1000 * scale;
            try
            {
                if (File.Exists(statePath))
                {
                    string[] p = File.ReadAllText(statePath).Trim().Split(',');
                    if (p.Length >= 3) { max = p[0] == "max"; int w = int.Parse(p[1]), h = int.Parse(p[2]); if (w >= MinimumSize.Width && h >= MinimumSize.Height && w <= wa.Width && h <= wa.Height) { Size = new Size(w, h); } }
                }
            }
            catch { }
            if (max) { WindowState = FormWindowState.Maximized; }
            FormClosing += (s, e) =>
            {
                try { Size n = WindowState == FormWindowState.Normal ? Size : RestoreBounds.Size; File.WriteAllText(statePath, (WindowState == FormWindowState.Maximized ? "max" : "normal") + "," + n.Width + "," + n.Height); } catch { }
            };
            BackColor = Color.FromArgb(242, 242, 247);
            web = new WebView2();
            web.Dock = DockStyle.Fill;
            web.DefaultBackgroundColor = Color.FromArgb(242, 242, 247);
            Controls.Add(web);
            ThreadPool.QueueUserWorkItem(_ => Engine.Warm());
            Load += async (s, e) => await Start();
        }

        private void Reveal()
        {
            if (revealed) { return; }
            revealed = true; Opacity = 1; Activate();
            if (splash != null) { try { splash.Set(100, "Ready"); splash.Close(); splash.Dispose(); } catch { } splash = null; }
        }

        private async Task Start()
        {
            try
            {
                string loader = Path.Combine(Path.Combine(Program.AppRoot, "bin"), Environment.Is64BitProcess ? "x64" : "x86");
                if (Directory.Exists(loader)) { CoreWebView2Environment.SetLoaderDllFolderPath(loader); }
                string profile = Path.Combine(Program.DataRoot, @"Reports\_temp\webview2");
                CoreWebView2EnvironmentOptions opt = new CoreWebView2EnvironmentOptions("--disable-features=msSmartScreenProtection --no-first-run");
                // Self-contained: a fixed-version WebView2 runtime in traceCORE\runtime\webview2 is used when present,
                // so the app does not depend on what is installed on the computer; otherwise Windows' own runtime.
                string fixedRt = Path.Combine(Program.AppRoot, @"runtime\webview2");
                bool useFixed = File.Exists(Path.Combine(fixedRt, "msedgewebview2.exe"));
                if (splash != null) { splash.Set(88, "Starting the display engine"); }
                CoreWebView2Environment env;
                try { env = await CoreWebView2Environment.CreateAsync(useFixed ? fixedRt : null, profile, opt); }
                catch (Exception fx) { if (!useFixed) { throw; } Program.Log("bundled WebView2 runtime failed (" + fx.Message + "); using the one in Windows"); env = await CoreWebView2Environment.CreateAsync(null, profile, opt); }
                await web.EnsureCoreWebView2Async(env);
                CoreWebView2 core = web.CoreWebView2;
                bool dev = Environment.GetEnvironmentVariable("RAR_DEV") == "1";
                core.Settings.AreDevToolsEnabled = dev;
                core.Settings.AreDefaultContextMenusEnabled = dev;
                core.Settings.IsStatusBarEnabled = false;
                core.Settings.AreBrowserAcceleratorKeysEnabled = dev;
                core.SetVirtualHostNameToFolderMapping("app.tracecore", Path.Combine(Program.AppRoot, "ui"), CoreWebView2HostResourceAccessKind.Deny);
                core.NavigationStarting += (s, e) => { if (!e.Uri.StartsWith("https://app.tracecore/", StringComparison.OrdinalIgnoreCase)) { e.Cancel = true; } };
                core.NewWindowRequested += (s, e) => { e.Handled = true; };
                core.WebMessageReceived += OnMessage;
                core.DocumentTitleChanged += (s, e) => { Text = core.DocumentTitle; };
                core.NavigationCompleted += (s, e) => { if (splash != null) { splash.Set(97, "Almost there"); } BeginInvoke(new Action(() => { System.Windows.Forms.Timer t2 = new System.Windows.Forms.Timer(); t2.Interval = 250; t2.Tick += (s3, e3) => { t2.Stop(); Reveal(); }; t2.Start(); })); };
                if (splash != null) { splash.Set(93, "Loading the screens"); }
                core.Navigate("https://app.tracecore/index.html");
                Program.Log("window ready (WebView2 " + env.BrowserVersionString + ")");
            }
            catch (Exception ex)
            {
                // No WebView2 (Windows PE, a stripped image): open the current start window instead.
                Program.Log("WebView2 not available: " + ex.Message + " - opening the classic start window");
                Reveal();
                Hide();
                string sm = Path.Combine(Program.AppRoot, "Start-Menu.ps1");
                try
                {
                    if (Program.Hosted) { Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + sm + "\"") { UseShellExecute = false, CreateNoWindow = true }); }
                    else { Process.Start(new ProcessStartInfo(Application.ExecutablePath, "--window \"" + sm + "\"") { UseShellExecute = false }); }
                }
                catch (Exception ex2) { Program.Fail("traceCORE could not open: " + ex2.Message); }
                Close();
            }
        }

        private void OnMessage(object sender, CoreWebView2WebMessageReceivedEventArgs e)
        {
            string raw;
            try { raw = e.TryGetWebMessageAsString(); } catch { raw = e.WebMessageAsJson; }
            // The page always sends {"id":<n>,"cmd":"<name>","args":{...}} (args last); args go to PowerShell unchanged.
            System.Text.RegularExpressions.Match mm = System.Text.RegularExpressions.Regex.Match(raw ?? "", "^\\{\"id\":(\\d+),\"cmd\":\"([A-Za-z0-9]+)\",\"args\":(.*)\\}$", System.Text.RegularExpressions.RegexOptions.Singleline);
            if (!mm.Success) { Program.Log("ignored a malformed message from the page"); return; }
            int id = int.Parse(mm.Groups[1].Value);
            string cmd = mm.Groups[2].Value;
            string args = mm.Groups[3].Value;
            if (cmd == "pickFile" || cmd == "pickFolder") { Reply(id, Pick(cmd, args)); return; }
            if (cmd == "log") { Program.Log("page: " + args); Reply(id, "{\"ok\":true,\"value\":true}"); return; }
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string answer;
                try { answer = Engine.Call(cmd, args); }
                catch (Exception ex) { Program.Log("engine " + cmd + ": " + ex); answer = "{\"ok\":false,\"error\":" + Engine.Json(ex.Message) + "}"; }
                try { BeginInvoke((Action)(() => Reply(id, answer))); } catch { }
            });
        }

        private string Pick(string cmd, string args)
        {
            // args may carry "Filter" (a Windows file-dialog filter) and "Start" ("case" = the drive's case folder, otherwise the last folder used).
            string filter = null, start = null;
            System.Text.RegularExpressions.Match f = System.Text.RegularExpressions.Regex.Match(args ?? "", "\"Filter\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
            if (f.Success) { filter = Json.Unescape(f.Groups[1].Value); }
            System.Text.RegularExpressions.Match st = System.Text.RegularExpressions.Regex.Match(args ?? "", "\"Start\"\\s*:\\s*\"([A-Za-z]+)\"");
            if (st.Success) { start = st.Groups[1].Value; }
            if (cmd == "pickFolder")
            {
                using (FolderBrowserDialog d = new FolderBrowserDialog()) { d.ShowNewFolderButton = true; return d.ShowDialog(this) == DialogResult.OK ? Ok(d.SelectedPath) : Ok(""); }
            }
            using (OpenFileDialog d = new OpenFileDialog())
            {
                try { d.Filter = string.IsNullOrEmpty(filter) ? "CSV files (*.csv)|*.csv|All files (*.*)|*.*" : filter; } catch (ArgumentException) { d.Filter = "All files (*.*)|*.*"; }
                if (start == null || start == "case") { d.InitialDirectory = Path.Combine(Program.DataRoot, "case"); }
                return d.ShowDialog(this) == DialogResult.OK ? Ok(d.FileName) : Ok("");
            }
        }
        private static string Ok(string v) { return "{\"ok\":true,\"value\":" + Engine.Json(v) + "}"; }

        private void Reply(int id, string answerJson)
        {
            try
            {
                string body = answerJson.Trim();
                if (!body.StartsWith("{")) { body = "{\"ok\":false,\"error\":" + Engine.Json(body) + "}"; }
                web.CoreWebView2.PostWebMessageAsString("{\"id\":" + id + "," + body.Substring(1));
            }
            catch (Exception ex) { Program.Log("reply failed: " + ex.Message); }
        }
    }

    // Public door for traceCORE\Launch-App.ps1 (Windows PowerShell loads this program as a library and calls Run).
    public static class Hosted
    {
        public static int Run(string dataRoot) { return Program.RunHosted(dataRoot); }
        public static string LastError { get { return Program.LastError; } }
    }

    internal static class Json
    {
        internal static string Quote(string s)
        {
            if (s == null) { return "null"; }
            StringBuilder b = new StringBuilder("\"");
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': b.Append("\\\""); break;
                    case '\\': b.Append("\\\\"); break;
                    case '\n': b.Append("\\n"); break;
                    case '\r': b.Append("\\r"); break;
                    case '\t': b.Append("\\t"); break;
                    default: if (c < ' ') { b.Append("\\u").Append(((int)c).ToString("x4")); } else { b.Append(c); } break;
                }
            }
            return b.Append('"').ToString();
        }
        internal static string Unescape(string s)
        {
            return System.Text.RegularExpressions.Regex.Unescape(s.Replace("\\/", "/"));
        }
    }

    internal static class NativeMethods
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DeleteFile(string path);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetProcessDpiAwarenessContext(IntPtr value);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetProcessDPIAware();

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        internal static extern int SetCurrentProcessExplicitAppUserModelID(string appId);
    }
}
