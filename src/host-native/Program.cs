// traceCORE 7.5 Phase F1: the native window for macOS and Linux. It shows the same interface as traceCORE.exe on
// Windows (app/ui) and talks to the same engine (UI-Bridge.ps1, here under PowerShell 7).
//
// Rules, the same as the Windows window:
// - The app folder is found from where this program is, never from the current directory.
// - Only the local interface loads (file:// under app/ui; its own CSP allows no network). Web links go through the
//   engine's openUrl command, which accepts https only and opens the system browser.
// - Developer tools and the context menu are off unless TC_DEV=1.
// - Messages from the page pass only when they are {id:<number>, cmd:<name>, args:{...}}; the engine accepts only
//   the commands it lists. The engine runs with fixed arguments and no shell.
// - If an engine process stops, its open requests fail with a clear message and a new one is started.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Photino.NET;

namespace TraceCore.HostNative;

static class Program
{
    internal static string AppRoot = "";
    internal static string DataRoot = "";
    internal static string Pwsh = "pwsh";
    internal static string LogPath = "";
    static PhotinoWindow? win;
    static int replied;
    static readonly object logLock = new();

    [STAThread]
    static int Main(string[] args)
    {
        AppRoot = Environment.GetEnvironmentVariable("TC_APP") ?? Layout.FindAppRoot(AppContext.BaseDirectory) ?? "";
        if (AppRoot == "" || !File.Exists(Path.Combine(AppRoot, "UI-Bridge.ps1")))
        {
            Console.Error.WriteLine("traceCORE: the traceCORE folder was not found next to this program. Copy the whole package, not just the program.");
            return 3;
        }
        DataRoot = Environment.GetEnvironmentVariable("TC_DATA") ?? Layout.DataRootFor(AppRoot);
        Pwsh = Layout.FindPwsh(AppRoot) ?? "";
        if (Pwsh == "")
        {
            Console.Error.WriteLine("traceCORE: PowerShell 7 was not found (neither on the drive nor installed).");
            return 4;
        }

        string tempRoot = Path.Combine(DataRoot, "Reports", "_temp");
        Directory.CreateDirectory(tempRoot);
        foreach (var d in SafeDirs(tempRoot))
        {
            if (Path.GetFileName(d) == "webview" || Path.GetFileName(d) == "home") continue;
            try { if (Directory.GetLastWriteTime(d) < DateTime.Now.AddDays(-2)) Directory.Delete(d, true); } catch { }
        }
        string temp = Path.Combine(tempRoot, "s" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(temp);
        LogPath = Path.Combine(temp, "host.log");
        Log("traceCORE native window " + RuntimeInformation.OSDescription + " " + RuntimeInformation.OSArchitecture + "; app " + AppRoot + "; data " + DataRoot + "; PowerShell " + Pwsh);

        // The engine reads these, as it does under traceCORE.exe. RAR_HOST_EXE stays unset: workers run under PowerShell 7.
        Environment.SetEnvironmentVariable("RAR_ROOT", AppRoot.TrimEnd('/') + "/");
        Environment.SetEnvironmentVariable("RAR_DATA", DataRoot.TrimEnd('/') + "/");
        Environment.SetEnvironmentVariable("RAR_TMP", temp);
        Environment.SetEnvironmentVariable("RAR_LAUNCHER", "native");
        Environment.SetEnvironmentVariable("RAR_PORTABLE", "1");
        Environment.SetEnvironmentVariable("RAR_HOST_EXE", null);
        Environment.SetEnvironmentVariable("TC_PWSH", Pwsh);
        Environment.SetEnvironmentVariable("TMPDIR", temp);
        // 7.5 H1: keep the window's and PowerShell's caches on the drive, not in the examiner's home folder
        // (WebKitGTK and PowerShell follow XDG; macOS WebKit still writes ~/Library/WebKit, see BUILDING.md).
        string home = Path.Combine(tempRoot, "home");
        Environment.SetEnvironmentVariable("XDG_CACHE_HOME", Path.Combine(home, "cache"));
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", Path.Combine(home, "data"));
        Environment.SetEnvironmentVariable("POWERSHELL_TELEMETRY_OPTOUT", "1");
        Environment.SetEnvironmentVariable("POWERSHELL_UPDATECHECK", "Off");
        Environment.SetEnvironmentVariable("PYTHONDONTWRITEBYTECODE", "1");
        Environment.SetEnvironmentVariable("PYTHONNOUSERSITE", "1");
        string? plat = Layout.PlatformDir(AppRoot);
        if (plat != null) Environment.SetEnvironmentVariable("TC_PLATFORM_DIR", plat);

        bool dev = Environment.GetEnvironmentVariable("TC_DEV") == "1";
        string ui = Path.Combine(AppRoot, "ui", "index.html");
        Engines.Start();

        win = new PhotinoWindow()
            .SetTitle("traceCORE")
            .SetUseOsDefaultSize(false)
            .SetSize(1440, 900)
            .SetMinSize(1024, 680)
            .Center()
            .SetDevToolsEnabled(dev)
            .SetContextMenuEnabled(dev)
            .SetTemporaryFilesPath(Path.Combine(tempRoot, "webview"))
            .RegisterWebMessageReceivedHandler((s, msg) => OnMessage(msg))
            .Load(ui);
        string icon = Path.Combine(AppRoot, "ui", "img", "tc-icon.png");
        if (File.Exists(icon)) win.SetIconFile(icon);
        win.WaitForClose();
        Engines.StopAll();
        Log("window closed");
        return 0;
    }

    static IEnumerable<string> SafeDirs(string p) { try { return Directory.GetDirectories(p); } catch { return Array.Empty<string>(); } }

    internal static void Log(string text)
    {
        try { lock (logLock) File.AppendAllText(LogPath, DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss") + "Z " + text + "\n"); } catch { }
    }

    // Page -> engine. Only well-formed messages pass; pickers and the page log are handled here, as on Windows.
    static void OnMessage(string raw)
    {
        long id; string cmd; string args;
        if (!Messages.TryParse(raw, out id, out cmd, out args)) { Log("ignored a malformed message from the page"); return; }
        if (cmd == "pickFile" || cmd == "pickFolder") { Reply(id, Pick(cmd, args)); return; }
        if (cmd == "log") { Log("page: " + args); Reply(id, "{\"ok\":true,\"value\":true}"); return; }
        Engines.Call(id, cmd, args);
    }

    internal static void Reply(long id, string answerJson)
    {
        string body = answerJson.Trim();
        if (!body.StartsWith("{")) body = "{\"ok\":false,\"error\":" + JsonSerializer.Serialize(body) + "}";
        string line = "{\"id\":" + id + "," + body[1..];
        if (Interlocked.Exchange(ref replied, 1) == 0) Log("first reply sent to the window");
        try { win?.Invoke(() => win.SendWebMessage(line)); } catch (Exception ex) { Log("reply failed: " + ex.Message); }
    }

    static string Pick(string cmd, string args)
    {
        string? filter = null, start = null;
        try
        {
            using var d = JsonDocument.Parse(args);
            if (d.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (d.RootElement.TryGetProperty("Filter", out var f) && f.ValueKind == JsonValueKind.String) filter = f.GetString();
                if (d.RootElement.TryGetProperty("Start", out var s) && s.ValueKind == JsonValueKind.String) start = s.GetString();
            }
        }
        catch (JsonException) { }
        string startDir = (start == null || start == "case") ? Path.Combine(DataRoot, "case") : DataRoot;
        if (!Directory.Exists(startDir)) startDir = DataRoot;
        string[]? picked;
        if (cmd == "pickFolder") picked = win!.ShowOpenFolder("Choose a folder", startDir, false);
        else picked = win!.ShowOpenFile("Choose a file", startDir, false, Messages.Filters(filter));
        string v = picked != null && picked.Length > 0 && picked[0] != null ? picked[0] : "";
        return "{\"ok\":true,\"value\":" + JsonSerializer.Serialize(v) + "}";
    }
}

static class Messages
{
    static readonly Regex Name = new("^[A-Za-z][A-Za-z0-9]{0,40}$");

    // {id:<number>, cmd:<name>, args:<object>} and nothing else.
    internal static bool TryParse(string raw, out long id, out string cmd, out string args)
    {
        id = 0; cmd = ""; args = "{}";
        try
        {
            using var doc = JsonDocument.Parse(raw);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object) return false;
            if (!r.TryGetProperty("id", out var i) || i.ValueKind != JsonValueKind.Number || !i.TryGetInt64(out id) || id < 0) return false;
            if (!r.TryGetProperty("cmd", out var c) || c.ValueKind != JsonValueKind.String) return false;
            cmd = c.GetString() ?? "";
            if (!Name.IsMatch(cmd)) return false;
            if (r.TryGetProperty("args", out var a))
            {
                if (a.ValueKind != JsonValueKind.Object) return false;
                args = a.GetRawText();
            }
            return true;
        }
        catch (JsonException) { return false; }
    }

    // A Windows dialog filter ("Zip files (*.zip)|*.zip|All files (*.*)|*.*") as the native dialog's filter list.
    internal static (string Name, string[] Extensions)[] Filters(string? filter)
    {
        var list = new List<(string, string[])>();
        if (!string.IsNullOrEmpty(filter))
        {
            var parts = filter.Split('|');
            for (int i = 0; i + 1 < parts.Length; i += 2)
            {
                var pats = parts[i + 1].Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(p => p == "*.*" ? "*" : p).ToArray();
                if (pats.Length > 0) list.Add((parts[i], pats));
            }
        }
        if (list.Count == 0) list.Add(("All files", new[] { "*" }));
        return list.ToArray();
    }
}

static class Layout
{
    // The drive: <root>/traceCORE (the app folder, as on Windows) with this program somewhere under <root>,
    // e.g. <root>/macOS/traceCORE.app/Contents/MacOS/traceCORE or <root>/linux-x64/traceCORE. In the repository
    // the app folder is <repo>/app.
    internal static string? FindAppRoot(string startDir)
    {
        for (var d = new DirectoryInfo(startDir); d != null; d = d.Parent)
        {
            foreach (var name in new[] { "traceCORE", "app" })
            {
                string c = Path.Combine(d.FullName, name);
                if (File.Exists(Path.Combine(c, "UI-Bridge.ps1"))) return c;
            }
            if (File.Exists(Path.Combine(d.FullName, "UI-Bridge.ps1"))) return d.FullName;
        }
        return null;
    }

    // Reports and Cases live at the drive root next to the app folder, as with traceCORE.exe.
    internal static string DataRootFor(string appRoot) => Directory.GetParent(appRoot.TrimEnd('/'))?.FullName ?? appRoot;

    // 7.5 H1: this computer's folder on the universal drive, traceCORE/platform/<macos|linux>-<arm64|x64>
    // (TC_PLATFORM_DIR when the launcher staged it to a folder the examiner chose).
    internal static string? PlatformDir(string appRoot)
    {
        string? env = Environment.GetEnvironmentVariable("TC_PLATFORM_DIR");
        if (!string.IsNullOrEmpty(env) && Directory.Exists(env)) return env;
        string os = OperatingSystem.IsMacOS() ? "macos" : "linux";
        string arch = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64";
        string d = Path.Combine(appRoot, "platform", os + "-" + arch);
        return Directory.Exists(d) ? d : null;
    }

    // PowerShell 7: the drive's own copy (traceCORE/platform/<os>-<arch>/pwsh/pwsh, or the older
    // traceCORE/runtime/pwsh-<os>-<arch>/pwsh) first, then an installed one.
    internal static string? FindPwsh(string appRoot)
    {
        string? env = Environment.GetEnvironmentVariable("TC_PWSH");
        if (!string.IsNullOrEmpty(env) && File.Exists(env)) return env;
        string? plat = PlatformDir(appRoot);
        if (plat != null && File.Exists(Path.Combine(plat, "pwsh", "pwsh"))) return Path.Combine(plat, "pwsh", "pwsh");
        string os = OperatingSystem.IsMacOS() ? "osx" : "linux";
        string arch = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64";
        string bundled = Path.Combine(appRoot, "runtime", "pwsh-" + os + "-" + arch, "pwsh");
        if (File.Exists(bundled)) return bundled;
        foreach (var p in new[] { "/usr/local/bin/pwsh", "/opt/homebrew/bin/pwsh", "/usr/bin/pwsh", "/opt/microsoft/powershell/7/pwsh", "/snap/bin/pwsh" })
            if (File.Exists(p)) return p;
        return null;
    }
}

// Up to three engine processes, like the three engine runspaces of traceCORE.exe: a long command does not hold up
// the rest of the window. Each runs Host-Loop.ps1 (one JSON request per line in, one reply per line out).
static class Engines
{
    const int PoolSize = 3;
    static readonly object gate = new();
    static readonly List<Engine> all = new();
    static readonly Queue<(long Id, string Cmd, string Args)> waiting = new();
    static int restarts;

    internal static void Start() { lock (gate) { all.Add(new Engine()); } }

    internal static void Call(long id, string cmd, string args)
    {
        lock (gate)
        {
            var free = all.FirstOrDefault(e => !e.Busy && e.Alive);
            if (free == null && all.Count(e => e.Alive) < PoolSize) { free = new Engine(); all.Add(free); }
            if (free == null) { waiting.Enqueue((id, cmd, args)); return; }
            free.Send(id, cmd, args);
        }
    }

    internal static void Done(Engine e)
    {
        lock (gate)
        {
            if (waiting.Count > 0 && e.Alive) { var w = waiting.Dequeue(); e.Send(w.Id, w.Cmd, w.Args); }
        }
    }

    internal static void Died(Engine e, long? openId)
    {
        Program.Log("engine process stopped (exit " + e.ExitCode + ")");
        if (openId.HasValue) Program.Reply(openId.Value, "{\"ok\":false,\"error\":\"The traceCORE engine stopped while doing this. It has been restarted; try again.\"}");
        lock (gate)
        {
            all.Remove(e);
            if (stopping) return;
            if (restarts++ < 20 && all.Count(x => x.Alive) == 0) all.Add(new Engine());
            if (waiting.Count > 0)
            {
                var free = all.FirstOrDefault(x => !x.Busy && x.Alive);
                if (free != null) { var w = waiting.Dequeue(); free.Send(w.Id, w.Cmd, w.Args); }
            }
        }
    }

    static bool stopping;
    internal static void StopAll()
    {
        lock (gate) { stopping = true; foreach (var e in all) e.Stop(); all.Clear(); }
    }
}

sealed class Engine
{
    readonly Process proc;
    readonly object io = new();
    long? open;
    internal bool Busy { get { lock (io) return open.HasValue; } }
    internal bool Alive => !proc.HasExited;
    internal int ExitCode { get { try { return proc.ExitCode; } catch { return -1; } } }

    internal Engine()
    {
        string loop = Path.Combine(Program.AppRoot, "Host-Loop.ps1");
        var psi = new ProcessStartInfo(Program.Pwsh)
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
            StandardOutputEncoding = new UTF8Encoding(false), StandardInputEncoding = new UTF8Encoding(false), WorkingDirectory = Program.AppRoot
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-File", loop, Program.AppRoot }) psi.ArgumentList.Add(a);
        proc = Process.Start(psi) ?? throw new InvalidOperationException("PowerShell 7 did not start.");
        proc.ErrorDataReceived += (s, e) => { if (e.Data != null) Program.Log("engine: " + e.Data); };
        proc.BeginErrorReadLine();
        new Thread(Read) { IsBackground = true, Name = "engine-" + proc.Id }.Start();
        Program.Log("engine process " + proc.Id + " started");
    }

    internal void Send(long id, string cmd, string args)
    {
        lock (io) { open = id; }
        string line = JsonSerializer.Serialize(new { id, cmd, args });
        try { proc.StandardInput.WriteLine(line); proc.StandardInput.Flush(); }
        catch (Exception ex) { Program.Log("engine write failed: " + ex.Message); }
    }

    void Read()
    {
        string? line;
        try
        {
            while ((line = proc.StandardOutput.ReadLine()) != null)
            {
                if (!line.StartsWith("{\"id\":")) continue;   // anything else the engine prints is not a reply
                long id;
                using (var d = JsonDocument.Parse(line))
                {
                    id = d.RootElement.GetProperty("id").GetInt64();
                }
                lock (io) { if (open == id) open = null; }
                string body = "{" + line[(line.IndexOf(',') + 1)..];
                Program.Reply(id, body);
                Engines.Done(this);
            }
        }
        catch (Exception ex) { Program.Log("engine read failed: " + ex.Message); }
        try { proc.WaitForExit(2000); } catch { }
        long? o; lock (io) { o = open; open = null; }
        Engines.Died(this, o);
    }

    internal void Stop()
    {
        try { proc.StandardInput.Close(); if (!proc.WaitForExit(3000)) proc.Kill(true); } catch { }
    }
}
