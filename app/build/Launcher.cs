// traceCORE - signed launcher (traceCORE.exe).
// Does what START-HERE.cmd does, as a signed Windows program: asks for administrator rights (continues with
// limited coverage if declined), clears the internet marker on this tool's own files (not Reports or Cases),
// keeps temporary files on this drive, and opens the start window. Nothing is installed on the computer.
// Built by build\Build-Release.ps1 with the C# compiler that ships with Windows (.NET Framework 4.x, C# 5).
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Windows.Forms;

[assembly: AssemblyTitle("traceCORE")]
[assembly: AssemblyDescription("Portable IT health, usage and evidence timeline tool")]
[assembly: AssemblyCompany("Elemental Enterprise")]
[assembly: AssemblyProduct("traceCORE")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Elemental Enterprise")]
[assembly: AssemblyVersion("7.2.0.0")]
[assembly: AssemblyFileVersion("7.2.0.0")]
[assembly: AssemblyInformationalVersion("7.2")]

internal static class Launcher
{
    private static string root;
    private static string logPath;

    [STAThread]
    private static int Main(string[] args)
    {
        root = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
        try { Directory.CreateDirectory(Path.Combine(root, @"Reports\_logs")); logPath = Path.Combine(root, @"Reports\_logs\launcher.log"); } catch { logPath = null; }
        bool limited = Array.IndexOf(args, "--limited") >= 0;
        Log("start " + Environment.MachineName + " admin=" + IsAdmin() + " args=" + string.Join(" ", args));
        try
        {
            if (!IsAdmin() && !limited)
            {
                try
                {
                    ProcessStartInfo up = new ProcessStartInfo(Application.ExecutablePath);
                    up.UseShellExecute = true;
                    up.Verb = "runas";
                    up.WorkingDirectory = root;
                    Process.Start(up);
                    Log("relaunched as administrator");
                    return 0;
                }
                catch (Win32Exception ex)
                {
                    if (ex.NativeErrorCode != 1223) { Log("elevation failed: " + ex.Message); }
                    else { Log("administrator rights declined; continuing with limited coverage"); }
                    limited = true;
                }
            }

            string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
            if (!File.Exists(ps)) { Fail("Windows PowerShell 5.1 was not found on this computer (" + ps + ")."); return 2; }
            string menu = Path.Combine(root, "Start-Menu.ps1");
            if (!File.Exists(menu)) { Fail("Start-Menu.ps1 is missing next to this program. Extract the whole package, not just this file."); return 3; }

            // Temporary files stay on this drive, one folder per session; folders older than two days are removed.
            string tempRoot = Path.Combine(root, @"Reports\_temp");
            Directory.CreateDirectory(tempRoot);
            foreach (string d in Directory.GetDirectories(tempRoot))
            {
                try { if (Directory.GetLastWriteTime(d) < DateTime.Now.AddDays(-2)) { Directory.Delete(d, true); } } catch { }
            }
            string temp = Path.Combine(tempRoot, "s" + Guid.NewGuid().ToString("N").Substring(0, 10));
            Directory.CreateDirectory(temp);

            Environment.SetEnvironmentVariable("RAR_ROOT", root + "\\");
            Environment.SetEnvironmentVariable("RAR_SELF", Application.ExecutablePath);
            Environment.SetEnvironmentVariable("RAR_LAUNCHER", "exe");
            Environment.SetEnvironmentVariable("RAR_PORTABLE", "1");
            Environment.SetEnvironmentVariable("TEMP", temp);
            Environment.SetEnvironmentVariable("TMP", temp);

            // Clear the downloaded-from-internet marker on this tool's own files only (Reports and Cases are never touched).
            int removed = 0;
            foreach (string entry in Directory.GetFileSystemEntries(root))
            {
                string name = Path.GetFileName(entry);
                if (string.Equals(name, "Reports", StringComparison.OrdinalIgnoreCase) || string.Equals(name, "Cases", StringComparison.OrdinalIgnoreCase)) { continue; }
                if (Directory.Exists(entry)) { foreach (string f in SafeFiles(entry)) { removed += Unblock(f); } }
                else { removed += Unblock(entry); }
            }
            Log("internet marker removed from " + removed + " files");

            ProcessStartInfo si = new ProcessStartInfo(ps, "-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + menu + "\"");
            si.UseShellExecute = false;
            si.CreateNoWindow = true;
            si.WorkingDirectory = root;
            Process p = Process.Start(si);
            Log("start window launched, process " + p.Id + (limited ? " (limited coverage)" : ""));
            return 0;
        }
        catch (Exception ex)
        {
            Log("failed: " + ex.GetType().FullName + ": " + ex.Message);
            Fail("traceCORE could not start: " + ex.Message);
            return 1;
        }
    }

    private static bool IsAdmin()
    {
        try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }

    private static System.Collections.Generic.IEnumerable<string> SafeFiles(string dir)
    {
        string[] files = new string[0];
        string[] dirs = new string[0];
        try { files = Directory.GetFiles(dir); } catch { }
        try { dirs = Directory.GetDirectories(dir); } catch { }
        foreach (string f in files) { yield return f; }
        foreach (string d in dirs) { foreach (string f in SafeFiles(d)) { yield return f; } }
    }

    private static int Unblock(string file)
    {
        // Deleting the Zone.Identifier stream is what Unblock-File does.
        try { if (NativeMethods.DeleteFile(file + ":Zone.Identifier")) { return 1; } } catch { }
        return 0;
    }

    private static void Fail(string text)
    {
        try { MessageBox.Show(text, "traceCORE", MessageBoxButtons.OK, MessageBoxIcon.Error); } catch { }
    }

    private static void Log(string text)
    {
        if (logPath == null) { return; }
        try { File.AppendAllText(logPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + text + Environment.NewLine); } catch { }
    }
}

internal static class NativeMethods
{
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    internal static extern bool DeleteFile(string path);
}
