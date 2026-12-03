#!/usr/bin/env python3
"""Builds a ready-to-run traceCORE folder and ZIP from this repository.

    python3 build/build.py                                   # app + traceCORE.exe, no forensic toolkit
    python3 build/build.py --toolkit <Forensic-Bundle dir> --tools <addons Tools dir> --yara <yara dir>
    python3 build/build.py --universal [--tccollect-linux-x64 F] [--tccollect-macos F]   # 7.5: + macOS and Linux

Needs Python 3.8+ and a C# compiler: `mcs` (Mono, Linux/macOS) or `csc.exe` from the .NET Framework (Windows).
The compiler builds against Microsoft's .NET Framework 4.6.2 reference assemblies (downloaded from NuGet), so the
exe only calls what Windows really has. Every NuGet download is checked against the SHA-256 pinned below.

Output: dist/traceCORE-<version>/ (traceCORE.exe, READ-ME.txt, Start traceCORE.cmd, case/, traceCORE/) and a ZIP.
With --universal (7.5) the same folder also carries Start traceCORE.app, Start-traceCORE-linux.sh and
traceCORE/platform/<os>-<arch>/ for macOS and Linux (see build/universal.py and docs/BUILDING.md), and the ZIPs are
-universal plus one per platform (-windows, -macos, -linux-x64).
The forensic toolkit (Eric Zimmerman tools, Hindsight, SQLite Dissect, CCL, private Python and .NET runtimes) and the
bundled add-on tools are third-party binaries; they are not kept in git. toolkit/Forensic-Bundle/provenance lists
where each one comes from with its SHA-256. The release ZIP on GitHub already contains them, each under its own
licence (see THIRD-PARTY-NOTICES.txt).
"""
import argparse, hashlib, io, json, os, shutil, subprocess, sys, urllib.request, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, 'build', '.cache')
NUGET = {  # id, version, SHA-256 of the .nupkg
    'netfx': ('microsoft.netframework.referenceassemblies.net462', '1.0.3', 'ee692a845743500910855d4c330ca6e9ef87c16e16f740e4474d187185d66e21'),
    'sma': ('microsoft.powershell.5.1.referenceassemblies', '1.0.0', 'e3e161ac97b22fcf62436a9bc0295f89b231fd2e9bf390ad47f72d10914a2d95'),
    'wv2': ('microsoft.web.webview2', '1.0.3650.58', '911a472128c82ac8baa0c486c23342cc9dd6e7dc50d754e676726642ca065c60'),
}


def mutable_app_path(relative):
    """Portable user configuration is preserved separately from immutable program fingerprints."""
    relative = relative.replace('\\', '/').lower()
    return relative in ('settings.json', 'addons/tools.local.json') or relative.startswith('config/')


def nuget(key):
    pid, ver, want = NUGET[key]
    dest = os.path.join(CACHE, key)
    if os.path.isdir(dest):
        return dest
    url = 'https://api.nuget.org/v3-flatcontainer/%s/%s/%s.%s.nupkg' % (pid, ver, pid, ver)
    print('downloading', url)
    data = urllib.request.urlopen(url, timeout=300).read()
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        sys.exit('%s %s does not match its pinned SHA-256 (%s)' % (pid, ver, got))
    zipfile.ZipFile(io.BytesIO(data)).extractall(dest)
    return dest


def compiler():
    for c in ('csc', 'mcs'):
        if shutil.which(c):
            return shutil.which(c)
    win = os.path.join(os.environ.get('WINDIR', r'C:\Windows'), r'Microsoft.NET\Framework64\v4.0.30319\csc.exe')
    if os.path.exists(win):
        return win
    sys.exit('No C# compiler found: install Mono (mcs) or build on Windows (csc.exe from the .NET Framework).')


def build_exe(out):
    fx = os.path.join(nuget('netfx'), 'build', '.NETFramework', 'v4.6.2')
    sma = os.path.join(nuget('sma'), 'lib', 'net461', 'System.Management.Automation.dll')
    wv = os.path.join(nuget('wv2'), 'lib', 'net462')
    refs = [os.path.join(fx, n) for n in ('mscorlib.dll', 'System.dll', 'System.Core.dll', 'System.Windows.Forms.dll', 'System.Drawing.dll')]
    refs += [sma, os.path.join(wv, 'Microsoft.Web.WebView2.Core.dll'), os.path.join(wv, 'Microsoft.Web.WebView2.WinForms.dll')]
    c = compiler()
    is_mcs = os.path.basename(c).lower().startswith('mcs')
    args = [c] + (['-langversion:5'] if is_mcs else ['-nologo']) + ['-nostdlib', '-noconfig', '-target:winexe', '-platform:anycpu',
            '-out:' + out, '-win32icon:' + os.path.join(ROOT, 'app', 'build', 'traceCORE.ico')]
    args += ['-r:' + r for r in refs] + [os.path.join(ROOT, 'app', 'build', 'Host.cs')]
    if os.path.exists(out):
        os.remove(out)
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode or not os.path.exists(out):
        errs = [l for l in (r.stdout + r.stderr).splitlines() if 'error' in l.lower()]
        sys.exit('traceCORE.exe did not build:\n' + '\n'.join(errs or [r.stdout, r.stderr]))
    return wv


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def zipdir(src, z, prefix=''):
    with zipfile.ZipFile(z, 'w', zipfile.ZIP_DEFLATED) as zf:
        for d, _, fs in os.walk(src):
            for f in fs:
                p = os.path.join(d, f)
                zf.write(p, os.path.join(prefix, os.path.relpath(p, src)))


def build_windows_exe(dist, app):
    wv = build_exe(os.path.join(dist, 'traceCORE.exe'))
    binp = os.path.join(app, 'bin')
    for sub in ('x64', 'x86'):
        os.makedirs(os.path.join(binp, sub), exist_ok=True)
    for n in ('Microsoft.Web.WebView2.Core.dll', 'Microsoft.Web.WebView2.WinForms.dll'):
        shutil.copyfile(os.path.join(wv, n), os.path.join(binp, n))
    rt = os.path.join(nuget('wv2'), 'runtimes')
    for sub in ('x64', 'x86'):
        shutil.copyfile(os.path.join(rt, 'win-' + sub, 'native', 'WebView2Loader.dll'), os.path.join(binp, sub, 'WebView2Loader.dll'))
    lic = os.path.join(nuget('wv2'), 'LICENSE.txt')
    if os.path.exists(lic):
        shutil.copyfile(lic, os.path.join(binp, 'LICENSE-WebView2.txt'))



def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--toolkit', help='complete Forensic-Bundle folder (goes to traceCORE/tools/Forensic-Bundle)')
    ap.add_argument('--tools', help='add-on tools folder: ManagedEsent, SQLite, Tesseract (goes to traceCORE/addons/Tools)')
    ap.add_argument('--yara', help='folder with yara64.exe and its licence (goes to traceCORE/tools/yara)')
    ap.add_argument('--no-zip', action='store_true')
    ap.add_argument('--universal', action='store_true', help='7.5: add macOS and Linux (platform folders, launchers, manifests)')
    ap.add_argument('--platforms', help='comma list, default macos-arm64,macos-x64,linux-x64')
    ap.add_argument('--host-out', help='build.sh output to use instead of building the native window here')
    ap.add_argument('--tccollect-linux-x64', help='tccollect built for Linux x64 (static musl)')
    ap.add_argument('--tccollect-macos', help='tccollect built on a Mac (universal), used for both Mac platforms')
    ap.add_argument('--mac-launcher', help='a universal Start traceCORE executable built on a Mac (else zig cc builds it)')
    ap.add_argument('--pins', help=argparse.SUPPRESS)       # tests: another components.json
    ap.add_argument('--dist', help=argparse.SUPPRESS)       # tests: another output folder instead of dist/
    ap.add_argument('--no-exe', action='store_true', help='skip traceCORE.exe (no C# compiler here; not for releases)')
    ap.add_argument('--no-age', action='store_true', help='skip age (case encryption then reports it missing; not for releases)')
    a = ap.parse_args()

    ed = json.load(open(os.path.join(ROOT, 'app', 'edition.json'), encoding='utf-8-sig'))
    ver = ed.get('Version', 'dev')
    subprocess.run([sys.executable, os.path.join(ROOT, 'src', 'ui', 'build_ui.py')], check=True)

    name = 'traceCORE-%s' % ver
    out_root = a.dist or os.path.join(ROOT, 'dist')
    dist = os.path.join(out_root, name)
    if os.path.isdir(dist):
        shutil.rmtree(dist)
    app = os.path.join(dist, 'traceCORE')
    def ignore_runtime_state(folder, names):
        omitted = shutil.ignore_patterns('case', '__pycache__', '._*', '.DS_Store')(folder, names)
        if os.path.realpath(folder) == os.path.realpath(os.path.join(ROOT, 'app')):
            omitted.add('config')
        return omitted
    shutil.copytree(os.path.join(ROOT, 'app'), app, ignore=ignore_runtime_state)
    templates = json.load(open(os.path.join(ROOT, 'build', 'case-templates.json')))
    template_root = os.path.join(ROOT, 'app', 'case')
    actual_templates = {os.path.relpath(os.path.join(d, f), template_root).replace(os.sep, '/'): sha(os.path.join(d, f)) for d, _, fs in os.walk(template_root) for f in fs}
    if actual_templates != templates:
        sys.exit('Case templates differ from the reviewed blank template pins; refusing to package possible case data')
    shutil.copytree(os.path.join(ROOT, 'app', 'case'), os.path.join(dist, 'case'))
    shutil.copyfile(os.path.join(ROOT, 'app', 'READ-ME.txt'), os.path.join(dist, 'READ-ME.txt'))
    with open(os.path.join(dist, 'Start traceCORE.cmd'), 'w', newline='\r\n') as f:
        f.write('@echo off\nrem traceCORE - opens the app through Windows PowerShell. Use it when double-clicking traceCORE.exe does nothing.\n'
                'start "" powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0traceCORE\\Launch-App.ps1"\n')

    if not a.no_exe:
        build_windows_exe(dist, app)

    ages = {}
    if not a.no_age:
        import agebuild
        plats = ['windows-x64'] + ((a.platforms.split(',') if a.platforms else ['macos-arm64', 'macos-x64', 'linux-x64']) if a.universal else [])
        ages = agebuild.build(plats, os.path.join(ROOT, 'build', '.cache'), a.pins)
        ad = os.path.join(app, 'bin', 'age')
        os.makedirs(ad, exist_ok=True)
        for n in ('age.exe', 'age-keygen.exe', 'LICENSE'):
            shutil.copyfile(os.path.join(ages['windows-x64'], n), os.path.join(ad, n))
        shutil.copytree(os.path.join(ROOT, 'build', 'age-licenses'), os.path.join(ad, 'third-party'), dirs_exist_ok=True)

    if a.toolkit:
        tk = os.path.join(app, 'tools', 'Forensic-Bundle')
        shutil.copytree(a.toolkit, tk)
        zipdir(tk, os.path.join(app, 'tools', 'Windows-Forensic-Tools-Bundle.zip'))  # spare copy used to repair the toolkit
    if a.yara:
        shutil.copytree(a.yara, os.path.join(app, 'tools', 'yara'))
    if a.tools:
        shutil.copytree(a.tools, os.path.join(app, 'addons', 'Tools'), dirs_exist_ok=True)
    loc = os.path.join(app, 'addons', 'tools.local.json')
    if not os.path.exists(loc):
        json.dump({'about': 'Programs linked on this drive (Settings > Components). Starts empty in the public edition.', 'files': []}, open(loc, 'w'), indent=2)

    uni = None
    if a.universal:
        import universal
        tcc = {}
        if a.tccollect_linux_x64: tcc['linux-x64'] = a.tccollect_linux_x64
        if a.tccollect_macos: tcc['macos-arm64'] = tcc['macos-x64'] = a.tccollect_macos
        uni = universal.assemble(dist, ver, ed.get('Edition', ''), {'pins': a.pins, 'host_out': a.host_out, 'tccollect': tcc, 'mac_launcher': a.mac_launcher, 'age': ages,
                                                               'platforms': tuple(x.strip() for x in a.platforms.split(',')) if a.platforms else None})

    # Inventory only the add-ons actually bundled. Own source scripts can change during sanitized export;
    # third-party binary pins must still match before a packaged manifest is refreshed.
    manifest_path = os.path.join(app, 'addons', 'tools.manifest.json')
    tool_manifest = json.load(open(manifest_path, encoding='utf-8-sig'))
    bundled = []
    for entry in tool_manifest.get('files', []):
        rel = entry['path'].replace('\\', '/')
        if rel.startswith('/') or '..' in rel.split('/'):
            sys.exit('Unsafe add-on manifest path')
        path = os.path.join(app, 'addons', *rel.split('/'))
        if not os.path.isfile(path):
            continue
        fingerprint = sha(path)
        if rel.lower().endswith(('.exe', '.dll')) and fingerprint != entry['sha256'].lower():
            sys.exit('Bundled add-on differs from its pinned fingerprint: ' + rel)
        bundled.append(dict(entry, sha256=fingerprint, bytes=os.path.getsize(path)))
    tool_manifest['files'] = bundled
    json.dump(tool_manifest, open(manifest_path, 'w'), indent=2)

    # fingerprints of the app's own files; traceCORE.exe will not start if any of them changed
    # (7.5: traceCORE/platform/ has its own manifest per platform and is not part of this list)
    pk = {}
    for d, _, fs in os.walk(app):
        for f in fs:
            rel = os.path.relpath(os.path.join(d, f), app).replace(os.sep, '/')
            if rel == 'PACKAGE-SHA256.json' or mutable_app_path(rel) or rel.startswith(('tools/Forensic-Bundle/', 'runtime/', 'platform/')) or rel.endswith('Windows-Forensic-Tools-Bundle.zip'):
                continue
            pk[rel] = sha(os.path.join(d, f))
    json.dump(dict(sorted(pk.items())), open(os.path.join(app, 'PACKAGE-SHA256.json'), 'w'), indent=2)
    print('%s: %d app files fingerprinted; toolkit %s' % (name, len(pk), 'included' if a.toolkit else 'not included'))

    if uni:
        for p, v in sorted(uni['Platforms'].items()):
            print('  %-12s %5d files, %6.1f MB%s' % (p, v['Files'], v['Bytes'] / 1e6, ''.join('; ' + n for n in v['Notes'])))
        if 'MacLauncher' in uni:
            print('  Start traceCORE.app:', uni['MacLauncher'])
        for w in uni['Warnings']:
            print('  warning:', w)

    if not a.no_zip:
        if uni:
            sets = universal.archive_sets(tuple(p for p in uni['Platforms'] if p != 'windows-x64'))
            for k, inc in sets.items():
                z = os.path.join(out_root, '%s-%s.zip' % (name, k))
                universal.zip_drive(dist, z, name, inc)
                open(z + '.sha256', 'w').write(sha(z) + '  ' + os.path.basename(z) + '\n')
                print('wrote', z, '(%.0f MB)' % (os.path.getsize(z) / 1e6))
        else:
            z = os.path.join(out_root, name + ('-windows-portable' if a.toolkit else '-app-only') + '.zip')
            zipdir(dist, z, name)
            open(z + '.sha256', 'w').write(sha(z) + '  ' + os.path.basename(z) + '\n')
            print('wrote', z)


if __name__ == '__main__':
    main()
