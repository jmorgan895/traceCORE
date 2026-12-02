"""traceCORE 7.5 universal drive (Phase H1): the macOS and Linux parts of the drive, added by build.py --universal.

Lays out, next to the existing Windows drive (traceCORE.exe, Start traceCORE.cmd, traceCORE/, case/):

    Start traceCORE.app/              macOS: one universal launcher that opens this Mac's traceCORE.app
    Start-traceCORE-linux.sh          Linux: runs traceCORE/platform/launch.sh
    traceCORE/platform/launch.sh      both: open, --verify, --verify-package, collect, --stage, --clean-staging
    traceCORE/platform/<os>-<arch>/   macos-arm64, macos-x64, linux-x64: the window (traceCORE.app or traceCORE),
                                      PowerShell 7 (pwsh/), Python 3 (python/), tccollect when supplied,
                                      MANIFEST.json, SHA256SUMS, EXECUTABLES
    traceCORE/platform/windows-x64/   MANIFEST.json of the Windows parts, which keep their 7.4 places
    traceCORE/versions/components.json  every pinned component, its download hash and licence, each platform's manifest

Every download is pinned in build/components.json (URL and SHA-256 published by its maker) and checked before use.
Third-party programs are copied into the build output only (dist/), never into the repository.
exFAT keeps no symbolic links or permission bits: links are replaced by copies of what they point to, executables
are listed in EXECUTABLES (the launcher restores them when it stages) and stored with their mode in the ZIPs, and the
build stops if two names would clash on exFAT (case-insensitive) or a name is not allowed there.
"""
import hashlib, io, json, os, shutil, stat, struct, subprocess, sys, tarfile, tempfile, unicodedata, urllib.request, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, 'build', '.cache', 'universal')
HOST_SRC = os.path.join(ROOT, 'src', 'host-native')
DEFAULT_PLATFORMS = ('macos-arm64', 'macos-x64', 'linux-x64')
RID = {'macos-arm64': 'osx-arm64', 'macos-x64': 'osx-x64', 'linux-x64': 'linux-x64', 'linux-arm64': 'linux-arm64'}
EXFAT_BAD = set('"*/:<>?\\|') | {chr(c) for c in range(32)}
PY_PRUNE = ('share', 'include', 'lib/pkgconfig', 'lib/tcl8', 'lib/tk8', 'lib/itcl', 'lib/thread')
PY_PRUNE_STD = ('idlelib', 'tkinter', 'turtledemo', 'ensurepip', 'test', 'lib2to3', 'pydoc_data')


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def fail(msg):
    sys.exit('universal build: ' + msg)


def fetch(c):
    """The component's archive from the cache or its pinned URL; refused unless its SHA-256 matches the pin."""
    os.makedirs(CACHE, exist_ok=True)
    dest = os.path.join(CACHE, c['sha256'][:16] + '-' + os.path.basename(c['url']).replace('%2B', '+'))
    if not os.path.exists(dest) or sha(dest) != c['sha256']:
        print('downloading', c['url'])
        data = urllib.request.urlopen(c['url'], timeout=600).read()
        got = hashlib.sha256(data).hexdigest()
        if got != c['sha256']:
            fail('%s does not match its pinned SHA-256 (got %s)' % (c['url'], got))
        open(dest, 'wb').write(data)
    return dest


def safe_extract(archive, member_root, dest, exclude=()):
    """Extracts member_root/ of a .tar.gz into dest: no absolute paths, no .., no devices; links handled after."""
    links = []
    with tarfile.open(archive, 'r:gz') as t:
        members, spellings, files = [], {}, set()
        for m in t.getmembers():
            name = m.name[2:] if m.name.startswith('./') else m.name
            if member_root:
                if name == member_root or not name.startswith(member_root + '/'):
                    continue
                name = name[len(member_root) + 1:]
            if not name or name.startswith('/') or '..' in name.split('/'):
                fail('%s has an unsafe path: %s' % (os.path.basename(archive), m.name))
            # Skip Python's already-pruned folders before validating spellings:
            # upstream terminfo has case aliases that cannot coexist on exFAT.
            # These members never reach disk; retained files still get all checks.
            if any(name.rstrip('/') == p or name.startswith(p + '/') for p in exclude):
                continue
            # Validate archive spellings before writing. A case-insensitive host
            # can otherwise overwrite Notes.txt with notes.txt and hide a clash.
            parts = name.rstrip('/').split('/')
            for i in range(1, len(parts) + 1):
                rel = '/'.join(parts[:i])
                key = unicodedata.normalize('NFC', rel).casefold()
                if key in spellings and spellings[key] != rel:
                    fail('clash on exFAT: %s and %s in %s' % (spellings[key], rel, archive))
                spellings[key] = rel
            if not m.isdir():
                if name in files:
                    fail('duplicate archive file: %s in %s' % (name, archive))
                files.add(name)
            members.append((m, name))
        for m, name in members:
            out = os.path.join(dest, name)
            if m.isdir():
                os.makedirs(out, exist_ok=True)
            elif m.issym() or m.islnk():
                links.append((name, m.linkname, m.issym()))
            elif m.isfile():
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with t.extractfile(m) as src, open(out, 'wb') as f:
                    shutil.copyfileobj(src, f)
                os.chmod(out, 0o755 if m.mode & 0o111 else 0o644)
            else:
                fail('%s has a device or other special file: %s' % (os.path.basename(archive), m.name))
    # exFAT has no links: each becomes a copy of what it points to inside the tree (or is dropped if outside/missing)
    dropped = []
    for _ in range(4):   # links to links
        left = []
        for name, target, sym in links:
            base = os.path.dirname(name) if sym else ''
            tgt = os.path.normpath(os.path.join(base, target)) if not target.startswith('/') else None
            if tgt is None or tgt.startswith('..'):
                dropped.append(name); continue
            src = os.path.join(dest, tgt)
            out = os.path.join(dest, name)
            if os.path.isfile(src):
                os.makedirs(os.path.dirname(out), exist_ok=True)
                shutil.copy2(src, out)
            elif os.path.isdir(src):
                shutil.copytree(src, out, dirs_exist_ok=True)
            else:
                left.append((name, target, sym))
        links = left
        if not links:
            break
    dropped += [n for n, _, _ in links]
    return dropped


def prune_python(py):
    # No compiled caches: Python would rewrite them on first use and the drive would stop matching its manifest.
    # The window, the engine and launch.sh run Python with -B / PYTHONDONTWRITEBYTECODE, so none are written later.
    for d, dirs, _ in os.walk(py):
        for n in list(dirs):
            if n == '__pycache__':
                shutil.rmtree(os.path.join(d, n)); dirs.remove(n)
    # Only bin/python3 is used. The interpreter is built in (no libpython needed): checked, not assumed.
    exe = os.path.join(py, 'bin', 'python3')
    b = os.path.join(py, 'bin')
    if os.path.isfile(exe):
        for n in os.listdir(b):
            if n != 'python3':
                os.remove(os.path.join(b, n))
        data = open(exe, 'rb').read()
        lib = os.path.join(py, 'lib')
        for n in (os.listdir(lib) if os.path.isdir(lib) else []):
            if n.startswith('libpython3') and os.path.isfile(os.path.join(lib, n)) and n.encode() not in data and b'libpython3' not in data:
                os.remove(os.path.join(lib, n))
    for rel in PY_PRUNE:
        p = os.path.join(py, rel)
        if os.path.isdir(p):
            shutil.rmtree(p)
    lib = os.path.join(py, 'lib')
    for d in os.listdir(lib) if os.path.isdir(lib) else []:
        if d.startswith('python3.'):
            for rel in PY_PRUNE_STD:
                p = os.path.join(lib, d, rel)
                if os.path.isdir(p):
                    shutil.rmtree(p)
        q = os.path.join(lib, d)
        if d.startswith(('tcl', 'tk', 'itcl', 'thread')) and os.path.isdir(q):
            shutil.rmtree(q)
        elif d.startswith(('libtcl', 'libtk')) and os.path.isfile(q):
            os.remove(q)
        sp = os.path.join(q, 'site-packages')
        if d.startswith('python3.') and os.path.isdir(sp):   # no pip on the drive: nothing is installed from it
            for n in os.listdir(sp):
                if n.startswith('pip'):
                    shutil.rmtree(os.path.join(sp, n)) if os.path.isdir(os.path.join(sp, n)) else os.remove(os.path.join(sp, n))


def exfat_check(top):
    """Names exFAT cannot hold, or that would clash there (it ignores case and keeps Unicode as given)."""
    problems = []
    for d, dirs, files in os.walk(top):
        seen = {}
        for n in dirs + files:
            if set(n) & EXFAT_BAD or n.endswith((' ', '.')) or len(n) > 255:
                problems.append('not allowed on exFAT: ' + os.path.relpath(os.path.join(d, n), top))
            k = unicodedata.normalize('NFC', n).casefold()
            if k in seen:
                problems.append('clash on exFAT: %s and %s in %s' % (seen[k], n, os.path.relpath(d, top)))
            seen[k] = n
    return problems


def mac_inner_app(src, dest, version):
    """traceCORE.app from the host's osx-<arch> publish folder (macos-app.sh signs it on the release Mac)."""
    app = os.path.join(dest, 'traceCORE.app')
    shutil.copytree(src, os.path.join(app, 'Contents', 'MacOS'))
    os.makedirs(os.path.join(app, 'Contents', 'Resources'), exist_ok=True)
    icns = os.path.join(HOST_SRC, 'traceCORE.icns')
    if os.path.exists(icns):
        shutil.copyfile(icns, os.path.join(app, 'Contents', 'Resources', 'traceCORE.icns'))
    write_plist(os.path.join(app, 'Contents', 'Info.plist'), 'traceCORE', 'com.elementalenterprise.tracecore', 'traceCORE', version)
    return app


def write_plist(path, name, ident, exe, version):
    from versioning import mac_versions
    short_version, build_version = mac_versions(version, os.path.join(ROOT,'build','release-version.json'))
    open(path, 'w', encoding='utf-8').write('''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>%s</string>
  <key>CFBundleDisplayName</key><string>%s</string>
  <key>CFBundleIdentifier</key><string>%s</string>
  <key>CFBundleExecutable</key><string>%s</string>
  <key>CFBundleIconFile</key><string>traceCORE</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>%s</string>
  <key>CFBundleVersion</key><string>%s</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
''' % (name, name, ident, exe, short_version, build_version))


def fat_macho(slices, out):
    """Joins thin Mach-O files into one universal file (each slice keeps its own signature)."""
    heads, blobs = [], []
    off = 1 << 14
    for p in slices:
        b = open(p, 'rb').read()
        if struct.unpack('<I', b[:4])[0] != 0xfeedfacf:
            fail('%s is not a 64-bit Mach-O file' % p)
        cpu, sub = struct.unpack('<ii', b[4:12])
        heads.append(struct.pack('>iiIII', cpu, sub, off, len(b), 14))
        blobs.append((off, b))
        off = (off + len(b) + (1 << 14) - 1) & ~((1 << 14) - 1)
    with open(out, 'wb') as f:
        f.write(struct.pack('>II', 0xcafebabe, len(slices)) + b''.join(heads))
        for o, b in blobs:
            f.seek(o); f.write(b)
    os.chmod(out, 0o755)


def mac_launcher(dist, version, prebuilt=None):
    """Start traceCORE.app at the drive root. Built with zig cc (pip ziglang, pinned) when no prebuilt is given."""
    app = os.path.join(dist, 'Start traceCORE.app')
    macos = os.path.join(app, 'Contents', 'MacOS')
    os.makedirs(macos, exist_ok=True)
    os.makedirs(os.path.join(app, 'Contents', 'Resources'), exist_ok=True)
    exe = os.path.join(macos, 'Start traceCORE')
    if prebuilt:
        shutil.copyfile(prebuilt, exe); os.chmod(exe, 0o755)
    else:
        src = os.path.join(HOST_SRC, 'launcher', 'macos-launch.c')
        with tempfile.TemporaryDirectory() as td:
            outs = []
            for tgt in ('aarch64-macos.12.0', 'x86_64-macos.12.0'):
                o = os.path.join(td, tgt)
                r = subprocess.run([sys.executable, '-m', 'ziglang', 'cc', '-target', tgt, '-O2', '-o', o, src], capture_output=True, text=True)
                if r.returncode:
                    shutil.rmtree(app)
                    return 'not built (zig cc failed: %s). Pass --mac-launcher or install ziglang (see BUILDING.md).' % (r.stderr.strip()[:200] or 'not installed')
                outs.append(o)
            fat_macho(outs, exe)
    icns = os.path.join(HOST_SRC, 'traceCORE.icns')
    if os.path.exists(icns):
        shutil.copyfile(icns, os.path.join(app, 'Contents', 'Resources', 'traceCORE.icns'))
    write_plist(os.path.join(app, 'Contents', 'Info.plist'), 'Start traceCORE', 'com.elementalenterprise.tracecore.start', 'Start traceCORE', version)
    return 'built (universal: arm64 + x86_64; ad-hoc signed only until signed on the release Mac)' if not prebuilt else 'from ' + prebuilt


def host_build(out, platforms):
    if not shutil.which('dotnet') and not os.path.exists('/opt/dotnet/dotnet'):
        fail('the native window needs the .NET 10 SDK to build (or pass --host-out with build.sh output).')
    env = dict(os.environ, TC_RIDS=' '.join(RID[p] for p in platforms))
    if not shutil.which('dotnet'):
        env['PATH'] = '/opt/dotnet:' + env.get('PATH', '')
    subprocess.run(['bash', os.path.join(HOST_SRC, 'build.sh'), out], check=True, env=env)
    return out


def walk_files(top):
    for d, _, fs in os.walk(top):
        for f in sorted(fs):
            p = os.path.join(d, f)
            yield os.path.relpath(p, top).replace(os.sep, '/'), p


def write_manifest(pd, platform, version, edition, comps, notes):
    files, exe = {}, []
    for rel, p in walk_files(pd):
        if rel in ('MANIFEST.json', 'SHA256SUMS', 'EXECUTABLES'):
            continue
        x = bool(os.stat(p).st_mode & 0o111)
        files[rel] = {'sha256': sha(p), 'size': os.path.getsize(p), 'exec': x}
        if x:
            exe.append(rel)
    man = {'Kind': 'traceCORE platform manifest', 'Platform': platform, 'Version': version, 'Edition': edition,
           'Components': comps, 'Notes': notes, 'Files': files}
    json.dump(man, open(os.path.join(pd, 'MANIFEST.json'), 'w', encoding='utf-8'), indent=1)
    open(os.path.join(pd, 'SHA256SUMS'), 'w', newline='\n').write(''.join('%s  ./%s\n' % (v['sha256'], k) for k, v in sorted(files.items())))
    open(os.path.join(pd, 'EXECUTABLES'), 'w', newline='\n').write(''.join(e + '\n' for e in sorted(exe)))
    return man


def assemble(dist, version, edition, opts):
    """Adds the universal parts to dist (a built Windows drive folder). Returns a summary for build.py."""
    pins = json.load(open(opts.get('pins') or os.path.join(ROOT, 'build', 'components.json'), encoding='utf-8'))
    platforms = opts.get('platforms') or DEFAULT_PLATFORMS
    app = os.path.join(dist, 'traceCORE')
    plat_root = os.path.join(app, 'platform')
    os.makedirs(plat_root, exist_ok=True)
    host = opts.get('host_out') or host_build(os.path.join(CACHE, 'host-' + version), platforms)
    summary = {'Platforms': {}, 'Warnings': []}
    used = {}
    for p in platforms:
        if p not in RID:
            fail('unknown platform ' + p)
        pd = os.path.join(plat_root, p)
        if os.path.isdir(pd):
            shutil.rmtree(pd)
        os.makedirs(pd)
        comps, notes = [], []
        hsrc = os.path.join(host, RID[p])
        if p.startswith('macos'):
            if not os.path.exists(os.path.join(hsrc, 'traceCORE')):
                fail('no macOS window build in ' + hsrc)
            mac_inner_app(hsrc, pd, version)
        else:
            if not os.path.exists(os.path.join(hsrc, 'traceCORE')):
                fail('no Linux window build in ' + hsrc)
            shutil.copy2(os.path.join(hsrc, 'traceCORE'), os.path.join(pd, 'traceCORE'))
            os.chmod(os.path.join(pd, 'traceCORE'), 0o755)
        # Resolved native dependencies and their actual notices are part of the platform payload.
        for metadata in ('native-components.cdx.json', 'third-party'):
            source = os.path.join(hsrc, metadata)
            if os.path.exists(source):
                if os.path.isdir(source): shutil.copytree(source, os.path.join(pd, metadata), dirs_exist_ok=True)
                else: shutil.copy2(source, os.path.join(pd, metadata))
        comps.append({'Id': 'host-native', 'Name': 'traceCORE native window (.NET 10 + Photino.NET)', 'Version': version,
                      'Licence': 'Apache-2.0 (traceCORE, Photino.NET); MIT (.NET runtime)', 'Source': 'src/host-native'})
        for kind in ('pwsh', 'python'):
            c = pins['components'][kind][p]
            arc = fetch(c)
            dest = os.path.join(pd, kind)
            dropped = safe_extract(arc, c.get('member_root', ''), dest, PY_PRUNE if kind == 'python' else ())
            if kind == 'python':
                prune_python(dest)
            import runtime_metadata
            if not opts.get('pins'):  # The existing hidden test pin override uses synthetic runtimes.
                runtime_metadata.install(ROOT, kind, p, c, dest)
            exe = os.path.join(dest, 'pwsh' if kind == 'pwsh' else 'bin/python3')
            if not os.path.isfile(exe):
                fail('%s for %s has no %s after extraction' % (kind, p, os.path.relpath(exe, dest)))
            os.chmod(exe, 0o755)
            if dropped:
                notes.append('%s: %d links pointing outside the folder or nowhere were left out' % (kind, len(dropped)))
            comps.append({'Id': kind, 'Name': c['name'], 'Version': c['version'], 'Licence': c['licence'], 'Url': c['url'],
                          'Sha256': c['sha256'], 'Page': c.get('page', '')})
            used.setdefault(kind, {})[p] = c
        ag = (opts.get('age') or {}).get(p)
        if ag:
            ad = os.path.join(pd, 'age')
            os.makedirs(ad, exist_ok=True)
            for n in ('age', 'age-keygen', 'LICENSE'):
                shutil.copyfile(os.path.join(ag, n), os.path.join(ad, n))
                if n != 'LICENSE':
                    os.chmod(os.path.join(ad, n), 0o755)
            import agebuild
            shutil.copytree(os.path.join(ROOT, 'build', 'age-licenses'), os.path.join(ad, 'third-party'), dirs_exist_ok=True)
            comps.append(agebuild.component(p))
        else:
            notes.append('age not included: case encryption shows it as missing')
            summary['Warnings'].append('%s: age not built' % p)
        tc = opts.get('tccollect', {}).get(p)
        if tc:
            shutil.copyfile(tc, os.path.join(pd, 'tccollect')); os.chmod(os.path.join(pd, 'tccollect'), 0o755)
            if not opts.get('pins'):
                import collector_components
                collector_components.install(ROOT,p,tc,pd)
            comps.append({'Id': 'tccollect', 'Name': 'tccollect (traceCORE collector)', 'Version': version, 'Licence': 'Apache-2.0',
                          'Sha256': sha(tc), 'Source': 'src/collectors/tccollect'})
        else:
            notes.append('tccollect not included: Collect from this computer shows it as missing')
            summary['Warnings'].append('%s: tccollect not supplied' % p)
        bad = exfat_check(pd)
        if bad:
            fail('%s cannot go on exFAT:\n  %s' % (p, '\n  '.join(bad[:20])))
        man = write_manifest(pd, p, version, edition, comps, notes)
        summary['Platforms'][p] = {'Files': len(man['Files']), 'Bytes': sum(v['size'] for v in man['Files'].values()),
                                   'ManifestSha256': sha(os.path.join(pd, 'MANIFEST.json')), 'Notes': notes}
    shutil.copyfile(os.path.join(HOST_SRC, 'launcher', 'launch.sh'), os.path.join(plat_root, 'launch.sh'))
    os.chmod(os.path.join(plat_root, 'launch.sh'), 0o755)
    if any(p.startswith('linux') for p in platforms):
        w = os.path.join(dist, 'Start-traceCORE-linux.sh')
        open(w, 'w', newline='\n').write('#!/usr/bin/env bash\n# traceCORE 7.5 on Linux: opens traceCORE from this drive. Options: --help\n'
                                         'here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)\nexport TC_LAUNCHER="$here/Start-traceCORE-linux.sh"\nexec bash "$here/traceCORE/platform/launch.sh" "$@"\n')
        os.chmod(w, 0o755)
    if any(p.startswith('macos') for p in platforms):
        summary['MacLauncher'] = mac_launcher(dist, version, opts.get('mac_launcher'))
        if summary['MacLauncher'].startswith('not built'):
            summary['Warnings'].append('Start traceCORE.app ' + summary['MacLauncher'])
    # The Windows parts keep their 7.4 places; their manifest sits with the others.
    if os.path.exists(os.path.join(dist, 'traceCORE.exe')):
        wd = os.path.join(plat_root, 'windows-x64'); os.makedirs(wd, exist_ok=True)
        wf = {}
        for rel in ['traceCORE.exe', 'Start traceCORE.cmd'] + ['traceCORE/bin/' + r for r, _ in walk_files(os.path.join(app, 'bin'))]:
            p = os.path.join(dist, rel)
            if os.path.isfile(p):
                wf[rel] = {'sha256': sha(p), 'size': os.path.getsize(p), 'exec': rel.endswith(('.exe', '.cmd'))}
        json.dump({'Kind': 'traceCORE platform manifest', 'Platform': 'windows-x64', 'Version': version, 'Edition': edition,
                   'Notes': ['Windows parts keep their 7.4 places at the drive root and in traceCORE/bin, tools, runtime; paths here are from the drive root'],
                   'Files': wf}, open(os.path.join(wd, 'MANIFEST.json'), 'w', encoding='utf-8'), indent=1)
        summary['Platforms']['windows-x64'] = {'Files': len(wf), 'Bytes': sum(v['size'] for v in wf.values()), 'ManifestSha256': sha(os.path.join(wd, 'MANIFEST.json')), 'Notes': []}
    vd = os.path.join(app, 'versions'); os.makedirs(vd, exist_ok=True)
    json.dump({'Kind': 'traceCORE pinned components', 'Version': version, 'Edition': edition,
               'Platforms': summary['Platforms'], 'Pins': used, 'Rollback': 'Copy to drive keeps the previous version here (H1b).'},
              open(os.path.join(vd, 'components.json'), 'w', encoding='utf-8'), indent=1)
    return summary


def zip_drive(dist, z, prefix, include):
    """ZIP of dist with Unix modes kept (exec bits for macOS and Linux unzip), only the paths include(rel) accepts."""
    with zipfile.ZipFile(z, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
        for rel, p in walk_files(dist):
            if not include(rel):
                continue
            zi = zipfile.ZipInfo.from_file(p, prefix + '/' + rel)
            zi.create_system = 3
            mode = 0o755 if (os.stat(p).st_mode & 0o111) or rel.endswith(('.sh', '.command')) else 0o644
            zi.external_attr = ((stat.S_IFREG | mode) & 0xFFFF) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            with open(p, 'rb') as f:
                zf.writestr(zi, f.read(), compresslevel=6)


WIN_ONLY = ('traceCORE.exe', 'Start traceCORE.cmd', 'traceCORE/bin/', 'traceCORE/tools/', 'traceCORE/runtime/', 'traceCORE/WinPE/',
            'traceCORE/platform/windows-x64/')


def archive_sets(platforms):
    """Which files go into each ZIP: the universal one, then one per platform family."""
    def is_plat(rel, p): return rel.startswith('traceCORE/platform/%s/' % p)
    def any_plat(rel): return rel.startswith('traceCORE/platform/') and rel.count('/') >= 3
    sets = {'universal': lambda rel: True}
    unix_only = ('Start traceCORE.app/', 'Start-traceCORE-linux.sh', 'traceCORE/platform/launch.sh')
    sets['windows'] = lambda rel: not rel.startswith(unix_only) and (not any_plat(rel) or is_plat(rel, 'windows-x64'))
    mac = [p for p in platforms if p.startswith('macos')]
    if mac:
        sets['macos'] = lambda rel: (not rel.startswith(WIN_ONLY) and not rel.startswith('Start-traceCORE-linux.sh')
                                     and (not any_plat(rel) or any(is_plat(rel, p) for p in mac)))
    for p in [p for p in platforms if p.startswith('linux')]:
        sets[p] = (lambda q: lambda rel: (not rel.startswith(WIN_ONLY) and not rel.startswith('Start traceCORE.app/')
                                          and (not any_plat(rel) or is_plat(rel, q))))(p)
    return sets
