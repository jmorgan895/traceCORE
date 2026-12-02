#!/usr/bin/env python3
"""Fills the winget and Scoop manifests for one release.

    python3 packaging/fill.py 7.4.0 path/to/traceCORE-7.4.0-windows-portable.zip [out_dir]

Writes out_dir/winget/manifests/e/ElementalEnterprise/traceCORE/<version>/*.yaml (the layout winget-pkgs expects)
and out_dir/scoop/tracecore.json, with the release URL and the ZIP's SHA-256. Submit them only for a signed release.
"""
import hashlib, os, re, sys

def main():
    if len(sys.argv) < 3: sys.exit(__doc__)
    ver, zip_path = sys.argv[1], sys.argv[2]
    if not re.match(r'^\d+\.\d+\.\d+$', ver): sys.exit('The version must look like 7.4.0')
    name = os.path.basename(zip_path)
    if name not in ('traceCORE-%s-windows-portable.zip' % ver, 'traceCORE-%s-windows.zip' % ver): sys.exit('Expected the stable Windows archive for %s, got %s' % (ver, name))
    h = hashlib.sha256()
    with open(zip_path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    sha = h.hexdigest().upper()
    url = 'https://github.com/jmorgan895/traceCORE/releases/download/v%s/%s' % (ver, name)
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.abspath(sys.argv[3]) if len(sys.argv) > 3 else os.path.join(here, 'out')
    vals = {'{{VERSION}}': ver, '{{URL}}': url, '{{SHA256}}': sha}
    def fill(src, dst, lower_hash=False):
        t = open(src, encoding='utf-8').read()
        for k, v in vals.items(): t = t.replace(k, v.lower() if (lower_hash and k == '{{SHA256}}') else v)
        if '{{' in t: sys.exit('Unfilled value in ' + src)
        os.makedirs(os.path.dirname(dst), exist_ok=True); open(dst, 'w', encoding='utf-8').write(t); print('wrote', dst)
    wdir = os.path.join(out, 'winget', 'manifests', 'e', 'ElementalEnterprise', 'traceCORE', ver)
    for f in sorted(os.listdir(os.path.join(here, 'winget'))):
        fill(os.path.join(here, 'winget', f), os.path.join(wdir, f))
    fill(os.path.join(here, 'scoop', 'tracecore.json'), os.path.join(out, 'scoop', 'tracecore.json'), lower_hash=True)
    print('SHA-256', sha)

if __name__ == '__main__':
    main()
