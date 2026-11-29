# Builds hostile zip files for the verifier tests (made up; never extracted by the tests except through tcx unpack).
# Usage: python3 make_bad.py <good package folder> <out folder>
import os, sys, zipfile, stat
good, out = sys.argv[1], sys.argv[2]
def add_good(z, prefix='pkg/'):
    for dp, dns, fns in os.walk(good):
        for fn in fns:
            full = os.path.join(dp, fn); z.write(full, prefix + os.path.relpath(full, good).replace(os.sep, '/'))
with zipfile.ZipFile(os.path.join(out, 'traversal.zip'), 'w') as z:
    add_good(z); z.writestr('pkg/../../escaped.txt', 'x')
with zipfile.ZipFile(os.path.join(out, 'absolute.zip'), 'w') as z:
    add_good(z); z.writestr('/etc/escaped.txt', 'x')
with zipfile.ZipFile(os.path.join(out, 'caseclash.zip'), 'w') as z:
    add_good(z); z.writestr('pkg/files/var/log/AUTH.LOG', 'x')
with zipfile.ZipFile(os.path.join(out, 'bomb.zip'), 'w', zipfile.ZIP_DEFLATED) as z:
    add_good(z); z.writestr('pkg/files/zeros.bin', b'\0' * (20 * 1024 * 1024))
with zipfile.ZipFile(os.path.join(out, 'symlink.zip'), 'w') as z:
    add_good(z); i = zipfile.ZipInfo('pkg/files/link'); i.external_attr = (stat.S_IFLNK | 0o777) << 16; z.writestr(i, '/etc/passwd')
with zipfile.ZipFile(os.path.join(out, 'device.zip'), 'w') as z:
    add_good(z); z.writestr('pkg/files/CON.txt', 'x')
with zipfile.ZipFile(os.path.join(out, 'stream.zip'), 'w') as z:
    add_good(z); z.writestr('pkg/files/evil.txt:Zone.Identifier', 'x')
open(os.path.join(out, 'notazip.zip'), 'wb').write(b'PK\x03\x04 not really a zip')
