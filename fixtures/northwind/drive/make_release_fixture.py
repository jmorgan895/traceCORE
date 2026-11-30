"""Synthetic traceCORE 7.5.0 release for the drive tests (Phase H1b). Not a real program: every file is a placeholder.
Writes traceCORE-7.5.0-test.zip.b64 (the ZIP as base64 text; laid out like a universal drive), update.json signed with a NEW throwaway Ed25519 key
(update.json.sig) and that key's public half (test-key.json). The private key is never written anywhere.
Needs the cryptography package. Run again only if the fixture must change; the ZIP is byte-for-byte reproducible."""
import base64, hashlib, io, json, os, zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
HERE = os.path.dirname(os.path.abspath(__file__))
V, ED, PFX = '7.5.0', 'Internal', 'traceCORE-7.5.0-Internal'
def sha(b): return hashlib.sha256(b).hexdigest()
key = Ed25519PrivateKey.generate()
pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
keyjson = json.dumps({'KeyId': 'test-drive', 'PublicKey': pub, 'Note': 'Throwaway key for the drive tests only; its private half was discarded.'}, indent=1)
files = {
 'traceCORE.exe': b'synthetic test program (windows launcher placeholder) 7.5.0\n',
 'Start traceCORE.cmd': b'@echo synthetic 7.5.0\r\n',
 'READ-ME.txt': b'traceCORE 7.5.0 (synthetic test release)\n',
 'Start-traceCORE-linux.sh': b'#!/bin/sh\necho synthetic 7.5.0\n',
 'Start traceCORE.app/Contents/MacOS/Start traceCORE': b'synthetic mac launcher 7.5.0\n',
 'traceCORE/edition.json': json.dumps({'Edition': ED, 'Version': V}).encode(),
 'traceCORE/UI-Bridge.ps1': b'# synthetic 7.5.0 bridge placeholder\n',
 'traceCORE/V75-New.ps1': b'# file new in 7.5.0\n',
 'traceCORE/bin/helper.dll': b'synthetic windows helper 7.5.0\n',
 'traceCORE/definitions/mailintel/intel.json': json.dumps({'Version': '2026.11.29'}).encode(),
 'traceCORE/definitions/packs/loldrivers.json': json.dumps({'Version': 'shipped-7.5.0'}).encode(),
 'traceCORE/addons/update-key.json': keyjson.encode(),
 'traceCORE/addons/tools.local.json': json.dumps({'about': 'Programs linked on this drive', 'files': []}).encode(),
 'traceCORE/settings.json': b'{"LogDays": 60}',
 'traceCORE/tools/Forensic-Bundle/tool.txt': b'synthetic toolkit file\n',
 'traceCORE/platform/launch.sh': b'#!/bin/bash\necho synthetic launch\n',
 'traceCORE/platform/linux-x64/traceCORE': b'synthetic linux window 7.5.0\n',
 'traceCORE/platform/linux-x64/pwsh/pwsh': b'synthetic pwsh\n',
 'traceCORE/platform/macos-arm64/traceCORE.app/Contents/MacOS/traceCORE': b'synthetic mac window arm64\n',
 'traceCORE/platform/macos-x64/traceCORE.app/Contents/MacOS/traceCORE': b'synthetic mac window x64\n',
 'traceCORE/versions/components.json': json.dumps({'Kind': 'traceCORE pinned components', 'Version': V}).encode(),
}
for p in ('linux-x64', 'macos-arm64', 'macos-x64'):
    pre = 'traceCORE/platform/%s/' % p
    fl = {k[len(pre):]: {'sha256': sha(v), 'size': len(v), 'exec': True} for k, v in files.items() if k.startswith(pre)}
    files[pre + 'MANIFEST.json'] = json.dumps({'Kind': 'traceCORE platform manifest', 'Platform': p, 'Version': V, 'Edition': ED, 'Files': fl}, indent=1).encode()
wf = {k: {'sha256': sha(files[k]), 'size': len(files[k]), 'exec': True} for k in ('traceCORE.exe', 'Start traceCORE.cmd', 'traceCORE/bin/helper.dll')}
files['traceCORE/platform/windows-x64/MANIFEST.json'] = json.dumps({'Kind': 'traceCORE platform manifest', 'Platform': 'windows-x64', 'Version': V, 'Edition': ED, 'Files': wf}, indent=1).encode()
pk = {k[10:]: sha(v) for k, v in files.items() if k.startswith('traceCORE/') and not k.startswith(('traceCORE/platform/', 'traceCORE/tools/Forensic-Bundle/'))}
files['traceCORE/PACKAGE-SHA256.json'] = json.dumps(dict(sorted(pk.items())), indent=2).encode()
buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED) as z:
    for k in sorted(files):
        zi = zipfile.ZipInfo(PFX + '/' + k, (2026, 11, 29, 12, 0, 0)); zi.create_system = 3; zi.external_attr = (0o100644 << 16)
        z.writestr(zi, files[k])
zb = buf.getvalue()
import textwrap
open(os.path.join(HERE, 'traceCORE-7.5.0-test.zip.b64'), 'w').write('\n'.join(textwrap.wrap(base64.b64encode(zb).decode(), 76)) + '\n')   # text, so the repositories hold no binary files
man = {'Kind': 'traceCORE update manifest', 'Version': V, 'Edition': 'internal', 'KeyId': 'test-drive', 'Published': '2026-11-29 12:00:00',
       'Parts': [{'Id': 'app', 'Kind': 'App', 'Version': V, 'File': 'traceCORE-7.5.0-test.zip', 'Sha256': sha(zb), 'Size': len(zb), 'Url': 'https://example.invalid/traceCORE-7.5.0-test.zip'}]}
mb = json.dumps(man, indent=1).encode()
open(os.path.join(HERE, 'update.json'), 'wb').write(mb)
open(os.path.join(HERE, 'update.json.sig'), 'w').write(base64.b64encode(key.sign(mb)).decode() + '\n')
open(os.path.join(HERE, 'test-key.json'), 'w').write(keyjson)
print('zip', sha(zb), len(zb))
