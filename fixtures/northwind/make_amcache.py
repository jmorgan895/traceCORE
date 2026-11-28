# Builds the made-up Amcache.hve used by the timeline tests (a minimal, valid REGF hive).
# Usage: python3 make_amcache.py <out file>
import struct, sys, datetime
def ft(s):  # 'yyyy-mm-dd HH:MM:SS' UTC -> FILETIME
    d = datetime.datetime.strptime(s, '%Y-%m-%d %H:%M:%S')
    return int((d - datetime.datetime(1601, 1, 1)).total_seconds() * 10**7)
cells = bytearray()
def cell(data):
    global cells
    data = bytes(data); size = len(data) + 4
    size += (-size) % 8
    off = 0x20 + len(cells)
    cells += struct.pack('<i', -size) + data + b'\0' * (size - 4 - len(data))
    return off
def vk(name, typ, data):
    n = name.encode('latin-1')
    if len(data) <= 4:
        doff = struct.unpack('<i', data.ljust(4, b'\0'))[0]; size = len(data) | 0x80000000
    else:
        doff = cell(data); size = len(data)
    return cell(b'vk' + struct.pack('<HIiIHH', len(n), size, doff, typ, 1, 0) + n)
def sz(s): return (s + '\0').encode('utf-16-le')
def nk(name, when, subs=(), vals=()):
    n = name.encode('latin-1')
    sl = cell(b'lf' + struct.pack('<H', len(subs)) + b''.join(struct.pack('<i', s) + n2[:4].ljust(4, b'\0') for s, n2 in subs)) if subs else -1
    vl = cell(b''.join(struct.pack('<i', v) for v in vals)) if vals else -1
    body = b'nk' + struct.pack('<HQIi', 0x20, ft(when), 0, 0)              # sig, flags, lastwrite, access, parent
    body += struct.pack('<IIiiIiiiIIIIIHH', len(subs), 0, sl, -1, len(vals), vl, -1, -1, 0, 0, 0, 0, 0, len(n), 0)
    assert len(body) == 0x4C, len(body)
    return cell(body + n), n
files = [
  ('0000a1', '2026-11-02 21:15:40', r'c:\users\user1\appdata\roaming\microsoft\updater\svchost.exe', '00003c9a1d0000000000000000000000000000e04b00', '', '', '', 'svchost.exe'),
  ('0000a2', '2026-11-02 21:12:30', r'c:\program files (x86)\screenconnect client (9b17aa00bb110c44)\screenconnect.clientservice.exe', '00008f2100000000000000000000000000000077aa00', 'connectwise, llc', 'ScreenConnect', '23.9.8.8811', 'ScreenConnect.ClientService.exe'),
  ('0000a3', '2026-11-03 17:20:11', r'c:\users\user1\downloads\anydesk.exe', '0000ad11000000000000000000000000000000ad1100', 'anydesk software gmbh', 'AnyDesk', '8.0.9', 'AnyDesk.exe'),
  ('0000a4', '2025-06-02 12:14:00', r'c:\program files (x86)\common files\adobe\arm\1.0\adobearm.exe', '0000bb22000000000000000000000000000000bb2200', 'adobe inc.', 'Adobe Reader and Acrobat Manager', '1.824.460', 'AdobeARM.exe'),
]
ents = []
for kid, when, path, fid, pub, prod, ver, name in files:
    vals = [vk('LowerCaseLongPath', 1, sz(path)), vk('FileId', 1, sz(fid)), vk('Publisher', 1, sz(pub)), vk('ProductName', 1, sz(prod)), vk('Version', 1, sz(ver)), vk('Name', 1, sz(name)), vk('Size', 11, struct.pack('<Q', 123456))]
    ents.append(nk(kid, when, (), vals))
inv = nk('InventoryApplicationFile', '2026-11-03 15:20:11', ents)
root2 = nk('Root', '2026-11-03 15:20:11', [inv])
root = nk('{11517B7C-E79D-4e20-961B-75A811715ADD}', '2026-11-03 15:20:11', [root2])
hb = bytearray(b'hbin' + struct.pack('<II', 0, 0) + b'\0' * 20) + cells
hb += b'\0' * ((-len(hb)) % 4096)
struct.pack_into('<I', hb, 8, len(hb))
base = bytearray(4096); base[0:4] = b'regf'; struct.pack_into('<IIQIIIII', base, 4, 1, 1, ft('2026-11-03 15:20:11'), 1, 5, 0, 1, root[0] - 0)
struct.pack_into('<I', base, 0x24, root[0]); struct.pack_into('<I', base, 0x28, len(hb))
open(sys.argv[1], 'wb').write(bytes(base) + bytes(hb))
