# Builds made-up SYSTEM, SOFTWARE and NTUSER.DAT hives (minimal, valid REGF) plus a setupapi.dev.log and a Wi-Fi
# profile, laid out like an offline examination's evidence folder. Every value is invented: documentation IP
# ranges (192.0.2.0/24), the documentation MAC range (00-00-5E-00-53-xx) and northwind.example names.
# Usage: python3 make_hives.py <out folder>     (writes <out>/evidence/...)
import struct, sys, os, datetime

def ft(s):  # 'yyyy-mm-dd HH:MM:SS' UTC -> FILETIME
    d = datetime.datetime.strptime(s, '%Y-%m-%d %H:%M:%S')
    return int((d - datetime.datetime(1601, 1, 1)).total_seconds() * 10**7)
def st(s):  # 'yyyy-mm-dd HH:MM:SS' local -> 16-byte SYSTEMTIME
    d = datetime.datetime.strptime(s, '%Y-%m-%d %H:%M:%S')
    return struct.pack('<8H', d.year, d.month, d.isoweekday() % 7, d.day, d.hour, d.minute, d.second, 0)
def sz(s): return (s + '\0').encode('utf-16-le')
def dw(n): return struct.pack('<I', n)

class Hive:
    def __init__(self): self.cells = bytearray()
    def cell(self, data):
        data = bytes(data); size = len(data) + 4; size += (-size) % 8
        off = 0x20 + len(self.cells)
        self.cells += struct.pack('<i', -size) + data + b'\0' * (size - 4 - len(data))
        return off
    def vk(self, name, typ, data):
        n = name.encode('latin-1')
        if len(data) <= 4:
            doff = struct.unpack('<i', data.ljust(4, b'\0'))[0]; size = len(data) | 0x80000000
        else:
            doff = self.cell(data); size = len(data)
        return self.cell(b'vk' + struct.pack('<HIiIHH', len(n), size, doff, typ, 1 if n else 0, 0) + n)
    def key(self, name, when, subs=(), vals=()):
        """subs: list of offsets from key(); vals: list of (name, type, bytes)."""
        n = name.encode('latin-1')
        vo = [self.vk(*v) for v in vals]
        sl = self.cell(b'lf' + struct.pack('<H', len(subs)) + b''.join(struct.pack('<i', o) + nm[:4].ljust(4, b'\0') for o, nm in subs)) if subs else -1
        vl = self.cell(b''.join(struct.pack('<i', v) for v in vo)) if vo else -1
        body = b'nk' + struct.pack('<HQIi', 0x20, ft(when), 0, 0)
        body += struct.pack('<IIiiIiiiIIIIIHH', len(subs), 0, sl, -1, len(vo), vl, -1, -1, 0, 0, 0, 0, 0, len(n), 0)
        return (self.cell(body + n), n)
    def tree(self, name, node, when):
        """node: {'_v': [values], '_t': time, child: node, ...}"""
        subs = [self.tree(k, v, when) for k, v in node.items() if not k.startswith('_')]
        return self.key(name, node.get('_t', when), subs, node.get('_v', ()))
    def write(self, path, root, when, dirty=False):
        hb = bytearray(b'hbin' + struct.pack('<II', 0, 0) + b'\0' * 20) + self.cells
        hb += b'\0' * ((-len(hb)) % 4096); struct.pack_into('<I', hb, 8, len(hb))
        base = bytearray(4096); base[0:4] = b'regf'
        struct.pack_into('<IIQIIIII', base, 4, 2 if dirty else 1, 1, ft(when), 1, 5, 0, 1, root[0])
        struct.pack_into('<I', base, 0x24, root[0]); struct.pack_into('<I', base, 0x28, len(hb))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, 'wb').write(bytes(base) + bytes(hb))

out = os.path.join(sys.argv[1], 'evidence')
P = '{83da6326-97a6-4088-9453-a1923f573b29}'
FT = 0xFFFF0010   # DEVPROP_TYPE_FILETIME as stored by Windows
VOL = '{3c1e0f5a-0000-4000-8000-000000000001}'
DEV1 = 'Disk&Ven_Northwind&Prod_FlashDrive&Rev_1.00'; SER1 = 'NW0000000001&0'
DEV2 = 'Disk&Ven_Contoso&Prod_Backup&Rev_2.0'; SER2 = 'CB0000000002&0'
mdev = sz('_??_USBSTOR#' + DEV1 + '#' + SER1 + '#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}')[:-2]

# SYSTEM: computer in Eastern time; device 1 has the install/arrival/removal properties, device 2 only setupapi.
h = Hive()
sysroot = h.tree('ROOT', {
    'Select': {'_v': [('Current', 4, dw(1)), ('Default', 4, dw(1))]},
    'ControlSet001': {
        'Control': {'TimeZoneInformation': {'_v': [('TimeZoneKeyName', 1, sz('Eastern Standard Time'))]}},
        'Enum': {'USBSTOR': {
            DEV1: {SER1: {'_v': [('FriendlyName', 1, sz('Northwind FlashDrive USB Device'))], '_t': '2026-11-03 18:40:05',
                          'Properties': {P: {
                              '0064': {'_v': [('', FT, struct.pack('<Q', ft('2026-11-02 20:55:10')))]},
                              '0066': {'_v': [('', FT, struct.pack('<Q', ft('2026-11-03 17:31:44')))]},
                              '0067': {'_v': [('', FT, struct.pack('<Q', ft('2026-11-03 18:40:05')))]}}}}},
            DEV2: {SER2: {'_v': [('FriendlyName', 1, sz('Contoso Backup USB Device'))], '_t': '2026-11-01 14:14:30'}}}}},
    'MountedDevices': {'_v': [('\\DosDevices\\E:', 3, mdev), ('\\??\\Volume' + VOL, 3, mdev)]},
}, '2026-11-03 19:00:00')
h.write(os.path.join(out, 'Windows', 'System32', 'config', 'SYSTEM'), sysroot, '2026-11-03 19:00:00')

# SOFTWARE: two networks (Wi-Fi with a signature, and wired). Dates are local (Eastern) SYSTEMTIME.
G1 = '{6a1d0c2e-0000-4000-8000-0000000000a1}'; G2 = '{6a1d0c2e-0000-4000-8000-0000000000a2}'
h = Hive()
softroot = h.tree('ROOT', {'Microsoft': {'Windows NT': {'CurrentVersion': {'NetworkList': {
    'Profiles': {
        G1: {'_v': [('ProfileName', 1, sz('NorthwindGuest')), ('Description', 1, sz('NorthwindGuest')), ('NameType', 4, dw(0x47)),
                    ('DateCreated', 3, st('2026-10-28 08:02:11')), ('DateLastConnected', 3, st('2026-11-03 12:15:40'))]},
        G2: {'_v': [('ProfileName', 1, sz('northwind.example')), ('Description', 1, sz('northwind.example')), ('NameType', 4, dw(6)),
                    ('DateCreated', 3, st('2025-03-04 09:00:00')), ('DateLastConnected', 3, st('2026-11-02 08:30:00'))]}},
    'Signatures': {'Unmanaged': {'0100000000000000000000000000000000000000000000000000000000000001': {'_v': [
        ('ProfileGuid', 1, sz(G1)), ('Description', 1, sz('NorthwindGuest')), ('DnsSuffix', 1, sz('guest.northwind.example')),
        ('DefaultGatewayMac', 3, bytes([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]))]}}}}}}}}, '2026-11-03 19:00:00')
h.write(os.path.join(out, 'Windows', 'System32', 'config', 'SOFTWARE'), softroot, '2026-11-03 19:00:00')

# NTUSER.DAT of user1: the flash drive's volume in MountPoints2 and two Remote Desktop servers. Left "dirty"
# (sequence numbers differ) so the transaction-log note is tested.
h = Hive()
ntroot = h.tree('ROOT', {'Software': {'Microsoft': {
    'Windows': {'CurrentVersion': {'Explorer': {'MountPoints2': {VOL: {'_t': '2026-11-03 17:32:02'}}}}},
    'Terminal Server Client': {
        'Default': {'_v': [('MRU0', 1, sz('192.0.2.10')), ('MRU1', 1, sz('fileserver.northwind.example'))]},
        'Servers': {'192.0.2.10': {'_v': [('UsernameHint', 1, sz('NORTHWIND\\user1'))], '_t': '2026-11-03 17:45:12'},
                    'fileserver.northwind.example': {'_v': [('UsernameHint', 1, sz('user1'))], '_t': '2026-10-30 13:05:00'}}}}}}, '2026-11-03 19:00:00')
h.write(os.path.join(out, 'Users', 'user1', 'NTUSER.DAT'), ntroot, '2026-11-03 19:00:00', dirty=True)

# setupapi.dev.log (local time). Device 2 has no install property, so this is its first-install time.
os.makedirs(os.path.join(out, 'Windows', 'INF'), exist_ok=True)
open(os.path.join(out, 'Windows', 'INF', 'setupapi.dev.log'), 'w', newline='\r\n').write(
    '[Device Install Log]\n     OS Version = 10.0.22631\n\n'
    '>>>  [Device Install (Hardware initiated) - SWD\\WPDBUSENUM\\_??_USBSTOR#Disk&Ven_Contoso]\n>>>  Section start 2026/11/01 09:14:20.100\n<<<  Section end 2026/11/01 09:14:21.000\n\n'
    '>>>  [Device Install (Hardware initiated) - USBSTOR\\' + DEV2 + '\\' + SER2 + ']\n>>>  Section start 2026/11/01 09:14:22.512\n'
    '     ump: Creating Install Process: DrvInst.exe 09:14:22.520\n<<<  Section end 2026/11/01 09:14:24.010\n<<<  [Exit status: SUCCESS]\n')

# A Wi-Fi profile as Windows stores it. The key below is made up; the extract must never contain it.
wd = os.path.join(sys.argv[1], 'volume', 'ProgramData', 'Microsoft', 'Wlansvc', 'Profiles', 'Interfaces', '{9b0a1c2d-0000-4000-8000-0000000000c1}')
os.makedirs(wd, exist_ok=True)
open(os.path.join(wd, '{1f2e3d4c-0000-4000-8000-0000000000d1}.xml'), 'w').write(
    '<?xml version="1.0"?>\n<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">\n'
    '\t<name>NorthwindGuest</name>\n\t<SSIDConfig><SSID><hex>4E6F72746877696E644775657374</hex><name>NorthwindGuest</name></SSID></SSIDConfig>\n'
    '\t<connectionType>ESS</connectionType>\n\t<connectionMode>auto</connectionMode>\n'
    '\t<MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>\n'
    '\t<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>FIXTURE-NOT-A-REAL-KEY-0000</keyMaterial></sharedKey></security></MSM>\n'
    '</WLANProfile>\n')
open(os.path.join(wd, 'evil.xml'), 'w').write('<?xml version="1.0"?>\n<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/hostname">]>\n<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>&e;</name></WLANProfile>\n')
