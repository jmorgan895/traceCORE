"""Offline verification of owner-authenticated finalization evidence; never signs.

Platform verification happens independently on the owner machines. This reader
authenticates that evidence and compares original/final code bytes. It does not
execute or extract an archived program, invoke a signing tool or read a private key.
"""
import base64
import hashlib
import importlib.util
import json
import re
import zipfile
from pathlib import Path
from signature_payload import signature_only

def _json(raw):
    def pairs(items):
        d={}
        for k,v in items:
            if k in d:raise ValueError('Duplicate finalization JSON key')
            d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs)

def source_policy_hashes(root):
    root=Path(root)
    paths=['build/components.json','build/age-dependencies.json','build/runtime-metadata/README.md','build/finalization-trust.json']
    paths += [p.relative_to(root).as_posix() for p in sorted((root/'build/collector-metadata').glob('*.cdx.json'))]
    return {p:hashlib.sha256((root/p).read_bytes()).hexdigest() for p in paths}

def authenticated_record(path,root):
    path,root=Path(path),Path(root)
    if path.is_symlink() or path.stat().st_size>4*1024**2:raise ValueError('Unsafe finalization record')
    envelope=_json(path.read_bytes())
    if set(envelope)!={'payload','signature'}:raise ValueError('Finalization envelope fields differ')
    raw=base64.b64decode(envelope['payload'],validate=True);sig=base64.b64decode(envelope['signature'],validate=True)
    key=_json((root/'app/addons/update-key.json').read_bytes())
    public=base64.b64decode(key['PublicKey'],validate=True)
    if not key.get('KeyId') or len(public)!=32 or public==b'\0'*32:raise ValueError('Development key cannot authenticate finalization')
    spec=importlib.util.spec_from_file_location('tc_finalization_trust',root/'app/mail/tctrust.py');trust=importlib.util.module_from_spec(spec);spec.loader.exec_module(trust)
    # Do not inherit permissive acceptance of identity/small-order points from a
    # generic equation checker at this stronger release-attestation boundary.
    for encoded in (public,sig[:32]):
        point=trust._decode(encoded)
        neutral=(0,1,1,0)
        if point is None or trust._eq(trust._mul(8,point),neutral) or not trust._eq(trust._mul(trust._L,point),neutral):
            raise ValueError('Finalization key/signature point is not in the prime-order subgroup')
    if not trust.ed25519_verify(public,raw,sig):raise ValueError('Finalization signature does not match the approved owner key')
    data=_json(raw)
    if data.get('schemaVersion')!=1 or data.get('keyId')!=key['KeyId']:raise ValueError('Unknown finalization schema/key identity')
    return data

class VerifiedFinalization:
    def __init__(self,path,archive,root,edition):
        self.path=Path(path);self.root=Path(root);self.data=authenticated_record(path,root);self.used=set()
        data=self.data
        required={'schemaVersion','keyId','edition','releaseIdentity','privateSourceSha','publicSourceSha','sourcePolicyHashes','archiveSha256','originalArchive','originalArchiveSha256','transformations','verificationReports'}
        if set(data)!=required:raise ValueError('Finalization record fields differ')
        if data['edition']!=edition or data['releaseIdentity']!=_json((self.root/'app/edition.json').read_bytes())['Version']:raise ValueError('Finalization edition/version differs')
        if any(not re.fullmatch('[0-9a-f]{40}',data[k]) for k in ('privateSourceSha','publicSourceSha')):raise ValueError('Finalization requires exact source commits')
        for key in ('archiveSha256','originalArchiveSha256'):
            if not re.fullmatch('[0-9a-f]{64}',data[key]):raise ValueError('Invalid finalization archive hash')
        def fingerprint(p):
            h=hashlib.sha256()
            with Path(p).open('rb') as f:
                for b in iter(lambda:f.read(1024**2),b''):h.update(b)
            return h.hexdigest()
        self._hash=fingerprint
        if self._hash(archive)!=data['archiveSha256']:raise ValueError('Finalization is bound to a different archive')
        expected=source_policy_hashes(self.root)
        if data['sourcePolicyHashes']!=expected:raise ValueError('Finalization source policy differs')
        policy=_json((self.root/'build/finalization-trust.json').read_bytes())
        if set(policy)!={'schemaVersion','macTeamId','windowsCertificateSha256'} or policy['schemaVersion']!=1:raise ValueError('Invalid finalization trust policy')
        self.policy=policy
        original=data['originalArchive']
        if not isinstance(original,str) or not re.fullmatch(r'[A-Za-z0-9._-]+\.zip',original):raise ValueError('Original archive must be an adjacent regular ZIP')
        original=self.path.parent/original
        if original.is_symlink() or not original.is_file() or self._hash(original)!=data['originalArchiveSha256']:raise ValueError('Original archive fingerprint differs')
        reports=data['verificationReports']
        if not isinstance(reports,list) or len(reports)>100:raise ValueError('Invalid platform verification evidence')
        self.reports={}
        for report in reports:
            if set(report)!={'id','platform','signer','tool','result','reportSha256','reportBase64','codeUnchanged','notarized'} or report['id'] in self.reports or report['result']!='verified' or report['codeUnchanged'] is not True or not re.fullmatch('[0-9a-f]{64}',report['reportSha256']):raise ValueError('Invalid platform verification evidence')
            report_bytes=base64.b64decode(report['reportBase64'],validate=True)
            if len(report_bytes)>1024**2 or hashlib.sha256(report_bytes).hexdigest()!=report['reportSha256']:raise ValueError('Platform verification report bytes differ')
            raw_report=_json(report_bytes)
            if set(raw_report)!={'platform','signer','tool','files'} or any(raw_report[k]!=report[k] for k in ('platform','signer','tool')) or not isinstance(raw_report['files'],dict):raise ValueError('Platform verification report identity differs')
            report=dict(report,files=raw_report['files'])
            if report['platform']=='windows-x64':
                if not re.fullmatch('[0-9a-f]{64}',policy['windowsCertificateSha256'] or '') or report['signer']!=policy['windowsCertificateSha256'] or report['tool']!='Authenticode':raise ValueError('Windows signer differs from approved trust policy')
            elif report['platform'] in ('macos-arm64','macos-x64'):
                if not re.fullmatch('[A-Z0-9]{10}',policy['macTeamId'] or '') or report['signer']!=policy['macTeamId'] or report['tool']!='codesign+notarytool' or report['notarized'] is not True:raise ValueError('Mac verification/signer differs from approved trust policy')
            else:raise ValueError('Unsupported platform signature verification evidence')
            self.reports[report['id']]=report
        self.transforms={}
        if not isinstance(data['transformations'],list) or len(data['transformations'])>10000:raise ValueError('Invalid or excessive signature transformations')
        with zipfile.ZipFile(original) as z:
            names=[m.filename for m in z.infolist()]
            if len(names)!=len(set(names)):raise ValueError('Duplicate original archive member')
            self.originals={}
            for t in data['transformations']:
                if set(t)!={'path','beforeSha256','afterSha256','operation','verificationReport'} or t['path'] in self.transforms or t['operation']!='platform-signature':raise ValueError('Unsupported or duplicate signature transformation')
                if not all(re.fullmatch('[0-9a-f]{64}',t[k]) for k in ('beforeSha256','afterSha256')):raise ValueError('Invalid signature transform hash')
                if t['verificationReport'] not in self.reports:raise ValueError('Unbound platform verification report')
                name=t['path']
                if name not in names or z.getinfo(name).file_size>256*1024**2:raise ValueError('Original transformed payload is missing or too large')
                raw=z.read(name)
                if hashlib.sha256(raw).hexdigest()!=t['beforeSha256']:raise ValueError('Original transformed payload fingerprint differs')
                self.transforms[name]=t;self.originals[name]=raw

    def allows(self,name,expected,raw):
        t=self.transforms.get(name)
        if t is None or t['beforeSha256']!=expected or hashlib.sha256(raw).hexdigest()!=t['afterSha256']:return False
        report=self.reports[t['verificationReport']]
        file_report=report['files'].get(name)
        if file_report!={'sha256':t['afterSha256'],'signatureValid':True,'notarized':report['notarized']}:return False
        if name.endswith('/Start traceCORE.app/Contents/MacOS/Start traceCORE') or name=='Start traceCORE.app/Contents/MacOS/Start traceCORE':
            if not report['platform'].startswith('macos-'):return False
        elif '/platform/macos-' in name:
            if '/platform/'+report['platform']+'/' not in name:return False
        elif report['platform']!='windows-x64':return False
        if not signature_only(self.originals[name],raw):raise ValueError('Executable code changed outside permitted signature storage')
        self.used.add(name);return True

    def finish(self,read,entries,drive='',app='traceCORE/',platforms=()):
        for name,t in self.transforms.items():
            if name not in entries or not self.allows(name,t['beforeSha256'],read(name,256*1024**2)):
                raise ValueError('Missing, changed or unverified finalized payload')
        required=[]
        if drive+'traceCORE.exe' in entries:required.append((drive+'traceCORE.exe','windows-x64'))
        for plat in platforms:
            if not plat.startswith('macos-'):continue
            prefix=app+'platform/'+plat+'/'
            required.extend((prefix+name,plat) for name in ('traceCORE.app/Contents/MacOS/traceCORE','tccollect','age/age','age/age-keygen'))
            required.append((drive+'Start traceCORE.app/Contents/MacOS/Start traceCORE',plat))
        for name,plat in required:
            if name not in entries:raise ValueError('Required signed platform program is missing')
            fingerprint=hashlib.sha256(read(name,256*1024**2)).hexdigest()
            want={'sha256':fingerprint,'signatureValid':True,'notarized':plat.startswith('macos-')}
            if not any(report['platform']==plat and report['files'].get(name)==want for report in self.reports.values()):
                raise ValueError('Required platform signature/notarization evidence is missing')
