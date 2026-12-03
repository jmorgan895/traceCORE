"""Archive-based inventory controls. All input is synthetic; never run the release entry point."""
import copy,hashlib,importlib.util,json,os,pathlib,shutil,stat,subprocess,sys,tempfile,unittest,zipfile
ROOT=pathlib.Path(sys.argv[1]).resolve();sys.argv=sys.argv[:1]
sys.path.insert(0,str(ROOT/'build'))
from sbom_inventory import inventory,InventoryError
class InventoryTests(unittest.TestCase):
 def test_mutable_configuration_is_excluded_without_exempting_program_bytes(self):
  spec=importlib.util.spec_from_file_location('tc_build_fixture',ROOT/'build/build.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
  for p in ['settings.json','addons/tools.local.json','config/open-case.json','CONFIG\\case-keys.dat']:
   self.assertTrue(module.mutable_app_path(p),p)
  for p in ['UI-Bridge.ps1','addons/tools.manifest.json','addons/Tools/Example.exe','config.ps1','settings.json.exe']:
   self.assertFalse(module.mutable_app_path(p),p)
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.d=pathlib.Path(self.tmp.name);self.ed=json.loads((ROOT/'app/edition.json').read_text());self.edition=self.ed['Edition'].lower()
  self.files={'traceCORE/'+n:(ROOT/'app'/n).read_bytes() for n in ['edition.json','addons/components.json','addons/tools.manifest.json','LICENSE-TOOL.txt','THIRD-PARTY-NOTICES.txt']}
  self.files['traceCORE/UI.ps1']=b'# synthetic source\n'
 def native_build_fixture(self,published=True,rid='osx-arm64'):
  import base64
  root=self.d/'native-build';project=root/'src/host-native';project.mkdir(parents=True)
  (root/'app').mkdir();(root/'app/edition.json').write_text(json.dumps(self.ed))
  (root/'build/native-licenses').mkdir(parents=True);(root/'build/native-licenses/pins.json').write_text('{}')
  obj=project/'obj';obj.mkdir();out=root/'published';out.mkdir()
  cache=root/'cache';folder=cache/'fixture.dependency/1.0';folder.mkdir(parents=True)
  package=folder/'fixture.dependency.1.0.nupkg';package.write_bytes(b'synthetic package bytes')
  package.with_suffix('.nupkg.sha512').write_text(base64.b64encode(hashlib.sha512(package.read_bytes()).digest()).decode())
  (folder/'fixture.dependency.nuspec').write_text('<package><metadata><license type="expression">MIT</license></metadata></package>')
  (folder/'LICENSE').write_text('Synthetic MIT licence evidence')
  (obj/'project.assets.json').write_text(json.dumps({'packageFolders':{str(cache):{}}}))
  target='.NETCoreApp,Version=v10.0/'+rid
  deps={'runtimeTarget':{'name':target},'targets':{target:{'Fixture.Dependency/1.0':{}}},'libraries':{'Fixture.Dependency/1.0':{'type':'package'}}}
  path=out/'traceCORE.deps.json' if published else obj/'Release/net10.0'/rid/'traceCORE.deps.json'
  path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(deps))
  return project,obj,out,path,folder
 def test_native_directory_publish_inventory(self):
  from native_components import write_native_inventory
  project,obj,out,path,folder=self.native_build_fixture()
  # A stale intermediate file must not replace the metadata beside the actual payload.
  stale=obj/'Release/net9.0/osx-arm64/traceCORE.deps.json';stale.parent.mkdir(parents=True);stale.write_text('{}')
  result=write_native_inventory(project,obj,out,'osx-arm64')
  self.assertEqual(result['components'][0]['name'],'Fixture.Dependency')
  self.assertEqual((out/'third-party/Fixture.Dependency-1.0/LICENSE').read_bytes(),(folder/'LICENSE').read_bytes())
  self.assertEqual(result['dependencies'][-1]['dependsOn'],['nuget:Fixture.Dependency/1.0'])
 def test_native_single_file_publish_inventory(self):
  from native_components import write_native_inventory
  project,obj,out,path,folder=self.native_build_fixture(False,'linux-x64')
  result=write_native_inventory(project,obj,out,'linux-x64')
  self.assertEqual(result['components'][0]['hashes'][0]['content'],hashlib.sha512((folder/'fixture.dependency.1.0.nupkg').read_bytes()).hexdigest())
  self.assertTrue((out/'native-components.cdx.json').is_file())
 def test_native_ambiguous_intermediate_refused(self):
  from native_components import write_native_inventory
  project,obj,out,path,folder=self.native_build_fixture(False)
  other=obj/'Release/net9.0/osx-arm64/traceCORE.deps.json';other.parent.mkdir(parents=True);other.write_bytes(path.read_bytes())
  with self.assertRaisesRegex(ValueError,'Exactly one'):write_native_inventory(project,obj,out,'osx-arm64')
 def test_native_wrong_publish_platform_refused(self):
  from native_components import write_native_inventory
  project,obj,out,path,folder=self.native_build_fixture(True,'osx-x64')
  with self.assertRaisesRegex(ValueError,'platform differs'):write_native_inventory(project,obj,out,'osx-arm64')
  self.assertFalse((out/'native-components.cdx.json').exists())
 def test_native_corrupt_published_metadata_refused(self):
  from native_components import write_native_inventory
  project,obj,out,path,folder=self.native_build_fixture();path.write_text('not JSON')
  other=obj/'Release/net10.0/osx-arm64/traceCORE.deps.json';other.parent.mkdir(parents=True);other.write_text('{}')
  with self.assertRaises(json.JSONDecodeError):write_native_inventory(project,obj,out,'osx-arm64')
 def test_native_package_fingerprint_still_refused(self):
  from native_components import write_native_inventory
  project,obj,out,path,folder=self.native_build_fixture();(folder/'fixture.dependency.1.0.nupkg').write_bytes(b'changed bytes')
  with self.assertRaisesRegex(ValueError,'fingerprint differs'):write_native_inventory(project,obj,out,'osx-arm64')
 def archive(self,files=None):
  p=self.d/('p'+str(len(list(self.d.glob('*.zip'))))+'.zip')
  with zipfile.ZipFile(p,'w') as z:
   for n,v in (self.files if files is None else files).items():z.writestr(n,v)
  return p
 def refuses(self,files,code):
  with self.assertRaises(InventoryError) as e:inventory(self.archive(files),ROOT,self.edition)
  self.assertEqual(e.exception.code,code)
 def test_exact_files_and_determinism(self):
  p=self.archive();a=inventory(p,ROOT,self.edition);b=inventory(p,ROOT,self.edition)
  fs={c['name']:c for c in a['components'] if c['type']=='file'};self.assertEqual(set(fs),set(self.files))
  for n,raw in self.files.items():self.assertEqual(fs[n]['hashes'][0]['content'],hashlib.sha256(raw).hexdigest())
  for x in (a,b):x.pop('serialNumber');x['metadata'].pop('timestamp')
  self.assertEqual(a,b)
  import fastjsonschema
  sd=ROOT/'dev/tests/schemas'
  def resolve(uri):return json.loads((sd/uri.split('/')[-1]).read_text())
  validate=fastjsonschema.compile(json.loads((sd/'bom-1.5.schema.json').read_text()),handlers={'http':resolve,'https':resolve},use_default=False)
  validate(a)
  bad=copy.deepcopy(a);bad['components'][0]['hashes'][0]['content']='bad'
  with self.assertRaises(fastjsonschema.JsonSchemaException):validate(bad)
 def test_different_archives(self):
  a=inventory(self.archive(),ROOT,self.edition);self.files['traceCORE/new.txt']=b'new';b=inventory(self.archive(),ROOT,self.edition)
  self.assertNotEqual(a['metadata']['component']['hashes'],b['metadata']['component']['hashes']);self.assertEqual(len(b['components']),len(a['components'])+1)
 def test_paths(self):
  for n in ['../escape','/absolute','traceCORE/CON.txt','traceCORE/a:ads','traceCORE/../bad']:
   self.refuses({**self.files,n:b'x'},'unsafe-archive')
 def test_case_collision(self):self.refuses({**self.files,'traceCORE/ui.ps1':b'x'},'unsafe-archive')
 def test_file_directory_collision(self):self.refuses({**self.files,'traceCORE/UI.ps1/child':b'x'},'unsafe-archive')
 def test_missing_notice(self):
  f=dict(self.files);del f['traceCORE/THIRD-PARTY-NOTICES.txt'];self.refuses(f,'required-file')
 def test_unknown_binary(self):self.refuses({**self.files,'traceCORE/unknown.dll':b'MZxxx'},'unresolved-component')
 def test_edition_mismatch(self):
  p=self.archive()
  with self.assertRaises(InventoryError):inventory(p,ROOT,'public' if self.edition=='internal' else 'internal')
 def test_manifest_mismatch(self):
  f=dict(self.files);f['traceCORE/addons/components.json']=b'{"components":[]}';self.refuses(f,'source-mismatch')
 def test_missing_font_license(self):self.refuses({**self.files,'traceCORE/ui/fonts/test.woff2':b'wOF2'},'missing-license')
 def test_unsigned_no_key_access_and_no_overwrite(self):
  p=self.archive();o=self.d/'bom.json';env=dict(os.environ,UPDATE_SIGNING_KEY='DUMMY_DO_NOT_READ',SIGNING_KEY_PATH=str(self.d/'NEVER'))
  cmd=[sys.executable,str(ROOT/'build/sbom.py'),'--archive',str(p),'--root',str(ROOT),'--edition',self.edition,'--out',str(o)]
  r=subprocess.run(cmd,env=env,capture_output=True,text=True);self.assertEqual(r.returncode,0,r.stdout+r.stderr)
  initial=o.read_bytes();r=subprocess.run(cmd,env=env,capture_output=True,text=True);self.assertNotEqual(r.returncode,0);self.assertEqual(o.read_bytes(),initial)
  self.assertEqual(set(x.name for x in self.d.iterdir()),{p.name,o.name})
 def test_wrong_tool_hash(self):
  self.refuses({**self.files,'traceCORE/addons/Modules/BankCorrelation.psm1':b'tampered'},'tool-hash')
 def test_key_material_refused(self):
  self.refuses({**self.files,'traceCORE/config/case-keys.dat':b'synthetic'},'runtime-state')
 def test_case_data_refused(self):
  self.refuses({**self.files,'case/statements.csv':b'not the blank template'},'case-data')
 def test_platform_missing_file(self):
  f=dict(self.files);f['traceCORE/platform/linux-x64/MANIFEST.json']=json.dumps({'Edition':self.edition,'Version':self.ed['Version'],'Kind':'traceCORE platform manifest','Platform':'linux-x64','Components':[],'Files':{'missing':{'size':3,'sha256':'0'*64}}}).encode();self.refuses(f,'platform-membership')
 def test_optional_tools_absent(self):
  b=inventory(self.archive(),ROOT,self.edition);self.assertFalse(any(c['bom-ref'].startswith('catalog:') for c in b['components']))
 def native_fixture(self):
  pd='traceCORE/platform/linux-x64/';f=dict(self.files)
  d={'type':'library','bom-ref':'nuget:Synthetic/1.0','name':'Synthetic','version':'1.0','licenses':[{'license':{'id':'MIT'}}],'hashes':[{'alg':'SHA-512','content':'a'*128}],'properties':[{'name':'traceCORE:licenseEvidence','value':'["third-party/Synthetic/LICENSE"]'}]}
  native={'bomFormat':'CycloneDX','specVersion':'1.5','version':1,'metadata':{'component':{'type':'application','name':'traceCORE','version':self.ed['Version']}},'components':[d],'dependencies':[{'ref':d['bom-ref'],'dependsOn':[]}]}
  f[pd+'traceCORE']=b'\x7fELFsynthetic';f[pd+'third-party/Synthetic/LICENSE']=b'MIT synthetic licence evidence'
  f[pd+'native-components.cdx.json']=json.dumps(native).encode()
  def manifest(files):
   members={n[len(pd):]:{'size':len(v),'sha256':hashlib.sha256(v).hexdigest()} for n,v in files.items() if n.startswith(pd) and not n.endswith('/MANIFEST.json')}
   files[pd+'MANIFEST.json']=json.dumps({'Edition':self.edition,'Version':self.ed['Version'],'Kind':'traceCORE platform manifest','Platform':'linux-x64','Files':members,'Components':[{'Id':'host-native','Name':'native host','Version':self.ed['Version'],'Licence':'Apache-2.0','Source':'src/host-native'}]}).encode();return files
  return f,native,pd,manifest
 def test_native_dependency_and_notice_coverage(self):
  f,n,p,m=self.native_fixture();b=inventory(self.archive(m(f)),ROOT,self.edition)
  c=next(c for c in b['components'] if c.get('name')=='Synthetic');self.assertEqual(c['version'],'1.0');self.assertEqual(c['hashes'][0]['alg'],'SHA-512')
  edges={d['ref']:d['dependsOn'] for d in b['dependencies']};self.assertIn(c['bom-ref'],edges['platform:linux-x64:host-native'])
 def test_native_missing_inventory(self):
  f,n,p,m=self.native_fixture();del f[p+'native-components.cdx.json'];self.refuses(m(f),'native-inventory')
 def test_native_missing_notice(self):
  f,n,p,m=self.native_fixture();del f[p+'third-party/Synthetic/LICENSE'];self.refuses(m(f),'missing-license')
 def test_native_broken_dependency(self):
  f,n,p,m=self.native_fixture();n['dependencies'][0]['dependsOn']=['not-present'];f[p+'native-components.cdx.json']=json.dumps(n).encode();self.refuses(m(f),'native-inventory')
 def test_native_invalid_package_hash(self):
  f,n,p,m=self.native_fixture();n['components'][0]['hashes'][0]['content']='bad';f[p+'native-components.cdx.json']=json.dumps(n).encode();self.refuses(m(f),'native-inventory')
 def collector_fixture(self,platform='linux-x64'):
  pd='traceCORE/platform/'+platform+'/'
  raw=b'synthetic collector';f=dict(self.files);f[pd+'tccollect']=raw
  component={'Id':'tccollect','Name':'tccollect (traceCORE collector)','Version':self.ed['Version'],'Licence':'Apache-2.0','Sha256':hashlib.sha256(raw).hexdigest(),'Source':'src/collectors/tccollect'}
  def manifest(files):
   files[pd+'MANIFEST.json']=json.dumps({'Kind':'traceCORE platform manifest','Platform':platform,'Edition':self.edition,'Version':self.ed['Version'],'Files':{n[len(pd):]:{'size':len(v),'sha256':hashlib.sha256(v).hexdigest()} for n,v in files.items() if n.startswith(pd) and not n.endswith('/MANIFEST.json')},'Components':[component]}).encode();return files
  return f,pd,component,manifest
 def test_collector_uses_packaged_first_party_license(self):
  for platform in ('linux-x64','macos-arm64','macos-x64'):
   f,pd,c,m=self.collector_fixture(platform)
   b=inventory(self.archive(m(f)),ROOT,self.edition)
   comp=next(c for c in b['components'] if c['bom-ref']=='platform:'+platform+':tccollect')
   self.assertEqual(json.loads(next(p['value'] for p in comp['properties'] if p['name']=='traceCORE:licenseEvidence')),['traceCORE/LICENSE-TOOL.txt'])
 def test_collector_hash_cannot_be_rewritten_with_manifest(self):
  f,pd,c,m=self.collector_fixture();f[pd+'tccollect']=b'changed collector';self.refuses(m(f),'collector-inventory')
 def test_collector_metadata_is_bound_to_source_and_version(self):
  for key,value in [('Sha256','bad'),('Version','0.0.0'),('Source','other-source'),('Licence','MIT')]:
   f,pd,c,m=self.collector_fixture();c[key]=value;self.refuses(m(f),'collector-inventory')
 def test_collector_without_component_is_not_application_source(self):
  f,pd,c,m=self.collector_fixture();m(f);meta=json.loads(f[pd+'MANIFEST.json']);meta['Components']=[];f[pd+'MANIFEST.json']=json.dumps(meta).encode()
  self.refuses(f,'collector-inventory')
 def test_compiled_collector_requires_resolved_dependency_review(self):
  f,pd,c,m=self.collector_fixture();raw=b'\x7fELF'+b'synthetic static payload';f[pd+'tccollect']=raw;c['Sha256']=hashlib.sha256(raw).hexdigest();self.refuses(m(f),'collector-dependencies')
 def reviewed_collector_fixture(self):
  root=self.d/'collector-source';root.mkdir()
  for name in ['app/exchange/tcx.py','app/edition.json','app/addons/components.json','build/components.json','build/age-dependencies.json','toolkit/Forensic-Bundle/provenance/downloads.json']:
   dest=root/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(ROOT/name,dest)
  for folder in ['build/collector-metadata','build/collector-licenses','src/collectors/tccollect/Sources/tccollect']:shutil.copytree(ROOT/folder,root/folder)
  raw=b'\x7fELF'+b'\0'*14+b'\x3e\0'+b'fixture-only';bom=json.loads((root/'build/collector-metadata/linux-x64.cdx.json').read_text());next(p for p in bom['metadata']['properties'] if p['name']=='traceCORE:payloadSha256')['value']=hashlib.sha256(raw).hexdigest();(root/'build/collector-metadata/linux-x64.cdx.json').write_text(json.dumps(bom))
  f,pd,c,m=self.collector_fixture();f[pd+'tccollect']=raw;c['Sha256']=hashlib.sha256(raw).hexdigest();f[pd+'collector-components.cdx.json']=json.dumps(bom).encode()
  for p in (root/'build/collector-licenses').iterdir():f[pd+'collector-licenses/'+p.name]=p.read_bytes()
  return root,f,pd,c,m,raw
 def test_collector_reviewed_dependency_and_notice_graph(self):
  root,f,pd,c,m,raw=self.reviewed_collector_fixture();b=inventory(self.archive(m(f)),root,self.edition)
  collector=next(x for x in b['components'] if x['bom-ref']=='platform:linux-x64:tccollect');self.assertIn({'name':'traceCORE:collectorPolicyVerified','value':'true'},collector['properties'])
  self.assertEqual(len([x for x in b['components'] if x['bom-ref'].startswith('platform:linux-x64:collector:')]),31)
  refs={b['metadata']['component']['bom-ref']}|{x['bom-ref'] for x in b['components']};self.assertTrue(all(d['ref'] in refs and set(d['dependsOn'])<=refs for d in b['dependencies']))
 def test_collector_reviewed_notices_cannot_be_changed(self):
  root,f,pd,c,m,raw=self.reviewed_collector_fixture();name=next(n for n in f if n.startswith(pd+'collector-licenses/'));f[name]=b'changed license'
  with self.assertRaises(InventoryError) as e:inventory(self.archive(m(f)),root,self.edition)
  self.assertEqual(e.exception.code,'missing-license')
 def test_collector_reviewed_policy_cannot_be_replaced_in_archive(self):
  root,f,pd,c,m,raw=self.reviewed_collector_fixture();data=json.loads(f[pd+'collector-components.cdx.json']);data['components'].pop();f[pd+'collector-components.cdx.json']=json.dumps(data).encode()
  with self.assertRaises(InventoryError) as e:inventory(self.archive(m(f)),root,self.edition)
  self.assertEqual(e.exception.code,'collector-dependencies')
 def test_collector_source_and_binary_change_need_fresh_review(self):
  from collector_components import install,policy
  root,f,pd,c,m,raw=self.reviewed_collector_fixture();dest=self.d/'install';dest.mkdir();binary=self.d/'collector';binary.write_bytes(raw);install(root,'linux-x64',binary,dest)
  binary.write_bytes(raw+b'changed')
  with self.assertRaisesRegex(ValueError,'payload differs'):install(root,'linux-x64',binary,dest)
  source=next((root/'src/collectors/tccollect/Sources/tccollect').glob('*.swift'));source.write_text('// changed source')
  with self.assertRaisesRegex(ValueError,'source differs'):policy(root,'linux-x64')
 def test_collector_unreviewed_mac_platform_stays_refused(self):
  from collector_components import policy
  with self.assertRaisesRegex(ValueError,'No reviewed'):policy(ROOT,'macos-arm64')
 def test_collector_policy_refuses_orphans_and_mismatched_link_hashes(self):
  from collector_components import policy
  root,f,pd,c,m,raw=self.reviewed_collector_fixture();path=root/'build/collector-metadata/linux-x64.cdx.json';original=json.loads(path.read_text())
  bad=json.loads(json.dumps(original));next(d for d in bad['dependencies'] if d['ref']=='collector:linux-x64')['dependsOn'].pop();path.write_text(json.dumps(bad))
  with self.assertRaisesRegex(ValueError,'Unreachable'):policy(root,'linux-x64')
  bad=json.loads(json.dumps(original));bad['components'][0]['hashes'][0]['content']='0'*64;path.write_text(json.dumps(bad))
  with self.assertRaisesRegex(ValueError,'fingerprint differs'):policy(root,'linux-x64')
 def test_numeric_mac_versions_and_candidate_record(self):
  from versioning import mac_versions
  self.assertEqual(mac_versions('7.5.0'),('7.5.0','7.5.0'))
  record=self.d/'version.json'
  with self.assertRaisesRegex(ValueError,'owner-reviewed'):mac_versions('7.5.0-rc.1')
  data={'schemaVersion':1,'releaseIdentity':'7.5.0-rc.1','macBuildNumber':'70500.1','previousMacBuildNumber':'70500.0'};record.write_text(json.dumps(data))
  self.assertEqual(mac_versions('7.5.0-rc.1',record),('7.5.0','70500.1'))
  for key,value in [('releaseIdentity','7.5.0'),('macBuildNumber','7.5.0-rc.1'),('macBuildNumber','70500.0')]:
   record.write_text(json.dumps(dict(data,**{key:value})))
   with self.assertRaises(ValueError):mac_versions('7.5.0-rc.1',record)
 def test_actual_plist_uses_numeric_candidate_fields(self):
  import plistlib
  from unittest.mock import patch
  import universal
  root=self.d/'root';(root/'build').mkdir(parents=True)
  (root/'build/release-version.json').write_text(json.dumps({'schemaVersion':1,'releaseIdentity':'7.5.0-rc.1','macBuildNumber':'70500.1','previousMacBuildNumber':'70500.0'}))
  path=self.d/'Info.plist'
  with patch.object(universal,'ROOT',str(root)):universal.write_plist(str(path),'traceCORE','example.test','traceCORE','7.5.0-rc.1')
  data=plistlib.loads(path.read_bytes());self.assertEqual(data['CFBundleShortVersionString'],'7.5.0');self.assertEqual(data['CFBundleVersion'],'70500.1')
 def test_candidate_archive_names_and_version_refusals(self):
  from versioning import asset_name,identity
  self.assertEqual(asset_name('7.5.0-rc.1','linux-x64'),'traceCORE-7.5.0-rc.1-linux-x64.zip')
  for version in ('7.5.0-rc.0','7.5.0-beta.1','7.05.0','7.5.0;echo unsafe'):
   with self.assertRaises(ValueError):identity(version)
 def test_signature_only_pe_changes_and_code_tampering(self):
  import struct
  from signature_payload import signature_only
  before=bytearray(512);before[:2]=b'MZ';struct.pack_into('<I',before,60,64);before[64:68]=b'PE\0\0';struct.pack_into('<H',before,84,224);struct.pack_into('<H',before,88,0x10b);struct.pack_into('<I',before,180,16);before[400:]=b'X'*112
  after=bytearray(before);struct.pack_into('<II',after,216,512,16);after.extend(struct.pack('<IHH',16,0x200,2)+b'fixture!')
  self.assertTrue(signature_only(bytes(before),bytes(after)))
  after[401]^=1;self.assertFalse(signature_only(bytes(before),bytes(after)))
  with self.assertRaises(ValueError):signature_only(b'unknown',bytes(after))
 def test_signature_only_macho_does_not_allow_code_changes(self):
  import struct
  from signature_payload import signature_only
  before=bytearray(144);before[:4]=b'\xcf\xfa\xed\xfe';struct.pack_into('<II',before,16,2,88);struct.pack_into('<II',before,32,0x19,72);before[40:50]=b'__LINKEDIT';struct.pack_into('<Q',before,64,4096);struct.pack_into('<QQ',before,72,120,24);struct.pack_into('<II',before,104,0x1d,16);struct.pack_into('<II',before,112,128,16);before[120:128]=b'CODEHERE'
  after=bytearray(before)+b'extra storage';struct.pack_into('<Q',after,80,len(after)-120);struct.pack_into('<I',after,116,len(after)-128)
  self.assertTrue(signature_only(bytes(before),bytes(after)))
  after[121]^=1;self.assertFalse(signature_only(bytes(before),bytes(after)))
 def test_finalization_cannot_use_development_key_or_fabricated_signature(self):
  import base64
  from finalization import authenticated_record
  p=self.d/'finalization.json';p.write_text(json.dumps({'payload':base64.b64encode(b'{}').decode(),'signature':base64.b64encode(b'0'*64).decode()}))
  root=self.d/'development';(root/'app/addons').mkdir(parents=True);(root/'app/addons/update-key.json').write_text(json.dumps({'KeyId':'','PublicKey':base64.b64encode(b'\0'*32).decode()}))
  with self.assertRaisesRegex(ValueError,'Development key'):authenticated_record(p,root)
 def test_finalization_refuses_small_order_attestation_key(self):
  import base64
  from finalization import authenticated_record
  root=self.d/'weakkey';(root/'app/addons').mkdir(parents=True);(root/'app/mail').mkdir();shutil.copy2(ROOT/'app/mail/tctrust.py',root/'app/mail/tctrust.py')
  (root/'app/addons/update-key.json').write_text(json.dumps({'KeyId':'fixture','PublicKey':base64.b64encode(b'\1'+b'\0'*31).decode()}))
  proof=self.d/'weak.json';proof.write_text(json.dumps({'payload':base64.b64encode(b'{}').decode(),'signature':base64.b64encode(b'\1'+b'\0'*63).decode()}))
  with self.assertRaisesRegex(ValueError,'prime-order'):authenticated_record(proof,root)
 def finalization_fixture(self):
  import struct
  before=bytearray(512);before[:2]=b'MZ';struct.pack_into('<I',before,60,64);before[64:68]=b'PE\0\0';struct.pack_into('<H',before,84,224);struct.pack_into('<H',before,88,0x10b);struct.pack_into('<I',before,180,16);before[400:]=b'X'*112
  after=bytearray(before);struct.pack_into('<II',after,216,512,16);after.extend(struct.pack('<IHH',16,0x200,2)+b'fixture!')
  root=self.d/'finalsource'
  names=['app/edition.json','build/components.json','build/age-dependencies.json','build/runtime-metadata/README.md']
  for name in names:
   dest=root/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(ROOT/name,dest)
  policy={'schemaVersion':1,'macTeamId':None,'windowsCertificateSha256':'a'*64};(root/'build/finalization-trust.json').write_text(json.dumps(policy))
  original=self.d/'original.zip';archive=self.d/'final.zip'
  for path,raw in ((original,before),(archive,after)):
   with zipfile.ZipFile(path,'w') as z:z.writestr('traceCORE.exe',raw)
  sha=lambda raw:hashlib.sha256(raw).hexdigest()
  data={'schemaVersion':1,'keyId':'fixture','edition':self.edition,'releaseIdentity':self.ed['Version'],'privateSourceSha':'b'*40,'publicSourceSha':'c'*40,'sourcePolicyHashes':{n:sha((root/n).read_bytes()) for n in ['build/components.json','build/age-dependencies.json','build/runtime-metadata/README.md','build/finalization-trust.json']},'archiveSha256':sha(archive.read_bytes()),'originalArchive':'original.zip','originalArchiveSha256':sha(original.read_bytes()),'transformations':[{'path':'traceCORE.exe','beforeSha256':sha(before),'afterSha256':sha(after),'operation':'platform-signature','verificationReport':'verify1'}],'verificationReports':[{'id':'verify1','platform':'windows-x64','signer':'a'*64,'tool':'Authenticode','result':'verified','reportSha256':'d'*64,'codeUnchanged':True,'notarized':False}]}
  import base64
  report=json.dumps({'platform':'windows-x64','signer':'a'*64,'tool':'Authenticode','files':{'traceCORE.exe':{'sha256':hashlib.sha256(after).hexdigest(),'signatureValid':True,'notarized':False}}}).encode()
  data['verificationReports'][0]['reportBase64']=base64.b64encode(report).decode();data['verificationReports'][0]['reportSha256']=hashlib.sha256(report).hexdigest()
  return root,archive,bytes(before),bytes(after),data
 def test_finalization_record_controls_with_mocked_authentication(self):
  from unittest.mock import patch
  from finalization import VerifiedFinalization
  root,archive,before,after,data=self.finalization_fixture();record=self.d/'proof.json'
  # Schema/comparison unit fixture only: no signature is generated and no
  # production trust or OS signature verification success is claimed.
  with patch('finalization.authenticated_record',return_value=data):
   verified=VerifiedFinalization(record,archive,root,self.edition)
   self.assertTrue(verified.allows('traceCORE.exe',hashlib.sha256(before).hexdigest(),after))
   self.assertFalse(verified.allows('other.exe',hashlib.sha256(before).hexdigest(),after))
  for field,value in [('edition','wrong'),('archiveSha256','0'*64),('publicSourceSha','main')]:
   with patch('finalization.authenticated_record',return_value=dict(data,**{field:value})),self.assertRaises(ValueError):VerifiedFinalization(record,archive,root,self.edition)
 def test_finalization_rejects_wrong_signer_missing_report_and_changed_code(self):
  from unittest.mock import patch
  from finalization import VerifiedFinalization
  root,archive,before,after,data=self.finalization_fixture();record=self.d/'proof.json'
  for kind in ('signer','report','hash','operation','path'):
   bad=copy.deepcopy(data)
   if kind=='signer':bad['verificationReports'][0]['signer']='e'*64
   if kind=='report':bad['transformations'][0]['verificationReport']='absent'
   if kind=='hash':bad['transformations'][0]['beforeSha256']='0'*64
   if kind=='operation':bad['transformations'][0]['operation']='modify-code'
   if kind=='path':bad['originalArchive']='../original.zip'
   with patch('finalization.authenticated_record',return_value=bad),self.assertRaises(ValueError):VerifiedFinalization(record,archive,root,self.edition)
  import base64
  changed=bytearray(after);changed[401]^=1;bad=copy.deepcopy(data);bad['transformations'][0]['afterSha256']=hashlib.sha256(changed).hexdigest()
  raw=json.loads(base64.b64decode(bad['verificationReports'][0]['reportBase64']));raw['files']['traceCORE.exe']['sha256']=hashlib.sha256(changed).hexdigest();raw=json.dumps(raw).encode();bad['verificationReports'][0]['reportBase64']=base64.b64encode(raw).decode();bad['verificationReports'][0]['reportSha256']=hashlib.sha256(raw).hexdigest()
  with patch('finalization.authenticated_record',return_value=bad):
   verified=VerifiedFinalization(record,archive,root,self.edition)
   with self.assertRaisesRegex(ValueError,'code changed'):verified.allows('traceCORE.exe',hashlib.sha256(before).hexdigest(),changed)
 def test_finalization_inventory_integration_without_generating_signatures(self):
  from unittest.mock import patch
  root,archive,before,after,data=self.finalization_fixture()
  for name in ('app/exchange/tcx.py','app/addons/components.json','toolkit/Forensic-Bundle/provenance/downloads.json'):
   dest=root/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(ROOT/name,dest)
  for path,payload in ((self.d/'original.zip',before),(archive,after)):
   with zipfile.ZipFile(path,'w') as z:
    for name,raw in {**self.files,'traceCORE.exe':payload}.items():z.writestr(name,raw)
  data['archiveSha256']=hashlib.sha256(archive.read_bytes()).hexdigest();data['originalArchiveSha256']=hashlib.sha256((self.d/'original.zip').read_bytes()).hexdigest()
  with patch('finalization.authenticated_record',return_value=data):
   result=inventory(archive,root,self.edition,self.d/'proof.json')
   self.assertEqual(result['metadata']['component']['hashes'][0]['content'],data['archiveSha256'])
  # Actual (unmocked) invocation cannot accept an unsigned/missing evidence file.
  with self.assertRaises(OSError):inventory(archive,root,self.edition,self.d/'missing-proof.json')
 def test_public_contamination(self):
  f=dict(self.files);e=dict(self.ed,Edition='Public');f['traceCORE/edition.json']=json.dumps(e).encode();f['traceCORE/itcatalog/elemental.json']=b'{}'
  with self.assertRaises(InventoryError) as caught:inventory(self.archive(f),ROOT,'public')
  self.assertEqual(caught.exception.code,'public-contamination')
 def test_link_and_duplicate_entries(self):
  for mode in ['link','duplicate']:
   p=self.archive()
   with zipfile.ZipFile(p,'a') as z:
    if mode=='link':
     i=zipfile.ZipInfo('traceCORE/link');i.external_attr=(stat.S_IFLNK|0o777)<<16;z.writestr(i,'../target')
    else:z.writestr('traceCORE/UI.ps1',b'duplicate')
   with self.assertRaises(InventoryError) as caught:inventory(p,ROOT,self.edition)
   self.assertEqual(caught.exception.code,'unsafe-archive')
 def test_toolkit_binary_without_resolved_inventory_refused(self):
  self.refuses({**self.files,'traceCORE/tools/Forensic-Bundle/tool.exe':b'MZsynthetic'},'toolkit-inventory')
 def test_go_build_information(self):
  from go_metadata import build_info
  def string(b):
   n=len(b);prefix=bytearray()
   while n>127:prefix.append((n&127)|128);n>>=7
   return bytes(prefix)+bytes([n])+b
  module=b'0'*16+b'path\tfilippo.io/age/cmd/age\ndep\tfilippo.io/hpke\tv0.4.0\th1:synthetic\n'+b'0'*16
  b=b'\xff Go buildinf:'+bytes([8,2])+b'\0'*16+string(b'go1.27.0')+string(module)
  v,lines=build_info(b);self.assertEqual(v,'go1.27.0');self.assertEqual(lines[-1][1],'filippo.io/hpke')
  for bad in [b'not a Go binary',b[:20],b[:-12]]:
   with self.assertRaises(ValueError):build_info(bad)
 def runtime_fixture(self):
  root=self.d/'source';root.mkdir()
  for name in ['app/exchange/tcx.py','app/addons/components.json','build/components.json','build/age-dependencies.json','toolkit/Forensic-Bundle/provenance/downloads.json']:
   dest=root/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,dest)
  pin=json.loads((ROOT/'build/components.json').read_text())['components']['python']['linux-x64'];notice=b'Synthetic MIT licence';digest=hashlib.sha256(notice).hexdigest()
  policy={'bomFormat':'CycloneDX','specVersion':'1.5','version':1,'metadata':{'component':{'type':'application','bom-ref':'runtime:python','name':'Python','version':pin['version']},'properties':[{'name':'traceCORE:sourceArchiveSha256','value':pin['sha256']}]},'components':[{'type':'library','bom-ref':'lib:example','name':'Example','version':'1.0','licenses':[{'license':{'id':'MIT'}}],'properties':[{'name':'traceCORE:licenseEvidence','value':'["third-party/license.txt"]'},{'name':'traceCORE:licenseEvidenceHashes','value':json.dumps({'third-party/license.txt':digest})},{'name':'traceCORE:payloadEvidence','value':json.dumps([{'path':'bin/python3','sha256':hashlib.sha256(b'synthetic-python').hexdigest()}])}]}],'dependencies':[{'ref':'lib:example','dependsOn':[]},{'ref':'runtime:python','dependsOn':['lib:example']}]}
  path=root/'build/runtime-metadata/python-linux-x64.cdx.json';path.parent.mkdir(parents=True);path.write_text(json.dumps(policy))
  pd='traceCORE/platform/linux-x64/';f=dict(self.files);f[pd+'python/LICENSE.txt']=b'Synthetic PSF licence';f[pd+'python/third-party/license.txt']=notice;f[pd+'python/bin/python3']=b'synthetic-python';f[pd+'python/runtime-components.cdx.json']=json.dumps(policy).encode()
  def manifest(files):
   files[pd+'MANIFEST.json']=json.dumps({'Edition':self.edition,'Version':self.ed['Version'],'Kind':'traceCORE platform manifest','Platform':'linux-x64','Files':{n[len(pd):]:{'size':len(v),'sha256':hashlib.sha256(v).hexdigest()} for n,v in files.items() if n.startswith(pd) and not n.endswith('/MANIFEST.json')},'Components':[{'Id':'python','Name':pin['name'],'Version':pin['version'],'Licence':pin['licence'],'Sha256':pin['sha256'],'Url':pin['url']}]}).encode();return files
  return root,f,pd,manifest,pin
 def test_runtime_provenance_payload_and_license_controls(self):
  root,f,pd,m,pin=self.runtime_fixture();b=inventory(self.archive(m(dict(f))),root,self.edition);self.assertTrue(any(c['name']=='Example' for c in b['components']))
  for field,value,code in [('bin/python3',b'changed','runtime-inventory'),('third-party/license.txt',b'changed','missing-license'),('runtime-components.cdx.json',b'{}','runtime-inventory')]:
   altered=dict(f);altered[pd+'python/'+field]=value
   with self.assertRaises(InventoryError) as caught:inventory(self.archive(m(altered)),root,self.edition)
   self.assertEqual(caught.exception.code,code)
 def test_runtime_installer_refuses_changed_source_pin(self):
  from runtime_metadata import install
  root,f,pd,m,pin=self.runtime_fixture();dest=self.d/'runtime';dest.mkdir()
  with self.assertRaises(ValueError):install(root,'python','linux-x64',dict(pin,sha256='0'*64),dest)
  self.assertEqual(list(dest.iterdir()),[])
unittest.main()
