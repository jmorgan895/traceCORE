"""Archive-based inventory controls. All input is synthetic; never run the release entry point."""
import copy,hashlib,importlib.util,json,os,pathlib,shutil,stat,subprocess,sys,tempfile,unittest,zipfile
ROOT=pathlib.Path(sys.argv[1]).resolve();sys.argv=sys.argv[:1]
sys.path.insert(0,str(ROOT/'build'))
from sbom_inventory import inventory,InventoryError
class InventoryTests(unittest.TestCase):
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
