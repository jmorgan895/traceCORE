"""Reviewed collector link-input inventory, packaged notices and strict byte/source checks."""
import hashlib,json,re,shutil
from pathlib import Path

def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for b in iter(lambda:f.read(1024**2),b''):h.update(b)
 return h.hexdigest()

def properties(bom):
 rows=bom.get('metadata',{}).get('properties',[]);result={}
 for p in rows:
  if set(p)!={'name','value'} or p['name'] in result or not isinstance(p['value'],str):raise ValueError('Invalid collector metadata property')
  result[p['name']]=p['value']
 return result

def policy(root,platform):
 root=Path(root)
 if platform not in ('linux-x64','macos-arm64','macos-x64'):raise ValueError('Unsupported collector platform')
 path=root/'build/collector-metadata'/(platform+'.cdx.json')
 if not path.is_file():raise ValueError('No reviewed collector dependency policy for '+platform)
 bom=json.loads(path.read_text());p=properties(bom)
 if bom.get('bomFormat')!='CycloneDX' or bom.get('specVersion')!='1.5' or p.get('traceCORE:platform')!=platform:raise ValueError('Invalid collector policy identity')
 version=json.loads((root/'app/edition.json').read_text())['Version']
 if bom['metadata']['component']['version']!=version or bom['metadata']['component']['bom-ref']!='collector:'+platform:raise ValueError('Collector policy version/identity differs')
 declared=json.loads(p['traceCORE:sourceFiles'])
 actual={f.relative_to(root).as_posix():sha(f) for f in sorted((root/'src/collectors/tccollect/Sources/tccollect').glob('*.swift'))}
 if not actual or declared!=actual:raise ValueError('Collector source differs from reviewed build')
 for key in ('payloadSha256','sdkArchiveSha256','toolchainArchiveSha256','linkMapSha256'):
  if not re.fullmatch('[0-9a-f]{64}',p.get('traceCORE:'+key,'')):raise ValueError('Missing collector build provenance')
 licenses=json.loads(p['traceCORE:licenseFileHashes'])
 if not licenses:raise ValueError('Collector notice inventory is missing')
 for name,h in licenses.items():
  if not re.fullmatch(r'collector-licenses/[A-Za-z0-9_.-]+',name) or not re.fullmatch('[0-9a-f]{64}',h):raise ValueError('Unsafe collector notice identity')
  file=root/'build'/name
  if not file.is_file() or file.is_symlink() or sha(file)!=h:raise ValueError('Collector source notice differs')
 refs=[c.get('bom-ref') for c in bom.get('components',[])]
 if not refs or any(not isinstance(ref,str) or not ref for ref in refs) or len(refs)!=len(set(refs)) or len(refs)>1000:raise ValueError('Invalid collector dependency set')
 known=set(refs)|{bom['metadata']['component']['bom-ref']}
 notices=set()
 for component in bom['components']:
  props={a['name']:a['value'] for a in component.get('properties',[])};proof=json.loads(props.get('traceCORE:licenseEvidence','[]'))
  if not proof or any(name not in licenses for name in proof):raise ValueError('Collector component lacks reviewed notice evidence')
  notices.update(proof)
 if notices!=set(licenses):raise ValueError('Unaccounted collector notice evidence')
 graph={}
 for edge in bom['dependencies']:
  if edge['ref'] in graph or edge['ref'] not in known or len(edge['dependsOn'])!=len(set(edge['dependsOn'])) or not set(edge['dependsOn'])<=known:raise ValueError('Broken collector dependency graph')
  graph[edge['ref']]=edge['dependsOn']
 if set(graph)!=known:raise ValueError('Incomplete collector dependency graph')
 reached=set();pending=[bom['metadata']['component']['bom-ref']]
 while pending:
  ref=pending.pop()
  if ref not in reached:reached.add(ref);pending.extend(graph[ref])
 if reached!=known:raise ValueError('Unreachable collector dependency')
 inputs=json.loads(p['traceCORE:linkedStaticArchives'])+json.loads(p.get('traceCORE:linkedObjects','[]'))
 if not inputs or any(i['component'] not in refs or not re.fullmatch('[0-9a-f]{64}',i['sha256']) for i in inputs):raise ValueError('Collector link-input coverage differs')
 if len({i['name'] for i in inputs})!=len(inputs) or len({i['component'] for i in inputs})!=len(inputs):raise ValueError('Duplicate collector link input')
 by_ref={c['bom-ref']:c for c in bom['components']}
 for i in inputs:
  if by_ref[i['component']].get('hashes')!=[{'alg':'SHA-256','content':i['sha256']}] or not isinstance(i['bytes'],int) or i['bytes']<=0:raise ValueError('Collector link-input fingerprint differs')
 return bom,p

def install(root,platform,binary,destination):
 root=Path(root);dest=Path(destination);bom,p=policy(root,platform)
 if sha(binary)!=p['traceCORE:payloadSha256']:raise ValueError('Collector payload differs from reviewed pinned build')
 with Path(binary).open('rb') as f:header=f.read(20)
 if platform=='linux-x64' and (header[:4]!=b'\x7fELF' or header[18:20]!=b'\x3e\x00'):raise ValueError('Collector is not Linux x64 ELF')
 shutil.copyfile(root/'build/collector-metadata'/(platform+'.cdx.json'),dest/'collector-components.cdx.json')
 for name in json.loads(p['traceCORE:licenseFileHashes']):
  target=dest/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(root/'build'/name,target)
 return bom
