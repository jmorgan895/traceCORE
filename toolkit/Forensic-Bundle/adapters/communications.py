"""Offline mailbox/chat artifact analysis. No app automation, network, or execution of content."""
from __future__ import annotations
import argparse,csv,hashlib,html,json,re,os
from pathlib import Path
from datetime import datetime,timezone
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

MAX_ROWS=100000
MAX_OBJECTS=500000
MAX_FILE=32*1024*1024
MAX_BODY=262144
class TextOnly(HTMLParser):
    def __init__(self):super().__init__(convert_charrefs=True);self.parts=[];self.urls=[];self.hidden=0
    def handle_starttag(self,tag,attrs):
        if tag.lower() in ('script','style'):self.hidden+=1
        if tag.lower()=='a':
            for k,v in attrs:
                if k.lower()=='href' and v:self.urls.append(v)
    def handle_endtag(self,tag):
        if tag.lower() in ('script','style'):self.hidden=max(0,self.hidden-1)
    def handle_data(self,data):
        if not self.hidden:self.parts.append(data)
def text_and_urls(value):
    if isinstance(value,dict):value=value.get('content',value.get('body',value.get('text','')))
    if not isinstance(value,str):return '',[]
    value=value[:MAX_BODY];p=TextOnly()
    try:p.feed(value);text=' '.join(p.parts)
    except Exception:text=value
    urls=sorted(set(x.rstrip('.,);]') for x in p.urls+re.findall(r'https?://[^\s<>"\']+',value,re.I) if x.lower().startswith(('http://','https://'))))
    return text,urls[:200]
def date_utc(v):
    if isinstance(v,datetime):d=v
    elif isinstance(v,(int,float)) and not isinstance(v,bool):
        # Explicitly bounded conventional Unix seconds or milliseconds, not guessed FILETIME.
        n=v/1000 if 1e12<=v<1e14 else v
        if not 946684800<=n<=4102444800:return None
        try:d=datetime.fromtimestamp(n,timezone.utc)
        except (ValueError,OverflowError,OSError):return None
    elif isinstance(v,str):
        try:d=datetime.fromisoformat(v.replace('Z','+00:00'))
        except ValueError:
            try:d=parsedate_to_datetime(v)
            except (ValueError,TypeError):return None
    else:return None
    if d.tzinfo is None:return None
    return d.astimezone(timezone.utc).isoformat()
def window(t,start,end):
    if not t:return 'Unknown'
    return 'Inside' if start<=t<end else 'Outside'
def safe_json(v,depth=0):
    if depth>16:return '[depth limit]'
    if v is None or isinstance(v,(str,int,float,bool)):return v
    if isinstance(v,datetime):return v.isoformat()
    if isinstance(v,(list,tuple)):return [safe_json(x,depth+1) for x in v[:10000]]
    if isinstance(v,dict):return {str(k):safe_json(x,depth+1) for k,x in list(v.items())[:10000]}
    return {'UnsupportedValueType':type(v).__name__}
def first(d,keys,default=''):
    for k in keys:
        v=d.get(k)
        if v not in (None,'',[]):return v
    return default

def candidates(node,app,locator,depth=0,budget=None):
    """Known shapes first; incomplete shapes remain candidates, never fabricated messages."""
    if budget is None:budget=[0]
    budget[0]+=1
    if depth>20 or budget[0]>20000:return
    if isinstance(node,list):
        for i,x in enumerate(node[:10000]):yield from candidates(x,app,locator+f'[{i}]',depth+1,budget)
        return
    if not isinstance(node,dict):return
    mm=node.get('messageMap')
    if isinstance(mm,dict):
        for mid,msg in list(mm.items())[:10000]:
            if isinstance(msg,dict):
                value=dict(msg);value.setdefault('id',str(mid));value.setdefault('conversationId',node.get('conversationId',''))
                yield from candidates(value,app,locator+'/messageMap/'+str(mid),depth+1,budget)
        # Avoid emitting the same child a second time.
    body=first(node,['content','body','Body','messageBody','text'])
    subject=first(node,['subject','Subject','normalizedSubject'])
    sender=first(node,['imDisplayName','from','sender','From','senderEmailAddress'])
    stamp=first(node,['originalArrivalTime','composetime','createdDateTime','sentDateTime','receivedDateTime','TimeUtc','timestamp','createdTime'])
    ident=first(node,['id','messageId','internetMessageId','MessageId'])
    is_mail='Outlook' in app or app=='MailExport'
    # Require body plus contextual identity fields; arbitrary config objects aren't messages.
    if body and ((is_mail and (subject or sender)) or (not is_mail and (sender or ident))):
        plain,urls=text_and_urls(body);when=date_utc(stamp)
        sender_text=json.dumps(sender,ensure_ascii=False) if isinstance(sender,dict) else str(sender)
        yield {'Application':app,'Kind':'MailRecord' if is_mail else 'ChatRecord','MessageId':str(ident),'ConversationId':str(node.get('conversationId','')),'Subject':str(subject)[:4096],'Sender':sender_text[:4096],'To':safe_json(first(node,['toRecipients','To','to'],[])),'TimeUtc':when,'RawTime':str(stamp),'TimeMeaning':'Cached message timestamp; not read/click time','Body':plain[:MAX_BODY],'Headers':str(first(node,['Headers','headers']))[:65536],'Urls':urls,'Attachments':safe_json(first(node,['attachments','Attachments'],[])),'Confidence':'Structured message candidate' if ident and sender and when else 'Message candidate - incomplete fields','Locator':locator,'CachedOnly':True}
    for k,v in list(node.items())[:10000]:
        if k=='messageMap':continue
        if isinstance(v,(dict,list)):yield from candidates(v,app,locator+'/'+str(k),depth+1,budget)
        elif isinstance(v,str) and len(v)<MAX_FILE and v.lstrip().startswith(('{','[')):
            try:decoded=json.loads(v)
            except (ValueError,RecursionError):continue
            yield from candidates(decoded,app,locator+'/'+str(k)+'(json)',depth+1,budget)

def indicators(row):
    out=[];text=(row.get('Subject','')+' '+row.get('Body','')).lower()
    if re.search(r'(?i)\b(?:spf|dkim|dmarc)\s*=\s*(?:fail|softfail|temperror|permerror)\b',row.get('Headers','')):out.append('Header contains authentication-failure claim; validate trusted receiving-server headers')
    if re.search(r'verify.{0,30}account|reset.{0,30}password|remote.{0,15}support|one.time.{0,10}(?:code|password)|mfa.{0,20}(?:approve|reset)',text):out.append('Credential/MFA/remote-support wording; review context')
    for a in row.get('Attachments',[]) if isinstance(row.get('Attachments'),list) else []:
        name=str(a.get('Name',a.get('name',''))) if isinstance(a,dict) else str(a)
        if re.search(r'\.(exe|scr|js|jse|vbs|vbe|ps1|hta|lnk|iso|img|docm|xlsm)$',name,re.I):out.append('Review attachment type: '+name)
    if any(re.match(r'https?://(?:\d{1,3}\.){3}\d{1,3}(?:[:/]|$)',u,re.I) for u in row.get('Urls',[])):out.append('URL uses an IP address; review purpose')
    return out

class Analyzer:
    def __init__(self,case,start,end):
        self.case=Path(case).resolve();self.start=start;self.end=end;self.rows=[];self.coverage=[];self.seen=set();self.objects=0
    def add(self,row,source,where):
        if len(self.rows)>=MAX_ROWS:raise RuntimeError('100000-record normalization cap reached')
        row['SourceId']=source['Id'];row['SourceApplication']=source['Kind'];row['SourcePath']=source['Path'];row['Locator']=where+' | '+row.get('Locator','')
        row['WindowRelation']=window(row.get('TimeUtc'),self.start,self.end);row['Indicators']=indicators(row)
        # Retain different source locations/versions. No cross-source dedup by body alone.
        key=(source['Id'],row['Locator'],row.get('MessageId'),row.get('Body'),row.get('TimeUtc'))
        if key in self.seen:return
        self.seen.add(key);row['EvidenceId']=hashlib.sha256(repr(key).encode()).hexdigest()[:24];self.rows.append(row)
    def note(self,source,status,detail,count=0):self.coverage.append({'Source':source,'Status':status,'Detail':detail,'Count':count})
    def indexeddb(self,p,source):
        from ccl_chromium_reader import ccl_chromium_indexeddb as idb
        before=len(self.rows);errors=[0];count=0
        def bad(_key,_raw):errors[0]+=1
        blobs=p.with_name(p.name.removesuffix('.leveldb')+'.blob')
        db=None
        try:
            db=idb.WrappedIndexDB(p,blobs if blobs.is_dir() else None)
            for meta in db.database_ids:
                # Parse only message-related stores, not tokens/auth/session credentials.
                for store in db[meta.dbid_no]:
                    context=((meta.name or '')+' '+str(store.name or '')).lower()
                    if not re.search(r'message|replychain|mail|conversation|chat',context):continue
                    if re.search(r'token|auth|credential|account',str(store.name or ''),re.I):continue
                    for rec in store.iterate_records(live_only=False,bad_deserializer_data_handler=bad):
                        count+=1;self.objects+=1
                        if self.objects>MAX_OBJECTS:raise RuntimeError('500000 decoded-object cap reached')
                        loc=f'{p.relative_to(self.case)} | db={meta.dbid_no}/{meta.name} store={store.object_store_id}/{store.name} file={rec.origin_file} seq={rec.ldb_seq_no} live={rec.is_live} key={str(rec.key)[:300]}'
                        for row in candidates(rec.value,source['Kind'],'value'):
                            row['RecoveryState']='LiveCache' if rec.is_live else 'SupersededOrDeletedCandidate'
                            if not rec.is_live:row['Confidence']='Candidate from non-live database version'
                            self.add(row,source,loc)
            self.note(str(p.relative_to(self.case)),'Partial local cache',f'{count} decoded records inspected; {errors[0]} decode failures. Local records are not complete server history.',len(self.rows)-before)
        except Exception as e:self.note(str(p.relative_to(self.case)),'Unsupported or partial IndexedDB',str(e),len(self.rows)-before)
        finally:
            if db is not None:
                try:db.close()
                except Exception as e:self.note(str(p.relative_to(self.case)),'Parser close failure',str(e))
    def scan_tree(self,root,source):
        count=0;unsupported=0
        for base,dirs,files in os.walk(root,followlinks=False):
            dirs[:]=[x for x in dirs if not (Path(base)/x).is_symlink()]
            here=Path(base)
            if here.name.endswith('.indexeddb.leveldb'):
                self.indexeddb(here,source);dirs[:]=[];continue
            for name in files:
                p=here/name;count+=1
                if count>50000:self.note(source['Id'],'Partial - file cap','50000 files inspected');return
                if p.is_symlink():continue
                suffix=p.suffix.lower()
                if suffix in ('.bin','.dat','.db','.sqlite','.ldb','.log','.msg'):unsupported+=1
                if suffix not in ('.json','.jsonl','.eml'):continue
                if re.search(r'token|credential|account|auth|cookie',name,re.I):continue
                if p.stat().st_size>MAX_FILE:self.note(str(p.relative_to(self.case)),'Skipped - size cap','32 MiB structured file cap');continue
                try:
                    loc=str(p.relative_to(self.case))
                    if suffix=='.eml':
                        msg=BytesParser(policy=policy.default).parsebytes(p.read_bytes());bodies=[];ats=[]
                        for part in msg.walk():
                            if part.get_filename():ats.append({'Name':part.get_filename(),'Meaning':'Attachment metadata only; not executed or malware-scanned'});continue
                            if part.get_content_type() in ('text/plain','text/html'):
                                try:bodies.append(part.get_content())
                                except Exception:pass
                        node={'id':str(msg.get('Message-ID','')),'subject':str(msg.get('Subject','')),'from':str(msg.get('From','')),'To':str(msg.get('To','')),'body':'\n'.join(bodies),'timestamp':str(msg.get('Date','')),'attachments':ats}
                        for r in candidates(node,'MailExport','eml'):self.add(r,source,loc)
                    else:
                        if suffix=='.json':nodes=[json.loads(p.read_text(encoding='utf-8-sig'))]
                        else:nodes=(json.loads(line) for line in p.read_text(encoding='utf-8-sig').splitlines() if line.strip())
                        for i,node in enumerate(nodes,1):
                            for r in candidates(node,source['Kind'],f'json:{i}'):self.add(r,source,loc)
                except Exception as e:self.note(str(p.relative_to(self.case)),'Parse failed or partial',str(e))
        if unsupported:self.note(source['Id'],'Opaque/unhandled artifacts preserved',f'{unsupported} binary/log/MSG/other store files present. Native .RT.bin, encrypted/compressed caches and arbitrary databases are not decoded by this adapter. Not interpreted as no messages.')
        self.note(source['Id'],'Partial local-data analysis','Only supported IndexedDB and structured JSON/EML shapes are normalized; server-only/uncached data remains unavailable.')
    def classic_exports(self,folder,source):
        p=folder/'messages.jsonl'
        if self.case not in p.resolve().parents:raise ValueError('Unsafe mailbox export path')
        if not p.exists():self.note(source['Id'],'Mailbox parser unavailable or failed','No message export was produced');return
        before=len(self.rows)
        for i,line in enumerate(p.open(encoding='utf-8-sig'),1):
            if not line.strip():continue
            try:
                n=json.loads(line);n['timestamp']=n.get('TimeUtc');n['body']=n.get('Body') or '(Body unavailable; metadata retained)';n['id']=n.get('MessageId') or f'row:{i}'
                for r in candidates(n,'ClassicOutlook',f'{n.get("Folder","")} record={n.get("RecordId",i)}'):
                    r['Confidence']='PST/OST allocated record';r['TimeMeaning']=n.get('TimeMeaning','Mailbox timestamp, not read/click time');self.add(r,source,str(p.relative_to(self.case))+f'#{i}')
            except Exception as e:self.note(source['Id'],'Partial mailbox row',f'Row {i}: {e}')
        cp=folder/'coverage.json'
        detail=json.loads(cp.read_text(encoding='utf-8-sig')) if cp.exists() else {'Status':'Incomplete','Detail':'Mailbox worker ended without coverage'}
        self.note(source['Id'],str(detail.get('Status','Partial')),json.dumps(detail,ensure_ascii=False),len(self.rows)-before)
    def run(self):
        m=json.loads((self.case/'collection.json').read_text(encoding='utf-8-sig'))
        for source in m['Sources']:
            if not re.fullmatch(r'S[0-9]{3,6}',str(source.get('Id',''))):raise ValueError('Unsafe source identifier')
            if source['Status'] not in ('Copied','Partial'):self.note(source['Id'],source['Status'],source.get('Detail',''));continue
            
            if source['Status']=='Partial':self.note(source['Id'],'Partial acquisition',source.get('Detail',''))
            rel=Path(source['Path']);p=(self.case/rel).resolve()
            base=self.case/'acquisition'/source['Id']
            if self.case not in p.parents or not (p==base or base in p.parents):raise ValueError('Unsafe source path')
            if source['Kind']=='ClassicOutlook':self.classic_exports(self.case/'mail-exports'/source['Id'],source)
            elif p.is_dir():self.scan_tree(p,source)
        return self.finish(m)
    def finish(self,manifest):
        out=self.case/'communications';out.mkdir(exist_ok=True)
        for name,rows in [('messages.jsonl',self.rows),('in-window.jsonl',[r for r in self.rows if r['WindowRelation']=='Inside']),('undated-candidates.jsonl',[r for r in self.rows if r['WindowRelation']=='Unknown'])]:
            with (out/name).open('w',encoding='utf-8') as f:
                for r in rows:f.write(json.dumps(r,ensure_ascii=False,default=str)+'\n')
        metrics={'TotalRecords':len(self.rows),'SelectedWindowRecords':sum(r['WindowRelation']=='Inside' for r in self.rows),'UndatedRecords':sum(r['WindowRelation']=='Unknown' for r in self.rows),'InWindowReviewIndicators':sum(bool(r['Indicators']) and r['WindowRelation']=='Inside' for r in self.rows)}
        model={'Scope':'Partial local Outlook/Teams evidence; not complete mailbox/chat recovery','StartUtc':self.start,'EndUtcExcluded':self.end,'Metrics':metrics,'Coverage':self.coverage,'Collection':manifest,'Findings':[r for r in self.rows if r['Indicators'] and r['WindowRelation']=='Inside'],'NativeWindowsValidation':'Pending; this report does not validate Windows parser compatibility','Limitations':['Presence is not proof of reading, clicking, execution, malware or unauthorized access.','No server sign-in, cloud download or installation performed.','Only cached/acquired records can be examined; encrypted/opaque formats remain coverage gaps.','No complete deletion recovery or Teams audit/read history is claimed.','Attachments are metadata-only in this module and were not malware-scanned.']}
        (out/'assessment.json').write_text(json.dumps(model,ensure_ascii=False,indent=2,default=str),encoding='utf-8')
        e=lambda v:html.escape(str(v))
        parts=['<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"><title>Offline communications evidence</title><style>body{font:16px/1.5 system-ui;color:#143247;margin:36px}h1{color:#007f83}.note{background:#fff1d6;padding:18px}td,th{padding:10px;border-bottom:1px solid #ddd;text-align:left;vertical-align:top;overflow-wrap:anywhere}table{width:100%;table-layout:fixed}.metric{display:inline-block;padding:16px;background:#edf4f7;margin:5px}</style></head><body><h1>Offline Outlook and Teams evidence</h1><p class="note">Partial local evidence. No record count proves a complete mailbox or chat history. Review coverage before drawing conclusions.</p>',f'<p>UTC: {e(self.start)} to {e(self.end)} (end excluded).</p>']
        for k,v in metrics.items():parts.append(f'<div class="metric"><strong>{v}</strong><br>{e(k)}</div>')
        parts.append('<h2>Selected-window content indicators</h2><p>Rule-based review hints; not a malware or compromise verdict. Complete records are in JSONL. Display is capped at 100 findings.</p>')
        for r in model['Findings'][:100]:parts.append(f'<h3>{e(r["Application"])} — {e(r["Subject"] or r["Sender"])}</h3><p>{e(r["TimeUtc"])} | {e(r["Confidence"])}</p><p>{e("; ".join(r["Indicators"]))}</p><p>{e(r["Body"][:600])}</p><small>{e(r["SourceId"])} | {e(r["Locator"])}</small>')
        parts.append('<h2>Coverage</h2><table><tr><th>Source</th><th>Status</th><th>Detail</th></tr>')
        for c in self.coverage:parts.append(f'<tr><td>{e(c["Source"])}</td><td>{e(c["Status"])}</td><td>{e(c["Detail"])}</td></tr>')
        parts.append('</table><h2>Limits</h2><ul>')
        for l in model['Limitations']:parts.append('<li>'+e(l)+'</li>')
        parts.append('</ul></body></html>');(out/'Report.html').write_text(''.join(parts),encoding='utf-8')
        return model

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--case');p.add_argument('--start');p.add_argument('--end');p.add_argument('--self-test',action='store_true');a=p.parse_args()
    if a.self_test:
        from ccl_chromium_reader import ccl_chromium_indexeddb
        assert text_and_urls('<a href="https://example.test/">hi</a>')[1]==['https://example.test/'];print('COMMUNICATIONS_IMPORTS_OK');return
    start=date_utc(a.start);end=date_utc(a.end)
    if not a.case or not start or not end or end<=start:p.error('Supply case and explicit timezone-qualified --start/--end')
    model=Analyzer(a.case,start,end).run();print(json.dumps(model['Metrics']));print('COMMUNICATIONS_ANALYSIS_COMPLETE')
if __name__=='__main__':main()
