$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder with the made-up Northwind trace run. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tctl-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
try{
$env:RAR_ROOT=$app
. (Join-Path $app 'V73-CsvSafe.ps1')
# a case with the fixture run and one email check
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-02';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;$m=Get-TcMatter $ms
Copy-Item -LiteralPath (Join-Path $fx 'trace-run') -Destination (Join-Path $oc.CaseObj.Path 'runs\20261125-1349_WORKSTATION-01') -Recurse
$hv=Join-Path $oc.CaseObj.Path 'runs\20261125-1349_WORKSTATION-01\forensic-v5\raw-ntfs\Amcache.hve';if(-not (Test-Path -LiteralPath $hv)){& $(if($env:TC_PYTHON){$env:TC_PYTHON}else{'python'}) (Join-Path $fx 'make_amcache.py') $hv}
$ed=Join-Path $oc.CaseObj.Path 'email\20261126-0900';[void](New-Item -ItemType Directory -Force -Path $ed)
[IO.File]::WriteAllText((Join-Path $ed 'report.json'),'{"Message":{"From":"billing@vendor-example.com","Subject":"Updated bank details","Date":"Mon, 02 Nov 2026 14:02:00 +0000"},"Verdict":{"Label":"Likely phishing"},"File":{"SHA256":"ab12"}}')
$b=(Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json
$parts=@(@($b.Runs)[0].Parts)
function P([string]$n){ $x=@($parts | Where-Object {$_.Part -like $n}); if($x.Count){return $x[0].Records}; return $null }
Check ((P 'Files created, renamed*') -eq 3) ('USN: 3 records after merging and skipping system files: '+(P 'Files created, renamed*'))
Check ((P 'Files created ($MFT*') -eq 3) ('$MFT: 3 file records in the period (folder and old file skipped): '+(P 'Files created ($MFT*'))
Check ((P 'Programs Windows recorded*') -eq 4) ('Amcache: 4 programs read: '+(P 'Programs Windows recorded*'))
Check ((P 'Startup items first seen') -eq 8) ('startup items: 8 not signed by Microsoft, or flagged: '+(P 'Startup items first seen'))
Check ((P 'AnyDesk and TeamViewer*') -ge 2) ('AnyDesk and TeamViewer logs read: '+(P 'AnyDesk and TeamViewer*'))
Check ($b.Email -eq 1 -and $b.Indexed -gt 20) ('email check added and index built: '+$b.Indexed)
$recs=@(Import-Csv -LiteralPath (Join-Path $m.Path 'records.csv'))
function RL([string]$like){ return ,@($recs | Where-Object {$_.Action -like $like}) }
$sv=@(RL 'File created: *svchost.exe' | Where-Object {$_.Kind -eq 'File created'});Check ($sv.Count -eq 1 -and $sv[0].Start -eq '2026-11-02 16:15:40') 'svchost.exe creation in case time (Eastern) from $MFT'
$us=@(RL 'File created: *svchost.exe' | Where-Object {$_.Kind -eq 'File change'});Check ($us.Count -eq 1 -and $us[0].Detail -like '*3 journal entries in this minute*') 'three USN entries for one file in one minute merged'
Check ((RL 'File deleted: *payroll-export.xlsx').Count -eq 1 -and (RL 'File renamed to: *invoice.pdf.exe').Count -eq 1 -and (RL '*$UsnJrnl*').Count -eq 0 -and (RL '*Prefetch*').Count -eq 0) 'USN delete and rename kept; journal and Prefetch noise skipped'
$hd=RL 'File created: *helper.dll';Check ($hd.Count -eq 1 -and $hd[0].Kind -eq 'File created (back-dated?)' -and $hd[0].Start -eq '2026-11-02 16:16:02' -and $hd[0].Approximate -like 'possibly back-dated*2019-03-01*') 'timestomped helper.dll flagged and placed at its real creation time'
$si=@($recs | Where-Object {$_.Kind -eq 'Sign-in' -and $_.Account -eq 'user1'});Check ($si.Count -eq 1 -and $si[0].Start -eq '2026-11-03 12:20:00' -and $si[0].Approximate -like '*PC clock was 2 h ahead here (Security 4616 #88140); real time about 2026-11-03 10:20:00*') 'sign-in while the clock was 2 h ahead: kept, with the real time beside it'
$rs=@($recs | Where-Object {$_.Kind -eq 'Remote sign-in'});Check ($rs.Count -eq 1 -and $rs[0].Approximate -notlike '*2 h ahead*') 'remote sign-in before the clock change has no clock-change note'
$cc=@($recs | Where-Object {$_.Kind -eq 'Clock change'});Check ($cc.Count -eq 2 -and $cc[0].Action -like 'PC clock changed by 2 h ahead*' -and $cc[1].Action -like 'PC clock changed by 2 h back*') 'two clock changes of a minute or more (time-sync tick ignored)'
Check (@($recs | Where-Object {$_.Approximate -like '*3 min ahead at collection*'}).Count -gt 10) 'internet-time check: PC 3 min fast noted on the run''s records'
$am=RL 'Program recorded by Windows: *anydesk.exe';Check ($am.Count -eq 1 -and $am[0].Approximate -like '*2 h ahead here*' -and $am[0].Detail -like '*SHA-1 ad11*') 'Amcache AnyDesk entry: hash kept, inside the clock-change period'
Check ((RL '*adobearm.exe').Count -eq 0 -and @($recs | Where-Object {$_.Kind -eq 'Startup item'}).Count -eq 5) 'only records in the matter period are kept (2025 Adobe entries dropped)'
$em=@($recs | Where-Object {$_.Kind -eq 'Email'});Check ($em.Count -eq 1 -and $em[0].Start -eq '2026-11-02 09:02:00' -and $em[0].Side -eq 'Outside') 'email check placed at its Date header, case time'
$st=@($recs | Where-Object {$_.Kind -eq 'Startup item' -and $_.Action -like '*sethc.exe*'});Check ($st.Count -eq 1 -and $st[0].Detail -like '*sign-in screen*') 'startup item with its reasons'
# the compiled merge gives exactly what the PowerShell merge gives, including clock-change hours and held sources
$xd=Join-Path $m.Path 'collected\TEST_dst';[void](New-Item -ItemType Directory -Force -Path $xd)
$cols=$script:RcRecordColumns
$mk={param($id,$start,$code,$act) $o=[ordered]@{};foreach($c in $cols){$o[$c]=''};$o.RecordId=$id;$o.Start=$start;$o.SourceCode=$code;$o.Action=$act;$o.Kind='Test';$o.Precision='second';[pscustomobject]$o}
@((& $mk 'dst-1' '2026-03-08 02:30:00' 'Laptop test' 'spring-forward gap'),(& $mk 'dst-2' '2026-11-01 01:30:00' 'Laptop test' 'fall-back hour'),(& $mk 'dst-3' '2026-11-03 09:00:00' 'Laptop test' '=HYPERLINK("x") formula-looking text'),(& $mk 'dst-1' '2026-11-03 09:00:00' 'Laptop test' 'duplicate id')) | Export-Csv -LiteralPath (Join-Path $xd 'records.csv') -NoTypeInformation -Encoding UTF8
[void](New-Item -ItemType Directory -Force -Path (Join-Path $m.Path 'sources'))
@((& $mk 'b02-1' '2026-11-03 09:10:00' 'B02' 'bank sign-in')) | Export-Csv -LiteralPath (Join-Path $m.Path 'sources\B02.records.csv') -NoTypeInformation -Encoding UTF8
Write-RcJson @([pscustomobject]@{Code='B02';Type='Bank';Description='Bank log';Zone='not known yet';File='b02.csv';SHA256='';Added=''},[pscustomobject]@{Code='B03';Type='Bank';Description='Bank log 2';Zone='Central';File='b03.csv';SHA256='';Added=''}) (Join-Path $m.Path 'sources.json')
$sw=[Diagnostics.Stopwatch]::StartNew();$fastC=@(Update-RcRecords $m);$fastMs=$sw.ElapsedMilliseconds
$fast=@(Import-Csv -LiteralPath (Join-Path $m.Path 'records.csv'))
$env:TC_NO_FASTMERGE='1';$slowC=@(Update-RcRecords $m);Remove-Item Env:TC_NO_FASTMERGE
$slow=@(Import-Csv -LiteralPath (Join-Path $m.Path 'records.csv'))
$diff=0;for($i=0;$i -lt [Math]::Max($fast.Count,$slow.Count);$i++){foreach($c in $cols){if([string]$fast[$i].$c -ne [string]$slow[$i].$c){$diff++;if($diff -le 3){"  differs: row $i $c fast=[$($fast[$i].$c)] slow=[$($slow[$i].$c)]"}}}}
Check ($fast.Count -eq $slow.Count -and $diff -eq 0) ('compiled merge matches the PowerShell merge on all '+$fast.Count+' records ('+$fastMs+' ms)')
$g=@($fast | Where-Object {$_.RecordId -eq 'dst-1'});Check ($g.Count -eq 1 -and $g[0].Hold -like 'Start time 2026-03-08 02:30:00 did not happen*') 'spring-forward time held; duplicate ID dropped'
$g=@($fast | Where-Object {$_.RecordId -eq 'dst-2'});Check ($g[0].Approximate -like 'approx: clock-change hour, either 2026-11-01 05:30:00 or 2026-11-01 06:30:00 UTC') 'fall-back hour gives both readings'
$g=@($fast | Where-Object {$_.RecordId -eq 'b02-1'});Check ($g[0].Hold -eq 'Set the time zone for source B02' -and $g[0].RecordedZone -eq 'not known') 'source with no time zone held'
Check ((@($fast | Where-Object {$_.RecordId -eq 'dst-3'})[0].Action -eq '=HYPERLINK("x") formula-looking text') -and ([IO.File]::ReadAllText((Join-Path $m.Path 'records.csv')) -match "'=HYPERLINK")) 'formula-looking text stored spreadsheet-safe, read back unchanged'
[void](Update-TcTimelineIndex $m)
# queries
function Q($h){ $h.Matter=$ms; return ((Get-UiTimelineQuery ([pscustomobject]$h)).Json | ConvertFrom-Json) }
$all=Q @{};Check ($all.Total -eq $b.Indexed+2 -and @($all.Rows).Count -eq [Math]::Min(200,$all.Total)) ('query with no filter returns everything: '+$all.Total)
$w=Q @{From='2026-11-03 10:00';To='2026-11-03 11:00'};Check ($w.Total -ge 3 -and @(@($w.Rows) | Where-Object {$_.Start -lt '2026-11-03 10:00:00' -or $_.Start -gt '2026-11-03 11:00:59'}).Count -eq 0) ('time window in case time: '+$w.Total)
$k=Q @{Kinds=@('Clock change')};Check ($k.Total -eq 2) 'filter by kind'
$t=Q @{Text='invoice.pdf'};Check ($t.Total -eq 1) 'text search'
$p=Q @{Program='anydesk.exe'};Check ($p.Total -ge 1 -and @(@($p.Rows) | Where-Object {$_.Action -notmatch '(?i)anydesk'}).Count -eq 0) ('program filter: '+$p.Total)
$pg=Q @{PageSize=5;Page=2};Check (@($pg.Rows).Count -eq 5 -and @($pg.Rows)[0].RecordId -eq @($all.Rows)[5].RecordId) 'paging'
$bk=Q @{Kinds=@('Clock change');Bucket='hour'};Check (@($bk.Buckets | Where-Object {$_[0] -eq '2026-11-03 10:00'}).Count -eq 1) 'hourly counts shown in case time'
$ac=Q @{Accounts=@('user1')};Check ($ac.Total -ge 2 -and @($ac.Accounts)[0][0] -eq 'user1') 'filter and facet by account'
Check (@($all.Rows)[0].Utc -le @($all.Rows)[1].Utc) 'rows sorted by UTC'
# marks and the evidence pack
$sid=@(@($all.Rows) | Where-Object {$_.Kind -eq 'Sign-in'})[0].RecordId
$mk=(Invoke-UiTimelineMark ([pscustomobject]@{Matter=$ms;Case=$oc.Case;RecordId=$sid;Pinned=$true;Tags=@('Key event','Nonsense');Note='Signed in while the clock was moved; real time about 10:20 AM.'})).Json | ConvertFrom-Json
Check ([bool]$mk.$sid.Pinned -and @($mk.$sid.Tags).Count -eq 1 -and $mk.$sid.Note -like 'Signed in*') 'pin, tag (unknown tags dropped) and note saved'
$qm=Q @{Case=$oc.Case;Kinds=@('Sign-in')};Check ([bool]$qm.Marks.$sid.Pinned -and $qm.Built) 'query returns the case''s marks'
$ex=Invoke-UiTimelineExport ([pscustomobject]@{Matter=$ms;Case=$oc.Case})
$files=@(Get-ChildItem -LiteralPath $ex.Path -File | ForEach-Object {$_.Name} | Sort-Object)
Check (($files -join ',') -eq 'acquisitions.csv,compromise-check.csv,coverage.csv,custody.jsonl,key-records.pdf,README.txt,SHA256SUMS.txt,sources-sha256.csv,timeline.csv') ('evidence pack files: '+($files -join ', '))
$bad=0;foreach($l in [IO.File]::ReadAllLines((Join-Path $ex.Path 'SHA256SUMS.txt'))){$h,$f=$l -split '  ',2;if((Get-FileHash -LiteralPath (Join-Path $ex.Path $f) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $h){$bad++}}
Check ($bad -eq 0 -and @([IO.File]::ReadAllLines((Join-Path $ex.Path 'SHA256SUMS.txt'))).Count -eq 8) 'SHA256SUMS.txt checks out for every file'
$tc=@(Import-Csv -LiteralPath (Join-Path $ex.Path 'timeline.csv'))
Check ($tc.Count -eq $ex.Records -and @($tc | Where-Object {$_.Pinned -eq 'yes' -and $_.'Examiner note' -like 'Signed in*' -and $_.'Time note' -like '*real time about*'}).Count -eq 1) ('timeline.csv: '+$tc.Count+' records, the pinned one with its note and time note')
Check ([IO.File]::ReadAllText((Join-Path $ex.Path 'key-records.pdf')).StartsWith('%PDF') -and $ex.Pinned -eq 1 -and $ex.Flagged -ge 3) ('key-records.pdf written: 1 pinned, '+$ex.Flagged+' with time warnings')
$sh=@(Import-Csv -LiteralPath (Join-Path $ex.Path 'sources-sha256.csv'));Check (@($sh | Where-Object {$_.File -eq 'events.csv' -and $_.SHA256.Length -eq 64}).Count -eq 1) ('source files hashed: '+$sh.Count)
$cl=Read-TcCustody $oc.CaseObj.Path;$last=@($cl.Entries)[-1];Check ($cl.Ok -and $last.Action -eq 'Evidence pack exported' -and [string]$last.Item -like ('*'+$ex.SumsSha256+'*')) 'export recorded in the custody log with the SHA256SUMS hash; chain intact'
$f=(Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Statement='Sign-in while the clock was moved.';Status='Hypothesis';Why='';For=@('timeline:'+$sid)})).Json | ConvertFrom-Json
Check (@($f.Findings | Where-Object {@($_.Records).Count -eq 1 -and @($_.Records)[0].Kind -eq 'Timeline'}).Count -eq 1) 'a finding can cite a timeline record (snapshot kept)'
if($env:TC_DUMP){[IO.File]::WriteAllText($env:TC_DUMP,(Get-UiTimelineQuery ([pscustomobject]@{Matter=$ms;Case=$oc.Case;From='2026-11-02';To='2026-11-05'})).Json)}
if($env:TC_PERF){
  $pm=Join-Path $env:RAR_DATA 'perf';[void](New-Item -ItemType Directory -Path $pm)
  [void](New-Item -ItemType Directory -Path (Join-Path $pm 'collected\perf'));[IO.File]::WriteAllText((Join-Path $pm 'sources.json'),'[]')
  & $(if($env:TC_PYTHON){$env:TC_PYTHON}else{'python'}) (Join-Path $PSScriptRoot 'gen_records.py') (Join-Path $pm 'collected\perf\records.csv') 1000000
  $mm=[pscustomobject]@{Path=$pm;TimeZone='Eastern Standard Time'}
  $sw=[Diagnostics.Stopwatch]::StartNew();[void](Update-RcRecords $mm);$tm=$sw.Elapsed.TotalSeconds
  Check ((Test-Path -LiteralPath (Join-Path $pm 'records.csv')) -and $tm -lt 120) ('1,000,000 records merged with UTC and source times in '+[Math]::Round($tm,1)+' s')
  $sw=[Diagnostics.Stopwatch]::StartNew();$n=Update-TcTimelineIndex $mm;$tb=$sw.Elapsed.TotalSeconds
  Check ($n -eq 1000000) ('1,000,000 rows indexed in '+[Math]::Round($tb,1)+' s')
  $sw.Restart();$r1=Get-TcTimelineQuery $mm ([pscustomobject]@{From='2026-11-03 10:00';To='2026-11-03 12:00'});$t1=$sw.Elapsed.TotalMilliseconds
  Check ($t1 -lt 1500 -and $r1.Total -gt 0) ('two-hour window from a million rows: '+$r1.Total+' rows in '+[Math]::Round($t1)+' ms')
  $sw.Restart();$r2=Get-TcTimelineQuery $mm ([pscustomobject]@{Text='anydesk';Bucket='day'});$t2=$sw.Elapsed.TotalMilliseconds
  Check ($t2 -lt 8000) ('text search over a million rows: '+$r2.Total+' hits in '+[Math]::Round($t2)+' ms')
}
}finally{
  [void](Invoke-UiCaseClose)
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
