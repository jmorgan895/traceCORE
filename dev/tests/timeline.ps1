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
# queries
function Q($h){ $h.Matter=$ms; return ((Get-UiTimelineQuery ([pscustomobject]$h)).Json | ConvertFrom-Json) }
$all=Q @{};Check ($all.Total -eq $b.Indexed -and @($all.Rows).Count -eq [Math]::Min(200,$all.Total)) ('query with no filter returns everything: '+$all.Total)
$w=Q @{From='2026-11-03 10:00';To='2026-11-03 11:00'};Check ($w.Total -ge 3 -and @(@($w.Rows) | Where-Object {$_.Start -lt '2026-11-03 10:00:00' -or $_.Start -gt '2026-11-03 11:00:59'}).Count -eq 0) ('time window in case time: '+$w.Total)
$k=Q @{Kinds=@('Clock change')};Check ($k.Total -eq 2) 'filter by kind'
$t=Q @{Text='invoice.pdf'};Check ($t.Total -eq 1) 'text search'
$p=Q @{Program='anydesk.exe'};Check ($p.Total -ge 1 -and @(@($p.Rows) | Where-Object {$_.Action -notmatch '(?i)anydesk'}).Count -eq 0) ('program filter: '+$p.Total)
$pg=Q @{PageSize=5;Page=2};Check (@($pg.Rows).Count -eq 5 -and @($pg.Rows)[0].RecordId -eq @($all.Rows)[5].RecordId) 'paging'
$bk=Q @{Kinds=@('Clock change');Bucket='hour'};Check (@($bk.Buckets | Where-Object {$_[0] -eq '2026-11-03 10:00'}).Count -eq 1) 'hourly counts shown in case time'
$ac=Q @{Accounts=@('user1')};Check ($ac.Total -ge 2 -and @($ac.Accounts)[0][0] -eq 'user1') 'filter and facet by account'
Check (@($all.Rows)[0].Utc -le @($all.Rows)[1].Utc) 'rows sorted by UTC'
if($env:TC_PERF){
  $pm=Join-Path $env:RAR_DATA 'perf';[void](New-Item -ItemType Directory -Path $pm)
  & $(if($env:TC_PYTHON){$env:TC_PYTHON}else{'python'}) (Join-Path $PSScriptRoot 'gen_records.py') (Join-Path $pm 'records.csv') 1000000
  $mm=[pscustomobject]@{Path=$pm;TimeZone='Eastern Standard Time'}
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
