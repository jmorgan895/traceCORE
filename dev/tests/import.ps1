$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder with the made-up Northwind trace run. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcim-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
try{
$env:RAR_ROOT=$app
$env:RAR_ROOT=$app
$ix=Join-Path $fx 'imports'
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;$A=[pscustomobject]@{Matter=$ms;Case=$oc.Case}
# recognising files by their columns
$sc=(Get-UiImportScan ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Path=$ix})).Json | ConvertFrom-Json;$FM=@{};foreach($f in @($sc.Files)){$FM[[string]$f.Name]=$f}
Check (@($sc.Files).Count -eq 15 -and $sc.IsFolder) ('folder scan finds every file: '+@($sc.Files).Count)
$want=@{'hayabusa-timeline.csv'='hayabusa-csv';'hayabusa-timeline.jsonl'='hayabusa-jsonl';'sigma.csv'='chainsaw-csv';'hunt.json'='chainsaw-json';'plaso-l2tcsv.csv'='plaso-l2tcsv';'plaso-dynamic.csv'='plaso-dynamic';'20261125184900_EvtxECmd_Output.csv'='evtxecmd';'20261125184900_PECmd_Output_Timeline.csv'='pecmd';'20261125184900_Amcache_UnassociatedFileEntries.csv'='amcache';'20261125184900_AppCompatCache.csv'='appcompat';'20261125184900_LECmd_Output.csv'='lecmd';'20261125184900_AutomaticDestinations.csv'='jlecmd'}
$wrong=@($want.Keys | Where-Object {[string]$FM[$_].Format -ne $want[$_] -or [int]$FM[$_].Rows -lt 1})
Check ($wrong.Count -eq 0) ('every format recognised by its columns and read'+$(if($wrong.Count){': wrong '+($wrong -join ', ')}else{''}))
Check ($FM['notes.txt'].Kind -eq 'no' -and $FM['20261125184900_SrumECmd_NetworkUsages_Output.csv'].Why -like 'SRUM from KAPE is not read yet*' -and $FM['broken-hayabusa.csv'].Kind -eq 'no' -and $FM['broken-hayabusa.csv'].Why -like 'No row has a time traceCORE can read (first: "not a time")*') 'files it cannot read are shown with the reason, never skipped silently'
$h=$FM['hayabusa-timeline.csv'];$lv=@{};foreach($x in @($h.Levels)){$lv[[string]$x[0]]=[int]$x[1]}
Check ($h.Rows -eq 6 -and $h.Other -eq 1 -and $h.Why -like '1 row(s) for other computers left out*' -and $lv['critical'] -eq 2 -and $lv['high'] -eq 2 -and $lv['informational'] -eq 1) 'Hayabusa: rows of another computer left out; levels counted (crit, high, med, info)'
Check ([string]@($h.Prev)[0][0] -eq '2026-11-02 16:14:02' -and [string]@($h.Prev)[0][2] -eq 'critical' -and [string]@($h.Prev)[0][3] -like 'Rule hit: Suspicious Service Installed*') 'Hayabusa: time with its offset shown in the case''s time zone'
Check ([string]@($FM['hayabusa-timeline.jsonl'].Prev)[0][0] -eq '2026-11-02 16:14:02' -and [string]$FM['sigma.csv'].Rows -eq '3' -and [string]@($FM['sigma.csv'].Prev)[0][0] -eq '2026-11-02 16:14:02') 'JSONL (UTC) and Chainsaw (UTC, one record per rule) land on the same local time'
Check ([string]$FM['20261125184900_EvtxECmd_Output.csv'].From -eq '2026-11-02 16:14:02' -and [string]$FM['plaso-l2tcsv.csv'].From -eq '2026-11-02 16:08:51') 'Eric Zimmerman and Plaso UTC times converted to the case time zone'
# formats refused with a plain message
$tmp=Join-Path $env:RAR_DATA 'odd';[void](New-Item -ItemType Directory -Path $tmp)
[IO.File]::WriteAllText((Join-Path $tmp 'hay.json'),'[{"Timestamp":"2026-11-03 09:41:00.000 -05:00","RuleTitle":"x","Level":"high"}]')
[IO.File]::WriteAllText((Join-Path $tmp 'plaso-local.csv'),"date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra`n11/03/2026,09:41:00,America/New_York,M...,EVT,WinEVTX,x,-,WORKSTATION-01,x,Logon,2,f,-,-,winevtx,-`n")
$o=(Get-UiImportScan ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Path=$tmp})).Json | ConvertFrom-Json;$OM=@{};foreach($f in @($o.Files)){$OM[[string]$f.Name]=$f}
Check ($OM['hay.json'].Why -like '*export it again with -L (JSONL)*' -and $OM['plaso-local.csv'].Kind -eq 'no' -and $OM['plaso-local.csv'].Why -like '*America/New_York (export with UTC)*') 'Hayabusa JSON and Plaso in a local time zone are refused with what to do instead'
# the import itself
$err='';try{[void](Invoke-UiImportRun ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Paths=@((Join-Path $ix 'hayabusa-timeline.csv'));RanBy=''}))}catch{$err=$_.Exception.Message}
Check ($err -like 'Say who ran the tool*') 'an import needs to say who ran the tool'
$paths=@('hayabusa-timeline.csv','chainsaw\sigma.csv','kape\EventLogs\20261125184900_EvtxECmd_Output.csv','kape\ProgramExecution\20261125184900_PECmd_Output_Timeline.csv','kape\FileFolderAccess\20261125184900_LECmd_Output.csv') | ForEach-Object {Join-Path $ix $_}
$r=Invoke-UiImportRun ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Paths=$paths;RanBy='R. Alvarez, Keystone Incident Response';On='Copy of WORKSTATION-01 event logs and KAPE triage'})
$im=@(Get-TcImports $oc.CaseObj)
$cp=@(@($im[0].Files) | ForEach-Object {Join-Path $im[0].Dir $_.Copy})
Check ($r.Files -eq 5 -and $im.Count -eq 1 -and @($cp | Where-Object {(Get-Item -LiteralPath $_).IsReadOnly}).Count -eq 5) 'files copied into the case and made read-only'
$okHash=@(@($im[0].Files) | Where-Object {(Get-FileHash -LiteralPath (Join-Path $im[0].Dir $_.Copy) -Algorithm SHA256).Hash.ToLowerInvariant() -eq $_.Sha256 -and (Get-FileHash -LiteralPath $_.Original -Algorithm SHA256).Hash.ToLowerInvariant() -eq $_.Sha256}).Count
Check ($okHash -eq 5 -and $im[0].RanBy -eq 'R. Alvarez, Keystone Incident Response' -and $im[0].ImportedBy) 'each copy matches its original by SHA-256; who ran it and who imported it are kept'
$cu=Read-TcCustody $oc.CaseObj.Path;$ce=@($cu.Entries | Where-Object {[string]$_.Action -eq 'Tool output imported'})
Check ($ce.Count -eq 1 -and [string]$ce[0].Item -like '*Hayabusa, Chainsaw, EvtxECmd, PECmd, LECmd output run by R. Alvarez*5 file(s)*list SHA-256*' -and $cu.Ok) 'the import is in the custody log; chain intact'
$recs=@(Import-Csv -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'records.csv'))
$d=@($recs | Where-Object {$_.Kind -eq 'Detection'})
Check ($d.Count -eq 9 -and @($d | Where-Object {$_.SourceCode -like 'Hayabusa import *'}).Count -eq 6 -and @($d | Where-Object {$_.SourceCode -like 'Chainsaw import *'}).Count -eq 3) ('rule hits are timeline records ("Detection"), by tool: '+$d.Count)
$bf=@($d | Where-Object {$_.Action -like '*Brute Force*'});Check ($bf.Count -eq 1 -and $bf[0].Address -eq '198.51.100.9' -and $bf[0].Account -eq 'administrator' -and $bf[0].Start -eq '2026-11-03 01:00:05' -and $bf[0].Detail -like 'Level: high*') 'a rule hit keeps its level, account and address'
Check (@($recs | Where-Object {$_.Kind -eq 'Remote sign-in' -and $_.Address -eq '203.0.113.50' -and $_.SourceCode -like 'EvtxECmd import *'}).Count -eq 1 -and @($recs | Where-Object {$_.Kind -eq 'Log cleared'}).Count -eq 1 -and @($recs | Where-Object {$_.Kind -eq 'Program run' -and $_.Action -eq 'NOTEPAD.EXE started'}).Count -eq 1 -and @($recs | Where-Object {$_.Action -eq 'ANYDESK.EXE started'}).Count -eq 0 -and @($recs | Where-Object {$_.Kind -eq 'File opened' -and $_.Action -like '*payroll-export.xlsx'}).Count -eq 1) 'EvtxECmd, PECmd and LECmd rows become sign-ins, log cleared, programs run and files opened (outside the matter period left out)'
Check (@($recs | Where-Object {$_.Action -like '*FILESERVER*' -or $_.Detail -like '*admin ?? Type: 2*'}).Count -eq 0) 'rows of another computer never enter this case'
# compromise check: no incident trace in this case, only imported rule hits
$x=(Get-UiCompromise $A).Json | ConvertFrom-Json;$QQ=@{};foreach($p in @($x.Parts)){$QQ[[string]$p.Id]=$p};$EV=@{};foreach($e in @($x.Evidence)){$EV[[string]$e.Id]=$e}
Check ($QQ.q3.V -eq 'possible' -and $QQ.q2.V -eq 'possible' -and @(@($QQ.q3.Ev) | ForEach-Object {$EV[$_]} | Where-Object {$_.What -like 'Rule hit: Sticky Key*' -and $_.Ref -like 'timeline:*'}).Count -eq 1) ('rule hits count as possible, never more ('+$QQ.q1.V+'/'+$QQ.q2.V+'/'+$QQ.q3.V+')')
$q1e=@(@($QQ.q1.Ev) | ForEach-Object {$EV[$_]});Check ($QQ.q1.V -eq 'confirmed' -and @($q1e | Where-Object {$_.What -eq 'Remote Desktop sign-in as NORTHWIND\user1' -and $_.Src -like 'EvtxECmd import*'}).Count -eq 1 -and @($QQ.q2.V,$QQ.q3.V | Where-Object {$_ -eq 'likely' -or $_ -eq 'confirmed'}).Count -eq 0) 'imported event log records count like collected ones; rule hits alone stay possible'
# evidence pack lists the import
$pk=Invoke-UiTimelineExport $A;$ic=@(Import-Csv -LiteralPath (Join-Path $pk.Path 'imports.csv'))
Check ($ic.Count -eq 5 -and @($ic | Where-Object {$_.Sha256.Length -eq 64 -and $_.RanBy -like 'R. Alvarez*'}).Count -eq 5) 'evidence pack: imports.csv lists every imported file with its SHA-256'
$l=(Get-UiImportList $A).Json | ConvertFrom-Json;Check (@($l.Items).Count -eq 1 -and @(@($l.Items)[0].Files).Count -eq 5) 'imported before: listed on the screen'
}finally{
  [void](Invoke-UiCaseClose)
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Get-ChildItem -LiteralPath $env:RAR_DATA -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {$_.IsReadOnly=$false};Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
