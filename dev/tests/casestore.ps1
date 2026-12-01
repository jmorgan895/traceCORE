$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase H2a: one writer per case (lock, read-only, take over, ended windows, two-process race), safe writes,
# the check after a pulled-out drive, exFAT-safe names, the write gate on window commands.
# Synthetic temporary drive; other computers and windows are simulated through the lock file and real processes.
# Not a test on a real USB drive pulled out of a real computer.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcstore-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Throws([scriptblock]$b,[string]$like){ try{& $b;return $false}catch{return ($_.Exception.Message -like $like)} }
$cfg=Join-Path $app 'config';$keep=@{};foreach($n in @('open-case.json','case-check.json')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){$keep[$n]=[IO.File]::ReadAllText($p);Remove-Item -LiteralPath $p}}
$procs=@()
try{
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V72-Mail.ps1')
. (Join-Path $app 'V74-Custody.ps1')
. (Join-Path $app 'V75-CaseStore.ps1')
$pwsh=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
function New-Sleeper {$i=New-Object Diagnostics.ProcessStartInfo;$i.FileName=$pwsh;$i.Arguments='-NoProfile -NonInteractive -Command Start-Sleep -Seconds 120';$i.UseShellExecute=$false;$p=[Diagnostics.Process]::Start($i);$script:procs+=$p;Start-Sleep -Milliseconds 300;return $p}
function Set-FakeLock([string]$Dir,[string]$Computer,[int]$ProcId,[string]$Start){$o=New-TcCaseLockObj;$o.Computer=$Computer;$o.User='EXAMPLE\tech';$o.Pid=$ProcId;$o.PidStart=$Start;$o.Opened='2026-11-30 09:12:00';$o.Heartbeat='2026-11-30 09:51:00';[IO.File]::WriteAllText((Get-TcWriterLockPath $Dir),(ConvertTo-Json $o))}

# ---------------------------------------------------------------- names
Check ((Test-TcPortableName 'statements.csv') -eq '' -and (Test-TcPortableName ('Rapport fiscal '+[char]0xE9+'t'+[char]0xE9+'.pdf')) -eq '') 'ordinary names (also with accents in NFC) are fine'
Check ((Test-TcPortableName 'CON.txt') -like '*reserves*' -and (Test-TcPortableName 'nul') -like '*reserves*' -and (Test-TcPortableName 'a:b') -like '*character*' -and (Test-TcPortableName 'notes. ') -like '*dot or a space*') 'reserved names, forbidden characters and trailing dots are caught'
$nfd='Re'+[char]0x0301+'sume'+'.docx';Check ((Test-TcPortableName $nfd) -like '*NFC*' -and (Get-TcPortableName $nfd) -eq ('R'+[char]0x00E9+'sume.docx')) 'macOS (NFD) names are caught and written as NFC'
Check ((Get-TcPortableName 'CON.txt') -eq '_CON.txt' -and (Get-TcPortableName 'a:b?.csv') -eq 'a_b_.csv' -and (Get-TcPortableName 'x. ') -eq 'x' -and (Get-TcPortableName ('a'*300+'.csv')).Length -le 180) 'names are made safe'
Check (@(Test-TcPortableNames @('Report.csv','report.CSV','x.csv')).Count -eq 1 -and @(Test-TcPortableNames @($nfd,('R'+[char]0x00E9+'sume.docx'))).Count -eq 1) 'names that clash on exFAT (case, accent form) are found'
Check ((Get-TcSafeSlug 'con') -eq 'con-item' -and (Get-TcSafeSlug 'Laptop 7') -eq 'Laptop-7') 'case folder names never use a reserved name'

# ---------------------------------------------------------------- safe writes
$w=Join-Path $env:RAR_DATA 'w';[void](New-Item -ItemType Directory -Path $w)
Write-TcStoreText (Join-Path $w 'a.json') '{"v":1}';Write-TcStoreText (Join-Path $w 'a.json') '{"v":2}'
Check ((Get-Content -Raw (Join-Path $w 'a.json')) -eq '{"v":2}' -and -not @(Get-ChildItem $w -Filter '*.tctmp').Count) 'write, flush, rename: the new version in place, nothing left over'
$cl=Join-Path $w 'log.jsonl';Add-TcStoreLine $cl '{"a":1}';Add-TcStoreLine $cl '{"a":2}';Check ((Get-Content -Raw $cl) -eq "{`"a`":1}`n{`"a`":2}`n") 'lines are appended and flushed'

# ---------------------------------------------------------------- the case and its lock
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters';Profile=[pscustomobject]@{MailDomains='northwind-shelters.example'}}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Open=$true}))
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='LAPTOP-07';Kind='Computer';Computer='LAPTOP-07';Open=$false}))
$c1=(Get-TcOpenCase).CaseObj;$d1=$c1.Path;$k1=[string]$c1.Id;$d2=(Get-TcCaseObj $ms 'LAPTOP-07').Path
$l=Get-TcCaseLock $d1;Check ($l.State -eq 'Mine' -and $l.Lock.Computer -eq ([string]$env:COMPUTERNAME).ToUpperInvariant() -and $l.Lock.PidStart) 'a new open case is locked by this window (computer, user, window process and its start)'
$hb=[string]$l.Lock.Heartbeat;Start-Sleep -Milliseconds 1100;Check ((Update-TcCaseLockBeat $d1) -and [string](Get-TcCaseLock $d1).Lock.Heartbeat -ne $hb) 'the heartbeat updates while open'
Check ((Get-TcCaseLock $d2).State -eq 'None') 'a case not opened has no lock'
[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case='LAPTOP-07'}))
Check ((Get-TcCaseLock $d2).State -eq 'Mine' -and (Get-TcCaseLock $d1).State -eq 'None') 'opening another case moves the lock (the first is released)'
Check (Throws {Set-TcCaseLock $d2} 'TCLOCKRACE') 'taking a lock that exists fails (one writer)'
try{. (Join-Path $app 'V75-Exchange.ps1');$op=Enter-TcCaseLock $d2 'adding an exchange package';$okop=(Test-Path (Join-Path $d2 'case.lock'));Exit-TcCaseLock $d2 $op;Check ($okop -and -not (Test-Path (Join-Path $d2 'case.lock')) -and (Get-TcCaseLock $d2).State -eq 'Mine') 'the short lock for adding a package still works while the case is open (separate file)'}catch{Check $false ('package lock while open: '+$_.Exception.Message)}
[void](Invoke-UiCaseClose);Check ((Get-TcCaseLock $d2).State -eq 'None' -and $null -eq (Get-TcOpenCase)) 'closing releases the lock'

# ---------------------------------------------------------------- another computer
Set-FakeLock $d1 'LAPTOP-7' 4242 '2026-11-30 14:12:00'
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1})
Check ($null -ne $t.Prompt -and $t.Prompt.State -eq 'OtherComputer' -and $t.Prompt.Computer -eq 'LAPTOP-7' -and $t.Prompt.Heartbeat -eq '2026-11-30 09:51:00' -and $null -eq $t.Open) 'open on another computer: nothing opens, the examiner is asked (who, when, last sign)'
Check ((Test-UiCommandWritable 'caseSetConsent' ([pscustomobject]@{Matter=$ms;Case=$k1})) -like 'Read-only: this case is open on LAPTOP-7*' -and (Test-UiCommandWritable 'cases' ([pscustomobject]@{Matter=$ms;Case=$k1})) -eq '') 'changes to that case are refused; looking is not'
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Mode='readonly'})
Check ([bool]$t.Open.ReadOnly -and $t.Open.LockedBy.Computer -eq 'LAPTOP-7' -and $null -eq (Get-TcOpenCase) -and (Get-TcCaseLock $d1).Lock.Computer -eq 'LAPTOP-7') 'read-only: open for looking, takes no runs, the other lock is left alone'
Check ((Test-UiCommandWritable 'importRun' ([pscustomobject]@{})) -like 'Read-only*') 'read-only: commands for the open case are refused'
[void](Invoke-UiCaseClose)
Check (Throws {Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Mode='takeover';Reason='  '})} 'Say why you are taking over*') 'taking over needs a reason'
# what the drive left behind when it was pulled out on LAPTOP-7
$cf=Join-Path $d1 'custody.jsonl';$n0=@((Read-TcCustody $d1).Entries).Count
[IO.File]::AppendAllText($cf,'{"Seq":99,"TimeUtc":"2026-11-30 14:5')
[IO.File]::WriteAllText((Join-Path $d1 'notes.json.1a2b3c4d.tctmp'),'{"half":')
[IO.File]::WriteAllText((Join-Path $d1 'findings.json.tcold'),'{"v":"last complete"}')
$imp=Join-Path $d1 'imports';[void](New-Item -ItemType Directory -Force -Path (Join-Path $imp '20261130-094000/files'));[IO.File]::WriteAllText((Join-Path $imp '20261130-094000/files/001_statements-oct.csv'),'Date,Amount')
[void](New-Item -ItemType Directory -Force -Path (Join-Path $imp '20261130-093000/files'));[IO.File]::WriteAllText((Join-Path $imp '20261130-093000/import.json'),'{"Id":"20261130-093000","Files":[{"Name":"okta-system-log.json"}],"ListSha256":"0a1b2c3d4e5f60718293a4b5c6d7e8f9"}')
[void](New-Item -ItemType Directory -Force -Path (Join-Path $d1 'm365/20261130-0940'));[IO.File]::WriteAllText((Join-Path $d1 'm365/20261130-0940/signins.json'),'[]')
[void](New-Item -ItemType Directory -Force -Path (Join-Path $d1 'runs/20261130-0930'));[IO.File]::WriteAllText((Join-Path $d1 'runs/20261130-0930/request.json'),'{}');[IO.File]::WriteAllText((Join-Path $d1 'runs/20261130-0930/result.json'),'{"Status":"Complete"}')
[void](New-Item -ItemType Directory -Force -Path (Join-Path $d1 'runs/pkg.importing'))
$rep=Test-TcCaseStore $d1 -Report
Check ($rep.Changes -ge 5 -and (Test-Path (Join-Path $d1 'notes.json.1a2b3c4d.tctmp')) -and ([IO.File]::ReadAllText($cf)).EndsWith('14:5')) 'the check can report without changing anything'
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Mode='takeover';Reason='laptop shut down without closing the case'})
$chk=$t.StoreCheck.Check;$txt=(@($chk.Items) | ForEach-Object {$_.Kind+': '+$_.Text}) -join "`n"
Check ((Get-TcCaseLock $d1).State -eq 'Mine' -and $null -ne (Get-TcOpenCase) -and $t.StoreCheck.From.Computer -eq 'LAPTOP-7') 'take over: this window writes the case now; the check is kept for the case view'
$cu=Read-TcCustody $d1;$last=@($cu.Entries | Where-Object {$_.Action -eq 'Case taken over'})[-1]
Check ($cu.Ok -and $last.Action -eq 'Case taken over' -and $last.Reason -eq 'laptop shut down without closing the case' -and $last.Item -like 'from LAPTOP-7 (EXAMPLE\tech)*09:51:00 (its clock)') 'custody log: who it was taken from, when, and the reason; chain verified'
Check ($txt -like '*fixed: The last custody entry was cut off*' -and @(Get-ChildItem $d1 -Filter 'custody-cut-off-*.txt').Count -eq 1 -and (Get-Content -Raw (@(Get-ChildItem $d1 -Filter 'custody-cut-off-*.txt')[0].FullName)) -like '*"Seq":99*') 'a custody entry cut off half way is set aside (kept), the chain checks out again'
Check (-not (Test-Path (Join-Path $d1 'notes.json.1a2b3c4d.tctmp')) -and (Get-Content -Raw (Join-Path $d1 'findings.json')) -like '*last complete*' -and $txt -like '*1 file(s) put back*' -and $txt -like '*half-written file(s) removed*') 'half-written files removed; a file caught mid-replace is put back'
Check ((Test-Path (Join-Path $imp '20261130-094000.unfinished/files/001_statements-oct.csv')) -and $txt -like '*warn: Import 20261130-094000 (statements-oct.csv) did not finish*') 'an import without its record: set aside (files kept), to be imported again'
Check ($txt -like '*fixed: Import of okta-system-log.json had finished; now recorded*' -and @($cu.Entries | Where-Object {$_.Action -eq 'Tool output imported' -and $_.Reason -like 'recorded after the drive was removed*'}).Count -eq 1) 'an import that finished but missed the custody log is recorded now'
Check ((Read-TcStoreJson (Join-Path $d1 'm365/20261130-0940/result.json')).Status -eq 'Unfinished' -and (Read-TcStoreJson (Join-Path $d1 'runs/20261130-0930/result.json')).Status -eq 'Complete' -and $txt -like '*warn: Microsoft 365 collection 20261130-0940 did not finish*') 'a collection without a result is marked unfinished; finished runs are left alone'
Check (-not (Test-Path (Join-Path $d1 'runs/pkg.importing')) -and $txt -like '*ok: Case records:*read correctly*' -and $txt -like '*Lock from LAPTOP-7 released*') 'a half-copied package is removed; case records read; the lock change is listed'
$tt=Get-UiCasesTree;Check ($null -ne $tt.StoreCheck -and [string]$tt.StoreCheck.Case -eq $k1) 'the case view gets the check until it is dismissed'

# ---------------------------------------------------------------- another window on this computer
[void](Invoke-UiCaseClose);$sl=New-Sleeper;Set-FakeLock $d1 ([string]$env:COMPUTERNAME).ToUpperInvariant() $sl.Id (Get-TcStoreProcStart $sl.Id)
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1})
Check ($t.Prompt.State -eq 'OtherWindow' -and (Test-UiCommandWritable 'findingSave' ([pscustomobject]@{Matter=$ms;Case=$k1})) -like '*another traceCORE window*') 'open in another window here: asked, changes refused'
Check (Throws {Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Mode='takeover';Reason='x'})} '*another traceCORE window*') 'a live window on this computer cannot be taken over'
$sl.Kill();$sl.WaitForExit()
$n1=@((Read-TcCustody $d1).Entries).Count;$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1})
$e=@((Read-TcCustody $d1).Entries)
Check ($null -eq $t.Prompt -and (Get-TcCaseLock $d1).State -eq 'Mine' -and @($e | Where-Object {$_.Action -eq 'Case lock cleared'}).Count -eq 1) 'that window ended: the case is checked, its lock cleared (in the custody log), opened here'

# ---------------------------------------------------------------- the drive moved while a case was open
Set-FakeLock $d1 'LAPTOP-7' 4242 '2026-11-30 14:12:00'
Remove-Variable -Name TcStoreResumed -Scope Script -ErrorAction SilentlyContinue
$tt=Get-UiCasesTree
Check ($null -ne $tt.Prompt -and [bool]$tt.Prompt.AtStart -and $tt.Prompt.Computer -eq 'LAPTOP-7' -and [bool]$tt.Open.Blocked -and $null -eq (Get-TcOpenCase)) 'at start, a case left open on another computer asks first and takes no runs'
Remove-Item (Get-TcWriterLockPath $d1);Remove-Variable -Name TcStoreResumed -Scope Script -ErrorAction SilentlyContinue
$tt=Get-UiCasesTree;Check ($null -eq $tt.Prompt -and (Get-TcCaseLock $d1).State -eq 'Mine' -and -not [bool](Get-TcCaseProp $tt.Open 'Blocked' $false)) 'a case left open by a version without locks is simply locked and reopened'

# ---------------------------------------------------------------- two windows at the same moment
$race=Join-Path $env:RAR_DATA 'race';$wins=0
foreach($round in 1..5){
    $rd=Join-Path $race ('r'+$round);[void](New-Item -ItemType Directory -Force -Path $rd);$go=Join-Path $rd 'go'
    $scr="`$ErrorActionPreference='Stop';. '$app/V75-CaseStore.ps1';while(-not (Test-Path '$go')){Start-Sleep -Milliseconds 5};try{[void](Set-TcCaseLock '$rd');'WON'}catch{'LOST'}"
    $ps=@(1..2 | ForEach-Object {$i=New-Object Diagnostics.ProcessStartInfo;$i.FileName=$pwsh;$i.Arguments='-NoProfile -NonInteractive -Command "'+$scr.Replace('"','\"')+'"';$i.UseShellExecute=$false;$i.RedirectStandardOutput=$true;[Diagnostics.Process]::Start($i)})
    Start-Sleep -Milliseconds 1500;[IO.File]::WriteAllText($go,'go')
    $outs=@($ps | ForEach-Object {$_.StandardOutput.ReadToEnd().Trim();$_.WaitForExit()})
    if(@($outs | Where-Object {$_ -eq 'WON'}).Count -eq 1 -and @($outs | Where-Object {$_ -eq 'LOST'}).Count -eq 1){$wins++}
}
Check ($wins -eq 5) ('two traceCORE processes taking one case at the same moment: exactly one wins ('+$wins+' of 5 rounds)')

# ---------------------------------------------------------------- imports use portable names
$src=Join-Path $env:RAR_DATA 'CON.csv';[IO.File]::WriteAllText($src,"x")
Check ((Get-TcPortableName (Split-Path -Leaf $src)) -eq '_CON.csv') 'an imported file named CON.csv is stored as _CON.csv'
}finally{
    foreach($p in $procs){try{if(-not $p.HasExited){$p.Kill()}}catch{}}
    foreach($n in @('open-case.json','case-check.json')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};if($keep.ContainsKey($n)){[IO.File]::WriteAllText($p,$keep[$n])}}
    Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue;Remove-Item Env:RAR_DATA
}
"$fail failure(s)";if($fail){exit 1}
