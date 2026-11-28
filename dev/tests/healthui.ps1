$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# IT health check and Diagnostics in the main window, on made-up Northwind data. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tchc-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$env:RAR_ROOT=Join-Path $env:RAR_DATA 'app';[void](New-Item -ItemType Directory -Force -Path (Join-Path $env:RAR_ROOT 'addons'))
if(-not $env:COMPUTERNAME){$env:COMPUTERNAME='WORKSTATION-01'}
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Diag.ps1');. (Join-Path $app 'V72-Cases.ps1');. (Join-Path $app 'V74-HealthUi.ps1')
. (Join-Path $app 'Pdf-Writer.ps1');. (Join-Path $app 'V7-Health.ps1');. (Join-Path $app 'V7-Health-Report.ps1');. (Join-Path $app 'V7-FixScript.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
# the worker is a stand-in process here: the real check runs only on Windows
$script:started=@();$script:procs=New-Object 'System.Collections.Generic.List[object]'
function global:Start-UiWorker {param([string]$Script,[string[]]$Arguments=@()) $script:started+=,@($Script,$Arguments);$psi=New-Object System.Diagnostics.ProcessStartInfo;$psi.FileName='sleep';$psi.Arguments='120';$psi.UseShellExecute=$false;$pr=[System.Diagnostics.Process]::Start($psi);$script:procs.Add($pr);return $pr}
$rep=Join-Path $env:RAR_DATA 'Reports'
try{
$s0=Get-UiHealthSetup
Check ($null -eq $s0.Last -and -not $s0.Running -and -not $s0.CaseOpen -and -not $s0.SysReady -and $s0.Days -eq 30) 'before any check: no last result, nothing running, Sysinternals not linked'
$err='';try{[void](Invoke-UiHealthStart ([pscustomobject]@{Areas=@()}))}catch{$err=$_.Exception.Message};Check ($err -eq 'Choose at least one thing to check.') 'starting with no area is refused'
$err='';try{[void](Invoke-UiHealthStart ([pscustomobject]@{Areas=@('Security');From='2026-11-05';To='2026-11-01'}))}catch{$err=$_.Exception.Message};Check ($err -eq 'The end date must be after the start date.') 'a backwards date range is refused'
$st=Invoke-UiHealthStart ([pscustomobject]@{Areas=@('Hardware','Performance','Security');Days=30;Options=[pscustomobject]@{FixScript=$true;Autoruns=$false;WingetCheck=$true};Ticket='IT-1042';Examiner='Example Tech';Reason='Slow and crashing'})
$d=Join-Path $rep $st.Run;$rq=[IO.File]::ReadAllText((Join-Path $d 'request.json')) | ConvertFrom-Json
Check ($st.Run -like 'Health_*' -and (@($rq.Areas) -join ',') -eq 'Performance,Security,Hardware' -and $rq.Options.FixScript -and -not $rq.Options.Autoruns -and $rq.Options.WingetCheck -and $rq.Options.QuickNetworkTest -and $rq.CaseNumber -eq 'IT-1042' -and $rq.OutputDirectory -eq $d) 'start writes the request the worker reads: areas in order, options, ticket'
Check ($script:started.Count -eq 1 -and $script:started[0][0] -eq 'Health-Run.ps1' -and $script:started[0][1][0] -eq '-RequestPath' -and (Test-Path -LiteralPath (Join-Path $d 'worker.json'))) 'start runs the same health check worker as before'
$err='';try{[void](Invoke-UiHealthStart ([pscustomobject]@{Areas=@('Security')}))}catch{$err=$_.Exception.Message};Check ($err -like 'A health check is already running*') 'only one check at a time'
Check ((Get-UiHealthSetup).Running -eq $st.Run) 'the setup screen knows a check is running (you can leave and come back)'
# progress as the worker writes it
$pg=[pscustomobject]@{Percent=62;Text='Security health: antivirus, firewall, encryption, accounts, start-up items';Time='';Done=$false;Report='';Error=''}
[IO.File]::WriteAllText((Join-Path $d 'progress.json'),(ConvertTo-Json $pg))
$w=[IO.File]::ReadAllText((Join-Path $d 'worker.json')) | ConvertFrom-Json;$w.Started=(Get-Date).AddMinutes(-3).ToString('yyyy-MM-dd HH:mm:ss');[IO.File]::WriteAllText((Join-Path $d 'worker.json'),(ConvertTo-Json $w))
[IO.File]::WriteAllText((Join-Path $d 'run-log.txt'),(@('2026-11-28 20:51:02 IT health check 2026-10-29 00:00 to 2026-11-28 20:52; areas: Performance, Security, Hardware; administrator: True','2026-11-28 20:51:03 [40%] Performance and reliability: start-up times, load, stability','2026-11-28 20:52:06 Not linked, not used: Tools\Sysinternals\autorunsc64.exe (Settings > Components)','2026-11-28 20:52:31 [Security] BitLocker failed: Access is denied','2026-11-28 20:52:44 [62%] Security health: antivirus, firewall, encryption, accounts, start-up items') -join "`n"))
$x=Get-UiHealthStatus ([pscustomobject]@{Run=$st.Run});$ar=@($x.Areas | ForEach-Object {$_.Name+'='+$_.Status})
Check ($x.State -eq 'running' -and $x.Percent -eq 62 -and $x.Area -eq 'Security health' -and ($ar -join ',') -eq 'Performance & reliability=Done,Security health=Working,Hardware=Waiting,Network=Waiting') ('progress per area: '+($ar -join ','))
Check (@($x.Log).Count -eq 5 -and @($x.Log)[2].Kind -eq 'note' -and @($x.Log)[3].Kind -eq 'problem' -and @($x.Log)[4].Text -like 'Security health:*' -and @($x.Log)[4].T -eq '20:52:44' -and $x.Notes -eq 1 -and $x.Problems -eq 1 -and $x.Left -like 'about * left') ('run log with notes and problems, and time left ('+$x.Left+')')
$sp=Invoke-UiHealthStop ([pscustomobject]@{Run=$st.Run});$x=Get-UiHealthStatus ([pscustomobject]@{Run=$st.Run})
Check ($x.State -eq 'stopped' -and $x.Error -like 'Stopped by * Nothing was changed on this computer.' -and -not (Test-TcHcPidAlive ([int]$w.Pid)) -and @($x.Areas | Where-Object {$_.Status -eq 'Stopped'}).Count -eq 1) 'stop ends the worker and says nothing was changed'
# a finished check: the made-up Northwind data, built into a results folder as the worker does
$fd=Join-Path $rep 'Health_WORKSTATION-01_20261123_153000';$tmp=Join-Path $env:RAR_DATA 'fx';& (Join-Path $fx 'health/make_collected.ps1') $tmp
[void](Invoke-HealthRebuild -CollectedPath (Join-Path $tmp 'collected.json') -Root $app -OutDir $fd);Copy-Item -LiteralPath (Join-Path $tmp 'collected.json') -Destination $fd
[IO.File]::WriteAllText((Join-Path $fd 'request.json'),'{"Areas":["Performance","Security","Updates","Hardware"],"Start":"2026-10-24 00:00","End":"2026-11-23 00:00"}')
[IO.File]::WriteAllText((Join-Path $fd 'progress.json'),'{"Percent":100,"Text":"Finished","Done":true,"Report":"","Error":""}')
$r=(Get-UiHealthResult ([pscustomobject]@{})).Json | ConvertFrom-Json
Check ($r.Run -eq 'Health_WORKSTATION-01_20261123_153000' -and $r.Overall -eq 'Act now' -and $r.Headline -eq 'WORKSTATION-01 needs action now' -and $r.Checked -eq 'Nov 23, 2026' -and $r.Period -eq 'last 30 days' -and $r.Counts -like '* act now, * fix soon*') ('results of the last finished check: '+$r.Headline+' - '+$r.Counts)
$sc=@($r.Scores);$fs=@($r.Findings)
Check ($sc.Count -eq 5 -and @($sc | Where-Object {$_.Name -eq 'Security health' -or $_.Area -eq 'Security'}).Count -eq 1 -and $r.OverallScore -ge 0 -and $r.OverallScore -le 100) ('scores by area, overall '+$r.OverallScore)
Check ($fs.Count -ge 8 -and @($fs)[0].P -eq 'act' -and @($fs)[-1].P -eq 'look' -and @($fs | Where-Object {$_.Title -like 'Disk health problem*'})[0].Todo -like 'Make sure backups are current*') ('findings sorted fix first, with what to do ('+$fs.Count+')')
$inFix=@($fs | Where-Object {$_.Action -eq 'In Fix-it script'});$dec=@($fs | Where-Object {$_.Action -eq 'Needs a decision'});$rec=@($fs | Where-Object {$_.Action -eq 'Recorded'})
Check ($null -ne $r.Fix -and $r.Fix.Name -like 'Fix-It_WORKSTATION_01_*.ps1' -and @($r.Fix.Items).Count -ge 4 -and @($r.Fix.Items | Where-Object {$_ -like 'Update Adobe Acrobat Reader*'}).Count -eq 1 -and $inFix.Count -ge 1 -and $dec.Count -ge 1) ('Fix-it script items listed ('+@($r.Fix.Items).Count+') and findings marked: '+$inFix.Count+' in the script, '+$dec.Count+' need a decision, '+$rec.Count+' recorded')
Check (@($r.Security.Products).Count -eq 3 -and @($r.Security.Products)[0].Name -eq 'Malwarebytes' -and @($r.Security.History).Count -eq 2 -and @($r.Security.History)[0].What -eq 'Malwarebytes turned off') 'security software and its history'
Check ((Test-Path -LiteralPath $r.Pdf) -and (Test-Path -LiteralPath $r.Html) -and $r.Folder -eq $fd) 'the PDF, the HTML report and the folder can be opened'
$s1=Get-UiHealthSetup;Check ($s1.Last.Run -eq 'Health_WORKSTATION-01_20261123_153000' -and $s1.Last.Overall -eq 'Act now' -and -not $s1.Running) 'the start screen offers the last results'
$err='';try{[void](Get-UiHealthResult ([pscustomobject]@{Run='..\..\Windows'}))}catch{$err=$_.Exception.Message};Check ($err -eq 'Not a health check.') 'only health check folders in Reports can be read'
# rebuild from saved data
$rb=Invoke-UiHealthRebuild ([pscustomobject]@{Run='Health_WORKSTATION-01_20261123_153000'});$a2=$script:started[-1][1]
Check ($rb.Run -like 'rebuilt_*' -and $a2[0] -eq '-RebuildFrom' -and $a2[1] -eq (Join-Path $fd 'collected.json') -and $a2[2] -eq '-OutDir' -and $a2[3] -eq (Join-Path $fd $rb.Run)) 'rebuild runs the worker on the saved data into a new folder beside it'
[void](Invoke-HealthRebuild -CollectedPath (Join-Path $fd 'collected.json') -Root $app -OutDir (Join-Path $fd $rb.Run));$r2=(Get-UiHealthResult ([pscustomobject]@{Run=$rb.Run})).Json | ConvertFrom-Json
Check ($r2.Overall -eq 'Act now' -and @($r2.Findings).Count -eq $fs.Count) 'a rebuilt report opens like the original'
# a case is open: no Fix-it script
foreach($p in $script:procs){try{if(-not $p.HasExited){$p.Kill()}}catch{}}
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time'}))
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=(Get-TcMatterDirs)[0].Name;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
Check ((Get-UiHealthSetup).CaseOpen) 'the setup screen knows a case is open'
$st2=Invoke-UiHealthStart ([pscustomobject]@{Areas=@('Security');Days=7;Options=[pscustomobject]@{FixScript=$true}});$rq2=[IO.File]::ReadAllText((Join-Path (Join-Path $rep $st2.Run) 'request.json')) | ConvertFrom-Json
Check (-not $rq2.Options.FixScript -and $st2.Note -eq 'The Fix-it script is not written while a case is open.') 'while a case is open the Fix-it script is not written, and it says so'
[void](Invoke-UiHealthStop ([pscustomobject]@{Run=$st2.Run}))
# diagnostics
$lg=Join-Path $rep '_logs';[void](New-Item -ItemType Directory -Force -Path $lg)
$ln=@('{"lvl":"Error","cat":"AccessDenied","tool":"HealthWorker","msg":"autorunsc64.exe exited 5 after 3.2 s","data":{"Where":"V7-Health.ps1:43","Hint":"No permission. Run as administrator."}}','{"lvl":"Warn","cat":"NotFound","tool":"HealthWorker","msg":"No events were found in Microsoft-Windows-WinRM/Operational","data":{"Where":"V7-Health.ps1:211","Hint":"Often normal."}}','{"lvl":"Warn","cat":"NotFound","tool":"HealthWorker","msg":"No events were found in Microsoft-Windows-WinRM/Operational","data":{"Where":"V7-Health.ps1:211","Hint":"Often normal."}}','{"lvl":"Info","cat":"Step","tool":"HealthWorker","msg":"done"}')
[IO.File]::WriteAllText((Join-Path $lg 'HealthWorker_1.jsonl'),($ln -join "`n"));[IO.File]::WriteAllText((Join-Path $lg 'HealthWorker_2.jsonl'),$ln[1])
$dg=(Get-UiDiagnostics).Json | ConvertFrom-Json;$it=@($dg.Items)
Check ($dg.Runs -eq 2 -and $it.Count -eq 2 -and $it[0].Cat -eq 'NOT FOUND' -and $it[0].Where -eq 'V7-Health.ps1:211 - HealthWorker - 3 times - 2 runs' -and $it[1].Cat -eq 'ACCESS DENIED' -and $it[1].Kind -eq 'red' -and $it[1].Help -eq 'No permission. Run as administrator.') 'diagnostics: what went wrong, grouped, with where and how often'
Check (@($dg.Categories).Count -eq 2 -and @($dg.Env).Count -eq 9 -and @($dg.Env)[1].K -eq 'Administrator') 'diagnostics: kinds to filter by, and this computer now'
$sv=Save-UiDiagnostics
Check ($sv.Path -like '*Diagnostics_*' -and $sv.Name -like 'Diagnostics_*' -and (Test-Path -LiteralPath $sv.Path)) ('save diagnostics returns the file name (was "[object Object]"): '+$sv.Name)
}finally{
  foreach($p in $script:procs){try{if(-not $p.HasExited){$p.Kill()}}catch{}}
  try{[void](Invoke-UiCaseClose)}catch{}
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($env:TC_DUMP){[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'hc-result.json'),$(try{(Get-UiHealthResult ([pscustomobject]@{Run='Health_WORKSTATION-01_20261123_153000'})).Json}catch{'{}'}))}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
