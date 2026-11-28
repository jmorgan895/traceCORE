$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Computer usage timeline in the main window, on made-up Northwind results. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcus-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$env:RAR_ROOT=$app
if(-not $env:COMPUTERNAME){$env:COMPUTERNAME='WORKSTATION-01'}
. (Join-Path $app 'V72-Diag.ps1');. (Join-Path $app 'V74-HealthUi.ps1');. (Join-Path $app 'V74-UsageUi.ps1')
# Windows users come from the registry; a stand-in list here
function Get-TcUsProfiles {return @([pscustomobject]@{Name='sam';LastSignIn='2026-11-12'},[pscustomobject]@{Name='tech1';LastSignIn='2026-10-02'})}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$script:started=@();$script:procs=New-Object 'System.Collections.Generic.List[object]'
function global:Start-UiWorker {param([string]$Script,[string[]]$Arguments=@()) $script:started+=,@($Script,$Arguments);$psi=New-Object System.Diagnostics.ProcessStartInfo;$psi.FileName='sleep';$psi.Arguments='120';$psi.UseShellExecute=$false;$pr=[System.Diagnostics.Process]::Start($psi);$script:procs.Add($pr);return $pr}
$rep=Join-Path $env:RAR_DATA 'Reports'
try{
$s0=Get-UiUsageSetup
Check ($null -eq $s0.Last -and -not $s0.Running -and @($s0.Users).Count -eq 2 -and @($s0.Users)[0].Name -eq 'sam') 'before any timeline: the Windows users of this computer, newest sign-in first'
$ok=[pscustomobject]@{User='sam';From='2026-11-02';To='2026-11-12';WorkStart='8:00 AM';WorkEnd='4:30 PM';WorkDays=@(1,2,3,4,5);Sites='portal.northwind.example; outlook.office.com';KeepFull=$false;Shadow=$true;CaseNumber='NW-2026-14';Examiner='Example Tech'}
$bad=@(@{User=''},@{From='2026-11-12';To='2026-11-02'},@{WorkStart='8 oclock'},@{WorkEnd='7:00 AM'},@{WorkDays=@()},@{Claims=(Join-Path $env:RAR_DATA 'nope.csv')},@{User='..\sam'})
$want=@('Choose a Windows user.','The end of the period must be after the start.','Work hours must look like 8:00 AM and 4:30 PM.','Work hours must end after they start.','Choose at least one work day.','The claimed schedule file was not found.','Not a Windows user name.')
$got=@();for($i=0;$i -lt $bad.Count;$i++){$a=$ok.PSObject.Copy();foreach($k in $bad[$i].Keys){$a | Add-Member -NotePropertyName $k -NotePropertyValue $bad[$i][$k] -Force};try{[void](Invoke-UiUsageStart $a);$got+='(started)'}catch{$got+=$_.Exception.Message}}
Check (($got -join '|') -eq ($want -join '|')) ('each wrong choice is refused with what to fix: '+($got -join ' / '))
$tp=(Invoke-UiUsageTemplate).Path
Check ((Test-Path -LiteralPath $tp) -and ([IO.File]::ReadAllText($tp) -match 'Date') -and (Split-Path -Leaf $tp) -like 'Claimed-schedule_*.csv') 'create a claimed-schedule template in Reports'
$a=$ok.PSObject.Copy();$a | Add-Member -NotePropertyName Claims -NotePropertyValue $tp
$st=Invoke-UiUsageStart $a;$d=Join-Path $rep $st.Run;$rq=[IO.File]::ReadAllText((Join-Path $d 'request.json')) | ConvertFrom-Json
Check ($st.Run -like 'Usage_*_sam_*' -and @($rq.Profiles)[0] -eq 'sam' -and $rq.Start -eq '2026-11-02 00:00' -and $rq.End -eq '2026-11-13 00:00' -and $rq.WorkStart -eq '08:00' -and $rq.WorkEnd -eq '16:30' -and (@($rq.WorkDays) -join ',') -eq '1,2,3,4,5' -and $rq.AllowShadowCopy -and -not $rq.KeepFullAddresses -and $rq.CaseNumber -eq 'NW-2026-14') 'start writes the request the usage worker reads (whole days, 24-hour work hours)'
Check ((Test-Path -LiteralPath (Join-Path $d 'claimed-schedule-provided.csv')) -and $rq.ClaimsPath -eq (Join-Path $d 'claimed-schedule-provided.csv') -and $script:started[0][0] -eq 'Usage-Run.ps1') 'the claimed schedule is copied into the results, and the same worker runs'
$err='';try{[void](Invoke-UiUsageStart $ok)}catch{$err=$_.Exception.Message};Check ($err -like 'A usage timeline is already being built*') 'only one timeline at a time'
Check ((Get-UiUsageSetup).Running -eq $st.Run) 'a running timeline is picked up again when the screen opens'
[IO.File]::WriteAllText((Join-Path $d 'progress.json'),'{"Percent":55,"Text":"Reading browser history","Done":false,"Report":"","Error":""}')
$w=[IO.File]::ReadAllText((Join-Path $d 'worker.json')) | ConvertFrom-Json;$w.Started=(Get-Date).AddMinutes(-2).ToString('yyyy-MM-dd HH:mm:ss');[IO.File]::WriteAllText((Join-Path $d 'worker.json'),(ConvertTo-Json $w))
$x=Get-UiUsageStatus ([pscustomobject]@{Run=$st.Run})
Check ($x.State -eq 'running' -and $x.Percent -eq 55 -and $x.Text -eq 'Reading browser history' -and $x.User -eq 'sam' -and $x.Left -like 'about * left') ('progress with the current step and time left ('+$x.Left+')')
[void](Invoke-UiUsageStop ([pscustomobject]@{Run=$st.Run}));$x=Get-UiUsageStatus ([pscustomobject]@{Run=$st.Run})
Check ($x.State -eq 'stopped' -and $x.Error -like 'Stopped by * Nothing was changed on this computer.' -and -not (Test-TcHcPidAlive ([int]$w.Pid))) 'stop ends the worker and says nothing was changed'
# finished results (made-up)
$fd=Join-Path $rep 'Usage_WORKSTATION-01_sam_20261113_090000';& (Join-Path $fx 'usage/make_results.ps1') $fd
$r=(Get-UiUsageResult ([pscustomobject]@{})).Json | ConvertFrom-Json
Check ($r.Run -eq 'Usage_WORKSTATION-01_sam_20261113_090000' -and $r.User -eq 'sam' -and $r.Computer -eq 'WORKSTATION-01' -and $r.Lead -like 'sam used WORKSTATION-01 on 9 day(s)*') 'results of the last finished timeline, with the summary sentence'
Check ($r.AvgWorkDayHours -eq 6.3 -and $r.OutsideDays -eq 3 -and $r.NonWorkPct -eq 9 -and $r.Sites -eq 6 -and $r.Searches -eq 2) ('key figures: '+$r.AvgWorkDayHours+' h a work day, '+$r.OutsideDays+' days outside hours, '+$r.NonWorkPct+'% non-work, '+$r.Sites+' sites')
$dy=@($r.Days);$d4=@($dy | Where-Object {$_.Date -eq '2026-11-04'})[0]
Check ($dy.Count -eq 9 -and $d4.Day -eq 'Wed' -and $d4.Label -eq 'Nov 4' -and $d4.OnScreenHours -eq 3.6 -and $d4.OtherHours -eq 0.9 -and $d4.WorkHours -eq 2.7 -and $d4.FirstInput -eq '10:52:10' -and $d4.LockedMinutes -eq 55) 'day by day: work and other hours, first and last input, locked time'
Check (@($r.Concerns).Count -eq 2 -and @($r.Concerns)[0].Level -eq 'High' -and @($r.Normal).Count -eq 1 -and @($r.Notes).Count -eq 1 -and @($r.Warnings).Count -eq 0) 'worth discussing: concerns first, then what was normal and notes'
$cl=@($r.Claims);Check ($r.HasClaims -and $cl.Count -eq 2 -and $cl[1].Activity -eq 'Month-end reconciliation' -and $cl[1].Match -eq 18) 'claimed schedule compared, with the share that matched'
$ct=@($r.Categories);$ts=@($r.TopSites);Check ($ct.Count -eq 6 -and $ct[0].Name -eq 'Work sites' -and $ct[0].Pct -eq 49 -and $ts[0].Site -eq 'portal.northwind.example' -and $ts[0].Minutes -eq 920 -and $ts[0].Clicked -eq 70) 'websites: categories by share and the top sites with how they were opened'
Check ((Test-Path -LiteralPath $r.Pdf) -and (Test-Path -LiteralPath $r.Html) -and $r.Folder -eq $fd -and -not $r.KeepFull) 'the PDF, report and folder can be opened'
$sm=[IO.File]::ReadAllText((Join-Path $fd 'summary.json')) | ConvertFrom-Json;$sm.NoBrowserHistory=$true;[IO.File]::WriteAllText((Join-Path $fd 'summary.json'),(ConvertTo-Json $sm -Depth 5))
$r2=(Get-UiUsageResult ([pscustomobject]@{Run=$r.Run})).Json | ConvertFrom-Json;Check (@($r2.Warnings).Count -eq 1 -and @($r2.Warnings)[0] -like 'No browser history*right user*') 'it warns when no browser history was found'
$err='';try{[void](Get-UiUsageResult ([pscustomobject]@{Run='Health_x'}))}catch{$err=$_.Exception.Message};Check ($err -eq 'Not a usage timeline.') 'only usage timeline folders in Reports can be read'
Check ((Get-UiUsageSetup).Last.Run -eq $r.Run) 'the start screen offers the last results'
# the worker writes summary.json for the screen
$src=[IO.File]::ReadAllText((Join-Path $app 'V6-Usage-Report.ps1'));Check ($src -match "Join-Path \`$out 'summary\.json'" -and $src -match 'NoBrowserHistory=') 'the usage worker writes summary.json with the executive summary'
if($env:TC_DUMP){[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'us-result.json'),(Get-UiUsageResult ([pscustomobject]@{Run=$r.Run})).Json)}
}finally{
  foreach($p in $script:procs){try{if(-not $p.HasExited){$p.Kill()}}catch{}}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
