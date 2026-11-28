$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder with the made-up Northwind trace run. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tccv-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
try{
$env:RAR_ROOT=$app
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-02';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase
function J0{ return ((Get-UiCoverage ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json) }
Check ([bool](J0).NoRun) 'no trace run yet: the page says so'
$rd=Join-Path $oc.CaseObj.Path 'runs\20261125-1349_WORKSTATION-01'
Copy-Item -LiteralPath (Join-Path $fx 'trace-run') -Destination $rd -Recurse
$m=J0;$src=@($m.Sources);$set=@($m.Settings);$av=@($m.Av)
function S([string]$id){ return @($src | Where-Object {$_.Id -eq $id})[0] }
function G([string]$id){ return @($set | Where-Object {$_.Id -eq $id})[0] }
$x=S 'Security';Check ($x.Status -eq 'gap' -and $x.Text -eq 'Starts 22 Nov: 20 days after the window opened' -and $x.From -eq '2026-11-22' -and $x.Advice -like 'Raise the Security log*') 'Security log starts 20 days after the window opened, with advice'
Check (@($x.Rows | Where-Object {$_[0] -eq 'Security' -and $_[1] -like 'on, maximum 20 MB, 41,208 records, oldest overwritten when full'}).Count -eq 1) 'log size and mode shown from the readiness file'
Check ((S 'System').Status -eq 'ok' -and (S 'PowerShell').Status -eq 'ok' -and (S 'Defender').Status -eq 'ok') 'System, PowerShell and Defender logs cover the window'
Check ((S 'RDP').Status -eq 'ok' -and (S 'RDP').From -eq '2026-08-02') 'Remote Desktop: the older of its two logs counts'
Check ((S 'Tasks').Status -eq 'off' -and (S 'Dns').Status -eq 'off' -and (S 'Sysmon').Status -eq 'none' -and (S 'Sysmon').Text -eq 'Not installed') 'Task Scheduler and DNS logs off; Sysmon not installed'
Check ((S 'USN').Status -eq 'gap' -and (S 'USN').From -eq '2026-11-09') 'change journal reaches back to 9 Nov only'
Check ((S 'Prefetch').Status -eq 'ok') 'Prefetch reaches back past the window start'
Check ((S 'Firewall').Status -eq 'off' -and @((S 'Firewall').Rows | Where-Object {$_[1] -eq 'Domain: off / Private: off / Public: off'}).Count -eq 1) 'firewall logging off on all three profiles'
Check ((G 'cmdline').State -eq 'Off' -and (G 'cmdline').Bad -and (G 'sbl').State -eq 'Off' -and (G 'proc').Bad -and -not (G 'logon').Bad -and -not (G 'acct').Bad) 'command lines, script blocks and process auditing off; sign-in and account auditing on'
Check ((G 'seclog').State -eq '20 MB' -and (G 'seclog').Bad -and (G 'rdp').State -eq 'Off now' -and (G 'time').State -eq '3 min ahead' -and (G 'time').Bad) 'Security log 20 MB flagged; Remote Desktop off now; clock 3 min ahead'
$hb=@($av | Where-Object {$_.State -eq 'blocked'})[0];Check ($null -ne $hb -and $hb.Tool -eq 'Forensic toolkit: hindsight' -and $hb.When -eq '25 Nov 1:44 PM' -and $hb.Product -eq 'Windows Defender') 'blocked toolkit part recorded with product and time (computer time zone)'
$ex=@($av | Where-Object {$_.Tool -like 'Exclusion*'})[0];Check ($null -ne $ex -and $ex.Result -eq 'Added, then removed' -and $ex.When -eq '25 Nov 1:47 PM - 2:31 PM' -and $ex.State -eq 'review') 'drive exclusion added and removed, with both times'
Check ($m.AvNote -like 'Windows Defender was the antivirus*1 drive exclusion was added*removed again.*1 traceCORE part was blocked.') 'plain summary of the security software'
Check (@($av | Where-Object {$_.Tool -like 'Incident trace*' -and $_.Result -eq 'Passed'}).Count -eq 1) 'incident trace scripts passed'
Check ($m.Axis[0] -eq '2026-08-02' -and $m.Window[0] -eq '2026-11-02') 'axis reaches the oldest source; window from the matter'
$cf=Join-Path $env:RAR_DATA 'Reports\_compatibility\compatibility.csv';$cr=@(Import-Csv -LiteralPath $cf)
Check ($cr.Count -eq $av.Count -and @($cr | Where-Object {$_.Result -eq 'Blocked'}).Count -eq 1) ('compatibility record kept across the drive: '+$cr.Count+' rows')
[void](J0);Check (@(Import-Csv -LiteralPath $cf).Count -eq $cr.Count) 'reading the page again does not duplicate the record'
# an older run: no readiness file
Remove-Item -LiteralPath (Join-Path $rd 'logging-readiness.json');$m2=J0
Check ((@($m2.Sources) | Where-Object {$_.Id -eq 'Security'}).Status -eq 'gap' -and (@($m2.Settings) | Where-Object {$_.Id -eq 'none'}).State -eq 'Not read') 'older trace: retention from coverage.json, settings marked not read'
Copy-Item -LiteralPath (Join-Path $fx 'trace-run\logging-readiness.json') -Destination $rd
# evidence pack carries the coverage
$b=Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case})
$pk=Invoke-UiTimelineExport ([pscustomobject]@{Matter=$ms;Case=$oc.Case})
$cc=@(Import-Csv -LiteralPath (Join-Path $pk.Path 'coverage.csv'))
Check (@($cc | Where-Object {$_.Item -eq 'Security log' -and $_.Status -eq 'gap'}).Count -eq 1 -and @($cc | Where-Object {$_.Area -eq 'Security software' -and $_.Result -eq 'Blocked'}).Count -eq 1) ('evidence pack has coverage.csv: '+$cc.Count+' rows')
Check ([IO.File]::ReadAllText((Join-Path $pk.Path 'README.txt')) -match 'coverage.csv' -and @([IO.File]::ReadAllLines((Join-Path $pk.Path 'SHA256SUMS.txt')) | Where-Object {$_ -like '*coverage.csv'}).Count -eq 1) 'README and SHA256SUMS list coverage.csv'
if($env:TC_DUMP){[IO.File]::WriteAllText($env:TC_DUMP,(Get-UiCoverage ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json)}
}finally{
  [void](Invoke-UiCaseClose)
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
