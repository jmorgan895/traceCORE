$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder with the made-up Northwind trace run. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcra-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
try{
# parsers on their own
$ad=@(ConvertFrom-TcAnyDeskTrace @('Incoming    2026-11-02, 00:55    User    731548295    731548295','junk') 'x')
Check ($ad.Count -eq 1 -and $ad[0].RemoteId -eq '731548295' -and $ad[0].Utc -eq [datetime]::SpecifyKind([datetime]'2026-11-02 00:55','Utc')) 'AnyDesk connection_trace line parsed'
$tv=@(ConvertFrom-TcTeamViewerIncoming @("1234567890`tSupport Desk`t04-11-2026 15:10:00`t04-11-2026 15:40:30`tuser1`tRemoteControl`t{g}") 'y')
Check ($tv.Count -eq 1 -and ($tv[0].EndUtc-$tv[0].Utc).TotalMinutes -eq 30.5 -and $tv[0].Utc.Day -eq 4 -and $tv[0].Utc.Month -eq 11) 'TeamViewer Connections_incoming line parsed day-first'
# a case with the fixture run
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiItSave ([pscustomobject]@{Name='Northwind MSP';MakeDefault=$true;Tools=@([pscustomobject]@{App='screenconnect';Values=[pscustomobject]@{RelayHost='instance-example-relay.screenconnect.com';Thumbprint='5f2c0a1b9e8d7c6b'}})}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-02';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase
function J0{ return ((Get-UiRemoteAudit ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json) }
$m0=J0
Check ([bool]$m0.NoRun) 'no trace run yet: the audit says so'
Copy-Item -LiteralPath (Join-Path $fx 'trace-run') -Destination (Join-Path $oc.CaseObj.Path 'runs\20261125-1349_WORKSTATION-01') -Recurse
$m=J0
$tools=@($m.Tools)
$sc2=@($tools | Where-Object {$_.Id -eq 'screenconnect-9b17aa00bb110c44'})[0];$sc1=@($tools | Where-Object {$_.Id -eq 'screenconnect-5f2c0a1b9e8d7c6b'})[0]
Check ($null -ne $sc2 -and $sc2.Verdict -eq 'not-yours' -and @($sc2.Sessions).Count -eq 3) 'attacker ScreenConnect: not your instance, 3 sessions'
Check ($null -ne $sc1 -and $sc1.Verdict -eq 'yours' -and @($sc1.Sessions).Count -eq 1 -and $sc1.Profile -eq 'Northwind MSP') 'our ScreenConnect: Your IT, 1 session'
Check ($sc2.Instance -like '*attacker-relay.screenconnect.com*') 'relay host read from the service'
Check (@($sc2.Sessions)[1][0] -eq '2026-11-03T09:41') 'session time shown in case time (Eastern)'
$adT=@($tools | Where-Object {$_.Id -eq 'anydesk'})[0]
Check ($null -ne $adT -and $adT.Verdict -eq 'unknown' -and @($adT.Sessions).Count -eq 1 -and $adT.How -like 'Portable*' -and @($adT.Sources | Where-Object {$_[1] -eq 'Prefetch'}).Count -eq 1) 'AnyDesk: not in your IT, portable, 1 incoming connection, Prefetch runs'
$tvT=@($tools | Where-Object {$_.Id -eq 'teamviewer'})[0]
Check ($null -ne $tvT -and @($tvT.Sessions).Count -eq 1 -and @($tvT.Sessions)[0][1] -eq 30.5 -and $tvT.Signer -like 'TeamViewer Germany GmbH*') 'TeamViewer: 1 session of 30.5 min, publisher from uninstall entry'
$qa=@($tools | Where-Object {$_.Id -eq 'quickassist'})[0]
Check ($null -ne $qa -and $qa.Verdict -eq 'never' -and $qa.Group -eq 'Built into Windows' -and @($qa.Sessions).Count -eq 1) 'Quick Assist: built into Windows, never yours, 1 run'
$rdp=@($tools | Where-Object {$_.Id -eq 'rdp'})[0]
$paired=@(@($rdp.Sessions) | Where-Object {$null -ne $_[1]})
Check (@($rdp.Sessions).Count -eq 1 -and $paired.Count -eq 1 -and $paired[0][1] -eq 32.6 -and $rdp.Verdict -eq 'never') 'RDP: one sign-in seen in 1149, 4624 type 10 and 21/24 counted once (32.6 min); type 2 ignored'
$rr=$m.Recs.(@($rdp.Sessions)[0][4]);Check (@($rr.Rows | Where-Object {$_[0] -eq 'Same sign-in also in' -and $_[1] -like '*1149*' -and $_[1] -like '*4624*'}).Count -eq 1) 'the other two logs are kept as corroboration'
Check ($rdp.State -like '*turned off now*') 'RDP current setting read'
Check (@($tools | Where-Object {$_.Name -like '*Notepad*' -or $_.Id -eq 'spooler'}).Count -eq 0) 'unrelated programs and services ignored'
Check ($m.Window[0] -eq '2026-11-02T00:00' -and $m.Window[1] -eq '2026-11-05T23:59') 'incident window from the matter period'
Check ($tools[0].Verdict -eq 'not-yours') 'tools not belonging to your IT come first'
$rk=@($sc2.Sessions)[1][4];Check ($m.Recs.$rk.Title -eq 'ScreenConnect session' -and @($m.Recs.$rk.Rows | Where-Object {$_[0] -eq 'Operator' -and $_[1] -eq 'support'}).Count -eq 1) 'each session points to its raw record'
# findings can cite remote-access records
$cands=@(Get-TcCaseRecordCandidates $oc.CaseObj $ms '' 1000 | Where-Object {$_.Kind -eq 'Remote access'})
Check ($cands.Count -gt 5) ("remote-access records offered to findings: "+$cands.Count)
$ref=@($cands | Where-Object {$_.Source -eq 'Remote access - ScreenConnect session'})[0].Ref
$f=(Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Statement='An outside ScreenConnect instance was used during the incident window.';Status='Supported';Why='Three sessions from the attacker relay.';For=@($ref)})).Json | ConvertFrom-Json
Check (@($f.Findings | Where-Object {$_.Status -eq 'Supported' -and @($_.Records)[0].Kind -eq 'Remote access'}).Count -eq 1) 'a finding supported by a remote-access record'
}finally{
  [void](Invoke-UiCaseClose)
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
}
if($fail){"remoteaudit: $fail failures";exit 1}else{'remoteaudit: all passed'}
