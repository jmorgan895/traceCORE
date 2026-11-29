$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase B2: Windows registry copies read on any OS (USB devices, networks, Wi-Fi names, Remote Desktop client).
# Every value comes from fixtures\northwind\windows-artifacts\make_hives.py (made up). Args: app folder, fixtures\northwind.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcwa-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V7-Offline.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
try{
$env:RAR_ROOT=$app
. (Join-Path $app 'V73-CsvSafe.ps1')
$gen=Join-Path $env:RAR_DATA 'gen';& $(if($env:TC_PYTHON){$env:TC_PYTHON}else{'python'}) (Join-Path $fx 'windows-artifacts/make_hives.py') $gen
$e=Join-Path $gen 'evidence';$sys=Join-Path $e 'Windows/System32/config/SYSTEM';$soft=Join-Path $e 'Windows/System32/config/SOFTWARE';$nt=Join-Path $e 'Users/user1/NTUSER.DAT';$sa=Join-Path $e 'Windows/INF/setupapi.dev.log'
$wl=Join-Path $gen 'volume/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces'

# the reader
Import-TcTimelineLib
$h=New-Object TraceCore.Hive $sys
Check ($null -ne $h.Open('ControlSet001\Enum\USBSTOR') -and $null -eq $h.Open('ControlSet001\Enum\NOPE') -and $h.Open('').Name -eq 'ROOT') 'hive path lookup: found, missing and root'
Check (-not $h.Dirty -and (New-Object TraceCore.Hive $nt).Dirty) 'a hive not closed cleanly is recognised (sequence numbers differ)'
Check ((Get-TcWaZone $sys).Id -match 'Eastern|New_York') ('computer time zone read from SYSTEM: '+(Get-TcWaZone $sys).Id)

# USB storage
$u=Get-TcUsbDevices $sys @($nt) $sa;$d1=@($u.Devices | Where-Object {$_.Serial -eq 'NW0000000001'});$d2=@($u.Devices | Where-Object {$_.Serial -eq 'CB0000000002'})
Check ($u.Found -and @($u.Devices).Count -eq 2) ('two USB storage devices: '+@($u.Devices).Count)
Check ($d1.Count -eq 1 -and $d1[0].Name -eq 'Northwind FlashDrive USB Device' -and $d1[0].Vendor -eq 'Northwind' -and $d1[0].Product -eq 'FlashDrive') 'device name, vendor and product'
Check ($d1[0].FirstInstallUtc -eq [datetime]'2026-11-02 20:55:10' -and $d1[0].LastArrivalUtc -eq [datetime]'2026-11-03 17:31:44' -and $d1[0].LastRemovalUtc -eq [datetime]'2026-11-03 18:40:05') 'first install, last arrival and last removal from the device properties (FILETIME)'
Check ($d1[0].Letter -eq 'E:' -and $d1[0].Volume -eq '{3c1e0f5a-0000-4000-8000-000000000001}') 'drive letter and volume GUID from MountedDevices'
Check (@($d1[0].Users).Count -eq 1 -and $d1[0].Users[0].User -eq 'user1') 'volume found in user1''s MountPoints2'
Check ($d2.Count -eq 1 -and $null -eq $d2[0].FirstInstallUtc -and $d2[0].SetupApiLocal -eq [datetime]'2026-11-01 09:14:22' -and $d2[0].SetupApiLine -gt 0) 'device without properties: first install from setupapi.dev.log (the SWD entry is not mistaken for it)'

# networks and Wi-Fi
$n=Get-TcNetworkList $soft;$g=@($n.Profiles | Where-Object {$_.Name -eq 'NorthwindGuest'});$w=@($n.Profiles | Where-Object {$_.Type -eq 'wired'})
Check ($n.Found -and @($n.Profiles).Count -eq 2 -and $g.Count -eq 1 -and $g[0].Type -eq 'Wi-Fi' -and $w.Count -eq 1) 'two networks: one Wi-Fi, one wired'
Check ($g[0].CreatedLocal -eq [datetime]'2026-10-28 08:02:11' -and $g[0].LastLocal -eq [datetime]'2026-11-03 12:15:40') 'first and last connection (SYSTEMTIME, local)'
Check ($g[0].Gateway -eq '00:00:5e:00:53:01' -and $g[0].Dns -eq 'guest.northwind.example') 'gateway MAC and DNS suffix from the signature'
$wp=@(Get-TcWlanProfiles $wl);$ok=@($wp | Where-Object {$_.Name -eq 'NorthwindGuest'})
Check ($ok.Count -eq 1 -and $ok[0].Ssid -eq 'NorthwindGuest' -and $ok[0].Authentication -eq 'WPA2PSK' -and $ok[0].ConnectionMode -eq 'auto' -and $ok[0].Sha256.Length -eq 64) 'Wi-Fi profile: name, SSID, security, connection mode and source hash'
Check (-not ((ConvertTo-Json -Depth 4 -InputObject $wp) -match 'FIXTURE-NOT-A-REAL-KEY|keyMaterial|passPhrase')) 'the Wi-Fi key is never read or kept'
$ev=@($wp | Where-Object {$_.File -eq 'evil.xml'});Check ($ev.Count -eq 1 -and -not $ev[0].Name -and [string](Get-UiProp $ev[0] 'Error' '') -eq 'not readable') 'a profile with a DTD (external entity) is refused, not resolved'

# Remote Desktop client
$r=Get-TcRdpClient $nt;$s1=@($r.Servers | Where-Object {$_.Host -eq '192.0.2.10'})
Check (@($r.Servers).Count -eq 2 -and $s1.Count -eq 1 -and $s1[0].UserHint -eq 'NORTHWIND\user1' -and $s1[0].LastWriteUtc -eq [datetime]'2026-11-03 17:45:12' -and $s1[0].MruRank -eq 0) 'Remote Desktop servers, saved user name, key time and MRU rank'
Check ($r.User -eq 'user1' -and $r.Note -like '*not closed cleanly*transaction logs were not applied*') 'user from the folder; the dirty-hive note is given'

# offline examination: Wi-Fi names extracted, profile files (with keys) not copied
$vol=Join-Path $env:RAR_DATA 'volume';Copy-Item -LiteralPath (Join-Path $gen 'volume') -Destination $vol -Recurse
foreach($x in @(Get-ChildItem -LiteralPath $e -Directory)){Copy-Item -LiteralPath $x.FullName -Destination $vol -Recurse -Force}
[void](New-Item -ItemType Directory -Force -Path (Join-Path $vol 'Users/Public'))

# a case with the fixture trace run and the offline evidence inside it
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-10-25';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;$m=Get-TcMatter $ms;$run=Join-Path $oc.CaseObj.Path 'runs/20261125-1349_WORKSTATION-01'
Copy-Item -LiteralPath (Join-Path $fx 'trace-run') -Destination $run -Recurse
$hv=Join-Path $run 'forensic-v5/raw-ntfs/Amcache.hve';if(-not (Test-Path -LiteralPath $hv)){& $(if($env:TC_PYTHON){$env:TC_PYTHON}else{'python'}) (Join-Path $fx 'make_amcache.py') $hv}
$man=@(Invoke-OffCollect $vol (Join-Path $run 'offline') $false $false)
$wj=Join-Path $run 'offline/evidence/wlan-profiles.json'
Check ((Test-Path -LiteralPath $wj) -and @($man | Where-Object {$_.Category -like 'Wi-Fi profile names*'}).Count -eq 1) 'offline examination writes wlan-profiles.json and lists it in the evidence manifest'
$allOut=(@(Get-ChildItem -LiteralPath (Join-Path $run 'offline') -Recurse -File | ForEach-Object {[IO.File]::ReadAllText($_.FullName,[Text.Encoding]::GetEncoding(28591))}) -join "`n")
Check (-not ($allOut -match 'FIXTURE-NOT-A-REAL-KEY') -and @(Get-ChildItem -LiteralPath (Join-Path $run 'offline') -Recurse -Filter '*.xml').Count -eq 0) 'no Wi-Fi profile file or key is in the offline evidence'
Check (@($man | Where-Object {$_.Copy -like '*SYSTEM' -and $_.CopyVerified -eq 'yes'}).Count -eq 1 -and @($man | Where-Object {$_.Copy -like '*NTUSER.DAT'}).Count -eq 1) 'SYSTEM and NTUSER.DAT copied and verified'

# the timeline
$b=(Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$oc.Case})).Json | ConvertFrom-Json
$parts=@(@($b.Runs)[0].Parts)
function P([string]$n){ $x=@($parts | Where-Object {$_.Part -like $n}); if($x.Count){return $x[0].Records}; return $null }
Check ((P 'USB storage devices*') -eq 5) ('USB: 5 records (2 installs, arrival, removal, MountPoints2): '+(P 'USB storage devices*'))
Check ((P 'Networks joined*') -eq 4) ('networks: 4 records (first and last for each): '+(P 'Networks joined*'))
Check ((P 'Remote Desktop client*') -eq 2) ('Remote Desktop client: 2 servers: '+(P 'Remote Desktop client*'))
Check ((P 'Files created, renamed*') -eq 3 -and (P 'Programs Windows recorded*') -eq 4) 'existing 7.4 sources unchanged'
$recs=@(Import-Csv -LiteralPath (Join-Path $m.Path 'records.csv'))
function RL([string]$like){ return ,@($recs | Where-Object {$_.Action -like $like}) }
$x=RL 'USB storage first installed: Northwind*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-02 15:55:10' -and $x[0].Kind -eq 'Device' -and $x[0].Action -like '*drive E:*opened by user1*') 'flash drive first install in case time (Eastern), with drive letter and user'
$x=RL 'USB storage first installed: Contoso*';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-01 09:14:22' -and $x[0].SourceRef -like 'setupapi.dev.log line *') 'setupapi local time converted with the computer''s zone'
$x=RL 'USB storage last removed: *';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-03 13:40:05' -and $x[0].Detail -like '*does not show that files were copied*') 'last removal, with the limit stated'
$x=RL 'Network last connected: NorthwindGuest';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-03 12:15:40' -and $x[0].Kind -eq 'Network' -and $x[0].Detail -like '*Wi-Fi security WPA2PSK (auto), key not read*') 'Wi-Fi network last connection with its security type from the extract'
$x=RL 'Network first joined: NorthwindGuest';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-10-28 08:02:11') 'first joined (local time before the DST change kept as local)'
$x=RL 'Remote Desktop from this computer to 192.0.2.10';Check ($x.Count -eq 1 -and $x[0].Start -eq '2026-11-03 12:45:12' -and $x[0].Kind -eq 'Remote session' -and $x[0].Account -eq 'user1' -and $x[0].Address -eq '192.0.2.10' -and $x[0].Detail -like '*not closed cleanly*') 'Remote Desktop client record with account, address and the dirty-hive note'
Check (-not (($recs | ForEach-Object {$_.Detail+$_.Action}) -join ' ' -match 'FIXTURE-NOT-A-REAL-KEY')) 'no key in any record'
  [void](Invoke-UiCaseClose)
}finally{
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
