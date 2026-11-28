# Made-up IT health check data for traceCORE's tests (computer WORKSTATION-01 of the fictitious Northwind Shelters).
# Writes collected.json, the saved data a health check keeps, so the reports can be rebuilt without a Windows computer.
# Usage: pwsh make_collected.ps1 <out folder>
param([string]$Out)
$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0
function ev($t,$area,$kind,$sev,$what,$det,$data=@{}){[pscustomobject]@{Time=$t;Area=$area;Kind=$kind;Severity=$sev;What=$what;Detail=$det;Source='fixture';Record='1';Data=[pscustomobject]$data}}
function ck($a,$k,$c,$v,$s,$n=''){[pscustomobject]@{Area=$a;Key=$k;Check=$c;Value=$v;Status=$s;Note=$n}}
$e=New-Object System.Collections.Generic.List[object]
$base=[datetime]'2026-10-24'
for($i=0;$i -lt 30;$i++){$d=$base.AddDays($i)
  $e.Add((ev ($d.AddHours(7.9).ToString('yyyy-MM-dd HH:mm:ss')) 'Performance' 'Boot' 'Info' 'Windows start-up timed' 'Start-up took 140 seconds' @{BootTime='140000';MainPathBootTime='60000';BootPostBootTime='80000'}))
  if($i%3 -eq 0){$e.Add((ev ($d.AddHours(10).ToString('yyyy-MM-dd HH:mm:ss')) 'Performance' 'AppCrash' 'Problem' 'Program crashed' 'OUTLOOK.EXE (failing part: mso20win32client.dll)' @{Data0='OUTLOOK.EXE';Data3='mso20win32client.dll'}))}
  if($i%5 -eq 0){$e.Add((ev ($d.AddHours(9).ToString('yyyy-MM-dd HH:mm:ss')) 'Performance' 'BootSlowItem' 'Warning' 'Something slowed down start-up' 'Dropbox added 22 s' @{FriendlyName='Dropbox'}))}
  for($k=0;$k -lt 8;$k++){$e.Add((ev ($d.AddHours(11).AddMinutes($k*3).ToString('yyyy-MM-dd HH:mm:ss')) 'Network' 'WifiDrop' 'Warning' 'Wi-Fi disconnected' 'Network NorthwindWiFi, reason 2' @{SSID='NorthwindWiFi'}))}
}
$e.Add((ev '2026-11-03 14:22:10' 'Performance' 'BlueScreen' 'Critical' 'Blue screen (Windows crashed)' 'Stop code 0x0000009f (0x3, 0xffff)' @{param1='0x0000009f (0x3, 0xffff)'}))
$e.Add((ev '2026-11-03 14:23:40' 'Performance' 'UnexpectedRestart' 'Problem' 'Restarted without shutting down cleanly' 'Bug check code 0x9F' @{BugcheckCode='159'}))
$e.Add((ev '2026-11-10 08:01:00' 'Performance' 'UnexpectedRestart' 'Problem' 'Restarted without shutting down cleanly' 'Power was cut, the computer froze, or it was held off with the power button' @{BugcheckCode='0'}))
for($k=0;$k -lt 60;$k++){$e.Add((ev ('2026-11-15 02:'+('{0:00}' -f ($k%60))+':10') 'Security' 'FailedSignIn' 'Warning' 'Failed sign-in' 'Account administrator, sign-in type 3, from 185.220.101.4' @{TargetUserName='administrator';LogonType='3';IpAddress='185.220.101.4'}))}
$e.Add((ev '2026-11-12 16:05:00' 'Security' 'Malware' 'Critical' 'Malware or unwanted program detected' 'Trojan:Win32/Lumma.A Quarantine C:\Users\a\Downloads\setup.exe' @{'Threat Name'='Trojan:Win32/Lumma.A';'Action Name'='Quarantine'}))
$e.Add((ev '2026-11-12 16:06:00' 'Security' 'GroupChange' 'Problem' 'Account added to a security group' 'S-1-5-21-x added to Administrators by tech' @{MemberName='S-1-5-21-x';TargetUserName='Administrators';SubjectUserName='tech'}))
$e.Add((ev '2026-11-14 12:00:00' 'Updates' 'UpdateFailed' 'Problem' 'Windows Update: Failed' '2026-11 Cumulative Update for Windows 11 Version 24H2 (KB5068861)' @{}))
$e.Add((ev '2026-11-15 12:00:00' 'Updates' 'UpdateFailed' 'Problem' 'Windows Update: Failed' '2026-11 Cumulative Update for Windows 11 Version 24H2 (KB5068861)' @{}))
$e.Add((ev '2026-11-16 12:00:00' 'Updates' 'UpdateFailed' 'Problem' 'Windows Update: Failed' '2026-11 Cumulative Update for Windows 11 Version 24H2 (KB5068861)' @{}))
$e.Add((ev '2026-11-02 09:00:00' 'Hardware' 'DiskError' 'Problem' 'Disk read/write error' 'The device, \Device\Harddisk0\DR0, has a bad block.' @{}))
for($k=0;$k -lt 25;$k++){$e.Add((ev ('2026-11-1'+($k%10)+' 13:00:00') 'Hardware' 'Thermal' 'Warning' 'Processor slowed by firmware (heat or power limit)' 'The speed of processor 0 is being limited by system firmware.' @{}))}
$checks=@(
 (ck 'Performance' 'Uptime' 'Last restart' '2026-11-02 08:00:00' 'Warning' 'Up for 21.3 days')
 (ck 'Performance' 'RamGB' 'Memory installed' '7.7 GB' 'Warning' 'Free now: 12%')
 (ck 'Performance' 'Stability' 'Reliability Monitor stability index (1-10)' '2.4' 'Problem' 'Lowest 1.1')
 (ck 'Security' 'DefRtp' 'Defender real-time protection' 'On' 'Good')
 (ck 'Security' 'DefExcl' 'Defender exclusions (items not scanned)' '3' 'Problem' 'Includes broad or risky exclusions: C:\Users\Public; *.exe')
 (ck 'Security' 'Fw:Public' 'Firewall: Public networks' 'Off' 'Problem')
 (ck 'Security' 'Fw:Domain' 'Firewall: Domain networks' 'On' 'Good')
 (ck 'Security' 'Bl:C:' 'BitLocker C:' 'Not protected' 'Problem' 'Protectors: none. Recovery keys are not read.')
 (ck 'Security' 'Smb1' 'SMB version 1 (old file sharing)' 'Enabled' 'Problem')
 (ck 'Security' 'DefSigAge' 'Defender definitions age' '9 days' 'Problem')
 (ck 'Security' 'RemoteTools' 'Remote-access programs found' '2' 'Warning')
 (ck 'Security' 'Rdp' 'Remote Desktop' 'Allowed' 'Problem' 'Network Level Authentication is off')
 (ck 'Updates' 'OsSupport' 'Windows version' 'Microsoft Windows 11 Pro 24H2 (build 26100.6899)' 'Problem' 'Security updates ended 10/13/2026')
 (ck 'Updates' 'LastUpdate' 'Last successful Windows update' '2026-10-01 03:00:00' 'Problem' '53 days ago')
 (ck 'Updates' 'EosSoftware' 'Programs past end of support' '1' 'Problem' 'Microsoft Office Home and Business 2019')
 (ck 'Hardware' 'Disk:SAMSUNG' 'Disk: SAMSUNG MZVLB512' 'Warning, 87% worn' 'Problem' '21000 hours')
 (ck 'Hardware' 'Free:C:' 'Free space on C:' '14.2 GB (6%)' 'Problem')
 (ck 'Hardware' 'Battery' 'Battery capacity left' '52% of new' 'Warning')
 (ck 'Network' 'WifiSignal' 'Wi-Fi signal now' '34% on NorthwindWiFi' 'Warning')
 (ck 'Network' 'Prt' 'Microsoft 365 single sign-on token (PRT)' 'Present' 'Good')
)
$HM=[pscustomobject]@{Tool='traceCORE';Version='7.4';Computer='WORKSTATION-01';RunBy='NORTHWIND\tech1';Produced='2026-11-23 15:30:00';Start='2026-10-24 00:00:00';End='2026-11-23 00:00:00';Areas=@('Performance','Security','Updates','Hardware');CaseNumber='IT-1042';Examiner='Example Tech';Purpose='';IsAdmin=$true;Options=[pscustomobject]@{FixScript=$true}
 Facts=[pscustomobject]@{OsName='Microsoft Windows 11 Pro';OsVersion='24H2';Maker='Dell Inc.';Model='Latitude 5420';RamGB=7.7}
 Checks=$checks;Coverage=@([pscustomobject]@{Area='Security';Source='Event log: Security';Status='Collected';Count=61;Note=''},[pscustomobject]@{Area='Hardware';Source='Temperature sensors';Status='Not available';Count=0;Note='Not supported'});HostChanges=@('Sysinternals autorunsc64.exe -accepteula writes HKCU\Software\Sysinternals\autorunsc64')
 Events=@($e.ToArray() | Sort-Object Time);Tables=[pscustomobject]@{'installed-programs'=@([pscustomobject]@{Program='Microsoft Office Home and Business 2019';Version='16.0';SupportEnded='2025-10-14'});'disks'=@([pscustomobject]@{Disk='SAMSUNG';WearPct=87});'security-products'=@([pscustomobject]@{Type='Antivirus';Name='Malwarebytes';Mode='On, up to date';On=$true;UpToDate='Yes';Program='C:\Program Files\Malwarebytes\Anti-Malware\mbam.exe';Signature='Valid';Signer='Malwarebytes Inc'},[pscustomobject]@{Type='Antivirus';Name='Microsoft Defender Antivirus';Mode='Passive';On=$false;UpToDate='Yes';Program='%ProgramFiles%\Windows Defender\MsMpeng.exe';Signature='Valid';Signer='Microsoft Windows'},[pscustomobject]@{Type='Firewall';Name='Windows Firewall';Mode='On';On=$true;UpToDate='';Program='Built into Windows';Signature='Valid';Signer='Microsoft Windows'});'security-history'=@([pscustomobject]@{TimeLocal='2026-11-02 10:41:12';Kind='Off';Product='Malwarebytes';Change='turned off';Detail='';Source='Windows Security Center'},[pscustomobject]@{TimeLocal='2026-11-03 09:02:00';Kind='On';Product='Malwarebytes';Change='turned on';Detail='';Source='Windows Security Center'});'winget-upgrades'=@([pscustomobject]@{Name='Google Chrome';Id='Google.Chrome';Version='131.0';Available='142.0';Source='winget'},[pscustomobject]@{Name='Adobe Acrobat Reader';Id='Adobe.Acrobat.Reader.64-bit';Version='24.1';Available='25.3';Source='winget'})}}
[void](New-Item -ItemType Directory -Force -Path $Out);[IO.File]::WriteAllText((Join-Path $Out 'collected.json'),($HM|ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding $false))
