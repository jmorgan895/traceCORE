# traceCORE - writes a Fix-it script for one health-check run (Advanced option).
# The health check itself never changes anything. This file writes a separate, readable PowerShell script that
# the technician reviews and runs. The script previews by default; -Apply asks before each item; every action is
# logged next to the script; a restore point is attempted first. Only easy, reversible "quick wins" and updates
# from the original maker (Windows Update, Microsoft Defender, Microsoft 365 Apps, winget packages published by
# the software maker) are automated. Everything else is listed as a manual task.

function ConvertTo-HcPsString {param([string]$S) "'"+($S -replace "'","''")+"'"}
function New-HcFixScript {
    param($HM,$Findings,[string]$Path)
    $chk={param([string]$Like,[string[]]$Status) @($HM.Checks | Where-Object {$_.Key -like $Like -and $Status -contains $_.Status})}
    $items=New-Object 'System.Collections.Generic.List[object]';$manual=New-Object 'System.Collections.Generic.List[string]'
    $add={param([string]$Title,[string]$Why,[string]$Undo,[string]$Code) $items.Add([pscustomobject]@{Title=$Title;Why=$Why;Undo=$Undo;Code=$Code})}
    # Updates from the maker
    $wuNeeded=@(& $chk 'LastUpdate' @('Problem','Warning')).Count -or @(& $chk 'Missing' @('Problem','Warning')).Count -or @(@($HM.Events) | Where-Object {$_.Kind -eq 'UpdateFailed'}).Count
    if(@(& $chk 'WuService' @('Problem')).Count){& $add 'Set the Windows Update service back to Manual (Windows default)' 'The service is disabled, so no security updates can install.' 'Set-Service wuauserv -StartupType Disabled' 'Set-Service -Name wuauserv -StartupType Manual; Start-Service -Name wuauserv'}
    if($wuNeeded){& $add 'Install available Windows updates (from Microsoft Update / your WSUS server)' 'Windows updates are behind or failing.' 'Updates can be removed in Settings > Windows Update > Update history > Uninstall updates.' @'
$s=New-Object -ComObject Microsoft.Update.Session;$se=$s.CreateUpdateSearcher()
Write-Host '  Searching for updates (can take several minutes)...'
$r=$se.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
if($r.Updates.Count -eq 0){Write-Host '  No updates available.';return}
$col=New-Object -ComObject Microsoft.Update.UpdateColl
foreach($u in $r.Updates){if(-not $u.EulaAccepted){$u.AcceptEula()};[void]$col.Add($u);Write-Host ('  - '+$u.Title)}
$d=$s.CreateUpdateDownloader();$d.Updates=$col;Write-Host '  Downloading...';[void]$d.Download()
$i=$s.CreateUpdateInstaller();$i.Updates=$col;Write-Host '  Installing...';$res=$i.Install()
Write-Host ('  Result code '+$res.ResultCode+' (2 = succeeded). Restart needed: '+$res.RebootRequired)
'@}
    if(@(& $chk 'DefSigAge' @('Problem','Warning')).Count -or @(@($HM.Events) | Where-Object {$_.Kind -eq 'AvUpdateFail'}).Count){& $add 'Update Microsoft Defender definitions' 'Antivirus definitions are out of date.' 'Not needed (definitions update daily).' 'Update-MpSignature -ErrorAction Stop;(Get-MpComputerStatus).AntivirusSignatureLastUpdated'}
    if(@(& $chk 'C2R' @('Warning','Good')).Count -and ($wuNeeded -or @(& $chk 'C2R' @('Warning')).Count)){& $add 'Update Microsoft 365 Apps (Office) from Microsoft' 'Office should be on the latest security build of its channel.' 'Office can be rolled back with OfficeC2RClient.exe /update user updatetoversion=<previous version>.' @'
$c2r=Join-Path $env:CommonProgramFiles 'microsoft shared\ClickToRun\OfficeC2RClient.exe'
if(Test-Path $c2r){Start-Process -FilePath $c2r -ArgumentList '/update user displaylevel=false forceappshutdown=false' -Wait;Write-Host '  Office update started; open Office apps finish updating when closed.'}else{Write-Host '  Office Click-to-Run not found.'}
'@}
    $wg=@(@(Get-HcProp $HM.Tables 'winget-upgrades' @()) | Where-Object {$_ -and $_.Id})
    foreach($p in $wg){& $add ('Update '+$p.Name+' '+$p.Version+' to '+$p.Available+' (winget, from the publisher)') 'A newer version is published by the software maker.' 'Reinstall the older version from the maker if the new one causes problems.' ('$wg=Get-Command winget.exe -ErrorAction SilentlyContinue;if(-not $wg){$w2=Join-Path $env:LOCALAPPDATA ''Microsoft\WindowsApps\winget.exe'';if(Test-Path $w2){$wg=$w2}};if(-not $wg){Write-Host ''  winget is not available for this account. Run this script as the signed-in user.'';return}'+"`r`n"+'& $wg upgrade --id '+(ConvertTo-HcPsString $p.Id)+' --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity')}
    # Security quick wins (reversible)
    if(@(& $chk 'DefRtp' @('Problem')).Count){& $add 'Turn Microsoft Defender real-time protection back on' 'Files are not checked when opened or downloaded.' 'Set-MpPreference -DisableRealtimeMonitoring $true' 'Set-MpPreference -DisableRealtimeMonitoring $false'}
    if(@(& $chk 'Pua' @('Warning')).Count){& $add 'Turn on potentially unwanted app blocking' 'Blocks adware and bundled installers.' 'Set-MpPreference -PUAProtection Disabled' 'Set-MpPreference -PUAProtection Enabled'}
    foreach($c in @(& $chk 'Fw:*' @('Problem'))){$prof=($c.Key -split ':',2)[1];& $add ('Turn the firewall on for '+$prof+' networks') 'The firewall is off for this network type.' ('Set-NetFirewallProfile -Profile '+$prof+' -Enabled False') ('Set-NetFirewallProfile -Profile '+$prof+' -Enabled True')}
    if(@(& $chk 'Smb1' @('Problem')).Count){& $add 'Turn off SMB version 1' 'SMBv1 is used by ransomware to spread. Very old printers/NAS that need it will stop working - replace or update them.' 'Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol' 'Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force;Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null'}
    if(@(& $chk 'WDigest' @('Problem')).Count){& $add 'Stop Windows keeping readable passwords in memory (WDigest)' 'Attackers switch this on to harvest passwords.' 'Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest UseLogonCredential 1' 'Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -Name UseLogonCredential -Value 0 -Type DWord'}
    if(@(& $chk 'Guest' @('Problem')).Count){& $add 'Disable the Guest account' 'Anyone could sign in without a password.' 'Enable-LocalUser -SID (the -501 account)' 'Get-LocalUser | Where-Object {$_.SID -like ''*-501''} | Disable-LocalUser'}
    if(@(& $chk 'Rdp' @('Problem')).Count){& $add 'Require Network Level Authentication for Remote Desktop' 'Without it anyone can reach the Windows sign-in screen over the network.' 'Set UserAuthentication back to 0' 'Set-ItemProperty -Path ''HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'' -Name UserAuthentication -Value 1 -Type DWord'}
    if(@(& $chk 'Uac' @('Problem','Warning')).Count){& $add 'Set User Account Control back to the Windows default' 'Programs can make system changes without asking. Takes effect after restart.' 'Set EnableLUA/ConsentPromptBehaviorAdmin to the previous values (logged below)' @'
$k='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';$o=Get-ItemProperty $k;Write-Host ('  Previous: EnableLUA='+$o.EnableLUA+' ConsentPromptBehaviorAdmin='+$o.ConsentPromptBehaviorAdmin)
Set-ItemProperty -Path $k -Name EnableLUA -Value 1 -Type DWord;Set-ItemProperty -Path $k -Name ConsentPromptBehaviorAdmin -Value 5 -Type DWord
'@}
    if(@(& $chk 'SmartScreen' @('Warning')).Count){& $add 'Turn SmartScreen back on for downloaded programs' 'Windows will warn before running unknown programs.' 'Set SmartScreenEnabled to Off' 'Set-ItemProperty -Path HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer -Name SmartScreenEnabled -Value Warn -Type String'}
    # Manual tasks
    foreach($f in @($Findings | Where-Object {$_.Severity -in 'Critical','High','Medium'})){
        $auto=$false;foreach($it in $items){if($f.Title -match 'updates|definitions|real-time|unwanted|Firewall is off|SMB|WDigest|Guest|Remote Desktop|User Account Control|SmartScreen|Office|winget|Program updates'){$auto=$true}}
        if(-not $auto){$manual.Add('['+$f.Priority+'] '+$f.Title+' - '+$f.WhatToDo)}
    }
    $sb=New-Object Text.StringBuilder;$w={param($s) [void]$sb.AppendLine($s)}
    & $w '#requires -Version 5.1'
    & $w '<#'
    & $w ('  FIX-IT SCRIPT for '+$HM.Computer+' - written by traceCORE '+$script:HcVersion+' on '+(Get-Date).ToString('yyyy-MM-dd HH:mm')+' from the IT health check of '+$HM.Produced+'.')
    & $w '  Read it before running it. Nothing happens unless you run it with -Apply.'
    & $w '    Preview what it would do:      powershell -ExecutionPolicy Bypass -File .\THIS-FILE.ps1'
    & $w '    Fix, asking before each item:  powershell -ExecutionPolicy Bypass -File .\THIS-FILE.ps1 -Apply'
    & $w '    Fix without asking:            ... -Apply -Yes'
    & $w '  Run as administrator on the same computer. winget updates should run in the signed-in user''s own session.'
    & $w '  A restore point is attempted first. Every step and its result is logged next to this script.'
    & $w ('  Items: '+$items.Count+' automatic, '+$manual.Count+' manual (listed at the end).')
    & $w '#>'
    & $w '[CmdletBinding()]param([switch]$Apply,[switch]$Yes,[switch]$AnyComputer)'
    & $w '$ErrorActionPreference=''Stop'''
    & $w ('$Target='+(ConvertTo-HcPsString $HM.Computer))
    & $w '$Log=Join-Path $PSScriptRoot (''Fix-It-log_''+$env:COMPUTERNAME+''_''+(Get-Date).ToString(''yyyyMMdd_HHmmss'')+''.txt'')'
    & $w 'function Write-Log([string]$t){$line=(Get-Date).ToString(''yyyy-MM-dd HH:mm:ss'')+''  ''+$t;Write-Host $t;Add-Content -LiteralPath $Log -Value $line}'
    & $w 'if($env:COMPUTERNAME -ne $Target -and -not $AnyComputer){Write-Host (''This script was written for ''+$Target+'', not ''+$env:COMPUTERNAME+''. Use -AnyComputer to run it anyway.'') -ForegroundColor Red;exit 2}'
    & $w 'if($Apply){'
    & $w '  $adm=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'
    & $w '  if(-not $adm){Write-Host ''Run this from an administrator PowerShell window.'' -ForegroundColor Red;exit 3}'
    & $w '  Write-Log (''Fix-it run on ''+$env:COMPUTERNAME+'' by ''+[Security.Principal.WindowsIdentity]::GetCurrent().Name)'
    & $w '  try{Checkpoint-Computer -Description ''Before traceCORE fix-it script'' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop;Write-Log ''Restore point created.''}catch{Write-Log (''Restore point not created: ''+$_.Exception.Message)}'
    & $w '}else{Write-Host ''PREVIEW ONLY - nothing will be changed. Run with -Apply to make the changes.'' -ForegroundColor Yellow}'
    & $w '$items=@('
    $first=$true
    foreach($it in $items){
        & $w ($(if($first){'  '}else{'  ,'})+'[pscustomobject]@{Title='+(ConvertTo-HcPsString $it.Title)+';Why='+(ConvertTo-HcPsString $it.Why)+';Undo='+(ConvertTo-HcPsString $it.Undo)+';Run={')
        foreach($ln in @($it.Code -split "`r?`n")){& $w ('    '+$ln)}
        & $w '  }}'
        $first=$false
    }
    & $w ')'
    & $w '$n=0;foreach($it in $items){'
    & $w '  $n++;Write-Host '''';Write-Host (''[''+$n+''/''+$items.Count+''] ''+$it.Title) -ForegroundColor Cyan;Write-Host (''    Why: ''+$it.Why);Write-Host (''    Undo: ''+$it.Undo)'
    & $w '  if(-not $Apply){continue}'
    & $w '  if(-not $Yes){$a=Read-Host ''    Do this now? (y/n)'';if($a -notmatch ''^(y|yes)$''){Write-Log (''SKIPPED: ''+$it.Title);continue}}'
    & $w '  try{$out=& $it.Run 2>&1 | Out-String;if($out.Trim()){Write-Host $out};Write-Log (''DONE: ''+$it.Title)}catch{Write-Log (''FAILED: ''+$it.Title+'' - ''+$_.Exception.Message)}'
    & $w '}'
    & $w 'Write-Host '''';Write-Host ''Manual tasks (not automated - they need a decision or hardware):'' -ForegroundColor Cyan'
    & $w '$manual=@('
    $first=$true;foreach($m in $manual){& $w ($(if($first){'  '}else{'  ,'})+(ConvertTo-HcPsString $m));$first=$false}
    & $w ')'
    & $w 'foreach($m in $manual){Write-Host (''  - ''+$m)}'
    & $w 'if($Apply){Write-Log ''Finished. Restart the computer to complete updates and settings.'';Write-Host (''Log: ''+$Log)}'
    [IO.File]::WriteAllText($Path,$sb.ToString(),(New-Object Text.UTF8Encoding $true))
    [pscustomobject]@{Path=$Path;Automatic=$items.Count;Manual=$manual.Count;Items=@($items | ForEach-Object {$_.Title})}
}
