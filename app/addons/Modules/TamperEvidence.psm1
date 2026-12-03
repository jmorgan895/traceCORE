#Requires -Version 5.1
<#
.SYNOPSIS
  Evidence Review v4.6 - missing logs, anti-forensics and security-software tampering (offline, read-only).

.DESCRIPTION
  Looks for signs that someone hid activity or stopped protection from working:
    1. Event-log health: logs turned off, shrunk, or starting later than they should (cleared / deleted)
    2. Missing records: gaps in each log's record numbers (records removed one by one), long silences in the
       Security log while the computer was awake, clocks running backwards
    3. Log-clearing and auditing events: 1102, 104, 1100, 4719, 4907, 4616
    4. Security software: Windows Security Center status, Defender status and policies, AV services disabled
       or stopped, AV programs crashing or failing to start, Defender turned off, programs blocked by
       Image File Execution Options "Debugger", Silent Process Exit, DisallowRun, Software Restriction /
       AppLocker rules, hosts-file blocks of security vendors, firewall rules blocking AV, Code Integrity blocks
    5. Clean-up / anti-forensic / AV-killer tools run (Prefetch and UserAssist names), evidence-keeping turned off
       (Prefetch disabled, Safe-mode boot), shadow copies
  Every result is rated LIKELY | POSSIBLE | UNLIKELY | NOT POSSIBLE | IMPOSSIBLE | UNDETERMINED and given a date/time.
  Nothing on the computer is changed. Only built-in Windows commands and cmdlets are used.
#>

Set-StrictMode -Version 2.0
$script:Te = $null
$script:AvRx = '(?i)defender|msmpeng|mpcmdrun|msmpsvc|windefend|wdnissvc|wdfilter|wdboot|sense\b|mssense|securityhealth|malwarebytes|mbam|mbae|sophos|crowdstrike|csagent|csfalcon|sentinel|huntress|eset|ekrn|egui|avast|avg|norton|symantec|mcafee|bitdefender|bdagent|vsserv|webroot|wrsa|kaspersky|avp\.exe|trend ?micro|threatlocker|cylance|carbon ?black|cbdefense|cortex|traps|emsisoft|hitman|zemana|superantispyware|adwcleaner|spybot|kvrt|tdsskiller|rkill|eset online|esetonlinescanner|clamav|f-secure|gdata|panda|comodo|vipre|totalav|avira'
$script:CleanRx = '(?i)^(CCLEANER|CCLEANER64|BLEACHBIT|ERASER|SDELETE|SDELETE64|PRIVAZER|WISECLEANER|WISEDISKCLEANER|WISEREGCLEANER|BCWIPE|EVIDENCE.?NUKER|WINDOWSWASHER|DEFENDERCONTROL|DCONTROL|DEFENDER_CONTROL|CONFIGUREDEFENDER|POWERRUN|NSUDO.*|PROCESSHACKER|SYSTEMINFORMER|PCHUNTER.*|GMER|TERMINATOR|AUKILL|EDRSANDBLAST|BACKSTAB|KILLAV|WUB.*|WINDOWS.?UPDATE.?BLOCKER|TIMESTOMP|SETMACE|NIRCMD.*|ADVANCEDRUN)\.EXE$'
$script:LolRx = '(?i)^(WEVTUTIL|VSSADMIN|FSUTIL|CIPHER|BCDEDIT|WBADMIN|AUDITPOL|CLEARV)\.EXE$'

function Invoke-TeExe {
    param([string]$Exe, [string[]]$ArgList)
    $ErrorActionPreference = 'Continue'
    $out = @(& $Exe @ArgList 2>&1 | ForEach-Object { [string]$_ })
    return [pscustomobject]@{ Code = $LASTEXITCODE; Output = ($out -join "`n") }
}
function Write-TeLog([string]$Message) { if ($script:Te) { Add-Content -LiteralPath $script:Te.Log -Value ('{0:u} {1}' -f (Get-Date).ToUniversalTime(), $Message) -Encoding UTF8 } }
function Save-TeCsv($Rows, [string]$Name) {
    $p = Join-Path $script:Te.Out $Name; $a = @($Rows | Where-Object {$null -ne $_})
    if ($a.Count) { $a | Export-Csv -LiteralPath $p -NoTypeInformation -Encoding UTF8 } else { Set-Content -LiteralPath $p -Value '"(no rows)"' -Encoding UTF8 }
}
function Format-TeTime($T) { if ($null -eq $T -or [string]$T -eq '') { return '' }; try { return ([datetime]$T).ToString('yyyy-MM-dd HH:mm:ss') } catch { return [string]$T } }
function Test-TeOurs([datetime]$T) {
    # Our own collection runs wevtutil/esentutl/reg etc.; ignore anything at or after this run started.
    if ($script:Te.CollectionStart -and $T -ge $script:Te.CollectionStart.AddMinutes(-2)) { return $true }
    # Earlier runs of this evidence tool (any version on the same drive) also use wevtutil, auditpol, esentutl and reg.
    foreach ($r in @($script:Te.OwnRuns)) { if ($T -ge $r.Start.AddMinutes(-2) -and $T -le $r.End.AddMinutes(5)) { return $true } }
    return $false
}
function Add-TeFinding {
    param([string]$Area, $Time, [string]$What, [string]$Rating, [string]$Evidence, [string]$Source)
    $script:Te.Findings.Add([pscustomobject]@{ Area = $Area; TimeLocal = $(if ($Time -is [datetime]) { Format-TeTime $Time } elseif ($Time) { [string]$Time } else { 'Current setting' })
        What = $What; Rating = $Rating; Evidence = $(if ($Evidence.Length -gt 600) { $Evidence.Substring(0, 600) } else { $Evidence }); Source = $Source })
}
function Get-TeEvents([string]$Log, [int[]]$Ids, [datetime]$From, [datetime]$To) {
    $f = @{ LogName = $Log; StartTime = $From; EndTime = $To }; if ($Ids) { $f['Id'] = $Ids }
    try { return @(Get-WinEvent -FilterHashtable $f -ErrorAction Stop) } catch { if ($_.Exception.Message -notmatch 'No events were found') { Write-TeLog "$Log : $($_.Exception.Message)" }; return @() }
}
function Get-TeData($E) {
    $d = @{}
    try { $x = [xml]$E.ToXml(); $i = 0; foreach ($n in @($x.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))) { $k = $n.GetAttribute('Name'); if (-not $k) { $k = 'Data' + $i }; $d[$k] = $n.InnerText; $i++ }
          foreach ($n in @($x.SelectNodes("//*[local-name()='UserData']//*[not(*)]"))) { $d[$n.LocalName] = $n.InnerText } } catch { }
    return $d
}
function Get-TeMsg($E) { try { $m = ([string]$E.Message) -replace '\s+', ' '; if ($m.Length -gt 400) { $m = $m.Substring(0, 400) }; return $m } catch { return '' } }

# ------------------------------------------------------------------------------- 1. log health
$script:TeLogs = @('System','Security','Application','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-PowerShell/Operational','Windows PowerShell',
    'Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-TerminalServices-LocalSessionManager/Operational','Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
    'Microsoft-Windows-WMI-Activity/Operational','Microsoft-Windows-Bits-Client/Operational','Microsoft-Windows-NetworkProfile/Operational','Microsoft-Windows-WLAN-AutoConfig/Operational',
    'Microsoft-Windows-CodeIntegrity/Operational','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-Windows Firewall With Advanced Security/Firewall','Microsoft-Windows-DNS-Client/Operational')
function Get-TeLogHealth {
    $rows = @()
    foreach ($log in $script:TeLogs) {
        $li = $null; try { $li = Get-WinEvent -ListLog $log -ErrorAction Stop } catch { $rows += [pscustomobject]@{ Log = $log; Exists = $false; Enabled = ''; MaxMB = ''; FileMB = ''; Records = ''; Full = ''; Oldest = ''; Newest = ''; Mode = ''; Path = '' }; continue }
        $old = $null; $new = $null
        try { $old = (Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { }
        try { $new = (Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { }
        $maxMb = [Math]::Round($li.MaximumSizeInBytes / 1MB, 1); $fileMb = $(if ($null -ne $li.FileSize) { [Math]::Round($li.FileSize / 1MB, 1) } else { '' })
        $rows += [pscustomobject]@{ Log = $log; Exists = $true; Enabled = $li.IsEnabled; MaxMB = $maxMb; FileMB = $fileMb; Records = $li.RecordCount; Full = $li.IsLogFull; Oldest = (Format-TeTime $old); Newest = (Format-TeTime $new); Mode = [string]$li.LogMode; Path = $li.LogFilePath }
        $core = $log -in @('System','Security','Application','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational')
        if ($core -and -not $li.IsEnabled) { Add-TeFinding 'Missing logs' $null "The $log log is turned off" 'LIKELY' 'This log is on by default in Windows. Turning it off stops activity being recorded.' 'Event log configuration' }
        if ($log -in @('System','Security','Application') -and $li.MaximumSizeInBytes -lt 8MB) { Add-TeFinding 'Missing logs' $null "The $log log maximum size is only $maxMb MB" 'POSSIBLE' 'Windows defaults to 20 MB. A very small log overwrites history quickly, which can hide activity.' 'Event log configuration' }
        if ($core -and $old -and $old -gt $script:Te.Start -and $fileMb -ne '' -and $li.FileSize -lt ($li.MaximumSizeInBytes * 0.6)) {
            Add-TeFinding 'Missing logs' $old "The $log log starts at $(Format-TeTime $old) although it is only $fileMb of $maxMb MB full" 'POSSIBLE' 'A log that is not full should still hold older records. Records before this time were cleared or the log file was replaced. Check for log-cleared events at this time.' 'Event log configuration'
        }
    }
    $script:Te.LogHealth = $rows
    Save-TeCsv $rows 'event-log-health.csv'
}

# ------------------------------------------------------------------------------- 2. missing records
function Get-TeRecordGaps {
    $gaps = @(); $silences = @()
    foreach ($log in @('System','Security','Application','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-PowerShell/Operational')) {
        $ev = @()
        try { $ev = @(Get-WinEvent -LogName $log -Oldest -ErrorAction Stop | Select-Object RecordId, TimeCreated) } catch { continue }
        Write-TeLog "$log : $($ev.Count) records checked for gaps"
        $shown = 0; $more = 0
        for ($i = 1; $i -lt $ev.Count; $i++) {
            $a = $ev[$i - 1]; $b = $ev[$i]
            $diff = [long]$b.RecordId - [long]$a.RecordId
            if ($diff -gt 1) {
                $gaps += [pscustomobject]@{ Log = $log; AfterRecord = $a.RecordId; NextRecord = $b.RecordId; MissingRecords = $diff - 1; FromLocal = (Format-TeTime $a.TimeCreated); ToLocal = (Format-TeTime $b.TimeCreated) }
                if ($shown -ge 10) { $more++; continue }; $shown++
                Add-TeFinding 'Missing logs' $a.TimeCreated "$($diff - 1) record(s) missing from the $log log between $(Format-TeTime $a.TimeCreated) and $(Format-TeTime $b.TimeCreated)" 'LIKELY' "Record numbers $($a.RecordId) to $($b.RecordId) are not continuous. Windows numbers records one after another; a gap means records were removed (selective deletion tools) or the file was damaged." "$log record numbers"
            } elseif ($diff -lt 1) {
                $gaps += [pscustomobject]@{ Log = $log; AfterRecord = $a.RecordId; NextRecord = $b.RecordId; MissingRecords = 0; FromLocal = (Format-TeTime $a.TimeCreated); ToLocal = (Format-TeTime $b.TimeCreated) }
                Add-TeFinding 'Missing logs' $a.TimeCreated "Record numbers in the $log log go backwards at $(Format-TeTime $a.TimeCreated)" 'POSSIBLE' 'Out-of-order record numbers usually mean the log file was replaced or edited.' "$log record numbers"
            }
            if ($false) { }
            if ($log -eq 'Security' -and ($b.TimeCreated - $a.TimeCreated).TotalHours -ge 6 -and $a.TimeCreated -ge $script:Te.Start) {
                $silences += [pscustomobject]@{ Log = $log; FromLocal = $a.TimeCreated; ToLocal = $b.TimeCreated; Hours = [Math]::Round(($b.TimeCreated - $a.TimeCreated).TotalHours, 1) }
            }
        }
    }
    # (more than 10 gaps in one log are summarised in event-log-record-gaps.csv)
    foreach ($g in @($gaps | Group-Object Log | Where-Object { $_.Count -gt 10 })) { Add-TeFinding 'Missing logs' $null "$($g.Count) separate record-number gaps in the $($g.Name) log (first 10 listed)" 'LIKELY' 'See event-log-record-gaps.csv for every gap.' "$($g.Name) record numbers" }
    # A Security-log silence only matters if the computer was awake (System log active) during it.
    foreach ($s in $silences) {
        $sys = @(Get-TeEvents 'System' @() $s.FromLocal.AddMinutes(10) $s.ToLocal.AddMinutes(-10) | Where-Object { $_.ProviderName -notmatch 'Kernel-Power|Power-Troubleshooter' })
        if ($sys.Count -ge 20) {
            Add-TeFinding 'Missing logs' $s.FromLocal "Security log recorded nothing for $($s.Hours) hours ($(Format-TeTime $s.FromLocal) to $(Format-TeTime $s.ToLocal)) while the System log recorded $($sys.Count) events" 'POSSIBLE' 'Sign-ins, unlocks and service activity normally write Security events. A long silence while the computer was busy suggests auditing was paused or records were removed.' 'Security vs System log'
        }
    }
    $script:Te.Gaps = $gaps
    Save-TeCsv $gaps 'event-log-record-gaps.csv'
    Save-TeCsv ($silences | Select-Object Log, @{n='FromLocal';e={Format-TeTime $_.FromLocal}}, @{n='ToLocal';e={Format-TeTime $_.ToLocal}}, Hours) 'security-log-silences.csv'
}

# ------------------------------------------------------------------------------- 3. clearing / auditing events
function Get-TeClearEvents {
    $s = $script:Te.Start.AddDays(-30); $e = $script:Te.End
    foreach ($x in Get-TeEvents 'Security' @(1102) $s $e) { if (Test-TeOurs $x.TimeCreated) { continue }; $d = Get-TeData $x; Add-TeFinding 'Missing logs' $x.TimeCreated 'Security log was CLEARED' 'LIKELY' ('Cleared by ' + [string]$d['SubjectUserName'] + '. ' + (Get-TeMsg $x)) 'Security 1102' }
    foreach ($x in Get-TeEvents 'System' @(104) $s $e) { if (Test-TeOurs $x.TimeCreated) { continue }; $d = Get-TeData $x; Add-TeFinding 'Missing logs' $x.TimeCreated ('Event log "' + [string]$d['Channel'] + '" was CLEARED') 'LIKELY' ('Cleared by ' + [string]$d['SubjectUserName'] + '. ' + (Get-TeMsg $x)) 'System 104' }
    $shut = @(Get-TeEvents 'System' @(1074, 6006, 13) $s $e | ForEach-Object { $_.TimeCreated })
    foreach ($x in Get-TeEvents 'Security' @(1100) $s $e) {
        if (@($shut | Where-Object { [Math]::Abs(($_ - $x.TimeCreated).TotalMinutes) -le 3 }).Count) { continue }
        Add-TeFinding 'Missing logs' $x.TimeCreated 'Event logging service stopped without a shutdown' 'LIKELY' 'Stopping the event log service outside a restart is a known way to stop recording or swap log files.' 'Security 1100'
    }
    foreach ($x in Get-TeEvents 'Security' @(4719, 4907, 4817) $s $e) { if (Test-TeOurs $x.TimeCreated) { continue }; Add-TeFinding 'Missing logs' $x.TimeCreated 'Audit (logging) policy was changed' 'POSSIBLE' (Get-TeMsg $x) "Security $($x.Id)" }
    foreach ($x in Get-TeEvents 'Security' @(4616) $s $e) {
        $d = Get-TeData $x; $proc = [string]$d['ProcessName']
        if ($proc -match '(?i)svchost\.exe|w32tm|SecurityHealth|TimeBroker' -or -not $proc) { continue }
        Add-TeFinding 'Missing logs' $x.TimeCreated ('System clock was changed by ' + $proc) 'POSSIBLE' 'Changing the clock can make activity look like it happened at another time.' 'Security 4616'
    }
    foreach ($x in Get-TeEvents 'System' @(6008) $s $e) { Add-TeFinding 'Security software' $x.TimeCreated 'Unexpected shutdown (power loss or crash)' 'UNLIKELY' (Get-TeMsg $x) 'System 6008' }
}

# ------------------------------------------------------------------------------- 4. security software
function Get-TeSecurityTools {
    $rows = @()
    # Windows Security Center: every registered antivirus with its on/off and up-to-date state.
    try {
        foreach ($p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)) {
            $st = [int]$p.productState; $hex = $st.ToString('X6')
            $on = ($hex.Substring(2, 2) -in @('10', '11')); $current = ($hex.Substring(4, 2) -eq '00')
            $rows += [pscustomobject]@{ Kind = 'Security Center antivirus'; Name = $p.displayName; State = $(if ($on) { 'ON' } else { 'OFF' }) + $(if ($current) { ', up to date' } else { ', OUT OF DATE' }); Detail = "productState 0x$hex; exe $($p.pathToSignedProductExe); reported $($p.timestamp)" }
            if (-not $on) { Add-TeFinding 'Security software' $null "$($p.displayName) is registered but reported OFF" 'POSSIBLE' "Windows Security Center product state 0x$hex. If this product should be running, it was turned off or is failing." 'SecurityCenter2' }
            if (-not $current) { Add-TeFinding 'Security software' $null "$($p.displayName) is out of date" 'POSSIBLE' "Product state 0x$hex. Malware often blocks updates." 'SecurityCenter2' }
        }
    } catch { Write-TeLog "SecurityCenter2: $($_.Exception.Message)" }
    # Defender status and settings.
    try {
        $m = Get-MpComputerStatus -ErrorAction Stop
        $rows += [pscustomobject]@{ Kind = 'Defender status'; Name = 'Microsoft Defender'; State = "Mode $($m.AMRunningMode); service $($m.AMServiceEnabled); real-time $($m.RealTimeProtectionEnabled); tamper protection $($m.IsTamperProtected)"; Detail = "Signatures $($m.AntivirusSignatureLastUpdated); behaviour $($m.BehaviorMonitorEnabled); IOAV $($m.IoavProtectionEnabled); last quick scan $($m.QuickScanEndTime)" }
        if ($m.AMRunningMode -eq 'Normal' -and -not $m.RealTimeProtectionEnabled) { Add-TeFinding 'Security software' $null 'Defender real-time protection is OFF' 'LIKELY' 'Defender is the active antivirus but is not scanning files as they open.' 'Get-MpComputerStatus' }
        if ($m.PSObject.Properties['IsTamperProtected'] -and -not $m.IsTamperProtected) { Add-TeFinding 'Security software' $null 'Defender tamper protection is OFF' 'POSSIBLE' 'Tamper protection stops programs from turning Defender off. It is on by default.' 'Get-MpComputerStatus' }
        if ($m.AntivirusSignatureLastUpdated -and $m.AntivirusSignatureLastUpdated -lt (Get-Date).AddDays(-7)) { Add-TeFinding 'Security software' $m.AntivirusSignatureLastUpdated 'Defender virus definitions are more than 7 days old' 'POSSIBLE' 'Updates may be blocked.' 'Get-MpComputerStatus' }
    } catch { Add-TeFinding 'Security software' $null 'Defender status could not be read' 'POSSIBLE' $_.Exception.Message 'Get-MpComputerStatus' }
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        foreach ($n in 'ExclusionPath','ExclusionProcess','ExclusionExtension','ExclusionIpAddress') { foreach ($v in @($pref.$n | Where-Object { $_ })) { $rows += [pscustomobject]@{ Kind = 'Defender exclusion'; Name = $n; State = 'Excluded from scanning'; Detail = $v }; Add-TeFinding 'Security software' $null "Defender skips: $v ($n)" 'POSSIBLE' 'Malware adds exclusions so it is never scanned. Confirm who added each one.' 'Get-MpPreference' } }
        foreach ($n in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableIOAVProtection','DisableScriptScanning','DisableBlockAtFirstSeen','DisableArchiveScanning') { if ($pref.PSObject.Properties[$n] -and $pref.$n) { Add-TeFinding 'Security software' $null "Defender setting $n is ON (protection reduced)" 'LIKELY' 'This setting turns part of Defender off.' 'Get-MpPreference' } }
    } catch { }
    foreach ($k in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender','HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection','HKLM:\SOFTWARE\Microsoft\Windows Defender\Features')) {
        $v = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue; if (-not $v) { continue }
        foreach ($pp in $v.PSObject.Properties) { if ($pp.Name -match '^(Disable|TamperProtection$)') { $rows += [pscustomobject]@{ Kind = 'Defender policy'; Name = $pp.Name; State = [string]$pp.Value; Detail = $k }
            if ($pp.Name -match '^Disable' -and [string]$pp.Value -eq '1') { Add-TeFinding 'Security software' $null "Policy $($pp.Name)=1 under $k" 'LIKELY' 'A policy value that switches Defender protection off. Not normal on a small-business laptop without central management.' 'Registry policy' } } }
    }
    # Services that belong to security products.
    try {
        foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { ([string]$_.Name + ' ' + [string]$_.DisplayName + ' ' + [string]$_.PathName) -match $script:AvRx })) {
            $rows += [pscustomobject]@{ Kind = 'Security service'; Name = "$($s.DisplayName) ($($s.Name))"; State = "$($s.State), start $($s.StartMode)"; Detail = [string]$s.PathName }
            if ($s.StartMode -eq 'Disabled') { Add-TeFinding 'Security software' $null "Security service DISABLED: $($s.DisplayName)" 'LIKELY' "Service $($s.Name) is set to Disabled. $($s.PathName)" 'Services' }
            elseif ($s.StartMode -eq 'Auto' -and $s.State -ne 'Running') { Add-TeFinding 'Security software' $null "Security service not running: $($s.DisplayName)" 'POSSIBLE' "Set to start automatically but is $($s.State)." 'Services' }
        }
    } catch { }
    $script:Te.Tools = $rows
    Save-TeCsv $rows 'security-software-status.csv'
}

function Get-TeBlocks {
    $rows = @()
    # Image File Execution Options: a "Debugger" value makes Windows launch something else instead of the program.
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
        foreach ($k in @(Get-ChildItem $root -ErrorAction SilentlyContinue)) {
            $v = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue; if (-not $v) { continue }
            if ($v.PSObject.Properties['Debugger'] -and [string]$v.Debugger) {
                $isAv = ($k.PSChildName -match $script:AvRx)
                $rows += [pscustomobject]@{ Kind = 'IFEO Debugger'; Target = $k.PSChildName; Value = [string]$v.Debugger; Key = $k.Name }
                Add-TeFinding 'Security software' $null "Program hijacked/blocked: $($k.PSChildName) launches '$($v.Debugger)' instead" $(if ($isAv -or [string]$v.Debugger -match '(?i)systray|svchost|cmd|rundll|nul|ntsd -d') { 'LIKELY' } else { 'POSSIBLE' }) 'Image File Execution Options "Debugger" is a known way malware stops antivirus and repair tools from starting.' 'Registry IFEO'
            }
            if ($v.PSObject.Properties['GlobalFlag'] -and ([int]$v.GlobalFlag -band 0x200)) { $rows += [pscustomobject]@{ Kind = 'IFEO SilentProcessExit flag'; Target = $k.PSChildName; Value = [string]$v.GlobalFlag; Key = $k.Name } }
        }
    }
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue)) {
        $v = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
        if ($v -and $v.PSObject.Properties['MonitorProcess']) { $rows += [pscustomobject]@{ Kind = 'SilentProcessExit'; Target = $k.PSChildName; Value = [string]$v.MonitorProcess; Key = $k.Name }; Add-TeFinding 'Security software' $null "When $($k.PSChildName) closes, Windows starts '$($v.MonitorProcess)'" 'POSSIBLE' 'Silent Process Exit monitoring is used by malware for persistence.' 'Registry SilentProcessExit' }
    }
    # DisallowRun / Software Restriction Policies / AppLocker deny rules.
    $hives = @('HKLM:'); foreach ($sid in @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+$' })) { $hives += "Registry::HKEY_USERS\$sid" }
    foreach ($h in $hives) {
        $k = "$h\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun"
        $v = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($v) { foreach ($pp in @($v.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) { $rows += [pscustomobject]@{ Kind = 'DisallowRun'; Target = [string]$pp.Value; Value = 'blocked'; Key = $k }; Add-TeFinding 'Security software' $null "Program blocked by DisallowRun policy: $($pp.Value)" $(if ([string]$pp.Value -match $script:AvRx) { 'LIKELY' } else { 'POSSIBLE' }) "Registry $k" 'Registry policy' } }
    }
    foreach ($lvl in @(Get-ChildItem 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers' -ErrorAction SilentlyContinue)) {
        foreach ($rule in @(Get-ChildItem $lvl.PSPath -Recurse -ErrorAction SilentlyContinue)) {
            $v = Get-ItemProperty $rule.PSPath -ErrorAction SilentlyContinue
            if ($v -and $v.PSObject.Properties['ItemData']) { $rows += [pscustomobject]@{ Kind = 'Software Restriction Policy'; Target = [string]$v.ItemData; Value = "level $($lvl.PSChildName)"; Key = $rule.Name }
                if ($lvl.PSChildName -eq '0' -or [string]$v.ItemData -match $script:AvRx) { Add-TeFinding 'Security software' $null "Software Restriction Policy rule: $($v.ItemData)" $(if ([string]$v.ItemData -match $script:AvRx) { 'LIKELY' } else { 'POSSIBLE' }) "Rule level $($lvl.PSChildName) (0 = not allowed). $($rule.Name)" 'Registry SRP' } }
        }
    }
    try {
        $xml = [xml](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop)
        foreach ($r in @($xml.SelectNodes("//*[@Action='Deny']"))) { $rows += [pscustomobject]@{ Kind = 'AppLocker deny'; Target = $r.Name; Value = $r.OuterXml.Substring(0, [Math]::Min(300, $r.OuterXml.Length)); Key = 'AppLocker' }; Add-TeFinding 'Security software' $null "AppLocker blocks: $($r.Name)" 'POSSIBLE' $r.OuterXml.Substring(0, [Math]::Min(300, $r.OuterXml.Length)) 'AppLocker' }
    } catch { }
    # Hosts file entries that point security-vendor or update sites somewhere else.
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hostsPath) {
        Copy-Item -LiteralPath $hostsPath -Destination (Join-Path $script:Te.Out 'hosts-file-copy.txt') -Force -ErrorAction SilentlyContinue
        $hf = Get-Item -LiteralPath $hostsPath
        foreach ($l in @(Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*\d' })) {
            $rows += [pscustomobject]@{ Kind = 'Hosts entry'; Target = $l.Trim(); Value = ''; Key = $hostsPath }
            if ($l -match '(?i)microsoft|windowsupdate|defender|malwarebytes|mbamupdates|eset|sophos|avast|avg|norton|mcafee|bitdefender|kaspersky|webroot|virustotal|huntress|dollar\.bank|examplebank') { Add-TeFinding 'Security software' $hf.LastWriteTime "Hosts file redirects: $($l.Trim())" 'LIKELY' 'The hosts file overrides normal internet lookups. Blocking security vendors or the bank this way is a known malware trick.' 'hosts file' }
        }
    }
    # Firewall rules that block security programs.
    try {
        foreach ($r in @(Get-NetFirewallRule -Action Block -Enabled True -ErrorAction Stop)) {
            $app = ''; try { $app = [string]($r | Get-NetFirewallApplicationFilter -ErrorAction Stop).Program } catch { }
            if (($app + ' ' + $r.DisplayName) -match $script:AvRx) { $rows += [pscustomobject]@{ Kind = 'Firewall block'; Target = $app; Value = $r.DisplayName; Key = $r.Name }; Add-TeFinding 'Security software' $null "Firewall blocks security software: $($r.DisplayName) ($app)" 'LIKELY' 'A block rule stops this program reaching the internet for updates or cloud checks.' 'Windows Firewall' }
        }
    } catch { }
    # Safe-mode boot flag (some ransomware/AV-killers reboot into Safe Mode, where AV does not load).
    $bcd = Invoke-TeExe "$env:SystemRoot\System32\bcdedit.exe" @('/enum', '{current}')
    if ($bcd.Output -match '(?im)^\s*safeboot\s+(\S+)') { Add-TeFinding 'Security software' $null "Computer is set to boot into Safe Mode ($($Matches[1]))" 'LIKELY' 'Antivirus does not run in Safe Mode.' 'bcdedit' }
    Set-Content -LiteralPath (Join-Path $script:Te.Out 'bcdedit-current.txt') -Value $bcd.Output -Encoding UTF8
    $script:Te.Blocks = $rows
    Save-TeCsv $rows 'program-blocks-and-redirects.csv'
}

function Get-TeToolFailures {
    # Security programs crashing, hanging, failing to start, or being switched off.
    $s = $script:Te.Start; $e = $script:Te.End; $rows = @()
    foreach ($x in Get-TeEvents 'Application' @(1000, 1001, 1002, 1026) $s $e) {
        $m = Get-TeMsg $x; if ($m -notmatch $script:AvRx) { continue }
        if ($x.Id -eq 1001 -and $m -notmatch '(?i)APPCRASH|APPHANG|BEX|Stopped working') { continue }
        $rows += [pscustomobject]@{ TimeLocal = (Format-TeTime $x.TimeCreated); Source = "Application $($x.Id)"; Detail = $m }
        Add-TeFinding 'Security software' $x.TimeCreated ('Security program crashed or hung') 'POSSIBLE' $m "Application $($x.Id)"
    }
    foreach ($x in Get-TeEvents 'System' @(7000, 7009, 7011, 7022, 7023, 7024, 7031, 7034, 7040) $s $e) {
        $m = Get-TeMsg $x; if ($m -notmatch $script:AvRx) { continue }
        if ($x.Id -eq 7040 -and $m -notmatch '(?i)disabled') { continue }
        $rows += [pscustomobject]@{ TimeLocal = (Format-TeTime $x.TimeCreated); Source = "System $($x.Id)"; Detail = $m }
        $what = switch ($x.Id) { 7040 { 'Security service switched to DISABLED' } 7031 { 'Security service terminated unexpectedly' } 7034 { 'Security service terminated unexpectedly' } default { 'Security service failed to start' } }
        Add-TeFinding 'Security software' $x.TimeCreated $what $(if ($x.Id -eq 7040) { 'LIKELY' } else { 'POSSIBLE' }) $m "System $($x.Id)"
    }
    foreach ($x in Get-TeEvents 'Microsoft-Windows-Windows Defender/Operational' @(5001, 5004, 5007, 5008, 5010, 5012, 5013, 2001, 2003, 2006, 3002) $s $e) {
        $m = Get-TeMsg $x
        if ($x.Id -eq 5007 -and $m -notmatch '(?i)Exclusions|Disable|TamperProtection') { continue }
        $rows += [pscustomobject]@{ TimeLocal = (Format-TeTime $x.TimeCreated); Source = "Defender $($x.Id)"; Detail = $m }
        $what = switch ($x.Id) { 5001 { 'Defender real-time protection turned OFF' } 5010 { 'Defender spyware scanning turned OFF' } 5012 { 'Defender virus scanning turned OFF' } 5013 { 'Tamper protection blocked a change to Defender' } 5007 { 'Defender setting changed (exclusion / disable / tamper protection)' } 5008 { 'Defender engine failed' } 3002 { 'Defender real-time feature failed' } default { 'Defender update failed' } }
        Add-TeFinding 'Security software' $x.TimeCreated $what $(if ($x.Id -in @(5001, 5010, 5012, 5013)) { 'LIKELY' } else { 'POSSIBLE' }) $m "Defender $($x.Id)"
    }
    foreach ($x in Get-TeEvents 'Microsoft-Windows-CodeIntegrity/Operational' @(3033, 3063, 3077, 3089) $s $e) {
        $m = Get-TeMsg $x; if ($m -notmatch $script:AvRx) { continue }
        $rows += [pscustomobject]@{ TimeLocal = (Format-TeTime $x.TimeCreated); Source = "CodeIntegrity $($x.Id)"; Detail = $m }
        Add-TeFinding 'Security software' $x.TimeCreated 'Windows blocked a security-program file from loading' 'POSSIBLE' $m "CodeIntegrity $($x.Id)"
    }
    # Third-party antivirus logs (Malwarebytes etc.): copy and pull error lines.
    $logRoots = @('Malwarebytes\MBAMService\logs','Malwarebytes\MBAMService\ScanResults','Malwarebytes\Malwarebytes Anti-Malware\Logs','ESET\ESET Security\Logs','Sophos','Avast Software\Avast\log','AVG\Antivirus\log','Webroot\WRData','McAfee\Logs','Bitdefender\Desktop\Logs','Huntress\HuntressAgent','Microsoft\Windows Defender\Support')
    foreach ($r in $logRoots) {
        $p = Join-Path $env:ProgramData $r; if (-not (Test-Path -LiteralPath $p)) { continue }
        $dest = Join-Path $script:Te.Out ('security-software-logs\' + ($r -replace '[\\ ]', '_')); New-Item -ItemType Directory -Force -Path $dest | Out-Null
        foreach ($f in @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 50MB -and $_.LastWriteTime -ge $s.AddDays(-14) } | Select-Object -First 200)) {
            Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $dest $f.Name) -Force -ErrorAction SilentlyContinue
            try { foreach ($m in @(Select-String -LiteralPath $f.FullName -Pattern '(?i)\b(error|failed|failure|denied|unable|blocked|tamper|crash|corrupt)\b' -ErrorAction Stop | Select-Object -First 30)) { $rows += [pscustomobject]@{ TimeLocal = (Format-TeTime $f.LastWriteTime) + ' (file time)'; Source = $f.FullName; Detail = $m.Line.Substring(0, [Math]::Min(300, $m.Line.Length)) } } } catch { }
        }
    }
    $script:Te.Failures = $rows
    Save-TeCsv $rows 'security-software-failures.csv'
}

# ------------------------------------------------------------------------------- 5. anti-forensic tools and evidence settings
function Get-TeAntiForensics {
    param($Prefetch, $UserAssist)
    $rows = @()
    foreach ($x in @($Prefetch)) {
        $exe = [string]$x.Executable; $t = $null; try { $t = [datetime]$x.RunTimeLocal } catch { continue }
        if ($t -lt $script:Te.Start.AddDays(-30) -or (Test-TeOurs $t)) { continue }
        if ($exe -match $script:CleanRx) { $rows += [pscustomobject]@{ TimeLocal = (Format-TeTime $t); Program = $exe; Source = 'Prefetch'; Kind = 'Clean-up / anti-security tool' }; Add-TeFinding 'Anti-forensics' $t "Program execution requiring context: $exe" 'UNDETERMINED' 'A name or execution record does not establish which operation ran, its purpose or whether data was removed.' 'Prefetch' }
        elseif ($exe -match $script:LolRx) { $rows += [pscustomobject]@{ TimeLocal = (Format-TeTime $t); Program = $exe; Source = 'Prefetch'; Kind = 'Windows tool that can delete logs/backups' }; Add-TeFinding 'Anti-forensics' $t "Windows administration tool recorded: $exe" 'UNDETERMINED' 'Normal maintenance also uses this tool. Without arguments and corroborating records, no log deletion or malicious intent is established.' 'Prefetch' }
    }
    foreach ($u in @($UserAssist)) {
        $name = Split-Path ([string]$u.Program) -Leaf
        if (($name -match $script:CleanRx) -and $u.LastRunLocal) { $rows += [pscustomobject]@{ TimeLocal = $u.LastRunLocal; Program = $u.Program; Source = 'UserAssist (' + $u.User + ')'; Kind = 'Clean-up / anti-security tool' }; Add-TeFinding 'Anti-forensics' $u.LastRunLocal "Program opened; purpose not established ($($u.User)): $name" 'UNDETERMINED' $u.Program 'UserAssist' }
    }
    # Evidence-keeping settings.
    $pf = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -ErrorAction SilentlyContinue
    if ($pf -and $pf.PSObject.Properties['EnablePrefetcher'] -and [int]$pf.EnablePrefetcher -eq 0) { Add-TeFinding 'Anti-forensics' $null 'Prefetch (program-run history) is turned OFF' 'LIKELY' 'EnablePrefetcher = 0. Windows 10/11 keeps this on by default.' 'Registry' }
    foreach ($svc in @('EventLog', 'DPS', 'SysMain')) { $s = Get-CimInstance Win32_Service -Filter "Name='$svc'" -ErrorAction SilentlyContinue; if ($s -and $s.StartMode -eq 'Disabled') { Add-TeFinding 'Anti-forensics' $null "Windows service $svc (records activity) is DISABLED" 'LIKELY' "$($s.DisplayName) is disabled." 'Services' } }
    try { $sc = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop); $rows += [pscustomobject]@{ TimeLocal = ''; Program = "$($sc.Count) shadow copies"; Source = 'Win32_ShadowCopy'; Kind = 'Backups present' } } catch { }
    foreach ($x in Get-TeEvents 'Application' @(8224, 12298, 524) $script:Te.Start $script:Te.End) { $m = Get-TeMsg $x; if ($m -match '(?i)delet|shadow') { if (Test-TeOurs $x.TimeCreated) { continue }; Add-TeFinding 'Anti-forensics' $x.TimeCreated 'Backup / shadow copy deleted' 'POSSIBLE' $m "Application $($x.Id)" } }
    $script:Te.AntiForensics = $rows
    Save-TeCsv $rows 'anti-forensic-tools-and-settings.csv'
}

# ------------------------------------------------------------------------------- questions
function Get-TeQuestions {
    $f = $script:Te.Findings.ToArray()
    $rank = @{ 'LIKELY' = 4; 'POSSIBLE' = 3; 'UNLIKELY' = 2; 'NOT POSSIBLE' = 1; 'IMPOSSIBLE' = 0; 'UNDETERMINED' = -1 }
    $top = { param($rows) $b = 'UNDETERMINED'; foreach ($r in $rows) { if ($rank[$r.Rating] -gt $rank[$b]) { $b = $r.Rating } }; $b }
    $q = @()
    $cl = @($f | Where-Object { $_.What -match 'CLEARED' })
    $q += [pscustomobject]@{ Id = 'T1'; Question = 'Were any event logs cleared on this computer?'; Rating = $(if ($cl.Count) { 'LIKELY' } else { 'UNDETERMINED' }); Answer = $(if ($cl.Count) { "$($cl.Count) log-clearing record(s). Each is listed with its date and time in the table below." } else { 'No log-clearing record was found in any log that was kept.' }); Label = '' }
    $mis = @($f | Where-Object { $_.Area -eq 'Missing logs' -and $_.What -notmatch 'CLEARED' })
    $q += [pscustomobject]@{ Id = 'T2'; Question = 'Are records missing from the logs, or were logs turned off or shrunk?'; Rating = (& $top $mis); Answer = $(if ($mis.Count) { "$($mis.Count) item(s): record-number gaps, silent periods, service stops, logs turned off or starting late. See the table below." } else { 'No missing-log or disabled-log finding was produced from the retained sources. Missing or unreadable logs and limited retention remain unresolved; continuity and normal settings are not established by an empty result.' }); Label = '' }
    $sec = @($f | Where-Object { $_.Area -eq 'Security software' })
    $q += [pscustomobject]@{ Id = 'T3'; Question = 'Was antivirus or other security software turned off, blocked, out of date or crashing?'; Rating = (& $top $sec); Answer = $(if ($sec.Count) { "$($sec.Count) item(s). See security-software-status.csv, security-software-failures.csv and program-blocks-and-redirects.csv." } else { 'No sign of security software being disabled, blocked or failing was recorded.' }); Label = '' }
    $af = @($f | Where-Object { $_.Area -eq 'Anti-forensics' })
    $q += [pscustomobject]@{ Id = 'T4'; Question = 'Were clean-up, history-wiping or anti-security tools used, or evidence-keeping turned off?'; Rating = (& $top $af); Answer = $(if ($af.Count) { "$($af.Count) item(s). See the table below." } else { 'No such tool or setting was found.' }); Label = '' }
    $script:Te.Questions = $q
    Save-TeCsv $q 'tamper-questions.csv'
}


# v5.2: progress inside this stage for the Case Wizard (progress.json.sub). Silent no-op from the command line.
function Write-RarSub([string]$Step,[double]$Pct,[string]$Note){
    if([string]::IsNullOrWhiteSpace($env:RAR_PROGRESS)){return}
    try{$o=[pscustomobject]@{Step=$Step;Percent=[Math]::Round([Math]::Max(0,[Math]::Min(99,$Pct)),1);Note=$Note;Updated=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')};[IO.File]::WriteAllText($env:RAR_PROGRESS+'.sub',(ConvertTo-Json -InputObject $o -Compress),[Text.Encoding]::UTF8)}catch{}
}
function Invoke-TamperEvidence {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$OutputRoot, [datetime]$Start = (Get-Date).AddDays(-45), [datetime]$End = (Get-Date), $CollectionStart = $null,
          $Prefetch = @(), $UserAssist = @(), $OwnRuns = @(), [string]$OutputSubfolder = 'tamper-and-missing-logs-v4.6')
    $out = Join-Path $OutputRoot $OutputSubfolder; New-Item -ItemType Directory -Force -Path $out | Out-Null
    $script:Te = [pscustomobject]@{ Out = $out; Log = (Join-Path $out 'RunLog.txt'); Start = $Start; End = $End; CollectionStart = $CollectionStart; OwnRuns = @($OwnRuns)
        Findings = (New-Object System.Collections.Generic.List[object]); LogHealth = @(); Gaps = @(); Tools = @(); Blocks = @(); Failures = @(); AntiForensics = @(); Questions = @(); StepErrors = @() }
    Write-TeLog "Tamper review window $Start to $End; earlier runs of this tool excluded: $(@($OwnRuns).Count)"
    $teLabels=@{'Get-TeLogHealth'='Log settings and sizes';'Get-TeRecordGaps'='Missing record numbers (largest step)';'Get-TeClearEvents'='Log-cleared events';'Get-TeSecurityTools'='Security software status';'Get-TeBlocks'='Blocked programs and redirects';'Get-TeToolFailures'='Security software failures'};$teNo=0
    foreach ($step in @('Get-TeLogHealth', 'Get-TeRecordGaps', 'Get-TeClearEvents', 'Get-TeSecurityTools', 'Get-TeBlocks', 'Get-TeToolFailures')) {
        $teNo++;Write-RarSub 'Tamper and missing-log review' (@(0,10,45,55,70,80)[$teNo-1]) ($teLabels[$step]+' ('+$teNo+' of 7)')
        try { & $step } catch { $m = "$step failed: $($_.Exception.Message)"; Write-TeLog $m; $script:Te.StepErrors += $m }
    }
    Write-RarSub 'Tamper and missing-log review' 90 'Clean-up and anti-forensic tools (7 of 7)'
    try { Get-TeAntiForensics -Prefetch $Prefetch -UserAssist $UserAssist } catch { $m = "Get-TeAntiForensics failed: $($_.Exception.Message)"; Write-TeLog $m; $script:Te.StepErrors += $m }
    $findings = @($script:Te.Findings.ToArray() | Sort-Object @{e={ if ($_.TimeLocal -match '^\d') { $_.TimeLocal } else { '0000' } }})
    Save-TeCsv $findings 'tamper-findings.csv'
    try { Get-TeQuestions } catch { $script:Te.StepErrors += "Questions failed: $($_.Exception.Message)" }
    return [pscustomobject]@{ Findings = $findings; Questions = $script:Te.Questions; LogHealth = $script:Te.LogHealth; Tools = $script:Te.Tools; StepErrors = $script:Te.StepErrors; Folder = $out }
}

Export-ModuleMember -Function Invoke-TamperEvidence
