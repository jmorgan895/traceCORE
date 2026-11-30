#requires -Version 5.1
<#
.SYNOPSIS
Offline Windows evidence collector with executive PDF and optional current scans (v3.5).
v3.5 adds offline add-on collectors (addons\): browser artifacts, all-user registry (RunMRU/ClickFix,
UserAssist, proxy), network tampering, execution artifacts, ScreenConnect instance audit, IOC sweep.
-NoHostChanges disables the add-on shadow copy, temporary user-hive loading and Sysinternals.
-SkipAddons runs v3.0 behaviour only.
.DESCRIPTION
Reads existing logs, retained antimalware history and current inventory.
Preserves evidence before opt-in Defender/YARA file scans. No downloads.
Dates are local wall-clock times in the computer's current Windows time zone.
Start is inclusive; End is exclusive. Current inventory is NOT historical.
Run in 64-bit Windows PowerShell as Administrator for best coverage.
.EXAMPLE
.\Review-RemoteAccess.ps1 -Start '2026-11-04 17:00' -End '2026-11-04 21:00'
#>
[CmdletBinding()]
param(
    [string]$Start,
    [string]$End,
    [string]$OutputDirectory = (Join-Path (Get-Location) 'RemoteAccessReports'),
    [ValidateRange(100,100000)][int]$MaxEventsPerQuery = 10000,
    [ValidateRange(50,20000)][int]$MaxReportEvents = 1500,
    [AllowEmptyString()][string]$BaselinePath,
    [string[]]$FirewallLogPath = @(),
    [ValidateRange(1,1024)][int]$MaxFirewallFileMB = 50,
    [ValidateRange(1,4096)][int]$MaxFirewallTotalMB = 200,
    [switch]$RunDefenderScan,
    [switch]$RunYaraScan,
    [string]$ScanFolder = '',
    [ValidateRange(1,60)][int]$MaxScanMinutes = 15,
    [switch]$SkipEvtx,
    [switch]$SkipAddons,
    [switch]$NoHostChanges,
    [string]$CaseNumber = '',
    [string]$BankSessionsPath = '',
    [string]$Examiner = '',
    [string]$CaseRequestPath = '',
    [switch]$OpenReport
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Windows PowerShell -File can evaluate parameter defaults before script automatic
# variables are populated. Resolve the sibling baseline only after binding.
$reviewScriptPath = $PSCommandPath
if ([string]::IsNullOrWhiteSpace($reviewScriptPath)) {
    $reviewScriptPath = $MyInvocation.MyCommand.Path
}
if ([string]::IsNullOrWhiteSpace($reviewScriptPath)) {
    throw 'Save and run the complete .ps1 file; its script location is unavailable.'
}
$reviewScriptDirectory = [IO.Path]::GetDirectoryName($reviewScriptPath)
if (-not $PSBoundParameters.ContainsKey('BaselinePath')) {
    $BaselinePath = [IO.Path]::Combine($reviewScriptDirectory, 'ScreenConnect-baseline.json')
}

function Convert-ReviewTime {
    param([string]$Value)
    $Value=$Value.Trim()
    # Accept unambiguous year-first dates with one- or two-digit month/day/hour.
    if ($Value -match '^(\d{4})-(\d{1,2})-(\d{1,2})[ T](\d{1,2}):(\d{2})(?::(\d{2}))?$') {
        $seconds=0
        if ($Matches.ContainsKey(6)) {$seconds=[int]$Matches[6]}
        $Value=('{0:D4}-{1:D2}-{2:D2} {3:D2}:{4:D2}:{5:D2}' -f [int]$Matches[1],[int]$Matches[2],[int]$Matches[3],[int]$Matches[4],[int]$Matches[5],$seconds)
    }
    $parsed = [datetime]::MinValue
    $formats = [string[]]@('yyyy-MM-dd HH:mm','yyyy-MM-dd HH:mm:ss')
    if (-not [datetime]::TryParseExact($Value, $formats, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::None, [ref]$parsed)) {
        throw "Invalid date '$Value'. Use yyyy-MM-dd HH:mm, for example 2026-11-04 17:00."
    }
    $parsed = [datetime]::SpecifyKind($parsed, [DateTimeKind]::Unspecified)
    if ([TimeZoneInfo]::Local.IsInvalidTime($parsed) -or [TimeZoneInfo]::Local.IsAmbiguousTime($parsed)) {
        throw "'$Value' is ambiguous or invalid because of a daylight-saving change. Choose an unambiguous boundary."
    }
    return [TimeZoneInfo]::ConvertTimeToUtc($parsed, [TimeZoneInfo]::Local)
}
function Get-ReviewSpecs {
    # Split noisy streams so process/network events cannot crowd out key evidence.
    @(
        [pscustomobject]@{Name='Security-access';Log='Security';Provider='Microsoft-Windows-Security-Auditing';Ids=@(4624,4625,4648,4778,4779)}
        [pscustomobject]@{Name='Security-changes';Log='Security';Provider='';Ids=@(1102,4697,4698,4702,4719,4720,4722,4732)}
        [pscustomobject]@{Name='Network-allowed';Log='Security';Provider='Microsoft-Windows-Security-Auditing';Ids=@(5156)}
        [pscustomobject]@{Name='Network-blocked';Log='Security';Provider='Microsoft-Windows-Security-Auditing';Ids=@(5157)}
        [pscustomobject]@{Name='Security-processes';Log='Security';Provider='Microsoft-Windows-Security-Auditing';Ids=@(4688)}
        [pscustomobject]@{Name='RDP-authentication';Log='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational';Provider='';Ids=@(1149)}
        [pscustomobject]@{Name='RDP-sessions';Log='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational';Provider='';Ids=@(21,22,23,24,25)}
        [pscustomobject]@{Name='Remote-assistance';Log='Microsoft-Windows-RemoteAssistance/Operational';Provider='';Ids=@()}
        [pscustomobject]@{Name='Clock-changes';Log='Security';Provider='Microsoft-Windows-Security-Auditing';Ids=@(4616)}
        [pscustomobject]@{Name='Clock-changes-system';Log='System';Provider='Microsoft-Windows-Kernel-General';Ids=@(1)}
        [pscustomobject]@{Name='System-changes';Log='System';Provider='';Ids=@(104,7040,7045)}
        [pscustomobject]@{Name='Software-changes';Log='Application';Provider='MsiInstaller';Ids=@(1033,1034,11707,11724)}
        [pscustomobject]@{Name='Malware-history';Log='Microsoft-Windows-Windows Defender/Operational';Provider='Microsoft-Windows-Windows Defender';Ids=@(1006,1007,1008,1116,1117,1118,1119)}
        [pscustomobject]@{Name='WMI-activity';Log='Microsoft-Windows-WMI-Activity/Operational';Provider='Microsoft-Windows-WMI-Activity';Ids=@(5857,5858,5859,5860,5861)}
        [pscustomobject]@{Name='Defender';Log='Microsoft-Windows-Windows Defender/Operational';Provider='Microsoft-Windows-Windows Defender';Ids=@(5001,5004,5007,5010,5012,5013)}
        [pscustomobject]@{Name='PowerShell';Log='Microsoft-Windows-PowerShell/Operational';Provider='';Ids=@(4103,4104)}
        [pscustomobject]@{Name='WinRM';Log='Microsoft-Windows-WinRM/Operational';Provider='';Ids=@()}
        [pscustomobject]@{Name='Tasks';Log='Microsoft-Windows-TaskScheduler/Operational';Provider='';Ids=@(106,140,141,200,201)}
        [pscustomobject]@{Name='Network-Sysmon';Log='Microsoft-Windows-Sysmon/Operational';Provider='Microsoft-Windows-Sysmon';Ids=@(3)}
        [pscustomobject]@{Name='Sysmon';Log='Microsoft-Windows-Sysmon/Operational';Provider='Microsoft-Windows-Sysmon';Ids=@(1)}
    )
}
function Get-ToolPattern {
    '(?i)(?:screenconnect|connectwise[ ._-]*control)|(?:'+(Get-OtherToolPattern)+')'
}
function Get-Field {
    param([hashtable]$Data,[string[]]$Names)
    foreach ($name in $Names) {
        if ($Data.ContainsKey($name) -and -not [string]::IsNullOrWhiteSpace([string]$Data[$name]) -and $Data[$name] -ne '-') {
            return [string]$Data[$name]
        }
    }
    return ''
}
function Convert-ReviewEvent {
    param($Event, [string]$Source)
    $raw = $Event.ToXml()
    $xml = [xml]$raw
    $data = @{}
    $index = 0
    foreach ($node in @($xml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']"))) {
        $key = $node.GetAttribute('Name')
        if (-not $key) { $key = 'Data' + $index }
        if ($data.ContainsKey($key)) { $key = $key + '_' + $index }
        $data[$key] = $node.InnerText; $index++
    }
    # Some Terminal Services events use UserData rather than EventData.
    foreach ($node in @($xml.SelectNodes("/*[local-name()='Event']/*[local-name()='UserData']//*[not(*)]"))) {
        $key = $node.LocalName
        if ($data.ContainsKey($key)) { $key = 'UserData_' + $key }
        $data[$key] = $node.InnerText
    }
    $id = [int]$Event.Id
    $provider = [string]$Event.ProviderName
    $type = Get-Field $data @('LogonType')
    $user = Get-Field $data @('TargetUserName','User','UserName','SubjectUserName')
    $address = Get-Field $data @('IpAddress','Address','ClientAddress','SourceAddress','SourceIp')
    $session = Get-Field $data @('TargetLogonId','LogonID','SubjectLogonId','SessionID','SessionName')
    $level = 'Context'; $meaning = 'Supporting activity; review in context.'
    if ($provider -eq 'Microsoft-Windows-Security-Auditing') {
        switch ($id) {
            5156 { $meaning='Windows Filtering Platform permitted a connection. Direction and endpoints are in the Network connection evidence section; not proof of application success.' }
            5157 { $meaning='Windows Filtering Platform blocked a connection. This is not a successful remote session.' }
            4624 {
                if ($type -eq '10') { $level='Remote access'; $meaning='Successful Remote Desktop/RemoteInteractive logon. Verify whether authorized; virtualization can also produce this type.' }
                elseif ($type -eq '3') { $meaning='Network logon; common for file shares and administration. Does not establish screen control.' }
                else { $meaning="Successful logon, type $type; does not by itself establish remote control." }
            }
            4625 { $level='Review'; $meaning='Failed logon attempt, not a successful session.' }
            4648 { $meaning='Explicit credentials used; can be legitimate local or remote activity.' }
            4778 { $level='Remote access'; $meaning='Session reconnected; inspect session name/client. Not every window-station reconnection is external RDP.' }
            4779 { $meaning='Session disconnected; correlate session name, client and logon ID.' }
            1102 { $level='Review'; $meaning='Security audit log cleared. Investigate who and why; this is not proof of an attacker.' }
            4697 { $level='Review'; $meaning='Service installed. Inspect service path and account.' }
            4698 { $level='Review'; $meaning='Scheduled task created. Inspect task content.' }
            4702 { $level='Review'; $meaning='Scheduled task updated.' }
            4719 { $level='Review'; $meaning='Audit policy changed; may affect evidence availability.' }
            4720 { $level='Review'; $meaning='User account created.' }
            4722 { $level='Review'; $meaning='User account enabled.' }
            4732 { $level='Review'; $meaning='Member added to a local security group. Check the group and member SID.' }
            4688 { $meaning='Process started, if process-creation auditing was enabled. Command line may be absent.' }
        }
    }
    elseif ($provider -eq 'Microsoft-Windows-TerminalServices-RemoteConnectionManager' -and $id -eq 1149) {
        $level='Review'; $meaning='RDP authentication indicator; correlate with a completed logon/session. Alone it does not prove desktop control.'
        if (-not $user) { $user=Get-Field $data @('Param1') }
        if (-not $address) { $address=Get-Field $data @('Param3') }
    }
    elseif ($provider -eq 'Microsoft-Windows-TerminalServices-LocalSessionManager') {
        $meaning = switch ($id) {
            21 {'Session logon succeeded; inspect address to distinguish local and remote activity.'}
            22 {'Session shell started; correlate with logon and address.'}
            23 {'Session logged off.'}
            24 {'Session disconnected.'}
            25 {'Session reconnected; correlate with logon and address.'}
            default {'Session activity.'}
        }
        if ($id -in @(21,22,25)) { $level='Review' }
    }
    elseif ($provider -eq 'MsiInstaller') { $level='Review'; $meaning='Software installation/removal event during the selected period; inspect product and result.' }
    elseif ($provider -eq 'Service Control Manager' -and $id -eq 7040) { $level='Review'; $meaning='Service start configuration changed; inspect service name and old/new values.' }
    elseif ($provider -eq 'Service Control Manager' -and $id -eq 7045) { $level='Review'; $meaning='Service installed; can reveal persistent remote-support software.' }
    elseif ($provider -eq 'Microsoft-Windows-Eventlog' -and $id -eq 1102) { $level='Review'; $meaning='Security audit log cleared. Investigate who and why; this is not proof of an attacker.' }
    elseif ($provider -eq 'Microsoft-Windows-Eventlog' -and $id -eq 104) { $level='Review'; $meaning='An event log was cleared. Inspect which log and by whom.' }
    elseif ($provider -eq 'Microsoft-Windows-Windows Defender') {
        $level='Review'
        $meaning = switch ($id) {1116 {'Defender detected a threat.'} 1117 {'Defender took an action; inspect result.'} 5001 {'Real-time protection disabled.'} 5007 {'Defender configuration changed; often routine.'} default {'Defender activity.'}}
    }
    elseif ($provider -eq 'Microsoft-Windows-PowerShell') { $meaning='Recorded PowerShell activity; scripts may include sensitive data. Not proof of remote execution.' }
    elseif ($provider -eq 'Microsoft-Windows-WinRM') { $meaning='Windows Remote Management activity; inspect operation, account and endpoint. Not proof of screen control.' }
    elseif ($provider -eq 'Microsoft-Windows-Sysmon') { $meaning='Sysmon process/network evidence, available only if previously enabled/configured.' }
    elseif ($provider -eq 'Microsoft-Windows-RemoteAssistance') { $level='Review'; $meaning='Remote Assistance activity; inspect event details and correlate. Quick Assist is not guaranteed to appear here.' }
    elseif ($provider -eq 'Microsoft-Windows-TaskScheduler') { $meaning='Scheduled-task activity; inspect task name/action and correlate.' }
    $message = ''
    try { $message = [string]$Event.Message } catch { $message = '(Message unavailable; see structured data and raw XML.)' }
    $toolMatch = (($data | ConvertTo-Json -Compress -Depth 8) + ' ' + $message) -match (Get-ToolPattern)
    if ((($data | ConvertTo-Json -Compress -Depth 8) + ' ' + $message) -match (Get-OtherToolPattern)) { $level='Review'; $meaning += ' Known remote-tool name matched; text/name match alone does not prove execution or misuse.' }
    [pscustomobject][ordered]@{
        TimeLocal=$Event.TimeCreated.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz')
        TimeUtc=$Event.TimeCreated.ToUniversalTime().ToString('o')
        Category=$level; Meaning=$meaning; ToolNameMatch=[bool]$toolMatch
        Source=$Source; Log=[string]$Event.LogName; Provider=$provider; EventId=$id
        RecordId=$Event.RecordId; User=$user; Address=$address; LogonType=$type; SessionOrLogonId=$session
        Data=($data | ConvertTo-Json -Compress -Depth 12); Message=$message; RawXml=$raw
    }
}
function New-EventXPath {
    param([datetime]$StartUtc,[datetime]$EndUtc,[int[]]$Ids,[string]$Provider)
    $a=$StartUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
    $b=$EndUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
    $parts=@("TimeCreated[@SystemTime >= '$a' and @SystemTime < '$b']")
    if ($Ids.Count -gt 0) { $parts += '(' + (($Ids | ForEach-Object { 'EventID=' + $_ }) -join ' or ') + ')' }
    if ($Provider) { $parts += "Provider[@Name='$Provider']" }
    '*[System[' + ($parts -join ' and ') + ']]'
}
function Read-ReviewLog {
    param($Spec,[datetime]$StartUtc,[datetime]$EndUtc,[int]$Limit,[string]$Folder,[bool]$ExportEvtx)
    $coverage=[pscustomobject][ordered]@{
        Source=$Spec.Name;Log=$Spec.Log;Status='Pending';Enabled='Unknown';OldestRetainedUtc='';NewestRetainedUtc=''
        WindowCoverage='Unknown';Collected=0;ParseErrors=0;Limited=$false;Evtx='Not requested';Detail=''
    }
    $events=New-Object 'System.Collections.Generic.List[object]'
    try {
        $info=Get-WinEvent -ListLog $Spec.Log -ErrorAction Stop
        $coverage.Enabled=[string]$info.IsEnabled
        if (-not $info.IsEnabled) { $coverage.Detail='Log disabled at collection time; historical records may still exist. ' }
        foreach ($direction in @('oldest','newest')) {
            try {
                if ($direction -eq 'oldest') { $edge=Get-WinEvent -LogName $Spec.Log -Oldest -MaxEvents 1 -ErrorAction Stop }
                else { $edge=Get-WinEvent -LogName $Spec.Log -MaxEvents 1 -ErrorAction Stop }
                $stamp=$edge.TimeCreated.ToUniversalTime()
                if ($direction -eq 'oldest') {
                    $coverage.OldestRetainedUtc=$stamp.ToString('o')
                    if ($stamp -gt $StartUtc) { $coverage.WindowCoverage='Oldest retained event is after requested start; earlier evidence may be absent.' }
                    else { $coverage.WindowCoverage='Retained records reach requested start; this does not establish complete auditing.' }
                } else { $coverage.NewestRetainedUtc=$stamp.ToString('o') }
            } catch { $coverage.Detail += "Cannot read $direction retained event: $($_.Exception.Message) " }
        }
        $xpath=New-EventXPath $StartUtc $EndUtc $Spec.Ids $Spec.Provider
        $rows=@()
        try { $rows=@(Get-WinEvent -LogName $Spec.Log -FilterXPath $xpath -MaxEvents ($Limit+1) -ErrorAction Stop) }
        catch {
            if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw }
        }
        $coverage.Limited=($rows.Count -gt $Limit)
        foreach ($row in @($rows | Select-Object -First $Limit)) {
            try { $events.Add((Convert-ReviewEvent $row $Spec.Name)) }
            catch { $coverage.ParseErrors++; $coverage.Detail += "Record $($row.RecordId) parse failed: $($_.Exception.Message) " }
        }
        $coverage.Collected=$events.Count
        $coverage.Status=if ($coverage.ParseErrors -gt 0) {'Partial - parse errors'} elseif ($coverage.Limited) {'Partial - limit reached'} elseif ($events.Count -eq 0) {'No matching events'} else {'Collected'}
        if ($coverage.Limited) { $coverage.Detail += 'Newest records retained in JSON/CSV/report; raise MaxEventsPerQuery or narrow the window. ' }
        if ($ExportEvtx -and $rows.Count -gt 0) {
            $path=Join-Path $Folder ($Spec.Name+'.evtx')
            try {
                $nativeOutput= & "$env:SystemRoot\System32\wevtutil.exe" epl $Spec.Log $path "/q:$xpath" 2>&1
                if ($LASTEXITCODE -ne 0) { throw "wevtutil exit $LASTEXITCODE : $($nativeOutput -join ' ')" }
                $coverage.Evtx='Exported selected IDs/provider/time window without the JSON/CSV row limit'
            } catch { $coverage.Evtx='FAILED: '+$_.Exception.Message }
        } elseif ($ExportEvtx) { $coverage.Evtx='No matching events to export' }
    } catch {
        $coverage.Status='Unavailable or failed';$coverage.Detail += $_.Exception.Message
    }
    [pscustomobject]@{Coverage=$coverage;Events=$events.ToArray()}
}
function Get-CurrentInventory {
    $items=New-Object 'System.Collections.Generic.List[object]'
    $status=New-Object 'System.Collections.Generic.List[object]'
    $probes=[ordered]@{
        'Installed apps'={
            foreach ($root in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
                if (Test-Path $root) {
                    Get-ItemProperty $root -ErrorAction Stop | ForEach-Object {
                        $p=$_.PSObject.Properties
                        if ($p['DisplayName']) {
                            [pscustomobject]@{Name=$p['DisplayName'].Value;Detail=($_ | Select-Object DisplayVersion,Publisher,InstallLocation,InstallDate | ConvertTo-Json -Compress)}
                        }
                    }
                }
            }
        }
        'Store apps (current user)'={Get-AppxPackage -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Name=$_.Name;Detail=$_.InstallLocation}}}
        'Services'={Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Name=$_.Name;Detail=($_ | Select-Object DisplayName,State,StartMode,StartName,PathName,ProcessId | ConvertTo-Json -Compress)}}}
        'Processes'={Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Name=$_.Name;Detail=($_ | Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine,CreationDate | ConvertTo-Json -Compress -Depth 4)}}}
        'Startup entries'={Get-CimInstance Win32_StartupCommand -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Name=$_.Name;Detail=($_ | Select-Object Command,Location,User | ConvertTo-Json -Compress)}}}
        'Scheduled tasks'={Get-ScheduledTask -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Name=($_.TaskPath+$_.TaskName);Detail=($_ | Select-Object State,Actions,Principal | ConvertTo-Json -Compress -Depth 8)}}}
        'TCP connections'={
            $names=@{}
            Get-Process -ErrorAction Stop | ForEach-Object {$names[[int]$_.Id]=$_.ProcessName}
            Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
                $n=[string]$names[[int]$_.OwningProcess]
                [pscustomobject]@{Name=$n;Detail=($_ | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | ConvertTo-Json -Compress)}
            }
        }
        'Remote Desktop settings'={
            $r=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
            [pscustomobject]@{Name='fDenyTSConnections';Detail=([string]$r.fDenyTSConnections+' (0=allowed, 1=denied; current setting only)')}
        }
    }
    foreach ($key in $probes.Keys) {
        $before=$items.Count
        try {
            & $probes[$key] | ForEach-Object {
                $items.Add([pscustomobject]@{Source=$key;Name=[string]$_.Name;Detail=[string]$_.Detail;ToolNameMatch=(($_.Name+' '+$_.Detail) -match (Get-ToolPattern))})
            }
            $status.Add([pscustomobject]@{Source=$key;Status='Collected';Count=($items.Count-$before);Detail=''})
        } catch { $status.Add([pscustomobject]@{Source=$key;Status='Partial or unavailable';Count=($items.Count-$before);Detail=$_.Exception.Message}) }
    }
    [pscustomobject]@{Items=$items.ToArray();Coverage=$status.ToArray()}
}
function Test-ReviewLocalPath {
    param([string]$Path)
    if ($Path.StartsWith('\\')) {return $false}
    $full=[IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\')) {return $false}
    $drive=New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -eq [IO.DriveType]::Network) {return $false}
    $cursor=$full
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor -ErrorAction Stop) {
            $entry=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {return $false}
        }
        $parent=Split-Path -Path $cursor -Parent
        if ($parent -eq $cursor) {break}
        $cursor=$parent
    }
    return $true
}
function Get-ReviewLocalFiles {
    param([string]$Root,[string]$Filter,[bool]$Recurse)
    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $dir=$pending.Pop()
        foreach ($entry in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)) {
            if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {continue}
            if ($entry.PSIsContainer) {
                if ($Recurse) {$pending.Push($entry.FullName)}
            } elseif ($entry.Name -like $Filter) {$entry}
        }
    }
}
function Copy-ReviewVendorLogs {
    param([string]$Folder,[long]$PerFileLimit=20971520,[long]$TotalLimit=104857600)
    # Known locations only. Files are copied intact, not parsed or filtered by time.
    # User-profile locations refer to the account running this script.
    $locations=@(
        @{Tool='AnyDesk service';Root=(Join-Path $env:ProgramData 'AnyDesk');Filter='*.trace';Recurse=$false}
        @{Tool='AnyDesk service connections';Root=(Join-Path $env:ProgramData 'AnyDesk');Filter='connection_trace.txt';Recurse=$false}
        @{Tool='AnyDesk user';Root=(Join-Path $env:APPDATA 'AnyDesk');Filter='*.trace';Recurse=$false}
        @{Tool='AnyDesk connections';Root=(Join-Path $env:APPDATA 'AnyDesk');Filter='connection_trace.txt';Recurse=$false}
        @{Tool='TeamViewer 64-bit';Root=(Join-Path $env:ProgramFiles 'TeamViewer');Filter='*Logfile*.log';Recurse=$false}
        @{Tool='TeamViewer 64-bit connections';Root=(Join-Path $env:ProgramFiles 'TeamViewer');Filter='Connections_incoming.txt';Recurse=$false}
        @{Tool='TeamViewer user';Root=(Join-Path $env:APPDATA 'TeamViewer');Filter='*.log';Recurse=$false}
        @{Tool='RustDesk user';Root=(Join-Path $env:APPDATA 'RustDesk\log');Filter='*.log';Recurse=$true}
    )
    if (${env:ProgramFiles(x86)}) {
        $locations+=@{Tool='TeamViewer 32-bit';Root=(Join-Path ${env:ProgramFiles(x86)} 'TeamViewer');Filter='*Logfile*.log';Recurse=$false}
        $locations+=@{Tool='TeamViewer 32-bit connections';Root=(Join-Path ${env:ProgramFiles(x86)} 'TeamViewer');Filter='Connections_incoming.txt';Recurse=$false}
    }
    $rows=New-Object 'System.Collections.Generic.List[object]'
    $copyFolder=Join-Path $Folder 'vendor-logs';[void](New-Item -Path $copyFolder -ItemType Directory)
    $total=0L;$index=0
    foreach ($loc in $locations) {
        try {
            if (-not (Test-ReviewLocalPath $loc.Root)) {
                $rows.Add([pscustomobject]@{Tool=$loc.Tool;Source=$loc.Root;Status='Skipped - network or redirected path';Copy='';Bytes=0;Detail='Preserve separately from a local source.'});continue
            }
            if (-not (Test-Path -LiteralPath $loc.Root -ErrorAction Stop)) {
                $rows.Add([pscustomobject]@{Tool=$loc.Tool;Source=$loc.Root;Status='Location not found';Copy='';Bytes=0;Detail='Not evidence of absence; versions and profiles vary.'});continue
            }
            $files=@(Get-ReviewLocalFiles $loc.Root $loc.Filter $loc.Recurse)
            if ($files.Count -eq 0) {$rows.Add([pscustomobject]@{Tool=$loc.Tool;Source=$loc.Root;Status='No matching files';Copy='';Bytes=0;Detail=$loc.Filter})}
            foreach ($f in $files) {
                $row=[pscustomobject]@{Tool=$loc.Tool;Source=$f.FullName;Status='Pending';Copy='';Bytes=$f.Length;Detail=('Last write UTC: '+$f.LastWriteTimeUtc.ToString('o'))}
                if ($f.Length -gt $PerFileLimit -or ($total+$f.Length) -gt $TotalLimit) {$row.Status='Skipped - size limit';$row.Detail+='; 20 MiB/file, 100 MiB total. Preserve separately.'}
                elseif (-not (Test-ReviewLocalPath $f.FullName)) {$row.Status='Skipped - reparse point'}
                else {
                    $index++;$name=('{0:D3}_' -f $index)+$f.Name
                    try {
                        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $copyFolder $name) -ErrorAction Stop
                        $total+=(Get-Item -LiteralPath (Join-Path $copyFolder $name)).Length
                        $row.Status='Copied - unfiltered';$row.Copy='vendor-logs/'+$name
                    } catch {$row.Status='Copy failed';$row.Detail+='; '+$_.Exception.Message}
                }
                $rows.Add($row)
            }
        } catch {$rows.Add([pscustomobject]@{Tool=$loc.Tool;Source=$loc.Root;Status='Unavailable or failed';Copy='';Bytes=0;Detail=$_.Exception.Message})}
    }
    return $rows.ToArray()
}

function Get-ScreenConnectPattern { '(?i)screenconnect|connectwise[ ._-]*control' }
function Get-OtherToolPattern {
    '(?i)(?<![a-z0-9])(?:anydesk|teamviewer|splashtop|rustdesk|logmein|gotoassist|goto.?resolve|bomgar|beyondtrust|netsupport|supremo|ultraviewer|tightvnc|ultravnc|realvnc|tvnserver|winvnc|meshcentral|meshagent|dwagent|dwservice|atera(?:agent|service)?|ninja.?rmm|ninja.?one|screenmeet|remotepc|quickassist|quick assist|msra\.exe|chrome remote desktop|chromoting|remoting_host|tactical.?rmm|level\.io)(?![a-z0-9])'
}
function Read-ReviewBaseline {
    param([string]$Path)
    $default=[pscustomobject]@{ApprovedServerHosts=@();ApprovedInstanceIds=@();ApprovedOperators=@();AllowedHours=[pscustomobject]@{Enabled=$false;StartHour=8;EndHour=18;Days=@('Monday','Tuesday','Wednesday','Thursday','Friday')}}
    if (-not $Path) {return $default}
    if (-not (Test-ReviewLocalPath $Path)) {throw 'Baseline must be a local file without redirected links.'}
    $b=Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $keys=@($b.PSObject.Properties.Name)
    foreach ($k in $keys) {if ($k -notin @('ApprovedServerHosts','ApprovedInstanceIds','ApprovedOperators','AllowedHours')) {throw "Unknown baseline setting: $k"}}
    foreach ($k in @('ApprovedServerHosts','ApprovedInstanceIds','ApprovedOperators')) {
        if ($keys -contains $k) {
            if ($b.$k -isnot [array]) {throw "$k must be a JSON array, even for one value."}
            $values=@($b.$k | ForEach-Object {
                if ($_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_)) {throw "$k contains a blank or non-string value."}
                if ($_ -match '[*?]') {throw "$k uses exact values, not wildcards."}
                $_.Trim()
            })
            $default.$k=$values
        }
    }
    if ($keys -contains 'AllowedHours') {
        $h=$b.AllowedHours
        if ($null -eq $h) {throw 'AllowedHours must be an object.'}
        foreach ($k in @($h.PSObject.Properties.Name)) {if ($k -notin @('Enabled','StartHour','EndHour','Days')) {throw "Unknown AllowedHours setting: $k"}}
        foreach ($k in @('Enabled','StartHour','EndHour','Days')) {if (-not $h.PSObject.Properties[$k]) {throw "Missing AllowedHours.$k"}}
        if ($h.Enabled -isnot [bool] -or $h.StartHour -isnot [long] -and $h.StartHour -isnot [int] -or $h.EndHour -isnot [long] -and $h.EndHour -isnot [int]) {throw 'AllowedHours needs a boolean Enabled and integer hours.'}
        if ($h.StartHour -lt 0 -or $h.EndHour -gt 24 -or $h.StartHour -ge $h.EndHour) {throw 'AllowedHours requires 0 <= StartHour < EndHour <= 24 (same-day hours).'}
        if ($h.Days -isnot [array] -or $h.Days.Count -eq 0) {throw 'AllowedHours.Days must be a nonempty array.'}
        foreach ($day in $h.Days) {if ($day -notin @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')) {throw "Invalid allowed day: $day"}}
        $default.AllowedHours=$h
    }
    foreach ($hostName in $default.ApprovedServerHosts) {if ($hostName -match '[/\\:\s&=]') {throw 'ApprovedServerHosts must contain hostnames or IPv4 addresses, not URLs or ports.'}}
    $default
}
function Get-ScreenConnectSpecs {
    $names=New-Object 'System.Collections.Generic.List[string]'
    $notes=New-Object 'System.Collections.Generic.List[string]'
    try {
        $info=Get-WinEvent -ListLog 'Application' -ErrorAction Stop
        foreach ($name in @($info.ProviderNames)) {if ($name -match (Get-ScreenConnectPattern)) {$names.Add([string]$name)}}
    } catch {$notes.Add('Application provider discovery: '+$_.Exception.Message)}
    try {
        Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application' -ErrorAction Stop | ForEach-Object {
            if ($_.PSChildName -match (Get-ScreenConnectPattern)) {$names.Add([string]$_.PSChildName)}
        }
    } catch {$notes.Add('Registered event-source discovery: '+$_.Exception.Message)}
    if ($names.Count -eq 0) {$notes.Add('No instance-specific source was discovered. Only generic fallback provider names will be queried; custom/unregistered sources can be missed.')}
    $names.Add('ScreenConnect');$names.Add('ScreenConnect Client');$names.Add('ConnectWise Control')
    $specs=New-Object 'System.Collections.Generic.List[object]';$i=0
    foreach ($name in @($names.ToArray() | Sort-Object -Unique)) {
        if ($name -match "['\""<>&]") {$notes.Add('Skipped provider with unsupported query characters: '+$name);continue}
        $i++;$specs.Add([pscustomobject]@{Name=('ScreenConnect-{0:D3}' -f $i);Log='Application';Provider=$name;Ids=@()})
    }
    [pscustomobject]@{Specs=$specs.ToArray();Notes=$notes.ToArray()}
}
function Get-ScreenConnectIdentity {
    param([string]$Text,[hashtable]$Data=@{})
    $instance='';$hostName=''
    if ($Text -match '(?i)(?:ScreenConnect Client|ConnectWise Control)\s*\(([a-z0-9-]{6,80})\)') {$instance=$Matches[1].ToLowerInvariant()}
    $hostName=Get-Field $Data @('ServerHost','RelayHost','ServerHostname','RelayHostname','RelayAddress','ServerAddress')
    if (-not $hostName -and $Text -match '(?im)^\s*(?:Relay Server|Server Host|Relay Host):\s*(\S+)') {$hostName=$Matches[1]}
    if (-not $hostName -and $Text -match '(?i)(?:[?&\s"'']|^)h=([^&\s"''<>]+)') {$hostName=[Uri]::UnescapeDataString($Matches[1])}
    if ($hostName) {
        $hostName=$hostName.Trim().TrimEnd('.').ToLowerInvariant()
        # Parse only; never resolve DNS or contact the host.
        if ($hostName -match '^[a-z][a-z0-9+.-]*://') {try {$hostName=([uri]$hostName).DnsSafeHost.ToLowerInvariant()} catch {$hostName=''}}
    }
    [pscustomobject]@{InstanceId=$instance;ServerHost=$hostName}
}
function Add-ScreenConnectAnalysis {
    param([object[]]$Events,$Baseline)
    foreach ($e in $Events) {
        $d=@{};$parsed=$e.Data | ConvertFrom-Json
        foreach ($p in $parsed.PSObject.Properties) {$d[$p.Name]=[string]$p.Value}
        $text=(@($d.Values) -join "`n")+"`n"+$e.Message
        $isSC=($e.Provider -match (Get-ScreenConnectPattern))
        $mentions=(($e.Provider+' '+$text) -match (Get-ScreenConnectPattern))
        $identity=Get-ScreenConnectIdentity ($e.Provider+"`n"+$text) $d
        $kind='';$basis='';$operator='';$operatorBasis='';$role='Unknown'
        $reasons=New-Object 'System.Collections.Generic.List[string]'
        if ($e.Category -eq 'Review') {$reasons.Add($e.Meaning)}
        if ($isSC) {
            $e.Category='ScreenConnect activity';$e.Meaning='ScreenConnect is expected. This local event needs interpretation; installation alone is not an alert.';$reasons.Clear()
            $kind='Unclassified';$basis='No supported action text; raw evidence retained. Event IDs alone are not interpreted across versions.'
            $explicit=Get-Field $d @('EventType','Action','ActivityType')
            $roleValue=Get-Field $d @('ProcessType','ConnectionProcessType','Role')
            if ($explicit -match '^(?i:HostConnected|HostDisconnected)$') {$role='Host'}
            if ($roleValue -match '^(?i:host|technician|operator)$') {$role='Host'}
            elseif ($roleValue -match '^(?i:guest|relay|service)$') {$role='Guest/relay'}
            # Explicit role fields take precedence over English wording.
            if ($role -eq 'Unknown') {
                if ($text -match '(?i)\b(?:guest|relay|server)\s+(?:re)?connect(?:ed|ion)|\bconnect(?:ed|ion)\s+to\s+(?:the\s+)?(?:relay|server)\b') {$role='Guest/relay'}
                elseif ($text -match '(?i)\bhost\s+(?:user\s+)?(?:connected|disconnected)\b|\b(?:host|technician|operator)\s+[''"][^''"\r\n]+[''"]\s+(?:connected|disconnected)\b') {$role='Host'}
            }
            if ($explicit -match '^(?i:Disconnected|HostDisconnected)$' -or $text -match '(?i)\bdisconnected\b') {$kind='Disconnect';$basis='Structured action or English disconnect text'}
            elseif ($explicit -match '^(?i:Connected|HostConnected)$' -or ($text -match '(?i)\bconnected\b' -and $text -notmatch '(?i)\bnot\s+connected\b|\bnever\s+connected\b|\bfailed\s+to\s+connect')) {$kind='Connect';$basis='Structured action or English connect text'}
            if ($explicit -match '^(?i:RanCommand|ExecutedCommand|ProcessedCommand|QueuedCommand)$' -or $text -match '(?i)\bexecuted command\b|\bran command\b|\bqueued command\b') {$kind='Command';$reasons.Add('ScreenConnect command activity; confirm it matches an authorized support task. A command length is not the command content.')}
            if ($explicit -match '^(?i:SentFiles|CopiedFiles|TransferredFiles|RanFiles|QueuedTool|ProcessedTool|QueuedElevatedTool)$' -or $text -match '(?i)\btransferred files?\b|\bsent files?\b|\bcopied files?\b|\b(?:queued|processed) (?:elevated )?tool\b') {$kind='File/tool activity';$reasons.Add('ScreenConnect file/tool activity; confirm direction, destination and purpose in server audit history.')}
            if ($text -match '(?i)backstage|WindowsBackstageShell') {$kind='Backstage';$reasons.Add('Backstage-related activity; this can be legitimate administration and may occur without visible desktop interaction.')}
            if ($text -match '(?i)\b(?:Exception|failed|unreachable|unable to|timed out|aborted|forcibly closed)\b' -and $kind -in @('Connect','Disconnect')) {$kind='Connectivity error';$basis='Error wording takes precedence over the substring connected.';$role='Unknown'}
            if ($kind -in @('Connect','Disconnect') -and $role -eq 'Guest/relay') {$kind='Relay/guest connection';$basis+='; guest/relay role, not a host-operator session.'}
            $operator=Get-Field $d @('HostUserName','OperatorName','TechnicianName','Operator','Technician')
            if ($operator) {$operatorBasis='Explicit operator/technician field'}
            elseif ($role -eq 'Host') {
                $operator=Get-Field $d @('UserName','User','HostName','Name')
                if ($operator) {$operatorBasis='User/name field on a host-role event'}
                elseif ($text -match '(?i)\b(?:host|technician|operator)\s+[''"]([^''"\r\n]+)[''"]\s+(?:connected|disconnected)\b') {$operator=$Matches[1];$operatorBasis='Quoted host/operator name in English action text'}
            }
            # Legacy client messages may contain a recorded display name followed
            # by Connected/Disconnected (shown in primary incident-response research).
            # Preserve that name as a candidate; do not turn it into a verified role.
            if (-not $operator -and $kind -in @('Connect','Disconnect') -and $role -eq 'Unknown') {
                foreach ($line in @($text -split "`r?`n")) {
                    if ($line.Trim() -match '^(.{1,200}?)\s+(?i:Connected|Disconnected)[.!]?$') {
                        $candidate=$Matches[1].Trim()
                        if ($candidate -notmatch '(?i)\b(?:guest|relay|server|service|client|network|socket|connection|not|failed)\b') {
                            $operator=$candidate;$operatorBasis='Display-name candidate before connection action; host role not verified.';$role='Host candidate';break
                        }
                    }
                }
            }
            if ($kind -in @('Connect','Disconnect') -and $role -eq 'Host') {$e.Meaning='Host-role ScreenConnect session activity recorded; verify the operator and support purpose.'}
            elseif ($kind -eq 'Relay/guest connection') {$e.Category='Context';$e.Meaning='Background/guest/relay connectivity; this does not establish a technician controlling the computer.'}
            elseif ($kind -in @('Connect','Disconnect')) {$e.Meaning='Connection activity recorded, but host versus background role is not established.'}
            if ($operator -and @($Baseline.ApprovedOperators).Count -gt 0 -and $operator -notin $Baseline.ApprovedOperators) {$reasons.Add('Recorded operator/name candidate is outside your exact approved-operator list; verify attribution in the source.')}
            if ($kind -ne 'Relay/guest connection' -and $kind -ne 'Unclassified' -and $Baseline.AllowedHours.Enabled) {
                $local=([datetime]::Parse($e.TimeUtc)).ToLocalTime();$h=$Baseline.AllowedHours
                if ($local.DayOfWeek.ToString() -notin $h.Days -or $local.Hour -lt $h.StartHour -or $local.Hour -ge $h.EndHour) {$reasons.Add('Activity timestamp is outside your configured allowed local days/hours.')}
            }
        } elseif ($mentions) {
            # Suppress a product-name-only heuristic, never suppress actual changes.
            $change=($e.EventId -in @(7040,7045,1033,1034,11707,11724,4697,4698,4702,1102,104,4719,4720,4722,4732,1116,1117,5001,5007))
            if ($change) {$reasons.Add('ScreenConnect-related change or security event during the selected window; expected software does not exempt changes from review.')}
            elseif ($e.Category -eq 'Context') {$e.Meaning+=' ScreenConnect is expected; its name alone is not an alert.'}
            if ($e.EventId -in @(4688,1) -and $text -match '(?i)ScreenConnect\.WindowsBackstageShell\.exe') {$kind='Backstage process';$reasons.Add('A Backstage shell process was recorded during the selected window; verify support purpose and operator in server history.')}
            $parent=Get-Field $d @('ParentProcessName','CreatorProcessName','ParentImage')
            if ($e.EventId -in @(4688,1) -and $parent -match (Get-ScreenConnectPattern)) {$reasons.Add('A process was launched directly by a ScreenConnect-named parent. Confirm the command and authorization; this is stronger than timestamp proximity.')}
        }
        if ($mentions) {
            if (@($Baseline.ApprovedInstanceIds).Count -gt 0 -and $identity.InstanceId -and $identity.InstanceId -notin $Baseline.ApprovedInstanceIds) {$reasons.Add('Instance ID differs from your approved list.')}
            if (@($Baseline.ApprovedServerHosts).Count -gt 0 -and $identity.ServerHost -and $identity.ServerHost -notin @($Baseline.ApprovedServerHosts | ForEach-Object {$_.TrimEnd('.').ToLowerInvariant()})) {$reasons.Add('Server/relay hostname differs from your exact approved list.')}
        }
        if (($text -match (Get-OtherToolPattern)) -and $e.ToolNameMatch) {$reasons.Add('Another remote-access tool name was recorded; verify whether it is expected in your environment.')}
        if($isSC){$approvedState=Get-V3ApprovedState $e $Baseline;if($approvedState.Known){$reasons.Clear();$e.Category='Context';$e.Meaning='Known approved ScreenConnect instance communication; informational, not a suspicious-access finding.'}}
        if ($reasons.Count -gt 0) {$e.Category='Review'}
        $e | Add-Member NoteProperty IsScreenConnect $isSC -Force
        $e | Add-Member NoteProperty ScreenConnectRelated $mentions -Force
        $e | Add-Member NoteProperty Activity $kind -Force
        $e | Add-Member NoteProperty ActivityBasis $basis -Force
        $e | Add-Member NoteProperty Role $role -Force
        $e | Add-Member NoteProperty Operator $operator -Force
        $e | Add-Member NoteProperty OperatorBasis $operatorBasis -Force
        $e | Add-Member NoteProperty ConnectionId (Get-Field $d @('ConnectionID','ConnectionId','HostConnectionId')) -Force
        $e | Add-Member NoteProperty SessionId (Get-Field $d @('SessionID','SessionId')) -Force
        $e | Add-Member NoteProperty InstanceId $identity.InstanceId -Force
        $e | Add-Member NoteProperty ServerHost $identity.ServerHost -Force
        $e | Add-Member NoteProperty ReviewReasons (($reasons.ToArray() | Select-Object -Unique) -join ' | ') -Force
        $e | Add-Member NoteProperty NearbyScreenConnect '' -Force
    }
    # Find only the nearest neighboring records in a sorted index; avoid quadratic
    # scans on busy logs. Proximity is explicitly not attribution or causation.
    $sc=@($Events | Where-Object {$_.IsScreenConnect -and $_.Activity -ne 'Relay/guest connection'} | Sort-Object TimeUtc)
    foreach ($e in @($Events | Where-Object {$_.Category -eq 'Review' -and -not $_.IsScreenConnect})) {
        $t=([datetime]::Parse($e.TimeUtc)).ToUniversalTime();$lo=0;$hi=$sc.Count
        while ($lo -lt $hi) {$mid=[int][math]::Floor(($lo+$hi)/2);if ([datetime]::Parse($sc[$mid].TimeUtc).ToUniversalTime() -lt $t) {$lo=$mid+1}else{$hi=$mid}}
        $near=@(foreach ($j in @(($lo-1),$lo,($lo+1))) {
            if ($j -ge 0 -and $j -lt $sc.Count -and [math]::Abs(([datetime]::Parse($sc[$j].TimeUtc).ToUniversalTime()-$t).TotalSeconds) -le 300) {
                $n=$sc[$j];$n.Log+'#'+$n.RecordId+' '+$n.TimeLocal+' '+$n.Activity
            }
        })
        if ($near.Count) {$e.NearbyScreenConnect=($near -join ' | ')+' (within 5 minutes; timing only, not operator attribution)'}
    }
    return $Events
}
function Get-ScreenConnectSessions {
    param([object[]]$Events)
    $rows=New-Object 'System.Collections.Generic.List[object]';$groups=@{}
    foreach ($e in @($Events | Where-Object {$_.IsScreenConnect -and $_.Activity -in @('Connect','Disconnect')} | Sort-Object TimeUtc,RecordId)) {
        $row=[pscustomobject][ordered]@{Provider=$e.Provider;Operator=$e.Operator;ConnectionId=$e.ConnectionId;SessionId=$e.SessionId;StartUtc='';EndUtc='';DurationMinutes='';Status='';Evidence=($e.Log+'#'+$e.RecordId);Role=$e.Role}
        # Never pair solely on provider, endpoint SessionId, IP, or guessed position.
        $key=''
        if ($e.Role -eq 'Host' -and $e.ConnectionId) {$key=ConvertTo-Json -InputObject @($e.Provider,'connection',$e.ConnectionId,$e.Operator) -Compress}
        elseif ($e.Role -eq 'Host' -and $e.Operator -and $e.SessionId) {$key=ConvertTo-Json -InputObject @($e.Provider,'session/operator',$e.SessionId,$e.Operator) -Compress}
        if (-not $key) {
            if ($e.Activity -eq 'Connect') {$row.StartUtc=$e.TimeUtc}else{$row.EndUtc=$e.TimeUtc}
            $row.Status='Unpaired: role or connection/operator identifiers insufficient; no duration inferred.';$rows.Add($row);continue
        }
        if (-not $groups.ContainsKey($key)) {$groups[$key]=[pscustomobject]@{Open=$null;Ambiguous=$false}}
        $g=$groups[$key]
        if ($e.Activity -eq 'Connect') {
            $row.StartUtc=$e.TimeUtc;$row.Status='Start only: end outside selected window, missing, or session ongoing.'
            if ($null -ne $g.Open -or $g.Ambiguous) {
                if ($null -ne $g.Open) {$g.Open.Status='Ambiguous overlapping/repeated starts; duration not inferred.'}
                $row.Status='Ambiguous overlapping/repeated starts; duration not inferred.';$g.Ambiguous=$true
            }
            $rows.Add($row);$g.Open=$row
        } elseif ($null -ne $g.Open -and -not $g.Ambiguous) {
            $g.Open.EndUtc=$e.TimeUtc;$g.Open.DurationMinutes=[math]::Round(([datetime]::Parse($e.TimeUtc).ToUniversalTime()-[datetime]::Parse($g.Open.StartUtc).ToUniversalTime()).TotalMinutes,2)
            $g.Open.Status='Candidate interval from matching host-role records; confirm with server audit history.';$g.Open.Evidence+='; '+$e.Log+'#'+$e.RecordId;$g.Open=$null
        } else {
            $row.EndUtc=$e.TimeUtc;$row.Status='End only or ambiguous: start outside selected window or unavailable; no duration inferred.';$rows.Add($row)
        }
    }
    $rows.ToArray()
}
function Add-InventoryExpectations {
    param($Inventory,$Baseline)
    $instances=New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in $Inventory.Items) {
        $sc=(($item.Name+' '+$item.Detail) -match (Get-ScreenConnectPattern));$status='Context';$reason=''
        $text=$item.Name+' '+$item.Detail
        try {$detail=$item.Detail | ConvertFrom-Json;$text=$item.Name;foreach ($p in $detail.PSObject.Properties) {$text+=' '+[string]$p.Value}}catch{}
        $id=Get-ScreenConnectIdentity $text
        if ($sc) {
            $status='Expected ScreenConnect';$reason='Product expected on these computers; name alone is not an alert. '
            if (-not $id.ServerHost) {$reason+='No server/relay hostname observed here, so approved-host membership cannot be checked for this item. '}
            elseif (@($Baseline.ApprovedServerHosts).Count -gt 0 -and $id.ServerHost -in @($Baseline.ApprovedServerHosts | ForEach-Object {$_.TrimEnd('.').ToLowerInvariant()})) {$reason+='Observed configured host matches your list; this is not a cryptographic identity check. '}
            if ($item.Source -eq 'Services' -and $id.InstanceId) {$instances.Add($id.InstanceId)}
            if (@($Baseline.ApprovedInstanceIds).Count -gt 0 -and $id.InstanceId -and $id.InstanceId -notin $Baseline.ApprovedInstanceIds) {$status='Review current configuration';$reason='Current instance ID differs from approved list; not evidence of when it was installed.'}
            if (@($Baseline.ApprovedServerHosts).Count -gt 0 -and $id.ServerHost -and $id.ServerHost -notin @($Baseline.ApprovedServerHosts | ForEach-Object {$_.TrimEnd('.').ToLowerInvariant()})) {$status='Review current configuration';$reason+=' Current server/relay hostname differs from exact approved list.'}
        }
        if (($item.Name+' '+$item.Detail) -match (Get-OtherToolPattern)) {$status='Review current software';$reason+=' Other remote-access tool name matched; current presence only, verify whether approved.'}
        $item | Add-Member NoteProperty Expectation $status -Force
        $item | Add-Member NoteProperty Reason $reason -Force
        $item | Add-Member NoteProperty InstanceId $id.InstanceId -Force
        $item | Add-Member NoteProperty ServerHost $id.ServerHost -Force
    }
    $distinct=@($instances.ToArray() | Sort-Object -Unique)
    $notes=@('Current inventory is not filtered to the selected historical window. Hostnames are compared only where explicitly recorded; missing hostnames are not assumed approved.')
    if (@($Baseline.ApprovedInstanceIds).Count -eq 0) {$notes+='No instance-ID allowlist is configured; instance ownership is not verified.'}
    if (@($Baseline.ApprovedOperators).Count -eq 0) {$notes+='No operator allowlist is configured; recorded operator names are shown without an unauthorized-operator verdict.'}
    if (-not $Baseline.AllowedHours.Enabled) {$notes+='Allowed-hours checking is disabled; no off-hours verdict is inferred.'}
    if ($distinct.Count -gt 1) {$notes+='Multiple distinct ScreenConnect service instance IDs are present now. They may be legitimate; verify each against your deployment. This is a current-state finding.'}
    if (@($Baseline.ApprovedServerHosts).Count -eq 0 -and @($Baseline.ApprovedInstanceIds).Count -eq 0) {$notes+='No approved server/instance baseline supplied: this report cannot determine whether a ScreenConnect deployment belongs to your organization.'}
    [pscustomobject]@{Items=$Inventory.Items;Coverage=$Inventory.Coverage;Notes=$notes;InstanceIds=$distinct}
}

function Encode-Html { param($Value) [System.Net.WebUtility]::HtmlEncode([string]$Value) }
function Get-ReviewHtml {
    param($Meta,[object[]]$Events,[object[]]$Coverage,$Inventory,[int]$DisplayLimit,[object[]]$VendorLogs = @())
    $sb=New-Object Text.StringBuilder
    [void]$sb.Append(@'
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Remote access evidence review</title>
<style>body{font:15px/1.5 system-ui,Segoe UI,sans-serif;background:#f4f6f8;color:#172b3a;margin:0}main{max-width:1250px;margin:auto;padding:28px}h1{margin:0;font-size:29px}h2{margin-top:32px}p{max-width:1000px}section,.box{background:white;border:1px solid #dce2e7;border-radius:8px;padding:18px;margin:16px 0}.notice{border-left:5px solid #b57413}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;border-bottom:1px solid #dce2e7;padding:9px;vertical-align:top;overflow-wrap:anywhere}th{background:#edf2f6}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 Consolas,monospace;max-height:400px;overflow:auto}.scroll{overflow:auto}input,select,button{font:inherit;padding:8px;margin:4px;border:1px solid #a9b5c0;border-radius:4px}input{width:min(450px,90%)}summary{cursor:pointer}.pill{display:inline-block;padding:3px 8px;background:#edf2f6;border-radius:4px}.cards{display:flex;gap:12px;flex-wrap:wrap}.cards div{background:white;padding:15px;border:1px solid #dce2e7;border-radius:8px;min-width:140px}.cards strong{display:block;font-size:25px}.muted{color:#4c6071}.gap{background:#fff4dc}a{color:#135da0}@media print{input,select,button{display:none}main{padding:0}details pre{max-height:none}.scroll{overflow:visible}section{break-inside:auto}}
</style></head><body><main><h1>Remote access evidence review</h1>
'@)
    [void]$sb.Append('<p><b>'+ (Encode-Html $Meta.Computer) +'</b> | Collected '+(Encode-Html $Meta.CollectedLocal)+'</p>')
    [void]$sb.Append('<p>Requested window: <b>'+(Encode-Html $Meta.StartLocal)+'</b> through <b>'+(Encode-Html $Meta.EndLocal)+'</b> (end excluded). Time zone: '+(Encode-Html $Meta.TimeZone)+'.<br>UTC: '+(Encode-Html $Meta.StartUtc)+' to '+(Encode-Html $Meta.EndUtc)+'.</p>')
    [void]$sb.Append('<div class="box notice"><b>This report does not determine whether a computer was compromised.</b> Remote access can be authorized. Missing events or a lack of name matches cannot rule out access. This is an evidence collector, not an antivirus scan. Run no cleanup based only on these indicators.</div>')
    $remote=@($Events | Where-Object {$_.Category -eq 'Remote access'}).Count
    $review=@($Events | Where-Object {$_.Category -eq 'Review'}).Count
    $tools=@($Inventory.Items | Where-Object {$_.ToolNameMatch}).Count
    $gaps=@($Coverage | Where-Object {$_.Status -match 'Partial|Unavailable' -or $_.Enabled -eq 'False' -or $_.WindowCoverage -like 'Oldest*' -or $_.Evtx -like 'FAILED*'}).Count
    [void]$sb.Append("<div class='cards'><div><strong>$remote</strong>Remote-access events</div><div><strong>$review</strong>Events to review</div><div><strong>$tools</strong>Current tool-name matches</div><div><strong>$gaps</strong>Log sources with gaps</div></div>")
    [void]$sb.Append('<p class="muted">Counts refer to collected events/items, not unique people or sessions. Several events can describe the same activity. Current inventory is a collection-time snapshot and is not filtered to the historical window.</p><h2>Collection coverage</h2><p>Read this before interpreting an empty timeline. Retention dates describe the entire log, not just selected event IDs. Disabled logs and past audit settings cannot be reconstructed by this script.</p><section class="scroll"><table><tr><th>Source</th><th>Status / rows</th><th>Retention and coverage</th><th>EVTX / details</th></tr>')
    foreach ($c in $Coverage) {
        [void]$sb.Append('<tr><td>'+(Encode-Html $c.Source)+'<br><small>'+(Encode-Html $c.Log)+'</small></td><td>'+(Encode-Html $c.Status)+'<br>Rows: '+$c.Collected+'<br>Enabled now: '+(Encode-Html $c.Enabled)+'</td><td>Oldest UTC: '+(Encode-Html $c.OldestRetainedUtc)+'<br>Newest UTC: '+(Encode-Html $c.NewestRetainedUtc)+'<br>'+(Encode-Html $c.WindowCoverage)+'</td><td>'+(Encode-Html $c.Evtx)+'<br>'+(Encode-Html $c.Detail)+'</td></tr>')
    }
    [void]$sb.Append('</table></section><h2>Event timeline</h2>')
    $shown=@($Events | Sort-Object @{Expression={if ($_.Category -eq 'Review') {0} elseif ($_.IsScreenConnect) {1} else {2}}},@{Expression='TimeUtc';Descending=$true} | Select-Object -First $DisplayLimit)
    [void]$sb.Append('<p>Showing '+$shown.Count+' of '+$Events.Count+' collected events, newest first. Search and category filters apply only to these displayed rows. Use events.csv / events.json for all collected records. EVTX exports may contain more records if a query reached its limit.</p><label>Search <input id="search" type="search" placeholder="Account, IP, program, event ID..."></label><label>Category <select id="category"><option value="">All categories</option><option>Remote access</option><option>Review</option><option>Context</option></select></label><span id="count" aria-live="polite"></span><section class="scroll"><table id="timeline"><thead><tr><th>Local time / event</th><th>Interpretation</th><th>Account / address</th><th>Evidence</th></tr></thead><tbody>')
    foreach ($e in $shown) {
        [void]$sb.Append('<tr data-category="'+(Encode-Html $e.Category)+'"><td>'+(Encode-Html $e.TimeLocal)+'<br><b>'+$e.EventId+'</b> / '+(Encode-Html $e.Source)+'<br>Record '+(Encode-Html $e.RecordId)+'</td><td><span class="pill">'+(Encode-Html $e.Category)+'</span><p>'+(Encode-Html $e.Meaning)+'</p></td><td>'+(Encode-Html $e.User)+'<br>'+(Encode-Html $e.Address)+'<br>Logon type: '+(Encode-Html $e.LogonType)+'<br>Session/logon: '+(Encode-Html $e.SessionOrLogonId)+'</td><td><details><summary>Show event details</summary><pre>'+(Encode-Html ($e.Provider+"`nUTC: "+$e.TimeUtc+"`n"+$e.Data+"`n"+$e.Message+"`n"+$e.RawXml))+'</pre></details></td></tr>')
    }
    [void]$sb.Append('</tbody></table></section><h2>Current remote-tool name matches</h2><p>Present now, not proof of installation or use during the requested period. Portable, renamed, browser-based, removed, or unknown tools may be missed. Full inventories are in inventory.json and inventory.csv. Installed-app lists cover machine-wide entries and the account running this script; they do not enumerate every user profile.</p><section class="scroll"><table><tr><th>Source</th><th>Name</th><th>Current details</th></tr>')
    foreach ($item in @($Inventory.Items | Where-Object {$_.ToolNameMatch})) {
        [void]$sb.Append('<tr><td>'+(Encode-Html $item.Source)+'</td><td>'+(Encode-Html $item.Name)+'</td><td><pre>'+(Encode-Html $item.Detail)+'</pre></td></tr>')
    }
    [void]$sb.Append('</table></section><h2>Current inventory coverage</h2><section class="scroll"><table><tr><th>Source</th><th>Status</th><th>Rows</th><th>Details</th></tr>')
    foreach ($s in $Inventory.Coverage) { [void]$sb.Append('<tr><td>'+(Encode-Html $s.Source)+'</td><td>'+(Encode-Html $s.Status)+'</td><td>'+ $s.Count+'</td><td>'+(Encode-Html $s.Detail)+'</td></tr>') }
    [void]$sb.Append('</table></section><h2>Vendor log copies (not date-filtered)</h2><p>Known AnyDesk, TeamViewer and RustDesk locations only, covering system locations and the account running this script. Copied text logs may span dates outside the requested period; inspect their timestamps manually. Other profiles, products, custom paths and rotated files require separate collection. Limits: 20 MiB/file, 100 MiB total. Links and junctions are skipped. Live files can change during copying.</p><section class="scroll"><table><tr><th>Tool / source</th><th>Status</th><th>Saved copy / details</th></tr>')
    foreach ($v in $VendorLogs) {
        [void]$sb.Append('<tr><td>'+(Encode-Html $v.Tool)+'<br>'+(Encode-Html $v.Source)+'</td><td>'+(Encode-Html $v.Status)+'</td><td>'+(Encode-Html $v.Copy)+'<br>'+(Encode-Html $v.Detail)+'</td></tr>')
    }
    [void]$sb.Append(@'
</table></section><h2>How to read the evidence</h2><section><ul><li>4624 type 10 is a successful RemoteInteractive logon; type 3 is network access and does not establish screen control.</li><li>Correlate time, account, source address, logon ID and session ID across RDP logs. Authentication alone is not a completed interactive session.</li><li>Quick Assist, AnyDesk and other support tools may not generate RDP logons. This script does not parse every vendor's proprietary session logs; preserve those separately.</li><li>PowerShell and Sysmon history exist only if the relevant recording was already enabled. Installing or enabling logging now cannot recover past activity.</li><li>A public IP or account name does not establish the human operator's identity. VPNs, gateways, shared accounts and local infrastructure can obscure attribution.</li><li>Source clocks may be wrong. This report uses the computer's current time-zone rules. Daylight-saving boundary inputs are rejected when ambiguous or invalid.</li><li>Collection itself creates normal Windows activity. Some late-window events or current process/connection entries may belong to this collector. Collection start is recorded in metadata.json.</li><li>Keep the whole folder private: command lines, scripts, account names and addresses may contain sensitive information. SHA-256 hashes support later integrity checks; they do not authenticate the original source.</li></ul></section>
<script>const input=document.getElementById('search'), select=document.getElementById('category');function filter(){let n=0;const q=input.value.toLowerCase();document.querySelectorAll('#timeline tbody tr').forEach(r=>{const ok=(!select.value||r.dataset.category===select.value)&&r.textContent.toLowerCase().includes(q);r.hidden=!ok;if(ok)n++;});document.getElementById('count').textContent=n+' rows visible';}input.addEventListener('input',filter);select.addEventListener('change',filter);filter();</script></main></body></html>
'@)
    $sb.ToString()
}
function Get-V2Html {
    param($Meta,[object[]]$Events,[object[]]$Coverage,$Inventory,[int]$DisplayLimit,[object[]]$VendorLogs,[object[]]$Sessions,$Baseline,[string[]]$DiscoveryNotes)
    $html=Get-ReviewHtml $Meta $Events $Coverage $Inventory $DisplayLimit $VendorLogs
    $intro=New-Object Text.StringBuilder
    [void]$intro.Append('<div class="box"><b>ScreenConnect is expected software on these computers.</b> Its presence and background connectivity are not treated as suspicious. Session activity and review reasons below apply to the selected window. Current configuration appears separately. "Review" is not a compromise verdict.</div>')
    [void]$intro.Append('<h2>ScreenConnect session activity</h2><p>Local records can show a host joining, leaving, commands or file/tool operations. Unknown versions, localization, missing messages or identifiers remain unclassified or unpaired. Background relay/guest connections are excluded from session intervals. Start/end pairs are candidates, not verified technician identity or authorization. Sessions crossing the window boundary may appear only as a start or end.</p>')
    $hostCount=@($Events | Where-Object {$_.IsScreenConnect -and $_.Role -eq 'Host' -and $_.Activity -eq 'Connect'}).Count
    $unknown=@($Events | Where-Object {$_.IsScreenConnect -and $_.Activity -eq 'Unclassified'}).Count
    [void]$intro.Append('<p><b>'+$hostCount+'</b> host-role connection records; <b>'+$Sessions.Count+'</b> candidate/unpaired interval rows; <b>'+$unknown+'</b> unclassified ScreenConnect records. Counts are not unique sessions.</p>')
    foreach ($note in $DiscoveryNotes) {[void]$intro.Append('<p class="box notice">'+(Encode-Html $note)+'</p>')}
    [void]$intro.Append('<section class="scroll"><table id="sessions"><tr><th>Operator / source</th><th>Start UTC</th><th>End UTC / minutes</th><th>Status / evidence</th></tr>')
    foreach ($s in @($Sessions | Select-Object -First $DisplayLimit)) {
        [void]$intro.Append('<tr><td>'+(Encode-Html $s.Operator)+'<br>'+(Encode-Html $s.Provider)+'<br>Connection: '+(Encode-Html $s.ConnectionId)+'</td><td>'+(Encode-Html $s.StartUtc)+'</td><td>'+(Encode-Html $s.EndUtc)+'<br>'+(Encode-Html $s.DurationMinutes)+'</td><td>'+(Encode-Html $s.Status)+'<br>'+(Encode-Html $s.Evidence)+'</td></tr>')
    }
    [void]$intro.Append('</table></section><p>Showing up to '+$DisplayLimit+' interval rows. Full interval data is in screenconnect-sessions.json/.csv.</p><h2>Activity and changes needing review</h2><p>Review reasons are explicit rules, not a statistical anomaly score. Command/file operations can be normal support work. Five-minute proximity is context only and does not prove ScreenConnect caused a Windows change.</p><label>Search review reasons <input id="reviewSearch" type="search" placeholder="Operator, hostname, command, account..."></label><section class="scroll"><table id="reviewFindings"><thead><tr><th>Local time / event</th><th>Reason</th><th>ScreenConnect context</th><th>Evidence</th></tr></thead><tbody>')
    $review=@($Events | Where-Object {$_.Category -eq 'Review'} | Sort-Object TimeUtc -Descending)
    foreach ($e in @($review | Select-Object -First $DisplayLimit)) {
        [void]$intro.Append('<tr><td>'+(Encode-Html $e.TimeLocal)+'<br>'+$e.EventId+' / '+(Encode-Html $e.Log)+'#'+$e.RecordId+'</td><td>'+(Encode-Html $e.ReviewReasons)+'</td><td>Activity: '+(Encode-Html $e.Activity)+'<br>Operator: '+(Encode-Html $e.Operator)+'<br>Instance: '+(Encode-Html $e.InstanceId)+'<br>Server: '+(Encode-Html $e.ServerHost)+'<br>'+(Encode-Html $e.NearbyScreenConnect)+'</td><td><details><summary>Show original evidence</summary><pre>'+(Encode-Html ($e.Data+"`n"+$e.Message+"`n"+$e.RawXml))+'</pre></details></td></tr>')
    }
    [void]$intro.Append('</tbody></table></section><p>Showing '+[math]::Min($review.Count,$DisplayLimit)+' of '+$review.Count+' review records. Full findings are in review-findings.json/.csv. No review records does not establish absence of access.</p><h2>ScreenConnect baseline and current deployment</h2><p>Empty approved lists mean "not checked," not "approved." No default support hours or approved operators are assumed. Baseline matching is exact and case-insensitive; no DNS lookups are performed.</p><section><pre>'+(Encode-Html ($Baseline | ConvertTo-Json -Depth 8))+'</pre>')
    foreach ($note in $Inventory.Notes) {[void]$intro.Append('<p>'+(Encode-Html $note)+'</p>')}
    [void]$intro.Append('</section><section class="scroll"><table><tr><th>Current source / name</th><th>Assessment</th><th>Instance / server</th></tr>')
    foreach ($i in @($Inventory.Items | Where-Object {$_.Expectation -ne 'Context'})) {
        [void]$intro.Append('<tr><td>'+(Encode-Html $i.Source)+'<br>'+(Encode-Html $i.Name)+'</td><td>'+(Encode-Html $i.Expectation)+'<br>'+(Encode-Html $i.Reason)+'</td><td>'+(Encode-Html $i.InstanceId)+'<br>'+(Encode-Html $i.ServerHost)+'</td></tr>')
    }
    [void]$intro.Append('</table></section><p>Server audit history is normally the stronger source for technician identity and recorded actions. This offline endpoint collector does not connect to your ScreenConnect server or import its reports. Preserve your server-side Host Session Connections and command/tool reports separately.</p>')
    $html=$html.Replace('<h2>Collection coverage</h2>',$intro.ToString()+'<h2>Collection coverage</h2>')
    $html=$html.Replace('</style>','#reviewFindings th:first-child,#reviewFindings td:first-child{min-width:145px}#reviewFindings th:last-child,#reviewFindings td:last-child{min-width:100px}#sessions th,#sessions td{min-width:150px}</style>')
    $html=$html.Replace('<title>Remote access evidence review</title>','<title>Remote access evidence review v2</title>').Replace('<h1>Remote access evidence review</h1>','<h1>Remote access evidence review v2</h1>')
    $html=$html.Replace('<option>Remote access</option>','<option>ScreenConnect activity</option><option>Remote access</option>')
    $html=$html.Replace('Current tool-name matches','Current remote-tool items (includes expected)')
    $html=$html.Replace('<h2>Event timeline</h2>','<h2>Full event timeline (review and ScreenConnect rows first)</h2>')
    $html=$html.Replace('collected events, newest first.','collected events, ordered by review priority then time.')
    $html=$html.Replace('<script>const input=', '<script>document.getElementById("reviewSearch").addEventListener("input",function(){const q=this.value.toLowerCase();document.querySelectorAll("#reviewFindings tbody tr").forEach(r=>{r.hidden=!r.textContent.toLowerCase().includes(q);});});const input=')
    $html
}

function Save-ReviewCsv {
    param([object[]]$Rows,[string]$Path,[string[]]$Columns)
    # Excel treats formula-like cells as executable formulas. Prefix only the CSV
    # representation; JSON/XML preserve the original data unchanged.
    if ($Rows.Count -eq 0) { Set-Content -LiteralPath $Path -Value (($Columns | ForEach-Object {'"'+$_+'"'}) -join ',') -Encoding UTF8;return }
    $Rows | ForEach-Object {
        $safe=[ordered]@{}
        foreach ($column in $Columns) {
            $value=[string]$_.PSObject.Properties[$column].Value
            if ($value -match '^\s*[=+@-]') {$value="'"+$value}
            $safe[$column]=$value
        }
        [pscustomobject]$safe
    } | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
}
function Get-NetworkRecord {
    param([string]$TimeUtc,[string]$Source,[hashtable]$Data,[string]$Evidence,[string]$Raw)
    $direction='Unknown';$result='Recorded';$program='';$pidValue=''
    if ($Source -eq 'Firewall text') {
        $rawDirection=Get-Field $Data @('path','direction')
        if ($rawDirection -eq 'SEND') {$direction='Outbound'} elseif ($rawDirection -eq 'RECEIVE') {$direction='Inbound'}
        $result=Get-Field $Data @('action');$program=Get-Field $Data @('application','program');$pidValue=Get-Field $Data @('pid','process-id')
        $src=Get-Field $Data @('src-ip');$dst=Get-Field $Data @('dst-ip');$sp=Get-Field $Data @('src-port');$dp=Get-Field $Data @('dst-port')
    } else {
        $rawDirection=Get-Field $Data @('Direction','Initiated')
        if ($rawDirection -in @('%%14593','Outbound','true')) {$direction='Outbound'}
        elseif ($rawDirection -in @('%%14592','Inbound','false')) {$direction='Inbound'}
        $program=Get-Field $Data @('Application','Image');$pidValue=Get-Field $Data @('ProcessID','ProcessId')
        $src=Get-Field $Data @('SourceAddress','SourceIp');$dst=Get-Field $Data @('DestAddress','DestinationIp')
        $sp=Get-Field $Data @('SourcePort');$dp=Get-Field $Data @('DestPort','DestinationPort')
        if ($Source -eq 'Security 5156') {$result='Permitted'} elseif ($Source -eq 'Security 5157') {$result='Blocked'}
    }
    $protocol=Get-Field $Data @('Protocol')
    if ($protocol -eq '6') {$protocol='TCP'} elseif ($protocol -eq '17') {$protocol='UDP'} elseif ($protocol -eq '1') {$protocol='ICMP'} elseif ($protocol -eq '58') {$protocol='ICMPv6'}
    $sc=($program -match (Get-ScreenConnectPattern))
    $note='Connection/packet evidence, not proof of desktop control, application success or data transfer.'
    if ($sc) {$note+=' ScreenConnect-named program is expected; destination IP alone is not an approved-host verification.'}
    [pscustomobject][ordered]@{
        TimeUtc=$TimeUtc;TimeLocal=([datetime]::Parse($TimeUtc)).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz')
        Source=$Source;Direction=$direction;Result=$result;Protocol=$protocol;SourceAddress=$src;SourcePort=$sp;DestinationAddress=$dst;DestinationPort=$dp
        Program=$program;ProcessId=$pidValue;ScreenConnectNamedProcess=[bool]$sc;Evidence=$Evidence;Note=$note;RawData=$Raw
    }
}
function Convert-NetworkEvents {
    param([object[]]$Events)
    foreach ($e in $Events) {
        $source=''
        if ($e.Provider -eq 'Microsoft-Windows-Security-Auditing' -and $e.EventId -in @(5156,5157)) {$source='Security '+$e.EventId}
        elseif ($e.Provider -eq 'Microsoft-Windows-Sysmon' -and $e.EventId -eq 3) {$source='Sysmon 3'}
        if ($source) {
            $d=@{};($e.Data | ConvertFrom-Json).PSObject.Properties | ForEach-Object {$d[$_.Name]=[string]$_.Value}
            Get-NetworkRecord $e.TimeUtc $source $d ($e.Log+'#'+$e.RecordId) $e.RawXml
        }
    }
}
function Read-FirewallSnapshot {
    param([string]$Path,[string]$EvidenceName,[datetime]$StartUtc,[datetime]$EndUtc,[int]$Limit)
    $rows=New-Object 'System.Collections.Generic.List[object]'
    $c=[pscustomobject]@{Snapshot=$EvidenceName;Status='Parsed';Lines=0;MatchingRows=0;SavedRows=0;Limited=$false;Malformed=0;UncertainTimes=0;TimeFormats='';EarliestUtc='';LatestUtc='';Detail=''}
    $fields=@();$format='Unknown';$formats=New-Object 'System.Collections.Generic.List[string]'
    $reader=$null
    try {
        $reader=New-Object IO.StreamReader $Path
        while ($null -ne ($line=$reader.ReadLine())) {
            $c.Lines++
            if ($line.StartsWith('#')) {
                if ($line -match '^#Fields:\s*(.+)$') {$fields=@($Matches[1].Trim() -split '\s+' | ForEach-Object {$_.ToLowerInvariant()})}
                if ($line -match '^#Time Format:\s*(.+)$') {$format=$Matches[1].Trim();$formats.Add($format)}
                continue
            }
            if ([string]::IsNullOrWhiteSpace($line)) {continue}
            if ($fields.Count -eq 0 -or $fields -notcontains 'date' -or $fields -notcontains 'time' -or @($fields | Select-Object -Unique).Count -ne $fields.Count) {$c.Malformed++;continue}
            $values=@($line.Trim() -split '\s+')
            if ($values.Count -ne $fields.Count) {$c.Malformed++;continue}
            $d=@{};for ($i=0;$i -lt $fields.Count;$i++) {$d[$fields[$i]]=$values[$i]}
            $wall=[datetime]::MinValue
            if (-not [datetime]::TryParseExact(($d['date']+' '+$d['time']),'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$wall)) {$c.Malformed++;continue}
            if ($format -match '^(?i:UTC|GMT)$') {$utc=[datetime]::SpecifyKind($wall,[DateTimeKind]::Utc)}
            elseif ($format -match '^(?i:Local)$') {
                $wall=[datetime]::SpecifyKind($wall,[DateTimeKind]::Unspecified)
                if ([TimeZoneInfo]::Local.IsAmbiguousTime($wall) -or [TimeZoneInfo]::Local.IsInvalidTime($wall)) {$c.UncertainTimes++;continue}
                $utc=[TimeZoneInfo]::ConvertTimeToUtc($wall,[TimeZoneInfo]::Local)
            } else {$c.UncertainTimes++;continue}
            $stamp=$utc.ToString('o')
            if (-not $c.EarliestUtc -or $stamp -lt $c.EarliestUtc) {$c.EarliestUtc=$stamp}
            if (-not $c.LatestUtc -or $stamp -gt $c.LatestUtc) {$c.LatestUtc=$stamp}
            if ($utc -lt $StartUtc -or $utc -ge $EndUtc) {continue}
            $c.MatchingRows++
            # Keep earliest encountered matches, not an implied newest selection.
            if ($rows.Count -lt $Limit) {$rows.Add((Get-NetworkRecord $stamp 'Firewall text' $d ($EvidenceName+':'+$c.Lines) $line))}
            else {$c.Limited=$true}
        }
    } catch {$c.Status='Partial or failed';$c.Detail=$_.Exception.Message}
    finally {if ($null -ne $reader) {$reader.Dispose()}}
    $c.TimeFormats=(@($formats.ToArray() | Select-Object -Unique) -join ', ')
    $c.SavedRows=$rows.Count
    if ($c.Limited -or $c.Malformed -gt 0 -or $c.UncertainTimes -gt 0) {$c.Status='Partial - see counts';$c.Detail+=' Unknown/ambiguous time rows are excluded from the date-filtered view; original snapshot retained. Row cap keeps first matching rows in file order.'}
    [pscustomobject]@{Rows=$rows.ToArray();Coverage=$c}
}
function Copy-BoundedSnapshot {
    param([string]$Source,[string]$Destination,[long]$ByteLimit)
    $inputStream=$null;$outputStream=$null;$total=0L;$limited=$false
    try {
        $inputStream=New-Object IO.FileStream $Source,([IO.FileMode]::Open),([IO.FileAccess]::Read),([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
        $outputStream=New-Object IO.FileStream $Destination,([IO.FileMode]::CreateNew),([IO.FileAccess]::Write),([IO.FileShare]::None)
        $buffer=New-Object byte[] 65536
        while ($total -lt $ByteLimit) {
            $count=$inputStream.Read($buffer,0,[int][math]::Min($buffer.Length,$ByteLimit-$total))
            if ($count -eq 0) {break}
            $outputStream.Write($buffer,0,$count);$total+=$count
        }
        if ($total -eq $ByteLimit -and $inputStream.ReadByte() -ne -1) {$limited=$true}
    } finally {if ($null -ne $outputStream) {$outputStream.Dispose()};if ($null -ne $inputStream) {$inputStream.Dispose()}}
    [pscustomobject]@{Bytes=$total;Limited=$limited}
}
function Get-FirewallEvidence {
    param([string]$Folder,[datetime]$StartUtc,[datetime]$EndUtc,[int]$RowLimit,[string[]]$AdditionalPaths=@(),[long]$PerFileBytes=52428800,[long]$TotalBytes=209715200)
    $profiles=@();$notes=New-Object 'System.Collections.Generic.List[string]'
    $paths=New-Object 'System.Collections.Generic.List[string]'
    try {
        $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Select-Object Name,Enabled,LogAllowed,LogBlocked,LogFileName,LogMaxSizeKilobytes)
        foreach ($p in $profiles) {if ($p.LogFileName) {$paths.Add([Environment]::ExpandEnvironmentVariables([string]$p.LogFileName))}}
    } catch {$notes.Add('Current firewall profile settings unavailable: '+$_.Exception.Message)}
    $paths.Add((Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'))
    foreach ($path in $AdditionalPaths) {if ($path) {$paths.Add([Environment]::ExpandEnvironmentVariables($path))}}
    $folderPath=Join-Path $Folder 'firewall-logs';[void](New-Item -Path $folderPath -ItemType Directory)
    $status=New-Object 'System.Collections.Generic.List[object]';$parsed=New-Object 'System.Collections.Generic.List[object]';$rows=New-Object 'System.Collections.Generic.List[object]'
    $seen=@{};$total=0L;$index=0
    foreach ($basePath in $paths.ToArray()) {
        foreach ($path in @($basePath,($basePath+'.old'))) {
            # Do not normalize/access a network path before the local-path guard.
            if ($seen.ContainsKey($path.ToLowerInvariant())) {continue};$seen[$path.ToLowerInvariant()]=$true
            $s=[pscustomobject]@{Source=$path;Status='Pending';Snapshot='';Bytes=0;Detail=''}
            try {
                if (-not (Test-ReviewLocalPath $path)) {$s.Status='Skipped - network or redirected link';$status.Add($s);continue}
                if (-not (Test-Path -LiteralPath $path)) {$s.Status='Not found';$status.Add($s);continue}
                $file=Get-Item -LiteralPath $path -ErrorAction Stop
                if ($file.PSIsContainer) {throw 'Expected an individual firewall log file, not a folder.'}
                if ($file.Length -gt $PerFileBytes -or $total -ge $TotalBytes -or ($total+$file.Length) -gt $TotalBytes) {$s.Status='Skipped - copy size limit';$s.Detail='Copy limits: '+$PerFileBytes+' bytes/file and '+$TotalBytes+' bytes total; raise limits or preserve separately.';$status.Add($s);continue}
                $index++;$name=('{0:D3}_' -f $index)+$file.Name;$dest=Join-Path $folderPath $name
                $copy=Copy-BoundedSnapshot $path $dest ([math]::Min($PerFileBytes,$TotalBytes-$total))
                $total+=$copy.Bytes;$s.Bytes=$copy.Bytes;$s.Snapshot='firewall-logs/'+$name
                $s.Status=if ($copy.Limited) {'Partial snapshot - byte cap reached while file grew'} else {'Copied'}
                $s.Detail='Unfiltered best-effort shared-read snapshot; source may change during collection. Last write UTC at discovery: '+$file.LastWriteTimeUtc.ToString('o')
                $p=Read-FirewallSnapshot $dest $s.Snapshot $StartUtc $EndUtc $RowLimit
                $parsed.Add($p.Coverage);foreach ($row in $p.Rows) {$rows.Add($row)}
            } catch {$s.Status='Unavailable or failed';$s.Detail=$_.Exception.Message}
            $status.Add($s)
        }
    }
    [pscustomobject]@{Profiles=$profiles;Notes=$notes.ToArray();Files=$status.ToArray();Parsing=$parsed.ToArray();Rows=$rows.ToArray()}
}
function Get-NetworkHtml {
    param([object[]]$Rows,$Firewall,[object[]]$EventCoverage,[int]$DisplayLimit)
    $b=New-Object Text.StringBuilder
    [void]$b.Append('<h2>Network connection evidence</h2><div class="box notice">These are historical connection/packet records in the selected time window. Permitted does not prove that a remote server responded or data was transferred. Blocked is not successful access. A ScreenConnect relay connection alone does not prove a technician session. No DNS lookups or IP reputation checks are performed; IP addresses are not compared with your approved hostname list.</div>')
    $outbound=@($Rows | Where-Object {$_.Direction -eq 'Outbound'}).Count
    [void]$b.Append('<p><b>'+$Rows.Count+'</b> collected network records; <b>'+$outbound+'</b> marked outbound. Different sources may describe the same traffic; these are not unique connection or session counts. Current TCP inventory remains a separate snapshot.</p><h3>Network coverage and current logging settings</h3><section class="scroll"><table><tr><th>Source</th><th>Status</th><th>Details</th></tr>')
    foreach ($c in @($EventCoverage | Where-Object {$_.Source -like 'Network-*' -or $_.Source -eq 'Sysmon'})) {
        [void]$b.Append('<tr><td>'+(Encode-Html $c.Source)+'</td><td>'+(Encode-Html $c.Status)+'</td><td>Rows: '+$c.Collected+'; limited: '+$c.Limited+'<br>'+(Encode-Html ($c.WindowCoverage+' '+$c.Detail))+'</td></tr>')
    }
    foreach ($p in $Firewall.Profiles) {
        [void]$b.Append('<tr><td>Current profile '+(Encode-Html $p.Name)+'</td><td>Firewall: '+(Encode-Html $p.Enabled)+'</td><td>Log allowed: '+(Encode-Html $p.LogAllowed)+'; log blocked: '+(Encode-Html $p.LogBlocked)+'<br>'+(Encode-Html $p.LogFileName)+'<br>Current settings only; not proof of past logging.</td></tr>')
    }
    foreach ($n in $Firewall.Notes) {[void]$b.Append('<tr><td>Profile discovery</td><td>Check coverage</td><td>'+(Encode-Html $n)+'</td></tr>')}
    foreach ($f in $Firewall.Files) {[void]$b.Append('<tr><td>'+(Encode-Html $f.Source)+'</td><td>'+(Encode-Html $f.Status)+'</td><td>'+(Encode-Html ($f.Snapshot+' '+$f.Detail))+'</td></tr>')}
    foreach ($p in $Firewall.Parsing) {
        [void]$b.Append('<tr><td>'+(Encode-Html $p.Snapshot)+'</td><td>'+(Encode-Html $p.Status)+'</td><td>Time formats: '+(Encode-Html $p.TimeFormats)+'; matching: '+$p.MatchingRows+'; saved: '+$p.SavedRows+'; malformed: '+$p.Malformed+'; uncertain time: '+$p.UncertainTimes+'<br>Retained parseable UTC range: '+(Encode-Html $p.EarliestUtc)+' to '+(Encode-Html $p.LatestUtc)+'<br>'+(Encode-Html $p.Detail)+'</td></tr>')
    }
    [void]$b.Append('</table></section><p>5156/5157 need pre-existing connection auditing; Sysmon 3 needs pre-existing network logging. Missing records may mean disabled logging, retention loss, limits or no matching traffic. Firewall snapshots are unfiltered originals; only confidently timed rows enter this view. Header #Fields determines columns; #Time Format determines Local versus UTC/GMT. Missing/unknown headers or daylight-saving ambiguity are reported, not guessed.</p><label>Search network <input id="networkSearch" type="search" placeholder="IP, port, program, evidence..."></label><label>Direction <select id="networkDirection"><option value="">All directions</option><option selected>Outbound</option><option>Inbound</option><option>Unknown</option></select></label><span id="networkCount" aria-live="polite"></span><section class="scroll"><table id="network"><thead><tr><th>Local time / source</th><th>Direction / result</th><th>Recorded source</th><th>Recorded destination</th><th>Program / evidence</th></tr></thead><tbody>')
    $shown=@($Rows | Sort-Object TimeUtc -Descending | Select-Object -First $DisplayLimit)
    foreach ($r in $shown) {
        [void]$b.Append('<tr data-direction="'+(Encode-Html $r.Direction)+'"><td>'+(Encode-Html $r.TimeLocal)+'<br>'+(Encode-Html $r.Source)+'</td><td>'+(Encode-Html $r.Direction)+'<br>'+(Encode-Html $r.Result)+' / '+(Encode-Html $r.Protocol)+'</td><td>'+(Encode-Html $r.SourceAddress)+'<br>Port '+(Encode-Html $r.SourcePort)+'</td><td>'+(Encode-Html $r.DestinationAddress)+'<br>Port '+(Encode-Html $r.DestinationPort)+'</td><td>'+(Encode-Html $r.Program)+'<br>PID '+(Encode-Html $r.ProcessId)+'<br>'+(Encode-Html $r.Evidence)+'<details><summary>Show raw network record</summary><pre>'+(Encode-Html ($r.Note+"`n"+$r.RawData))+'</pre></details></td></tr>')
    }
    [void]$b.Append('</tbody></table></section><p>Showing newest '+$shown.Count+' of '+$Rows.Count+' normalized network records. Filters apply only to displayed rows. Full data: network-events.json/.csv; collection and parse status: firewall-coverage.json; current profiles: firewall-profiles.json. Firewall rows retain first matches in file order when their per-file cap is exceeded. No application is inferred from a firewall PID or from a currently running process; PIDs can be reused.</p><script>function filterNetwork(){const q=document.getElementById("networkSearch").value.toLowerCase(),d=document.getElementById("networkDirection").value;let n=0;document.querySelectorAll("#network tbody tr").forEach(r=>{r.hidden=!!((d&&r.dataset.direction!==d)||!r.textContent.toLowerCase().includes(q));if(!r.hidden)n++;});document.getElementById("networkCount").textContent=n+" rows visible";}document.getElementById("networkSearch").addEventListener("input",filterNetwork);document.getElementById("networkDirection").addEventListener("change",filterNetwork);filterNetwork();</script>')
    $b.ToString()
}

function Get-ReviewIsAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Invoke-RemoteAccessReview {
    param([datetime]$StartUtc,[datetime]$EndUtc,[string]$Destination,[int]$QueryLimit,[int]$ReportLimit,[bool]$ExportEvtx,$Baseline=$null,[string[]]$ExtraFirewallPaths=@(),[int]$FirewallFileMB=50,[int]$FirewallTotalMB=200,[bool]$DoDefender=$false,[bool]$DoYara=$false,[string]$TargetFolder='',[int]$MaxScanMins=15,[bool]$DoSkipAddons=$false,[bool]$DoNoHostChanges=$false)
    if ($null -eq $Baseline) {$Baseline=Read-ReviewBaseline ''}
    if ($EndUtc -le $StartUtc) {throw 'End must be later than Start.'}
    if (-not (Test-ReviewLocalPath $Destination)) {throw 'Choose a local output folder without network drives or redirected links.'}
    $Destination=[IO.Path]::GetFullPath($Destination)
    $collectionStart=[datetime]::UtcNow
    $folder=Join-Path $Destination ('IncidentTrace_'+$env:COMPUTERNAME+'_'+(Get-Date -Format 'yyyyMMdd_HHmmss')+'_'+[guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -Path $folder -ItemType Directory -Force)
    $folder=(Resolve-Path -LiteralPath $folder).Path
    $evtxFolder=Join-Path $folder 'evtx';[void](New-Item -Path $evtxFolder -ItemType Directory)
    $all=New-Object 'System.Collections.Generic.List[object]'
    $coverage=New-Object 'System.Collections.Generic.List[object]'
    # 7.4: live response first, before any log is read (what is running, connected and signed in is gone at restart)
    $req=$null;try{$rq=Join-Path $Destination 'request.json';if(Test-Path -LiteralPath $rq){$req=Get-Content -LiteralPath $rq -Raw | ConvertFrom-Json}}catch{}
    $examiner='';if($null -ne $req -and $req.PSObject.Properties['Examiner']){$examiner=[string]$req.Examiner}
    Set-CaseStepPercent 'Event logs and core evidence' 0 'Live response: what is running, connected and signed in right now'
    Write-Host 'Live response (first): processes, connections, DNS cache, sessions, services, drivers ...'
    try{$lr=Save-TcLiveResponse $folder $examiner;$coverage.Add([pscustomobject][ordered]@{Source='Live response';Log='';Status=$(if(@($lr.Notes).Count){'Partial'}else{'Collected'});Enabled='';OldestRetainedUtc=$lr.StartUtc;NewestRetainedUtc=$lr.EndUtc;WindowCoverage='At collection';Collected=[int]$lr.Counts.Processes;ParseErrors=0;Limited=$false;Evtx='';Detail=('live-response folder; '+(@($lr.Notes) -join '; '))})}
    catch{$coverage.Add([pscustomobject][ordered]@{Source='Live response';Log='';Status='Unavailable or failed';Enabled='';OldestRetainedUtc='';NewestRetainedUtc='';WindowCoverage='';Collected=0;ParseErrors=0;Limited=$false;Evtx='';Detail=$_.Exception.Message})}
    if($null -ne $req -and $req.PSObject.Properties['MemoryCapture'] -and [bool]$req.MemoryCapture){
        Set-CaseStepPercent 'Event logs and core evidence' 1 'Memory capture (WinPmem): copying all of RAM to the drive'
        Write-Host 'Memory capture (WinPmem) ...'
        try{$mc=Save-TcMemoryCapture $folder $examiner (Get-ReviewIsAdmin);$coverage.Add([pscustomobject][ordered]@{Source='Memory capture';Log='';Status=$(if($mc.Kind -like '*skipped*'){'Skipped'}else{'Collected'});Enabled='';OldestRetainedUtc=$mc.StartUtc;NewestRetainedUtc=$mc.EndUtc;WindowCoverage='At collection';Collected=@($mc.Files).Count;ParseErrors=0;Limited=$false;Evtx='';Detail=(@($mc.Notes) -join '; ')})}
        catch{$coverage.Add([pscustomobject][ordered]@{Source='Memory capture';Log='';Status='Unavailable or failed';Enabled='';OldestRetainedUtc='';NewestRetainedUtc='';WindowCoverage='';Collected=0;ParseErrors=0;Limited=$false;Evtx='';Detail=$_.Exception.Message})}
    }
    $discovery=Get-ScreenConnectSpecs
    $avDiscovery=Get-V3AVSpecs
    $specList=@(@(Get-ReviewSpecs)+@($discovery.Specs)+@($avDiscovery.Specs));$specNo=0
    foreach ($spec in $specList) {
        $specNo++;Set-CaseStepPercent 'Event logs and core evidence' (80.0*($specNo-1)/[Math]::Max(1,$specList.Count)) ('Reading '+$spec.Name+' ('+$specNo+' of '+$specList.Count+')')
        Write-Host ('Reading '+$spec.Name+' ...')
        $result=Read-ReviewLog $spec $StartUtc $EndUtc $QueryLimit $evtxFolder $ExportEvtx
        $coverage.Add($result.Coverage)
        foreach ($e in $result.Events) {$all.Add($e)}
    }
    Set-CaseStepPercent 'Event logs and core evidence' 82 'Gathering current inventory (programs, services, tasks)'
    Write-Host 'Gathering current inventory ...'
    $inventory=Add-InventoryExpectations (Get-CurrentInventory) $Baseline
    $clockCheck=$null;try{$clockCheck=Get-TcInternetClock}catch{}
    try {$lr=Save-TcReadinessCollect $folder;$coverage.Add([pscustomobject][ordered]@{Source='Logging settings and retention';Log='';Status=$(if($lr.Errors){'Partial'}else{'Collected'});Enabled='';OldestRetainedUtc='';NewestRetainedUtc='';WindowCoverage='Current settings only';Collected=$lr.Logs;ParseErrors=0;Limited=$false;Evtx='';Detail='logging-readiness.json'})}
    catch {$coverage.Add([pscustomobject][ordered]@{Source='Logging settings and retention';Log='';Status='Unavailable or failed';Enabled='';OldestRetainedUtc='';NewestRetainedUtc='';WindowCoverage='';Collected=0;ParseErrors=0;Limited=$false;Evtx='';Detail=$_.Exception.Message})}
    Set-CaseStepPercent 'Event logs and core evidence' 85 'Listing what starts automatically (read only)'
    Write-Host 'Listing what starts automatically ...'
    try {$pc=Save-TcPersistCollect $folder;$coverage.Add([pscustomobject][ordered]@{Source='What starts automatically';Log='';Status=$(if($pc.Failed.Count){'Partial'}else{'Collected'});Enabled='';OldestRetainedUtc='';NewestRetainedUtc='';WindowCoverage='Current state only';Collected=$pc.Count;ParseErrors=0;Limited=$false;Evtx='';Detail=$(if($pc.Failed.Count){'Not read: '+($pc.Failed -join ', ')}else{'persistence.json'})})}
    catch {$coverage.Add([pscustomobject][ordered]@{Source='What starts automatically';Log='';Status='Unavailable or failed';Enabled='';OldestRetainedUtc='';NewestRetainedUtc='';WindowCoverage='';Collected=0;ParseErrors=0;Limited=$false;Evtx='';Detail=$_.Exception.Message})}
    Set-CaseStepPercent 'Event logs and core evidence' 88 'Copying antivirus and remote-tool vendor logs'
    Write-Host 'Copying known vendor logs (unfiltered snapshots) ...'
    $vendorLogs=@(Copy-ReviewVendorLogs $folder)
    Set-CaseStepPercent 'Event logs and core evidence' 93 'Collecting firewall logs, then writing the event files'
    Write-Host 'Collecting existing firewall text logs ...'
    $firewall=Get-FirewallEvidence $folder $StartUtc $EndUtc $QueryLimit $ExtraFirewallPaths ([long]$FirewallFileMB*1MB) ([long]$FirewallTotalMB*1MB)
    $isAdmin=Get-ReviewIsAdmin
    $meta=[pscustomobject][ordered]@{
        ScriptVersion=$(if(Get-Command Get-TcAppVersion -ErrorAction SilentlyContinue){Get-TcAppVersion -Short}else{'7.5'});CaseNumber=$CaseNumber;Examiner=$Examiner;Computer=$env:COMPUTERNAME;CollectedLocal=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
        CollectionStartUtc=$collectionStart.ToString('o');TimeZone=[TimeZoneInfo]::Local.Id;ClockCheck=$clockCheck
        StartLocal=$StartUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz');EndLocal=$EndUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz')
        StartUtc=$StartUtc.ToString('o');EndUtc=$EndUtc.ToString('o');EndExclusive=$true;Administrator=$isAdmin
        PowerShellVersion=$PSVersionTable.PSVersion.ToString();MaxEventsPerQuery=$QueryLimit;MaxReportEvents=$ReportLimit;MaxFirewallFileMB=$FirewallFileMB;MaxFirewallTotalMB=$FirewallTotalMB;AdditionalFirewallPaths=$ExtraFirewallPaths
        EvtxRequested=$ExportEvtx;InventoryIsCurrentNotHistorical=$true;ScreenConnectExpected=$true;Baseline=$Baseline;ScreenConnectDiscoveryNotes=$discovery.Notes;AdditionalAvDiscoveryNotes=$avDiscovery.Notes
    }
    $events=@(Add-ScreenConnectAnalysis @($all.ToArray()) $Baseline | Sort-Object TimeUtc -Descending)
    $network=@(@(Convert-NetworkEvents $events)+@($firewall.Rows) | Sort-Object TimeUtc -Descending)
    $sessions=@(Get-ScreenConnectSessions $events)
    $findings=@($events | Where-Object {$_.Category -eq 'Review'})
    ConvertTo-Json -InputObject $events -Depth 16 | Set-Content -LiteralPath (Join-Path $folder 'events.json') -Encoding UTF8
    Save-ReviewCsv $events (Join-Path $folder 'events.csv') @('TimeLocal','TimeUtc','Category','Meaning','ToolNameMatch','Source','Log','Provider','EventId','RecordId','User','Address','LogonType','SessionOrLogonId','Data','Message','RawXml','IsScreenConnect','ScreenConnectRelated','Activity','ActivityBasis','Role','Operator','OperatorBasis','ConnectionId','SessionId','InstanceId','ServerHost','ReviewReasons','NearbyScreenConnect')
    ConvertTo-Json -InputObject $inventory -Depth 16 | Set-Content -LiteralPath (Join-Path $folder 'inventory.json') -Encoding UTF8
    Save-ReviewCsv @($inventory.Items) (Join-Path $folder 'inventory.csv') @('Source','Name','Detail','ToolNameMatch','Expectation','Reason','InstanceId','ServerHost')
    ConvertTo-Json -InputObject $coverage.ToArray() -Depth 8 | Set-Content -LiteralPath (Join-Path $folder 'coverage.json') -Encoding UTF8
    $meta | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $folder 'metadata.json') -Encoding UTF8
    ConvertTo-Json -InputObject $vendorLogs -Depth 8 | Set-Content -LiteralPath (Join-Path $folder 'vendor-log-coverage.json') -Encoding UTF8
    ConvertTo-Json -InputObject $sessions -Depth 12 | Set-Content -LiteralPath (Join-Path $folder 'screenconnect-sessions.json') -Encoding UTF8
    Save-ReviewCsv $sessions (Join-Path $folder 'screenconnect-sessions.csv') @('Provider','Operator','ConnectionId','SessionId','StartUtc','EndUtc','DurationMinutes','Status','Evidence','Role')
    ConvertTo-Json -InputObject $findings -Depth 16 | Set-Content -LiteralPath (Join-Path $folder 'review-findings.json') -Encoding UTF8
    Save-ReviewCsv $findings (Join-Path $folder 'review-findings.csv') @('TimeLocal','TimeUtc','Log','EventId','RecordId','ReviewReasons','Operator','Activity','InstanceId','ServerHost','NearbyScreenConnect','Data','Message')
    $html=Get-V2Html $meta $events @($coverage.ToArray()) $inventory $ReportLimit $vendorLogs $sessions $Baseline @($discovery.Notes)
    ConvertTo-Json -InputObject $network -Depth 12 | Set-Content -LiteralPath (Join-Path $folder 'network-events.json') -Encoding UTF8
    Save-ReviewCsv $network (Join-Path $folder 'network-events.csv') @('TimeUtc','TimeLocal','Source','Direction','Result','Protocol','SourceAddress','SourcePort','DestinationAddress','DestinationPort','Program','ProcessId','ScreenConnectNamedProcess','Evidence','Note','RawData')
    ConvertTo-Json -InputObject $firewall.Profiles -Depth 8 | Set-Content -LiteralPath (Join-Path $folder 'firewall-profiles.json') -Encoding UTF8
    [pscustomobject]@{Notes=$firewall.Notes;Files=$firewall.Files;Parsing=$firewall.Parsing} | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $folder 'firewall-coverage.json') -Encoding UTF8
    $netHtml=Get-NetworkHtml $network $firewall @($coverage.ToArray()) $ReportLimit
    $html=$html.Replace('<h2>Collection coverage</h2>',$netHtml+'<h2>Collection coverage</h2>').Replace('evidence review v2','evidence review v4')
    $report=Join-Path $folder 'Technical-Report.html';$html | Set-Content -LiteralPath $report -Encoding UTF8
    $options=[pscustomobject]@{RunDefender=$DoDefender;RunYara=$DoYara;ScanFolder=$TargetFolder;MaxMinutes=$MaxScanMins;SkipAddons=$DoSkipAddons;NoHostChanges=$DoNoHostChanges;BankSessionsPath=$BankSessionsPath;CaseRequestPath=$CaseRequestPath}
    $report=Invoke-V3Finalize $folder $events @($coverage.ToArray()) $inventory $network $meta $Baseline $options $reviewScriptDirectory
    [void](Write-V3Manifest $folder)
    Write-Host "`nSaved $($events.Count) selected event records. Open: $report" -ForegroundColor Green
    Write-Host 'Check Collection coverage first. No findings does not mean no access.'
    return $report
}

foreach ($module in @('Pdf-Writer.ps1','Case-Progress.ps1','V3-Evidence.ps1','V3-Scans.ps1','V3-Report.ps1','V35-Addons.ps1','V4-Correlation.ps1','V45-Rsa.ps1','V46-Tamper.ps1','V52-Malwarebytes.ps1','V72-Pack.ps1','V72-Exceptions.ps1','V72-Security.ps1','V72-Deleted.ps1','V5-Forensic.ps1','V5-Report.ps1','V74-Persistence.ps1','V74-Timeline.ps1','V75-WinArtifacts.ps1','V74-Coverage.ps1','V74-LiveResponse.ps1','V74-RulePacks.ps1')) {. (Join-Path $reviewScriptDirectory $module)}

if ($env:OS -ne 'Windows_NT') {throw 'This collector must run on the Windows computer being examined.'}
if (-not $Start) {$Start=Read-Host 'Start (local time, yyyy-MM-dd HH:mm)'}
if (-not $End) {$End=Read-Host 'End, excluded (local time, yyyy-MM-dd HH:mm)'}
$startUtc=Convert-ReviewTime $Start
$endUtc=Convert-ReviewTime $End
if ($endUtc -le $startUtc) {throw 'End must be later than Start.'}
$isAdmin=Get-ReviewIsAdmin
if (-not $isAdmin) {Write-Warning 'Not running as Administrator. Security logs and some inventories may be unavailable; the report will record gaps.'}
$baseline=Read-ReviewBaseline $BaselinePath
# v4.5: the review can emit other pipeline objects; keep only the final report path and emit it exactly once
# (Run-Collection.ps1 / the GUI bundle step read it from the pipeline).
$reportPath=@(Invoke-RemoteAccessReview $startUtc $endUtc $OutputDirectory $MaxEventsPerQuery $MaxReportEvents (-not $SkipEvtx) $baseline $FirewallLogPath $MaxFirewallFileMB $MaxFirewallTotalMB ([bool]$RunDefenderScan) ([bool]$RunYaraScan) $ScanFolder $MaxScanMinutes ([bool]$SkipAddons) ([bool]$NoHostChanges)) | Where-Object {$_ -is [string] -and $_.EndsWith('Report.pdf')} | Select-Object -Last 1
if ($OpenReport -and $reportPath) {Start-Process -FilePath $reportPath}
if ($reportPath) {Write-Output ([string]$reportPath)}
