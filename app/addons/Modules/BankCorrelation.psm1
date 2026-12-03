#Requires -Version 5.1
<#
.SYNOPSIS
  Evidence Review v4.5 - bank-session correlation (offline, self-contained).
  v4.5 fixes: Entra ID (S-1-12-1) profiles included; Delivery Optimization times converted from UTC and only
  the ExternalIpAddress field used; authoritative sleep/hibernate intervals (stale resume events dropped);
  network-to-location learning only when the network stayed connected until the IP was recorded.

.DESCRIPTION
  Answers one question for the computer being examined:
    "Could THIS computer have been the device used for each online-banking session?"

  It builds a minute-by-minute picture of the computer from its own records and lines it up
  against the bank's login log (case\bank-sessions.csv):
    - Power: boot, shutdown, sleep, wake, modern-standby, unexpected power loss, clock changes
    - Network: Wi-Fi / network connect and disconnect, with network name (SSID) and known networks
    - User presence: sign-in / unlock / lock / sign-out of each Windows account
    - Remote control: ScreenConnect session events, RDP, other remote tools' logs
    - Browser: every page visit to the bank (Chrome, Edge, Brave, Opera, Firefox, all profiles),
      bank downloads, and when a saved bank login was last used (passwords are NEVER read)
    - Authenticator / token apps installed (VIP Access, Entrust, Authy, etc.) and their logs

  For each bank event it records the computer's state and gives one of these results:
    NOT THIS COMPUTER - asleep/off     Computer was asleep, hibernating or off.
    NOT THIS COMPUTER - no network     Computer had no network connection.
    CONSISTENT WITH THIS COMPUTER      Computer was on, online, and had the bank site open within minutes.
    NO BANK ACTIVITY ON THIS COMPUTER  Computer was on, but its browsers show no visit to the bank near that time.
    UNDETERMINED                       Not enough retained records to say.

  Rules: no network access, Windows PowerShell 5.1, writes only under the output folder.
  The only tool used is the bundled sqlite3.exe (hash-checked) to read browser history copies.
#>

Set-StrictMode -Version 2.0
$script:Bc = $null
$script:BcVarNote = ''


function Invoke-BcExe {
    # Runs a Windows program without letting its error-stream text become a PowerShell error
    # (Windows PowerShell 5.1 turns redirected native stderr into terminating errors under ErrorAction Stop).
    param([string]$Exe, [string[]]$ArgList)
    $ErrorActionPreference = 'Continue'
    $out = @(& $Exe @ArgList 2>&1 | ForEach-Object { [string]$_ })
    return [pscustomobject]@{ Code = $LASTEXITCODE; Output = ($out -join "`n") }
}

function Write-BcLog([string]$Message) {
    if ($script:Bc) { Add-Content -LiteralPath $script:Bc.Log -Value ('{0:u} {1}' -f (Get-Date).ToUniversalTime(), $Message) -Encoding UTF8 }
}

function New-BcDir([string]$Name) {
    $p = Join-Path $script:Bc.Out $Name; New-Item -ItemType Directory -Force -Path $p | Out-Null; return $p
}

function Get-BcHistoryAssessment {
    param($First,[datetime]$WindowStart,[bool]$LowSequence=$false)
    if($null -eq $First){return 'No earliest retained visit was established. Coverage is undetermined.'}
    if([datetime]$First -gt $WindowStart){return ('RETENTION BOUNDARY: earliest retained visit '+([datetime]$First).ToString('yyyy-MM-dd HH:mm:ss')+'. Earlier activity, deletion and its timing are not established.'+$(if($LowSequence){' Low sequence IDs can also reflect a new or reset database.'}else{''}))}
    return 'Retained visits begin on or before the window start; this does not establish uninterrupted coverage.'
}

function Get-BcProfiles {
    $list = @()
    foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue) {
        # v4.5: include Microsoft Entra ID / Azure AD accounts (S-1-12-1-*), not only local/domain (S-1-5-21-*).
        if ($k.PSChildName -notmatch '^S-1-(5-21|12-1)-') { continue }
        $path = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if ($path) { $path = [Environment]::ExpandEnvironmentVariables([string]$path) }
        if ($path -and (Test-Path -LiteralPath $path)) { $list += [pscustomobject]@{ Sid = $k.PSChildName; Path = $path; Name = (Split-Path $path -Leaf) } }
    }
    return $list
}

# ----------------------------------------------------------------------------------------------
# Generic event reader: returns Time, Log, Provider, Id, Data (hashtable), Message
# ----------------------------------------------------------------------------------------------
function Get-BcEvents {
    param([string]$Log, [int[]]$Ids, [string[]]$Providers)
    $out = New-Object System.Collections.Generic.List[object]
    $filter = @{ LogName = $Log; StartTime = $script:Bc.Start; EndTime = $script:Bc.End }
    if ($Ids) { $filter['Id'] = $Ids }
    if ($Providers) { $filter['ProviderName'] = $Providers }
    try {
        foreach ($e in Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) {
            $d = @{}
            try {
                $x = [xml]$e.ToXml()
                $i = 0
                foreach ($n in @($x.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))) {
                    $k = $n.GetAttribute('Name'); if (-not $k) { $k = 'Data' + $i }; $d[$k] = $n.InnerText; $i++
                }
                foreach ($n in @($x.SelectNodes("//*[local-name()='UserData']//*[not(*)]"))) { $d[$n.LocalName] = $n.InnerText }
            } catch { }
            $msg = ''
            try { $msg = ([string]$e.Message) -replace '\s+', ' ' } catch { }
            if ($msg.Length -gt 600) { $msg = $msg.Substring(0, 600) }
            $out.Add([pscustomobject]@{ Time = $e.TimeCreated; Log = $Log; Provider = $e.ProviderName; Id = $e.Id; Data = $d; Message = $msg })
        }
    } catch {
        if ($_.Exception.Message -notmatch 'No events were found') { Write-BcLog "Read $Log failed: $($_.Exception.Message)" }
    }
    return $out.ToArray()
}

function Get-BcLogRetention {
    $rows = @()
    foreach ($log in @('System','Security','Application','Microsoft-Windows-NetworkProfile/Operational','Microsoft-Windows-WLAN-AutoConfig/Operational',
                       'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational','Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational')) {
        $oldest = $null; $newest = $null; $enabled = $null
        try { $enabled = (Get-WinEvent -ListLog $log -ErrorAction Stop).IsEnabled } catch { }
        try { $oldest = (Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { }
        try { $newest = (Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { }
        $covers = $false; if ($oldest) { $covers = ($oldest -le $script:Bc.Start) }
        $rows += [pscustomobject]@{ Log = $log; Enabled = $enabled; OldestRecord = $oldest; NewestRecord = $newest; CoversBankLogStart = $covers }
    }
    $script:Bc.Retention = $rows
    $rows | Export-Csv -LiteralPath (Join-Path $script:Bc.Out 'log-retention.csv') -NoTypeInformation -Encoding UTF8
}

# ----------------------------------------------------------------------------------------------
# Timelines
# ----------------------------------------------------------------------------------------------
function Add-BcTimeline {
    param([datetime]$Time, [string]$Category, [string]$State, [string]$Detail, [string]$Source)
    $script:Bc.Timeline.Add([pscustomobject]@{ Time = $Time; Category = $Category; State = $State; Detail = $Detail; Source = $Source })
}

function Get-BcPowerTimeline {
    foreach ($e in Get-BcEvents 'System' @(1,12,13,41,42,105,107,109,506,507,6005,6006,6008,1074,27) $null) {
        $p = $e.Provider; $id = $e.Id; $st = $null; $det = ''
        if ($p -eq 'Microsoft-Windows-Kernel-Power') {
            switch ($id) { 42 { $st = 'SLEEP' } 506 { $st = 'SLEEP'; $det = 'Entering Modern Standby' } 107 { $st = 'WAKE' } 507 { $st = 'WAKE'; $det = 'Exiting Modern Standby' }
                           41 { $st = 'POWER-LOSS' } 109 { $st = 'SHUTDOWN' } 105 { $st = 'POWER-SOURCE'; $det = 'AC/battery change' } }
        } elseif ($p -eq 'Microsoft-Windows-Power-Troubleshooter' -and $id -eq 1) {
            $st = 'WAKE'
            $sleepT = $null; $wakeT = $null
            if ($e.Data.ContainsKey('SleepTime')) { $sleepT = $e.Data['SleepTime'] }; if ($e.Data.ContainsKey('WakeTime')) { $wakeT = $e.Data['WakeTime'] }
            $det = "Slept $sleepT; woke $wakeT (UTC)"
            # The wake event carries the exact time sleep began; add it so gaps are accurate.
            try { if ($sleepT) { Add-BcTimeline ([datetime]::Parse($sleepT).ToLocalTime()) 'POWER' 'SLEEP' 'Sleep start reported by Power-Troubleshooter' 'System/Power-Troubleshooter 1' } } catch { }
            # v4.5: keep the authoritative sleep/hibernate interval. Events Windows writes on resume, before
            # the clock is corrected, carry the stale pre-sleep time and are dropped later (see Remove-BcStaleEvents).
            try { if ($sleepT -and $wakeT) { $script:Bc.SleepIntervals.Add([pscustomobject]@{ Start = [datetime]::Parse($sleepT).ToLocalTime(); End = [datetime]::Parse($wakeT).ToLocalTime() }) } } catch { }
        } elseif ($p -eq 'Microsoft-Windows-Kernel-General') {
            switch ($id) { 12 { $st = 'BOOT' } 13 { $st = 'SHUTDOWN' } 1 { $st = 'CLOCK-CHANGE'; $det = 'System time changed' } }
        } elseif ($p -eq 'EventLog') {
            switch ($id) { 6005 { $st = 'BOOT' } 6006 { $st = 'SHUTDOWN' } 6008 { $st = 'POWER-LOSS'; $det = 'Previous shutdown was unexpected' } }
        } elseif ($p -eq 'User32' -and $id -eq 1074) { $st = 'SHUTDOWN'; $det = 'Restart/shutdown requested' }
        elseif ($p -eq 'Microsoft-Windows-Kernel-Boot' -and $id -eq 27) { $st = 'BOOT' }
        if ($st) { Add-BcTimeline $e.Time 'POWER' $st (($det + ' ' + $e.Message).Trim()) "$($e.Log)/$p $id" }
    }
    foreach ($e in Get-BcEvents 'Security' @(4616) $null) { Add-BcTimeline $e.Time 'POWER' 'CLOCK-CHANGE' $e.Message "Security 4616" }
}

function Get-BcNetworkTimeline {
    foreach ($e in Get-BcEvents 'Microsoft-Windows-NetworkProfile/Operational' @(10000,10001) $null) {
        $name = ''; if ($e.Data.ContainsKey('Name')) { $name = $e.Data['Name'] }
        $st = if ($e.Id -eq 10000) { 'NET-UP' } else { 'NET-DOWN' }
        Add-BcTimeline $e.Time 'NETWORK' $st $name "NetworkProfile $($e.Id)"
    }
    foreach ($e in Get-BcEvents 'Microsoft-Windows-WLAN-AutoConfig/Operational' @(8001,8003,11001,11004,11005,11010) $null) {
        $ssid = ''; if ($e.Data.ContainsKey('SSID')) { $ssid = $e.Data['SSID'] }
        $bssid = ''; if ($e.Data.ContainsKey('BSSID')) { $bssid = $e.Data['BSSID'] }
        $st = if ($e.Id -eq 8003) { 'WIFI-DOWN' } elseif ($e.Id -eq 8001) { 'WIFI-UP' } else { 'WIFI-INFO' }
        Add-BcTimeline $e.Time 'NETWORK' $st ("SSID=$ssid BSSID=$bssid").Trim() "WLAN-AutoConfig $($e.Id)"
    }
    # Internet reachability (NCSI) and other "this computer was online" evidence.
    foreach ($e in Get-BcEvents 'Microsoft-Windows-NCSI/Operational' @(4042) $null) {
        $cap = ''; foreach ($k in 'Capability','NewCapability') { if (-not $cap -and $e.Data.ContainsKey($k)) { $cap = $e.Data[$k] } }
        $st = if ($cap -match 'Internet|3') { 'NET-UP' } elseif ($cap -match 'None|^0$') { 'NET-DOWN' } else { 'NET-INFO' }
        Add-BcTimeline $e.Time 'NETWORK' $st ('Internet capability: ' + $cap) 'NCSI 4042'
    }
    foreach ($e in Get-BcEvents 'Microsoft-Windows-Windows Defender/Operational' @(2000) $null) { Add-BcTimeline $e.Time 'NETWORK' 'ONLINE-EVIDENCE' 'Defender signatures updated' 'Defender 2000' }
    foreach ($e in Get-BcEvents 'Microsoft-Windows-Bits-Client/Operational' @(59,60) $null) {
        $u = ''; if ($e.Data.ContainsKey('url')) { $u = $e.Data['url'] }
        Add-BcTimeline $e.Time 'NETWORK' 'ONLINE-EVIDENCE' ('Background download ' + $u) "BITS $($e.Id)"
    }
    foreach ($e in Get-BcEvents 'Microsoft-Windows-Dhcp-Client/Admin' $null $null) { Add-BcTimeline $e.Time 'NETWORK' 'NET-INFO' $e.Message.Substring(0,[Math]::Min(200,$e.Message.Length)) "DHCP $($e.Id)" }
    # Known networks (current registry): first/last connected per network name.
    $rows = @()
    foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles' -ErrorAction SilentlyContinue) {
        $v = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
        if (-not $v) { continue }
        $created = $null; $last = $null
        foreach ($pair in @(@('DateCreated',[ref]$created), @('DateLastConnected',[ref]$last))) {
            if ($v.PSObject.Properties[$pair[0]]) {
                $b = [byte[]]$v.($pair[0])
                if ($b.Length -ge 16) { try { $pair[1].Value = New-Object DateTime ([BitConverter]::ToUInt16($b,0)),([BitConverter]::ToUInt16($b,2)),([BitConverter]::ToUInt16($b,6)),([BitConverter]::ToUInt16($b,8)),([BitConverter]::ToUInt16($b,10)),([BitConverter]::ToUInt16($b,12)) } catch { } }
            }
        }
        $pn = ''; if ($v.PSObject.Properties['ProfileName']) { $pn = $v.ProfileName }
        $cat = ''; if ($v.PSObject.Properties['Category']) { $cat = @('Public','Private','Domain')[[int]$v.Category] }
        $rows += [pscustomobject]@{ NetworkName = $pn; FirstConnectedLocal = $created; LastConnectedLocal = $last; Category = $cat; ProfileGuid = $k.PSChildName }
    }
    $rows | Export-Csv -LiteralPath (Join-Path $script:Bc.Out 'known-networks.csv') -NoTypeInformation -Encoding UTF8
    $sig = @()
    foreach ($kind in 'Managed','Unmanaged') {
        foreach ($k in Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\$kind" -ErrorAction SilentlyContinue) {
            $v = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue; if (-not $v) { continue }
            $mac = ''; if ($v.PSObject.Properties['DefaultGatewayMac'] -and $v.DefaultGatewayMac) { $mac = (([byte[]]$v.DefaultGatewayMac | ForEach-Object { $_.ToString('X2') }) -join '-') }
            $guid = ''; if ($v.PSObject.Properties['ProfileGuid']) { $guid = $v.ProfileGuid }
            $name = ($rows | Where-Object { $_.ProfileGuid -eq $guid } | Select-Object -First 1 -ExpandProperty NetworkName)
            $desc = ''; if ($v.PSObject.Properties['Description']) { $desc = $v.Description }
            $dns = ''; if ($v.PSObject.Properties['DnsSuffix']) { $dns = $v.DnsSuffix }
            $sig += [pscustomobject]@{ NetworkName = $name; Description = $desc; DnsSuffix = $dns; DefaultGatewayMac = $mac; Kind = $kind; ProfileGuid = $guid }
        }
    }
    $sig | Export-Csv -LiteralPath (Join-Path $script:Bc.Out 'network-signatures-gateway-mac.csv') -NoTypeInformation -Encoding UTF8
    try { (& netsh.exe wlan show profiles) | Set-Content -LiteralPath (Join-Path $script:Bc.Out 'wifi-profiles.txt') -Encoding UTF8 } catch { }
}

function Get-BcPresenceTimeline {
    foreach ($e in Get-BcEvents 'Security' @(4624,4634,4647,4800,4801,4802,4803) $null) {
        $user = ''; foreach ($k in 'TargetUserName','SubjectUserName') { if (-not $user -and $e.Data.ContainsKey($k)) { $user = $e.Data[$k] } }
        if ($user -match '\$$|^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|DWM-\d+|UMFD-\d+|ANONYMOUS LOGON)$' -or -not $user) { continue }
        $lt = ''; if ($e.Data.ContainsKey('LogonType')) { $lt = $e.Data['LogonType'] }
        $addr = ''; if ($e.Data.ContainsKey('IpAddress')) { $addr = $e.Data['IpAddress'] }
        $st = $null
        switch ($e.Id) {
            4624 { if ($lt -in @('2','7','11')) { $st = 'USER-ACTIVE' } elseif ($lt -eq '10') { $st = 'REMOTE-LOGON' } }
            4801 { $st = 'USER-ACTIVE' } 4803 { $st = 'USER-ACTIVE' }
            4800 { $st = 'LOCKED' } 4802 { $st = 'LOCKED' }
            4647 { $st = 'SIGNED-OUT' }
        }
        if ($st) { Add-BcTimeline $e.Time 'USER' $st ("$user type=$lt $addr").Trim() "Security $($e.Id)" }
    }
    foreach ($e in Get-BcEvents 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' @(21,22,23,24,25,39,40,41,42) $null) {
        $addr = ''; if ($e.Data.ContainsKey('Address')) { $addr = $e.Data['Address'] }
        $user = ''; if ($e.Data.ContainsKey('User')) { $user = $e.Data['User'] }
        $remote = ($addr -and $addr -notmatch '^(LOCAL|127\.0\.0\.1|::1|)$')
        $cat = if ($remote) { 'REMOTE' } else { 'USER' }
        $st = switch ($e.Id) { 21 { 'SESSION-LOGON' } 22 { 'SESSION-SHELL' } 23 { 'SESSION-LOGOFF' } 24 { 'SESSION-DISCONNECT' } 25 { 'SESSION-RECONNECT' } default { 'SESSION-' + $e.Id } }
        Add-BcTimeline $e.Time $cat $st ("$user $addr").Trim() "LocalSessionManager $($e.Id)"
    }
    foreach ($e in Get-BcEvents 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' @(1149) $null) {
        Add-BcTimeline $e.Time 'REMOTE' 'RDP-AUTH' $e.Message 'RemoteConnectionManager 1149'
    }
}

function Get-BcRemoteToolTimeline {
    $providers = @()
    try { $providers = @((Get-WinEvent -ListLog Application -ErrorAction Stop).ProviderNames | Where-Object { $_ -match 'ScreenConnect|ConnectWise|AnyDesk|TeamViewer|Splashtop' }) } catch { }
    if ($providers.Count) {
        foreach ($e in Get-BcEvents 'Application' $null $providers) {
            $m = $e.Message
            $st = 'REMOTE-TOOL'
            if ($m -match 'Network connection to host created successfully') { $st = 'AGENT-RELAY-CONNECTED' }
            elseif ($m -match 'unreachable network|did not properly respond|SocketException') { $st = 'AGENT-NO-NETWORK' }
            elseif ($m -match '(?i)\bconnected\b|joined|Host') { $st = 'REMOTE-SESSION' }
            if ($m -match '(?i)transferred files|ran command|executed') { $st = 'REMOTE-ACTION' }
            # Agent relay/no-network messages are machine-state evidence, not a person connecting.
            $cat = if ($st -in @('AGENT-RELAY-CONNECTED','AGENT-NO-NETWORK')) { 'AGENT' } else { 'REMOTE' }
            Add-BcTimeline $e.Time $cat $st $m.Substring(0, [Math]::Min(300, $m.Length)) "Application/$($e.Provider)"
        }
    }
}

# ----------------------------------------------------------------------------------------------
# Browser history via bundled sqlite3.exe (copies only; nothing decrypted)
# ----------------------------------------------------------------------------------------------
function Copy-BcLockedFile([string]$Source, [string]$Dest) {
    New-Item -ItemType Directory -Force -Path (Split-Path $Dest -Parent) | Out-Null
    try { Copy-Item -LiteralPath $Source -Destination $Dest -Force -ErrorAction Stop; return $true } catch { }
    try {
        # Long paths (over 260 characters, e.g. a deeply nested USB folder) need the \\?\ prefix on Windows PowerShell 5.1.
        $lp = { param($x) if ($x.Length -ge 240 -and -not $x.StartsWith('\\?\')) { '\\?\' + $x } else { $x } }
        $in = [IO.File]::Open((& $lp $Source), [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try { $out = [IO.File]::Create((& $lp $Dest)); try { $in.CopyTo($out) } finally { $out.Close() } } finally { $in.Close() }
        return $true
    } catch { }
    # Browser open: esentutl (built into Windows) copies an in-use file through a Volume Shadow Copy.
    try {
        [void](Invoke-BcExe "$env:SystemRoot\System32\esentutl.exe" @('/y', $Source, '/vss', '/d', $Dest, '/o'))
        if (Test-Path -LiteralPath $Dest) { Write-BcLog "Copied in-use file via esentutl /vss: $Source"; return $true }
    } catch { }
    Write-BcLog "Could not copy $Source"
    return $false
}

function Invoke-BcSqlite([string]$Db, [string]$Sql) {
    if (-not $script:Bc.Sqlite) { return @() }
    $tmp = Join-Path $script:Bc.Out ('q_' + [guid]::NewGuid().ToString('N') + '.sql')
    Set-Content -LiteralPath $tmp -Value $Sql -Encoding ASCII
    $res = Invoke-BcExe $script:Bc.Sqlite @('-csv', '-header', $Db, (".read '" + ($tmp -replace '\\','/') + "'"))
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    $text = @(($res.Output -split "`n") | Where-Object { $_ -ne '' })
    if (-not $text.Count -or ($text[0] -match '^(Error|Parse error|Runtime error)')) { if ($text.Count) { Write-BcLog "sqlite: $($text[0])" }; return @() }
    return @($text | ConvertFrom-Csv)
}

function Get-BcBrowserTimeline {
    $dir = New-BcDir 'browser'
    $s = $script:Bc.Start.AddDays(-1); $e = $script:Bc.End.AddDays(1)
    # Chrome/Edge store microseconds since 1601-01-01 UTC; Firefox microseconds since 1970 UTC.
    $chS = [long](($s.ToUniversalTime() - [datetime]'1601-01-01').Ticks / 10); $chE = [long](($e.ToUniversalTime() - [datetime]'1601-01-01').Ticks / 10)
    $ffS = [long](($s.ToUniversalTime() - [datetime]'1970-01-01').Ticks / 10); $ffE = [long](($e.ToUniversalTime() - [datetime]'1970-01-01').Ticks / 10)
    $bankLike = ($script:Bc.BankDomains | ForEach-Object { "u.url LIKE '%" + $_.Replace("'","") + "%'" }) -join ' OR '
    $bankLikeFf = ($script:Bc.BankDomains | ForEach-Object { "p.url LIKE '%" + $_.Replace("'","") + "%'" }) -join ' OR '
    $all = @(); $bank = @(); $logins = @(); $dl = @()
    $chromium = @(@('Chrome','AppData\Local\Google\Chrome\User Data'), @('Edge','AppData\Local\Microsoft\Edge\User Data'),
                  @('Brave','AppData\Local\BraveSoftware\Brave-Browser\User Data'), @('Opera','AppData\Roaming\Opera Software\Opera Stable'))
    foreach ($p in Get-BcProfiles) {
        foreach ($b in $chromium) {
            $ud = Join-Path $p.Path $b[1]
            if (-not (Test-Path -LiteralPath $ud)) { continue }
            $profiles = @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+)$' })
            if ($b[0] -eq 'Opera') { $profiles = @(Get-Item -LiteralPath $ud) }
            foreach ($pr in $profiles) {
                $tag = "$($p.Name)_$($b[0])_$($pr.Name -replace ' ','')"
                $hist = Join-Path $pr.FullName 'History'
                $hc = Join-Path $dir "$tag`_History"
                if ((Test-Path -LiteralPath $hist) -and (Copy-BcLockedFile $hist $hc)) {
                    foreach ($sfx in '-wal','-journal') { if (Test-Path -LiteralPath ($hist + $sfx)) { [void](Copy-BcLockedFile ($hist + $sfx) ($hc + $sfx)) } }
                    $sql = "SELECT datetime(v.visit_time/1000000-11644473600,'unixepoch','localtime') AS VisitLocal, u.url AS Url, u.title AS Title, (v.transition & 255) AS TransitionCore FROM visits v JOIN urls u ON v.url=u.id WHERE v.visit_time BETWEEN $chS AND $chE ORDER BY v.visit_time;"
                    foreach ($r in Invoke-BcSqlite $hc $sql) { $r | Add-Member NoteProperty User $p.Name; $r | Add-Member NoteProperty Browser "$($b[0])/$($pr.Name)"; $all += $r }
                    $sql = "SELECT datetime(start_time/1000000-11644473600,'unixepoch','localtime') AS StartLocal, target_path AS TargetPath, tab_url AS TabUrl, referrer AS Referrer, total_bytes AS Bytes FROM downloads WHERE start_time BETWEEN $chS AND $chE;"
                    foreach ($r in Invoke-BcSqlite $hc $sql) { $r | Add-Member NoteProperty User $p.Name; $r | Add-Member NoteProperty Browser "$($b[0])/$($pr.Name)"; $dl += $r }
                    # v4.5: does the history reach back to the start of the window, or was it cleared / recreated?
                    $cov = @(Invoke-BcSqlite $hc "SELECT (SELECT min(id) FROM urls) AS MinUrlId, (SELECT seq FROM sqlite_sequence WHERE name='urls') AS UrlSeq, (SELECT count(*) FROM urls WHERE visit_count=0) AS KeptUrls, (SELECT datetime(min(visit_time)/1000000-11644473600,'unixepoch','localtime') FROM visits) AS FirstVisitLocal, (SELECT datetime(max(visit_time)/1000000-11644473600,'unixepoch','localtime') FROM visits) AS LastVisitLocal, (SELECT count(*) FROM visits) AS Visits;")
                    foreach ($c in $cov) {
                        $first = $null; try { $first = [datetime]::ParseExact([string]$c.FirstVisitLocal, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } catch { }
                        $cleared = ($first -and $first -gt $script:Bc.Start.AddDays(1) -and [string]$c.MinUrlId -eq '1' -and [int]("0" + $c.UrlSeq) -lt 5000)
                        $script:Bc.HistoryCoverage += [pscustomobject]@{ User = $p.Name; Browser = "$($b[0])/$($pr.Name)"; FirstVisitLocal = $c.FirstVisitLocal; LastVisitLocal = $c.LastVisitLocal; Visits = $c.Visits; UrlIdsStartAt = $c.MinUrlId; UrlsKeptWithoutVisits = $c.KeptUrls
                            Assessment = (Get-BcHistoryAssessment $first $script:Bc.Start ([bool]$cleared)) }
                        if ($first -and $first -gt $script:Bc.Start) { Add-BcTimeline $first 'BROWSER' 'HISTORY-BOUNDARY' ("$($b[0]) $($p.Name): earliest retained history; earlier activity and any deletion are not established") 'Browser history database' }
                    }
                    # v4.5: other browser files that often keep pages after history is cleared.
                    $xd = Join-Path $dir ('extra\' + $tag)
                    foreach ($xf in @('Shortcuts','Favicons','Network Action Predictor','Top Sites','Visited Links','Preferences')) {
                        $src = Join-Path $pr.FullName $xf
                        if (Test-Path -LiteralPath $src) { [void](Copy-BcLockedFile $src (Join-Path $xd $xf)); foreach ($sfx in '-wal','-journal') { if (Test-Path -LiteralPath ($src + $sfx)) { [void](Copy-BcLockedFile ($src + $sfx) (Join-Path $xd ($xf + $sfx))) } } }
                    }
                    foreach ($q in @(
                        @('Shortcuts', "SELECT 'Address-bar shortcut' AS Kind, text AS TypedText, url AS Url, contents AS Title, datetime(last_access_time/1000000-11644473600,'unixepoch','localtime') AS TimeLocal, number_of_hits AS Hits FROM omni_box_shortcuts;"),
                        @('Network Action Predictor', "SELECT 'Address-bar prediction' AS Kind, user_text AS TypedText, url AS Url, '' AS Title, '' AS TimeLocal, number_of_hits AS Hits FROM network_action_predictor;"),
                        @('Top Sites', "SELECT 'Top site' AS Kind, '' AS TypedText, url AS Url, title AS Title, '' AS TimeLocal, url_rank AS Hits FROM top_sites;"),
                        @('Favicons', "SELECT 'Page with saved icon' AS Kind, '' AS TypedText, m.page_url AS Url, '' AS Title, datetime(max(b.last_updated)/1000000-11644473600,'unixepoch','localtime') AS TimeLocal, '' AS Hits FROM icon_mapping m LEFT JOIN favicon_bitmaps b ON b.icon_id=m.icon_id GROUP BY m.page_url;"))) {
                        $db = Join-Path $xd $q[0]
                        if (Test-Path -LiteralPath $db) { foreach ($r in Invoke-BcSqlite $db $q[1]) { $r | Add-Member NoteProperty User $p.Name; $r | Add-Member NoteProperty Browser "$($b[0])/$($pr.Name)"; $script:Bc.BrowserExtra += $r } }
                    }
                    # v4.6: "Clear browsing data" choices last used, and site permissions (notifications, clipboard, camera, mic ...).
                    $prefFile = Join-Path $pr.FullName 'Preferences'
                    if (Test-Path -LiteralPath $prefFile) {
                        try {
                            $pj = Get-Content -LiteralPath $prefFile -Raw -Encoding UTF8 | ConvertFrom-Json
                            $cd = $null; if ($pj.PSObject.Properties['browser'] -and $pj.browser.PSObject.Properties['clear_data']) { $cd = $pj.browser.clear_data }
                            if ($cd) {
                                $tp = $(if ($cd.PSObject.Properties['time_period']) { [int]$cd.time_period } else { -1 })
                                $tpTxt = switch ($tp) { 0 { 'Last hour' } 1 { 'Last 24 hours' } 2 { 'Last 7 days' } 3 { 'Last 4 weeks' } 4 { 'ALL TIME' } 5 { 'Older than 4 weeks' } default { 'not recorded' } }
                                $script:Bc.ClearDialog += [pscustomobject]@{ User = $p.Name; Browser = "$($b[0])/$($pr.Name)"; TimeRangeLastChosen = $tpTxt; Settings = (($cd.PSObject.Properties | ForEach-Object { $_.Name + '=' + $_.Value }) -join '; '); Note = 'Last choices made in the "Clear browsing data" window. The window is only opened by a person (or remote control).' }
                            }
                            $ex = $null; try { $ex = $pj.profile.content_settings.exceptions } catch { }
                            if ($ex) {
                                foreach ($kind in @('notifications','clipboard','media_stream_camera','media_stream_mic','automatic_downloads','popups','geolocation','protocol_handler','file_system_write_guard','window_placement','local_network_access','captured_surface_control','sensors','midi_sysex','usb_guard','serial_guard','hid_guard')) {
                                    if (-not $ex.PSObject.Properties[$kind]) { continue }
                                    foreach ($site in $ex.$kind.PSObject.Properties) {
                                        $lm = ''; try { $lm = ([datetime]'1601-01-01').AddTicks([long]$site.Value.last_modified * 10).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } catch { }
                                        $set = $(if ($site.Value.PSObject.Properties['setting']) { switch ([int]$site.Value.setting) { 1 { 'ALLOWED' } 2 { 'blocked' } default { [string]$site.Value.setting } } } else { '' })
                                        $script:Bc.Permissions += [pscustomobject]@{ User = $p.Name; Browser = "$($b[0])/$($pr.Name)"; Permission = $kind; Site = $site.Name; Setting = $set; ChangedLocal = $lm }
                                    }
                                }
                            }
                        } catch { Write-BcLog "Preferences $tag : $($_.Exception.Message)" }
                    }
                    # Cache index/block files keep web addresses of pages and files loaded (if the cache was not cleared).
                    $cacheDir = Join-Path $pr.FullName 'Cache\Cache_Data'
                    if (Test-Path -LiteralPath $cacheDir) {
                        foreach ($cf in @(Get-ChildItem -LiteralPath $cacheDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(index|data_[0-3])$' -and $_.Length -lt 60MB })) {
                            $cc = Join-Path $xd ('Cache_Data\' + $cf.Name)
                            if (Copy-BcLockedFile $cf.FullName $cc) {
                                $txt = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($cc))
                                foreach ($m in @([regex]::Matches($txt, 'https?://[\x21-\x7E]{6,300}') | ForEach-Object { $_.Value } | Select-Object -Unique | Select-Object -First 5000)) {
                                    $script:Bc.BrowserExtra += [pscustomobject]@{ Kind = 'Address in browser cache (' + $cf.Name + ')'; TypedText = ''; Url = $m; Title = ''; TimeLocal = $cf.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss') + ' (file time)'; Hits = ''; User = $p.Name; Browser = "$($b[0])/$($pr.Name)" }
                                }
                            }
                        }
                    }
                    if (@($script:Bc.HistoryCoverage | Where-Object { $_.Browser -eq "$($b[0])/$($pr.Name)" -and $_.User -eq $p.Name -and $_.Assessment -like 'HISTORY CLEARED*' }).Count) { $script:Bc.ClearedHistories += [pscustomobject]@{ Path = $hist; Tag = $tag; User = $p.Name; Browser = "$($b[0])/$($pr.Name)" } }
                    # Open/recent tabs survive history clearing in the Sessions folder (binary); pull out the web addresses.
                    $sess = Join-Path $pr.FullName 'Sessions'
                    if (Test-Path -LiteralPath $sess) {
                        foreach ($sf in @(Get-ChildItem -LiteralPath $sess -File -ErrorAction SilentlyContinue)) {
                            $sc = Join-Path $xd ('Sessions\' + $sf.Name)
                            if (Copy-BcLockedFile $sf.FullName $sc) {
                                $txt = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($sc))
                                foreach ($m in @([regex]::Matches($txt, 'https?://[\x21-\x7E]{4,400}') | ForEach-Object { $_.Value } | Select-Object -Unique)) {
                                    $script:Bc.BrowserExtra += [pscustomobject]@{ Kind = 'Tab in session file ' + $sf.Name; TypedText = ''; Url = $m; Title = ''; TimeLocal = $sf.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss') + ' (file time)'; Hits = ''; User = $p.Name; Browser = "$($b[0])/$($pr.Name)" }
                                }
                            }
                        }
                    }
                }
                $ld = Join-Path $pr.FullName 'Login Data'
                $lc = Join-Path $dir "$tag`_LoginData"
                if ((Test-Path -LiteralPath $ld) -and (Copy-BcLockedFile $ld $lc)) {
                    foreach ($sfx in '-wal','-journal') { if (Test-Path -LiteralPath ($ld + $sfx)) { [void](Copy-BcLockedFile ($ld + $sfx) ($lc + $sfx)) } }
                    # Only site, username and dates. password_value is never selected or decrypted.
                    $sql = "SELECT origin_url AS Site, username_value AS Username, datetime(date_created/1000000-11644473600,'unixepoch','localtime') AS SavedLocal, datetime(date_last_used/1000000-11644473600,'unixepoch','localtime') AS LastUsedLocal, times_used AS TimesUsed FROM logins u WHERE $bankLike;"
                    $sql = $sql.Replace('u.url','u.origin_url')
                    foreach ($r in Invoke-BcSqlite $lc $sql) { $r | Add-Member NoteProperty User $p.Name; $r | Add-Member NoteProperty Browser "$($b[0])/$($pr.Name)"; $logins += $r }
                    Remove-Item -Path ($lc + '*') -Force -ErrorAction SilentlyContinue
                }
            }
        }
        $ff = Join-Path $p.Path 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ff) {
            foreach ($pr in Get-ChildItem -LiteralPath $ff -Directory -ErrorAction SilentlyContinue) {
                $pl = Join-Path $pr.FullName 'places.sqlite'
                $pc = Join-Path $dir "$($p.Name)_Firefox_$($pr.Name)_places.sqlite"
                if ((Test-Path -LiteralPath $pl) -and (Copy-BcLockedFile $pl $pc)) {
                    foreach ($sfx in '-wal','-journal') { if (Test-Path -LiteralPath ($pl + $sfx)) { [void](Copy-BcLockedFile ($pl + $sfx) ($pc + $sfx)) } }
                    $sql = "SELECT datetime(v.visit_date/1000000,'unixepoch','localtime') AS VisitLocal, p.url AS Url, p.title AS Title, v.visit_type AS TransitionCore FROM moz_historyvisits v JOIN moz_places p ON v.place_id=p.id WHERE v.visit_date BETWEEN $ffS AND $ffE ORDER BY v.visit_date;"
                    foreach ($r in Invoke-BcSqlite $pc $sql) { $r | Add-Member NoteProperty User $p.Name; $r | Add-Member NoteProperty Browser "Firefox/$($pr.Name)"; $all += $r }
                }
            }
        }
    }
    # v4.6: if history was cleared, look for an older copy of the History file in Windows shadow copies (restore points).
    if (@($script:Bc.ClearedHistories).Count) {
        $shadows = @(); try { $shadows = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop | Sort-Object InstallDate) } catch { Write-BcLog "Shadow copies not readable: $($_.Exception.Message)" }
        Write-BcLog "History cleared in $(@($script:Bc.ClearedHistories).Count) profile(s); shadow copies on this computer: $($shadows.Count)"
        foreach ($ch in $script:Bc.ClearedHistories) {
            foreach ($sh in $shadows) {
                $src = [string]$sh.DeviceObject + $ch.Path.Substring(2)
                $dst = Join-Path $dir ('recovered\' + $ch.Tag + '_History_shadow_' + ([datetime]$sh.InstallDate).ToString('yyyyMMdd_HHmmss'))
                New-Item -ItemType Directory -Force -Path (Split-Path $dst -Parent) | Out-Null
                [void](Invoke-BcExe "$env:SystemRoot\System32\cmd.exe" @('/c', 'copy', '/b', '/y', $src, $dst))
                if (-not (Test-Path -LiteralPath $dst)) { continue }
                $script:Bc.Recovered += [pscustomobject]@{ User = $ch.User; Browser = $ch.Browser; ShadowCopyCreated = ([datetime]$sh.InstallDate).ToString('yyyy-MM-dd HH:mm:ss'); File = $dst }
                $sql = "SELECT datetime(v.visit_time/1000000-11644473600,'unixepoch','localtime') AS VisitLocal, u.url AS Url, u.title AS Title, (v.transition & 255) AS TransitionCore FROM visits v JOIN urls u ON v.url=u.id WHERE v.visit_time BETWEEN $chS AND $chE ORDER BY v.visit_time;"
                foreach ($r in Invoke-BcSqlite $dst $sql) { $r | Add-Member NoteProperty User $ch.User; $r | Add-Member NoteProperty Browser ($ch.Browser + ' [RECOVERED from shadow copy ' + ([datetime]$sh.InstallDate).ToString('MM/dd HH:mm') + ']'); $all += $r }
            }
        }
        Write-BcLog "Recovered History copies from shadow copies: $(@($script:Bc.Recovered).Count)"
    }
    foreach ($r in $all) {
        foreach ($d in $script:Bc.BankDomains) {
            if ([string]$r.Url -match [regex]::Escape($d)) {
                $bank += $r
                try { Add-BcTimeline ([datetime]::ParseExact($r.VisitLocal,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)) 'BROWSER' 'BANK-VISIT' ("$($r.Browser) $($r.User): $($r.Url)") 'Browser history' } catch { }
                break
            }
        }
    }
    $all | Export-Csv -LiteralPath (Join-Path $dir 'all-visits-in-window.csv') -NoTypeInformation -Encoding UTF8
    @($script:Bc.HistoryCoverage) | Export-Csv -LiteralPath (Join-Path $dir 'history-coverage.csv') -NoTypeInformation -Encoding UTF8
    @($script:Bc.BrowserExtra) | Export-Csv -LiteralPath (Join-Path $dir 'pages-from-other-browser-files.csv') -NoTypeInformation -Encoding UTF8
    @($script:Bc.ClearDialog) | Export-Csv -LiteralPath (Join-Path $dir 'clear-browsing-data-choices.csv') -NoTypeInformation -Encoding UTF8
    @($script:Bc.Permissions) | Export-Csv -LiteralPath (Join-Path $dir 'site-permissions.csv') -NoTypeInformation -Encoding UTF8
    @($script:Bc.Recovered) | Export-Csv -LiteralPath (Join-Path $dir 'recovered-history-from-shadow-copies.csv') -NoTypeInformation -Encoding UTF8
    foreach ($c in @($script:Bc.HistoryCoverage | Where-Object { $_.Assessment -like 'HISTORY CLEARED*' })) { Write-BcLog ("$($c.User) $($c.Browser): " + $c.Assessment) }
    $bank | Export-Csv -LiteralPath (Join-Path $dir 'bank-site-visits.csv') -NoTypeInformation -Encoding UTF8
    $logins | Export-Csv -LiteralPath (Join-Path $dir 'saved-bank-logins-no-passwords.csv') -NoTypeInformation -Encoding UTF8
    $dl | Export-Csv -LiteralPath (Join-Path $dir 'downloads-in-window.csv') -NoTypeInformation -Encoding UTF8
    $script:Bc.BrowserVisits = $all.Count; $script:Bc.BankVisits = $bank.Count; $script:Bc.SavedLogins = $logins; $script:Bc.AllVisits = $all
    $script:Bc.BrowserReadable = ($all.Count -gt 0)
    Write-BcLog "Browser: $($all.Count) visits in window, $($bank.Count) to bank domains, $($logins.Count) saved bank logins (no passwords read)"
}

function Get-BcAuthenticators {
    $rx = '(?i)VIP Access|Symantec VIP|Entrust|IdentityGuard|Authy|Authenticator|Duo|SecurID|RSA|Okta|YubiKey|Token|OneSpan|Digipass|Example Bank'
    $rows = @()
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($i in Get-ItemProperty $k -ErrorAction SilentlyContinue) {
            if ($i.PSObject.Properties['DisplayName'] -and $i.DisplayName -match $rx) {
                $rows += [pscustomobject]@{ Name = $i.DisplayName; Version = $(if ($i.PSObject.Properties['DisplayVersion']) { $i.DisplayVersion } else { '' }); InstallDate = $(if ($i.PSObject.Properties['InstallDate']) { $i.InstallDate } else { '' }); Source = 'Installed programs' }
            }
        }
    }
    try { foreach ($a in Get-AppxPackage -AllUsers -ErrorAction Stop) { if ($a.Name -match $rx) { $rows += [pscustomobject]@{ Name = $a.Name; Version = [string]$a.Version; InstallDate = ''; Source = 'Store app' } } } } catch { }
    foreach ($p in Get-BcProfiles) {
        foreach ($sub in @('AppData\Local','AppData\Roaming')) {
            $root = Join-Path $p.Path $sub
            Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $rx } | ForEach-Object {
                $rows += [pscustomobject]@{ Name = $_.FullName; Version = ''; InstallDate = $_.CreationTime; Source = 'Profile folder' }
                Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Include *.log,*.txt -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 20MB } | ForEach-Object {
                    $d = Join-Path (New-BcDir 'authenticator-logs') ($p.Name + '_' + $_.Name); Copy-Item -LiteralPath $_.FullName -Destination $d -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    $rows | Export-Csv -LiteralPath (Join-Path $script:Bc.Out 'authenticator-apps.csv') -NoTypeInformation -Encoding UTF8
    $script:Bc.Authenticators = $rows
}

# ----------------------------------------------------------------------------------------------
# Correlation
# ----------------------------------------------------------------------------------------------
# ----------------------------------------------------------------------------------------------
# External (public) IP evidence: anything on this computer that recorded the internet address it used
# ----------------------------------------------------------------------------------------------
function Test-BcPublicIp([string]$Ip) {
    if ($Ip -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') { return $false }
    $a = [int]$Matches[1]; $b = [int]$Matches[2]
    if ([int]$Matches[1] -gt 255 -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 255 -or [int]$Matches[4] -gt 255) { return $false }
    if ($a -in @(0,10,127) -or $a -ge 224) { return $false }
    if ($a -eq 172 -and $b -ge 16 -and $b -le 31) { return $false }
    if ($a -eq 192 -and $b -eq 168) { return $false }
    if ($a -eq 169 -and $b -eq 254) { return $false }
    if ($a -eq 100 -and $b -ge 64 -and $b -le 127) { return $false }
    return $true
}

function ConvertFrom-BcLineTime([string]$Line, [datetime]$Fallback) {
    $fmts = @(
        @('(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})', @('yyyy-MM-dd HH:mm:ss','yyyy-MM-ddTHH:mm:ss')),
        @('(\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2})', @('M/d/yyyy H:mm:ss','MM/dd/yyyy HH:mm:ss')))
    foreach ($f in $fmts) {
        if ($Line -match $f[0]) {
            foreach ($fmt in $f[1]) { try { return [pscustomobject]@{ Time = [datetime]::ParseExact($Matches[1], $fmt, [Globalization.CultureInfo]::InvariantCulture); FromLine = $true } } catch { } }
        }
    }
    return [pscustomobject]@{ Time = $Fallback; FromLine = $false }
}

function Add-BcExtIp([datetime]$Time, [string]$Ip, [string]$Source, [string]$Evidence, [bool]$ExactTime) {
    $loc = ''; foreach ($l in $script:Bc.Locations) { if ($l.PublicIP -eq $Ip) { $loc = $l.Location } }
    $bankLbl = ($script:Bc.Bank | Where-Object { $_.IP -eq $Ip } | Select-Object -First 1)
    $script:Bc.ExtIp.Add([pscustomobject]@{ TimeLocal = $Time.ToString('yyyy-MM-dd HH:mm:ss'); TimeIsExact = $ExactTime; ExternalIP = $Ip; KnownLocation = $loc
        AlsoInBankLog = [bool]$bankLbl; BankLabel = $(if ($bankLbl) { $bankLbl.Label } else { '' }); Source = $Source; Evidence = $Evidence })
    if ($ExactTime) { Add-BcTimeline $Time 'EXTIP' 'EXTERNAL-IP' ("$Ip $loc").Trim() $Source }
}

function Get-BcExternalIpEvidence {
    $dir = New-BcDir 'external-ip'
    $script:Bc.ExtIp = New-Object System.Collections.Generic.List[object]
    $ipRx = [regex]'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    # a) Windows Delivery Optimization logs record the computer's external IP address.
    try {
        # v4.5: Delivery Optimization log times are UTC (verified against Wi-Fi connect events); convert to local.
        # Only the ExternalIpAddress field is the computer's own address; CacheHost/peer IPs are Microsoft servers.
        $doAll = @(Get-DeliveryOptimizationLog -ErrorAction Stop)
        $do = @()
        foreach ($l in $doAll) {
            $tc = [datetime]$l.TimeCreated
            $loc = $(if ($tc.Kind -eq [DateTimeKind]::Local) { $tc } else { [TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($tc,'Utc'), [TimeZoneInfo]::Local) })
            if ($loc -ge $script:Bc.Start -and $loc -le $script:Bc.End) { $do += [pscustomobject]@{ Local = $loc; Line = $l } }
        }
        $hits = @()
        $doRx = [regex]'(?i)"?(?:ExternalIpAddress|ExternalIp|PublicIp)"?\s*[:=]\s*"?((?:\d{1,3}\.){3}\d{1,3})'
        foreach ($d in $do) {
            $m = [string]$d.Line.Message
            foreach ($x in $doRx.Matches($m)) {
                $ip = $x.Groups[1].Value
                if (Test-BcPublicIp $ip) { Add-BcExtIp $d.Local $ip 'Delivery Optimization log (ExternalIpAddress)' ($m.Substring(0,[Math]::Min(300,$m.Length))) $true; $hits += [pscustomobject]@{ TimeLocal = $d.Local.ToString('yyyy-MM-dd HH:mm:ss'); TimeUtcAsLogged = $d.Line.TimeCreated; ExternalIP = $ip; Function = $d.Line.Function; Message = $m } }
            }
        }
        $hits | Export-Csv -LiteralPath (Join-Path $dir 'delivery-optimization-external-ip.csv') -NoTypeInformation -Encoding UTF8
        Write-BcLog "Delivery Optimization: $($do.Count) log lines in window, $($hits.Count) with an external IP"
    } catch { Write-BcLog "Delivery Optimization log not readable: $($_.Exception.Message)" }
    $doLogs = Join-Path $env:windir 'ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Logs'
    if (Test-Path -LiteralPath $doLogs) { $d2 = New-BcDir 'external-ip\delivery-optimization-raw'; Get-ChildItem -LiteralPath $doLogs -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $d2 -ErrorAction SilentlyContinue } }

    # b) Browser history: "what is my IP" pages and page titles/URLs that contain a public IP.
    foreach ($v in @($script:Bc.AllVisits)) {
        $txt = [string]$v.Url + ' ' + [string]$v.Title
        $isLookup = $txt -match '(?i)whatismyip|whatsmyip|ipchicken|ipinfo\.io|ip4\.me|icanhazip|myip|iplocation|whatismyipaddress|showmyip|ifconfig\.me|ipleak|browserleaks'
        foreach ($x in $ipRx.Matches($txt)) {
            if (Test-BcPublicIp $x.Value) {
                $t = [datetime]::ParseExact($v.VisitLocal,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
                Add-BcExtIp $t $x.Value 'Browser history (IP in page title/URL)' ("$($v.Browser): $txt") $isLookup
            }
        }
    }

    # c) Targeted sweep: any log/text file on this computer that mentions an IP from the bank log.
    $targets = @($script:Bc.Bank | Select-Object -ExpandProperty IP -Unique)
    $roots = @($env:ProgramData, (Join-Path $env:windir 'Logs'), (Join-Path $env:windir 'System32\LogFiles'), (Join-Path $env:windir 'Temp'))
    foreach ($p in Get-BcProfiles) { $roots += (Join-Path $p.Path 'AppData'); $roots += (Join-Path $p.Path 'Documents'); $roots += (Join-Path $p.Path 'Downloads') }
    $since = $script:Bc.Start; $scanned = 0; $found = @(); $maxFiles = 30000
    foreach ($root in $roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue -Include *.log,*.txt,*.json,*.xml,*.csv,*.ini,*.config,*.trace,*.html) {
            if ($scanned -ge $maxFiles) { break }
            if ($f.LastWriteTime -lt $since -or $f.Length -gt 50MB -or $f.Length -eq 0) { continue }
            if ($f.FullName.StartsWith($script:Bc.Out, [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($script:Bc.Exclude -and @($script:Bc.Exclude | Where-Object { $f.FullName.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
            $scanned++
            try {
                foreach ($m in Select-String -LiteralPath $f.FullName -Pattern $targets -SimpleMatch -ErrorAction Stop) {
                    $line = $m.Line; if ($line.Length -gt 400) { $line = $line.Substring(0,400) }
                    $ipHit = ($targets | Where-Object { $m.Line.Contains($_) } | Select-Object -First 1)
                    $tt = ConvertFrom-BcLineTime $m.Line $f.LastWriteTime
                    $found += [pscustomobject]@{ File = $f.FullName; LineNumber = $m.LineNumber; IP = $ipHit; LineTimeLocal = $tt.Time.ToString('yyyy-MM-dd HH:mm:ss'); TimeFromLine = $tt.FromLine; FileModified = $f.LastWriteTime; Line = $line }
                    if ($tt.FromLine) { Add-BcExtIp $tt.Time $ipHit ('File: ' + $f.FullName) $line $true }
                    else { Add-BcExtIp $f.LastWriteTime $ipHit ('File (time = file modified): ' + $f.FullName) $line $false }
                    if ($found.Count -ge 5000) { break }
                }
            } catch { }
        }
    }
    $found | Export-Csv -LiteralPath (Join-Path $dir 'files-mentioning-bank-log-ips.csv') -NoTypeInformation -Encoding UTF8
    foreach ($fh in ($found | Select-Object -ExpandProperty File -Unique | Select-Object -First 200)) {
        try { if ((Get-Item -LiteralPath $fh).Length -lt 20MB) { $dest = Join-Path (New-BcDir 'external-ip\source-files') (($fh -replace '[:\\]','_')); Copy-Item -LiteralPath $fh -Destination $dest -ErrorAction SilentlyContinue } } catch { }
    }
    Write-BcLog "IP sweep: $scanned files scanned, $($found.Count) lines mention bank-log IPs"

    # d) Windows Wi-Fi report (last ~3 days of Wi-Fi sessions with network names and disconnect reasons).
    try {
        [void](Invoke-BcExe "$env:SystemRoot\System32\netsh.exe" @('wlan', 'show', 'wlanreport'))
        Write-BcLog 'HOSTCHANGE: netsh wlan show wlanreport wrote ProgramData\Microsoft\Windows\WlanReport'
        $wr = Join-Path $env:ProgramData 'Microsoft\Windows\WlanReport'
        if (Test-Path -LiteralPath $wr) { $d3 = New-BcDir 'external-ip\wlan-report'; Get-ChildItem -LiteralPath $wr -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $d3 -ErrorAction SilentlyContinue } }
    } catch { }

    $script:Bc.ExtIp | Export-Csv -LiteralPath (Join-Path $dir 'external-ip-evidence.csv') -NoTypeInformation -Encoding UTF8
    Write-BcLog "External IP evidence rows: $($script:Bc.ExtIp.Count)"
}

function Get-BcNetName($NetEvent) {
    if (-not $NetEvent) { return '' }
    $d = [string]$NetEvent.Detail
    if ($d -match 'SSID=(.*?) BSSID=') { return $Matches[1].Trim() }
    if ($NetEvent.State -in @('NET-UP','NET-DOWN') -and $NetEvent.Source -like 'NetworkProfile*') { return $d.Trim() }
    return ''
}

function Update-BcLearnedLocations {
    # Learn "network name -> location" from moments where this computer's network is known AND either
    # an external-IP record or a matching bank session (bank visit on this computer) ties it to a known IP.
    $tl = $script:Bc.Sorted
    $named = @($tl | Where-Object { $_.Category -eq 'NETWORK' -and $_.State -in @('NET-UP','WIFI-UP') -and (Get-BcNetName $_) })
    $nTicks = [long[]]@($named | ForEach-Object { $_.Time.Ticks })
    $browser = @($tl | Where-Object { $_.Category -eq 'BROWSER' }); $bTicks = [long[]]@($browser | ForEach-Object { $_.Time.Ticks })
    $points = @()
    # v4.5: every exact external-IP record teaches the map, including addresses that are not a known location
    # (e.g. a client site or a phone hotspot). Networks seen with several different unknown IPs are marked VARIABLE.
    foreach ($x in $script:Bc.ExtIp) { if ($x.TimeIsExact) { $points += [pscustomobject]@{ Time = [datetime]$x.TimeLocal; IP = $x.ExternalIP } } }
    $known = @($script:Bc.Locations | Select-Object -ExpandProperty PublicIP)
    foreach ($b in $script:Bc.Bank) {
        if ($known -notcontains $b.IP) { continue }
        if (@(Get-BcWindow $browser $bTicks $b.Time.AddMinutes(-5) $b.Time.AddMinutes(6)).Count) { $points += [pscustomobject]@{ Time = $b.Time; IP = $b.IP } }
    }
    $votes = @{}
    $breaks = @($tl | Where-Object { ($_.Category -eq 'NETWORK' -and $_.State -in @('NET-DOWN','WIFI-DOWN')) -or ($_.Category -eq 'POWER' -and $_.State -in @('SLEEP','SHUTDOWN','POWER-LOSS')) })
    $brTicks = [long[]]@($breaks | ForEach-Object { $_.Time.Ticks })
    foreach ($pt in $points) {
        $idx = (Get-BcLowerBound $nTicks ($pt.Time.Ticks + 1)) - 1
        if ($idx -lt 0) { continue }
        # v4.5: only learn when the computer stayed on that network until the IP was recorded (no disconnect/sleep between).
        if (@(Get-BcWindow $breaks $brTicks $named[$idx].Time.AddSeconds(1) $pt.Time.AddSeconds(-1)).Count) { continue }
        if (($pt.Time - $named[$idx].Time).TotalHours -gt 12) { continue }
        $name = Get-BcNetName $named[$idx]
        if ($name -match '^(Identifying\.\.\.|Unidentified network|Network)$') { continue }
        $key = $name + '|' + $pt.IP
        if (-not $votes.ContainsKey($key)) { $votes[$key] = 0 }
        $votes[$key]++
    }
    $learned = @()
    foreach ($k in $votes.Keys) {
        $n, $ip = $k.Split('|')
        $loc = ($script:Bc.Locations | Where-Object { $_.PublicIP -eq $ip } | Select-Object -First 1)
        $learned += [pscustomobject]@{ NetworkName = $n; PublicIP = $ip; Location = $(if ($loc) { $loc.Location } else { 'Unlabelled address (see external-ip evidence)' }); Votes = $votes[$k]; Source = 'Learned' }
    }
    $final = @()
    foreach ($g in ($learned | Group-Object NetworkName)) {
        $knownRows = @($g.Group | Where-Object { $known -contains $_.PublicIP } | Sort-Object Votes -Descending)
        if ($knownRows.Count) { $final += $knownRows[0]; continue }
        $ips = @($g.Group | Select-Object -ExpandProperty PublicIP -Unique)
        if ($ips.Count -gt 1) { $final += [pscustomobject]@{ NetworkName = $g.Name; PublicIP = 'VARIABLE'; Location = 'Changes each time (mobile hotspot / carrier): ' + ($ips -join ', '); Votes = ($g.Group | Measure-Object Votes -Sum).Sum; Source = 'Learned' } }
        else { $final += $g.Group[0] }
    }
    foreach ($l in $script:Bc.Locations) { if ($l.NetworkName) { $final = @($final | Where-Object { $_.NetworkName -ne $l.NetworkName }); $final += [pscustomobject]@{ NetworkName = $l.NetworkName; PublicIP = $l.PublicIP; Location = $l.Location; Votes = 999; Source = 'known-locations.csv' } } }
    $script:Bc.NetLoc = $final
    $final | Export-Csv -LiteralPath (Join-Path $script:Bc.Out 'network-to-location.csv') -NoTypeInformation -Encoding UTF8
    Write-BcLog "Network-to-location map: $($final.Count) entries"
}

function Get-BcDailyActivity {
    # Builds "awake" and "online" intervals from the full timeline and summarises every day in the window.
    $tl = $script:Bc.Sorted
    $intervals = New-Object System.Collections.Generic.List[object]
    $awakeStart = $null; $onlineStart = $null; $netName = ''; $lastT = $null
    $onSet = @('NET-UP','WIFI-UP','AGENT-RELAY-CONNECTED','ONLINE-EVIDENCE','BANK-VISIT','EXTERNAL-IP')
    $offSet = @('NET-DOWN','WIFI-DOWN','AGENT-NO-NETWORK')
    $sleepSet = @('SLEEP','SHUTDOWN','POWER-LOSS')
    $close = {
        param($kind, $from, $to, $name)
        if ($from -and $to -and $to -ge $from) {
            $ips = @($script:Bc.ExtIp | Where-Object { $_.TimeIsExact -and [datetime]$_.TimeLocal -ge $from -and [datetime]$_.TimeLocal -le $to } | Select-Object -ExpandProperty ExternalIP -Unique)
            $loc = ''
            if ($name) { $m = @($script:Bc.NetLoc | Where-Object { $_.NetworkName -eq $name }); if ($m.Count) { $loc = $m[0].Location + ' (' + $m[0].PublicIP + ')' } }
            if (-not $loc -and $ips.Count) { $loc = (@($script:Bc.Locations | Where-Object { $ips -contains $_.PublicIP } | ForEach-Object { $_.Location + ' (' + $_.PublicIP + ')' }) -join '; ') }
            $intervals.Add([pscustomobject]@{ Kind = $kind; Start = $from; End = $to; Minutes = [Math]::Round(($to - $from).TotalMinutes, 1); Network = $name; ExternalIPs = ($ips -join ' '); Location = $loc })
        }
    }
    foreach ($x in $tl) {
        $isSleep = ($x.Category -eq 'POWER' -and $x.State -in $sleepSet)
        if ($isSleep) {
            & $close 'Online' $onlineStart $x.Time $netName; $onlineStart = $null
            & $close 'Awake' $awakeStart $x.Time ''; $awakeStart = $null
        } else {
            if (-not $awakeStart) { $awakeStart = $x.Time }
            if ($x.State -in $onSet) {
                $n = Get-BcNetName $x
                if ($onlineStart -and $n -and $netName -and $n -ne $netName) { & $close 'Online' $onlineStart $x.Time $netName; $onlineStart = $x.Time }
                if (-not $onlineStart) { $onlineStart = $x.Time }
                if ($n) { $netName = $n }
            } elseif ($x.State -in $offSet -and $onlineStart) { & $close 'Online' $onlineStart $x.Time $netName; $onlineStart = $null }
            # A long silence (no records for 3 hours) is treated as the end of an interval.
            if ($lastT -and ($x.Time - $lastT).TotalHours -gt 3) {
                if ($onlineStart -and $onlineStart -lt $lastT) { & $close 'Online' $onlineStart $lastT $netName; $onlineStart = $(if ($x.State -in $onSet) { $x.Time } else { $null }) }
                if ($awakeStart -and $awakeStart -lt $lastT) { & $close 'Awake' $awakeStart $lastT ''; $awakeStart = $x.Time }
            }
        }
        $lastT = $x.Time
    }
    if ($lastT) { & $close 'Online' $onlineStart $lastT $netName; & $close 'Awake' $awakeStart $lastT '' }
    $intervals | Select-Object Kind, @{n='StartLocal';e={$_.Start.ToString('yyyy-MM-dd HH:mm:ss')}}, @{n='EndLocal';e={$_.End.ToString('yyyy-MM-dd HH:mm:ss')}}, Minutes, Network, ExternalIPs, Location |
        Export-Csv -LiteralPath (Join-Path $script:Bc.Out 'online-intervals.csv') -NoTypeInformation -Encoding UTF8
    $script:Bc.Intervals = $intervals.ToArray()

    $days = New-Object System.Collections.Generic.List[object]
    $d = $script:Bc.Start.Date
    while ($d -le $script:Bc.End.Date) {
        $e = $d.AddDays(1)
        $evs = @($tl | Where-Object { $_.Time -ge $d -and $_.Time -lt $e })
        $on = @($script:Bc.Intervals | Where-Object { $_.Kind -eq 'Online' -and $_.End -gt $d -and $_.Start -lt $e })
        $aw = @($script:Bc.Intervals | Where-Object { $_.Kind -eq 'Awake' -and $_.End -gt $d -and $_.Start -lt $e })
        $clip = { param($iv) $s = $(if ($iv.Start -lt $d) { $d } else { $iv.Start }); $t = $(if ($iv.End -gt $e) { $e } else { $iv.End }); ($t - $s).TotalMinutes }
        $onMin = 0; foreach ($iv in $on) { $onMin += (& $clip $iv) }
        $awMin = 0; foreach ($iv in $aw) { $awMin += (& $clip $iv) }
        $bankToday = @($script:Bc.Bank | Where-Object { $_.Time -ge $d -and $_.Time -lt $e })
        $bankIps = @($bankToday | Group-Object IP | ForEach-Object { $_.Name + ' x' + $_.Count }) -join '; '
        $res = @($script:Bc.Results | Where-Object { $_.BankTimeLocal -like ($d.ToString('yyyy-MM-dd') + '*') })
        $ext = @($script:Bc.ExtIp | Where-Object { $_.TimeIsExact -and ([datetime]$_.TimeLocal) -ge $d -and ([datetime]$_.TimeLocal) -lt $e } | Select-Object -ExpandProperty ExternalIP -Unique) -join ' '
        $days.Add([pscustomobject]@{
            Date = $d.ToString('yyyy-MM-dd ddd'); RecordsOnComputer = $evs.Count
            FirstActivity = $(if ($evs.Count) { $evs[0].Time.ToString('HH:mm:ss') } else { '' }); LastActivity = $(if ($evs.Count) { $evs[-1].Time.ToString('HH:mm:ss') } else { '' })
            AwakeMinutes = [Math]::Round($awMin); OnlineMinutes = [Math]::Round($onMin)
            OnlinePeriods = (($on | ForEach-Object { $_.Start.ToString('HH:mm') + '-' + $_.End.ToString('HH:mm') + $(if ($_.Network) { ' ' + $_.Network } else { '' }) + $(if ($_.Location) { ' [' + $_.Location + ']' } else { '' }) }) -join '; ')
            NetworksSeen = ((@($on | Where-Object { $_.Network } | Select-Object -ExpandProperty Network -Unique)) -join '; ')
            ExternalIPsRecorded = $ext
            BankSessionIPs = $bankIps
            NotThisComputer = @($res | Where-Object { $_.Verdict -in @('RECORDED ASLEEP/OFF','NO CONNECTION RETAINED','NETWORK CONTEXT DIFFERS') }).Count
            ConsistentWithComputer = @($res | Where-Object { $_.Verdict -eq 'CONSISTENT RECORDS' }).Count
            NoBankActivityHere = @($res | Where-Object { $_.Verdict -eq 'NO BANK VISIT RETAINED' }).Count
            Flagged = @($bankToday | Where-Object { $_.Label -match '^(ATTACKER|SUSPECT|REVIEW)' }).Count })
        $d = $e
    }
    $script:Bc.Days = $days.ToArray()
    $days | Export-Csv -LiteralPath (Join-Path $script:Bc.Out 'daily-online-activity.csv') -NoTypeInformation -Encoding UTF8
}

function Remove-BcStaleEvents {
    # v4.5: drop events whose timestamp falls inside an authoritative sleep/hibernate interval
    # (Power-Troubleshooter 1). Windows writes some resume events before the clock is corrected,
    # so they carry the pre-sleep time and would otherwise make the computer look awake/online.
    $iv = @($script:Bc.SleepIntervals.ToArray() | Where-Object { ($_.End - $_.Start).TotalMinutes -ge 5 })
    if (-not $iv.Count) { return }
    $keep = New-Object System.Collections.Generic.List[object]; $dropped = 0
    foreach ($x in $script:Bc.Timeline) {
        $inside = $false
        foreach ($i in $iv) { if ($x.Time -gt $i.Start -and $x.Time -lt $i.End.AddSeconds(-5)) { $inside = $true; break } }
        if ($inside -and -not ($x.Category -eq 'POWER' -and $x.State -eq 'SLEEP')) { $dropped++; continue }
        $keep.Add($x)
    }
    foreach ($i in $iv) { $keep.Add([pscustomobject]@{ Time = $i.End; Category = 'POWER'; State = 'WAKE'; Detail = 'Resumed (authoritative wake time from Power-Troubleshooter 1)'; Source = 'System/Power-Troubleshooter 1' }) }
    $script:Bc.Timeline = $keep
    Write-BcLog "Stale resume events removed: $dropped (inside $($iv.Count) sleep/hibernate intervals)"
}

function Test-BcInSleep([datetime]$T) {
    foreach ($i in $script:Bc.SleepIntervals) { if ($T -ge $i.Start -and $T -lt $i.End) { return $i } }
    return $null
}

function Get-BcLowerBound([long[]]$Ticks, [long]$Value) {
    # First index whose tick >= Value (binary search; Ticks is sorted ascending).
    $lo = 0; $hi = $Ticks.Length
    while ($lo -lt $hi) { $mid = [int][Math]::Floor(($lo + $hi) / 2); if ($Ticks[$mid] -lt $Value) { $lo = $mid + 1 } else { $hi = $mid } }
    return $lo
}

function Get-BcWindow($Items, [long[]]$Ticks, [datetime]$From, [datetime]$To) {
    $i = Get-BcLowerBound $Ticks $From.Ticks
    $res = @()
    while ($i -lt $Ticks.Length -and $Ticks[$i] -le $To.Ticks) { $res += $Items[$i]; $i++ }
    return $res
}

function Invoke-BcCorrelate {
    $tl = $script:Bc.Sorted
    $ticks = [long[]]@($tl | ForEach-Object { $_.Time.Ticks })
    $browser = @($tl | Where-Object { $_.Category -eq 'BROWSER' }); $bTicks = [long[]]@($browser | ForEach-Object { $_.Time.Ticks })
    $remote = @($tl | Where-Object { $_.Category -eq 'REMOTE' }); $rTicks = [long[]]@($remote | ForEach-Object { $_.Time.Ticks })
    $netChg = @($tl | Where-Object { $_.Category -eq 'NETWORK' -and $_.State -in @('NET-UP','NET-DOWN','WIFI-UP','WIFI-DOWN') }); $ncTicks = [long[]]@($netChg | ForEach-Object { $_.Time.Ticks })
    $extExact = @($script:Bc.ExtIp | Where-Object { $_.TimeIsExact })
    $sysOldest = $null; foreach ($r in @($script:Bc.Retention | Where-Object { $_.Log -eq 'System' })) { $sysOldest = $r.OldestRecord }
    $rows = New-Object System.Collections.Generic.List[object]
    $lastPower = $null; $lastNet = $null; $lastUser = $null; $lastNamed = $null; $ptr = 0
    foreach ($b in @($script:Bc.Bank | Sort-Object Time)) {
        $t = $b.Time
        # Advance through the computer timeline up to the bank event (single sweep).
        while ($ptr -lt $tl.Count -and $tl[$ptr].Time -le $t.AddSeconds(59)) {
            $x = $tl[$ptr]
            if ($x.Category -eq 'POWER' -and $x.State -in @('SLEEP','WAKE','BOOT','SHUTDOWN','POWER-LOSS')) { $lastPower = $x }
            if ($x.Category -eq 'NETWORK' -and $x.State -in @('NET-UP','NET-DOWN','WIFI-UP','WIFI-DOWN')) { $lastNet = $x }
            if ($x.Category -eq 'AGENT') { $lastNet = $x }
            if ($x.Category -eq 'NETWORK' -and $x.State -in @('NET-UP','WIFI-UP') -and (Get-BcNetName $x)) { $lastNamed = $x }
            # v4.5: a short sleep without a disconnect keeps the network (modern standby); a disconnect or shutdown clears it.
            if (($x.Category -eq 'NETWORK' -and $x.State -in @('NET-DOWN','WIFI-DOWN')) -or ($x.Category -eq 'AGENT' -and $x.State -eq 'AGENT-NO-NETWORK') -or ($x.Category -eq 'POWER' -and $x.State -in @('SHUTDOWN','POWER-LOSS','BOOT'))) { $lastNamed = $null }
            if ($x.Category -eq 'USER' -and $x.State -in @('USER-ACTIVE','LOCKED','SIGNED-OUT')) { $lastUser = $x }
            $ptr++
        }
        $near = @(Get-BcWindow $tl $ticks $t.AddMinutes(-2) $t.AddMinutes(3))
        $bankNear = @(Get-BcWindow $browser $bTicks $t.AddMinutes(-10) $t.AddMinutes(11))
        $remoteNear = @(Get-BcWindow $remote $rTicks $t.AddMinutes(-15) $t.AddMinutes(16))
        $power = 'Unknown'
        if ($lastPower) { $power = $(if ($lastPower.State -in @('SLEEP','SHUTDOWN','POWER-LOSS')) { 'OFF/ASLEEP' } else { 'ON' }) + ' since ' + $lastPower.Time.ToString('MM/dd HH:mm:ss') }
        $net = 'Unknown'
        if ($lastNet) {
            $up = $lastNet.State -in @('NET-UP','WIFI-UP','AGENT-RELAY-CONNECTED')
            $d = [string]$lastNet.Detail; if ($d.Length -gt 60) { $d = $d.Substring(0,60) }
            $net = $(if ($up) { 'CONNECTED' } else { 'NO NETWORK' }) + ' since ' + $lastNet.Time.ToString('MM/dd HH:mm:ss') + ' (' + $lastNet.State + ' ' + $d + ')'
        }
        $user = 'Unknown'; if ($lastUser) { $user = $lastUser.State + ' ' + $lastUser.Detail + ' at ' + $lastUser.Time.ToString('MM/dd HH:mm:ss') }
        $asleep = ($lastPower -and $lastPower.State -in @('SLEEP','SHUTDOWN','POWER-LOSS') -and $near.Count -eq 0)
        # v4.5: a bank minute inside an authoritative sleep/hibernate interval is "asleep" regardless of other records.
        $sl = $null; foreach ($i in $script:Bc.SleepIntervals) { if ($t -ge $i.Start -and $t.AddSeconds(59) -lt $i.End) { $sl = $i; break } }
        if ($sl) { $asleep = $true; $power = 'ASLEEP/HIBERNATED ' + $sl.Start.ToString('MM/dd HH:mm:ss') + ' to ' + $sl.End.ToString('MM/dd HH:mm:ss') }
        $offline = ($lastNet -and $lastNet.State -in @('NET-DOWN','WIFI-DOWN','AGENT-NO-NETWORK') -and -not @($near | Where-Object { $_.Category -eq 'BROWSER' }).Count)
        $covered = ($sysOldest -and $sysOldest -le $t)
        $others = @($script:Bc.Bank | Where-Object { $_.IP -ne $b.IP -and [Math]::Abs(($_.Time - $t).TotalMinutes) -le 5 } | Select-Object -ExpandProperty IP -Unique)
        $mismatch = $null; $compIp = ''; $compWhy = ''
        # (1) An exact external-IP record on this computer within 30 minutes, with no network change in between.
        $ext = @($extExact | Where-Object { [Math]::Abs((([datetime]$_.TimeLocal) - $t).TotalMinutes) -le 30 } | Sort-Object { [Math]::Abs((([datetime]$_.TimeLocal) - $t).TotalMinutes) })
        foreach ($x in $ext) {
            $xt = [datetime]$x.TimeLocal; $lo = $(if ($xt -lt $t) { $xt } else { $t }); $hi = $(if ($xt -lt $t) { $t } else { $xt })
            $chg = @(Get-BcWindow $netChg $ncTicks $lo.AddSeconds(1) $hi.AddSeconds(-1))
            if (-not $chg.Count) { $compIp = $x.ExternalIP; $compWhy = "external IP $($x.ExternalIP) recorded at $($xt.ToString('HH:mm:ss')) by $($x.Source)"; break }
        }
        # (2) Otherwise the network it was on, mapped to a location (known-locations.csv or learned).
        if (-not $compIp -and $lastNamed) {
            $nn = Get-BcNetName $lastNamed
            $m = @($script:Bc.NetLoc | Where-Object { $_.NetworkName -eq $nn })
            if ($nn -and $m.Count -and $m[0].PublicIP -ne 'VARIABLE') { $compIp = $m[0].PublicIP; $compWhy = "on network '$nn' which maps to $($m[0].Location) ($($m[0].PublicIP), $($m[0].Source))" }
            elseif ($nn -and $m.Count) { $script:BcVarNote = " Computer was on '$nn', whose internet address changes ($($m[0].Location)); location cannot be pinned to one IP." }
        }
        if ($compIp -and $compIp -ne $b.IP) { $mismatch = "Computer was online through $compIp ($compWhy); the bank saw $($b.IP)." }
        $sameNote = ''; if ($compIp -and $compIp -eq $b.IP) { $sameNote = " Computer was on the same internet connection ($compWhy)." }
        if (-not $compIp -and $script:BcVarNote) { $sameNote = $script:BcVarNote }
        $script:BcVarNote = '' 
        $verdict = 'UNDETERMINED'; $why = ''
        if (-not $covered) { $why = 'This computer''s System log does not go back this far.' }
        elseif ($asleep) { $verdict = 'RECORDED ASLEEP/OFF'; $why = "Power: $power; no other activity recorded within 2 minutes." }
        elseif ($offline -and -not $compIp) { $verdict = 'NO CONNECTION RETAINED'; $why = "Network: $net." }
        elseif ($mismatch) { $verdict = 'NETWORK CONTEXT DIFFERS'; $why = $mismatch }
        elseif ($compIp -and $compIp -eq $b.IP -and -not $script:Bc.BrowserReadable) { $verdict = 'CONSISTENT RECORDS'; $why = 'Computer was online through the same internet connection the bank saw (browser history not readable to confirm the bank site was open here).' }
        elseif ($bankNear.Count -gt 0) { $verdict = 'CONSISTENT RECORDS'; $why = 'Bank site open here: ' + (($bankNear | Select-Object -First 2 | ForEach-Object { $_.Time.ToString('HH:mm:ss') + ' ' + $_.Detail }) -join ' | ') }
        elseif ($script:Bc.BrowserReadable) { $verdict = 'NO BANK VISIT RETAINED'; $why = 'Computer was not shown asleep/offline, but no browser on it visited the bank within 10 minutes.' }
        else { $why = 'Browser history could not be read; power/network did not rule it out.' }
        $why += $sameNote+' These retained-record comparisons do not establish a bank device or operator; source clocks, retention, shared networks and VPNs limit attribution.'
        if ($others.Count) { $why += ' Concurrent bank session(s) within 5 min from other IP(s): ' + ($others -join ', ') + ' (device/operator identities are not established by IP addresses).' }
        if ($remoteNear.Count) { $why += ' REMOTE ACTIVITY nearby: ' + (($remoteNear | Select-Object -First 3 | ForEach-Object { $_.Time.ToString('HH:mm:ss') + ' ' + $_.State }) -join ' | ') }
        $rows.Add([pscustomobject]@{
            BankTimeLocal = $t.ToString('yyyy-MM-dd HH:mm'); BankIP = $b.IP; BankFunction = $b.Function; BankLabel = $b.Label
            Verdict = $verdict; Reason = $why; ComputerPower = $power; ComputerNetwork = $net; WindowsUser = $user
            ActivityWithin2Min = $near.Count; BankVisitsWithin10Min = $bankNear.Count; RemoteEventsWithin15Min = $remoteNear.Count; ConcurrentOtherIPs = ($others -join ' '); ComputerExternalIP = $compIp })
    }
    $script:Bc.Results = $rows.ToArray()
    $rows | Export-Csv -LiteralPath (Join-Path $script:Bc.Out 'bank-session-correlation.csv') -NoTypeInformation -Encoding UTF8
}

# ----------------------------------------------------------------------------------------------
# Entry point
# ----------------------------------------------------------------------------------------------

# v5.2: progress inside this stage for the Case Wizard (progress.json.sub). Silent no-op from the command line.
function Write-RarSub([string]$Step,[double]$Pct,[string]$Note){
    if([string]::IsNullOrWhiteSpace($env:RAR_PROGRESS)){return}
    try{$o=[pscustomobject]@{Step=$Step;Percent=[Math]::Round([Math]::Max(0,[Math]::Min(99,$Pct)),1);Note=$Note;Updated=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')};[IO.File]::WriteAllText($env:RAR_PROGRESS+'.sub',(ConvertTo-Json -InputObject $o -Compress),[Text.Encoding]::UTF8)}catch{}
}
function Invoke-BankCorrelation {
    <#
    .PARAMETER KitRoot          addons folder of the kit (contains Tools\SQLite\sqlite3.exe and tools.manifest.json)
    .PARAMETER OutputRoot       evidence folder for this run
    .PARAMETER BankSessionsCsv  CSV with columns TimestampLocal, IP, Function[, Label] (bank's login log)
    .PARAMETER BankDomains      domains that count as "the bank" in browser history
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$KitRoot,
        [Parameter(Mandatory)][string]$OutputRoot,
        [Parameter(Mandatory)][string]$BankSessionsCsv,
        [string[]]$BankDomains = @('examplebank.com','examplebank.com','examplebank'),
        [string]$KnownLocationsCsv = '',
        [string[]]$ExcludePaths = @(),
        [string]$OutputSubfolder = 'bank-correlation-v4'
    )
    $out = Join-Path $OutputRoot $OutputSubfolder
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    $bank = @()
    foreach ($r in Import-Csv -LiteralPath $BankSessionsCsv) {
        $ts = $null
        foreach ($f in @('yyyy-MM-dd HH:mm','yyyy-MM-dd HH:mm:ss','MM/dd/yyyy HH:mm','M/d/yyyy H:mm')) {
            try { $ts = [datetime]::ParseExact(([string]$r.TimestampLocal).Trim(), $f, [Globalization.CultureInfo]::InvariantCulture); break } catch { }
        }
        if ($null -eq $ts) { continue }
        $label = ''; if ($r.PSObject.Properties['Label']) { $label = $r.Label }
        $bank += [pscustomobject]@{ Time = $ts; IP = $r.IP; Function = $r.Function; Label = $label }
    }
    if (-not $bank.Count) { throw "No usable rows in $BankSessionsCsv (need TimestampLocal, IP, Function)." }
    $start = ($bank | Measure-Object -Property Time -Minimum).Minimum.AddDays(-2)
    $end = ($bank | Measure-Object -Property Time -Maximum).Maximum.AddDays(2)

    # Bundled sqlite3.exe is used only if its SHA-256 matches the manifest (it is not Authenticode-signed).
    $sqlite = Join-Path $KitRoot 'Tools\SQLite\sqlite3.exe'; $sqliteOk = $null
    $man = Join-Path $KitRoot 'tools.manifest.json'
    if ((Test-Path -LiteralPath $sqlite) -and (Test-Path -LiteralPath $man)) {
        $entry = @((Get-Content -LiteralPath $man -Raw | ConvertFrom-Json).files) | Where-Object { $_.path -eq 'Tools\SQLite\sqlite3.exe' }
        if ($entry -and (Get-FileHash -LiteralPath $sqlite -Algorithm SHA256).Hash -eq ([string]$entry.sha256).ToUpper()) { $sqliteOk = $sqlite }
    }

    $locations = @()
    if ($KnownLocationsCsv -and (Test-Path -LiteralPath $KnownLocationsCsv)) {
        $locations = @(Import-Csv -LiteralPath $KnownLocationsCsv | Where-Object { $_.PSObject.Properties['PublicIP'] -and $_.PublicIP } | ForEach-Object {
            [pscustomobject]@{ NetworkName = $(if ($_.PSObject.Properties['NetworkName']) { [string]$_.NetworkName } else { '' }); PublicIP = ([string]$_.PublicIP).Trim(); Location = $(if ($_.PSObject.Properties['Location']) { [string]$_.Location } else { '' }) } })
    }
    $script:Bc = [pscustomobject]@{
        Out = $out; Log = (Join-Path $out 'RunLog.txt'); Start = $start; End = $end; Bank = $bank; BankDomains = $BankDomains
        Sqlite = $sqliteOk; Timeline = (New-Object System.Collections.Generic.List[object]); Sorted = @(); Retention = @()
        BrowserVisits = 0; BankVisits = 0; BrowserReadable = $false; SavedLogins = @(); Authenticators = @(); Results = @(); Locations = $locations
        AllVisits = @(); ExtIp = (New-Object System.Collections.Generic.List[object]); NetLoc = @(); Intervals = @(); Days = @(); Exclude = @($ExcludePaths)
        SleepIntervals = (New-Object System.Collections.Generic.List[object]); HistoryCoverage = @(); BrowserExtra = @(); ClearDialog = @(); Permissions = @(); ClearedHistories = @(); Recovered = @()
    }
    if ($KnownLocationsCsv -and (Test-Path -LiteralPath $KnownLocationsCsv)) { Copy-Item -LiteralPath $KnownLocationsCsv -Destination (Join-Path $out 'known-locations-input.csv') -Force }
    Write-BcLog "Bank log rows: $($bank.Count); window $start to $end; sqlite: $(if ($sqliteOk) { 'verified' } else { 'NOT available - browser history will not be parsed' })"
    Copy-Item -LiteralPath $BankSessionsCsv -Destination (Join-Path $out 'bank-sessions-input.csv') -Force

    $bcLabels=@{'Get-BcLogRetention'='How far back each log goes';'Get-BcPowerTimeline'='Sleep, wake, lid and power';'Get-BcNetworkTimeline'='Networks and Wi-Fi';'Get-BcPresenceTimeline'='Sign-in, lock and unlock';'Get-BcRemoteToolTimeline'='Remote-access tools';'Get-BcBrowserTimeline'='Browser history and bank visits (largest step)';'Get-BcExternalIpEvidence'='This computer''s own internet address';'Get-BcAuthenticators'='Authenticator apps'};$bcNo=0
    foreach ($step in @('Get-BcLogRetention','Get-BcPowerTimeline','Get-BcNetworkTimeline','Get-BcPresenceTimeline','Get-BcRemoteToolTimeline','Get-BcBrowserTimeline','Get-BcExternalIpEvidence','Get-BcAuthenticators')) {
        $bcNo++;Write-RarSub 'Bank-session correlation' (@(0,8,20,32,42,50,75,85)[$bcNo-1]) ($bcLabels[$step]+' ('+$bcNo+' of 9)')
        try { & $step } catch { Write-BcLog "$step failed: $($_.Exception.Message)" }
    }
    Write-RarSub 'Bank-session correlation' 90 'Comparing every bank log entry with this computer (9 of 9)'
    try { Remove-BcStaleEvents } catch { Write-BcLog "Stale-event filter failed: $($_.Exception.Message)" }
    $script:Bc.Sorted = @($script:Bc.Timeline.ToArray() | Sort-Object Time)
    @($script:Bc.SleepIntervals.ToArray()) | Select-Object @{n='SleepLocal';e={$_.Start.ToString('yyyy-MM-dd HH:mm:ss')}}, @{n='WakeLocal';e={$_.End.ToString('yyyy-MM-dd HH:mm:ss')}}, @{n='Hours';e={[Math]::Round(($_.End-$_.Start).TotalHours,2)}} |
        Export-Csv -LiteralPath (Join-Path $out 'sleep-hibernate-intervals.csv') -NoTypeInformation -Encoding UTF8
    try { Update-BcLearnedLocations } catch { Write-BcLog "Location learning failed: $($_.Exception.Message)" }
    $script:Bc.Sorted | Select-Object @{n='TimeLocal';e={$_.Time.ToString('yyyy-MM-dd HH:mm:ss')}}, Category, State, Detail, Source |
        Export-Csv -LiteralPath (Join-Path $out 'computer-timeline.csv') -NoTypeInformation -Encoding UTF8
    try { Invoke-BcCorrelate } catch { Write-BcLog "Correlation failed: $($_.Exception.Message)" }
    try { Get-BcDailyActivity } catch { Write-BcLog "Daily activity failed: $($_.Exception.Message)" }

    $res = @($script:Bc.Results)
    $flagged = @($res | Where-Object { $_.BankLabel -match '^(ATTACKER|SUSPECT|REVIEW)' })
    $summary = [pscustomobject]@{
        Computer = $env:COMPUTERNAME; BankRows = $bank.Count; WindowStart = $start; WindowEnd = $end
        TimelineEvents = $script:Bc.Sorted.Count; BrowserVisits = $script:Bc.BrowserVisits; BankSiteVisits = $script:Bc.BankVisits
        SavedBankLogins = @($script:Bc.SavedLogins).Count; AuthenticatorApps = @($script:Bc.Authenticators).Count
        SqliteVerified = [bool]$sqliteOk
        DifferentNetwork = @($res | Where-Object { $_.Verdict -eq 'NETWORK CONTEXT DIFFERS' }).Count
        NotThisComputer = @($res | Where-Object { $_.Verdict -in @('RECORDED ASLEEP/OFF','NO CONNECTION RETAINED','NETWORK CONTEXT DIFFERS') }).Count
        Consistent = @($res | Where-Object { $_.Verdict -eq 'CONSISTENT RECORDS' }).Count
        NoBankActivity = @($res | Where-Object { $_.Verdict -eq 'NO BANK VISIT RETAINED' }).Count
        Undetermined = @($res | Where-Object { $_.Verdict -eq 'UNDETERMINED' }).Count
        FlaggedRows = $flagged.Count
        ExternalIpRecords = $script:Bc.ExtIp.Count
        ExternalIpsSeen = (@($script:Bc.ExtIp | Select-Object -ExpandProperty ExternalIP -Unique) -join ' ')
        NetworkLocationMap = @($script:Bc.NetLoc).Count
        Retention = $script:Bc.Retention
    }
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $out 'summary.json') -Encoding UTF8
    return [pscustomobject]@{ Summary = $summary; Results = $res; Flagged = $flagged; Folder = $out; Authenticators = $script:Bc.Authenticators; SavedLogins = $script:Bc.SavedLogins
                              Days = $script:Bc.Days; ExternalIp = $script:Bc.ExtIp.ToArray(); NetLoc = $script:Bc.NetLoc
                              HistoryCoverage = @($script:Bc.HistoryCoverage); BrowserExtra = @($script:Bc.BrowserExtra); ClearDialog = @($script:Bc.ClearDialog); Permissions = @($script:Bc.Permissions); Recovered = @($script:Bc.Recovered); Timeline = $script:Bc.Sorted; SleepIntervals = $script:Bc.SleepIntervals.ToArray(); Bank = $bank; WindowStart = $start; WindowEnd = $end }
}

Export-ModuleMember -Function Invoke-BankCorrelation
