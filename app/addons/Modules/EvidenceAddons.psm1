#Requires -Version 5.1
<#
.SYNOPSIS
  Evidence Scanner v3.5 add-on module (offline, self-contained).

.DESCRIPTION
  Adds collection and checks that close the gaps identified for v3.0:
   - ScreenConnect allowlist audit (approved instance vs. rogue instances, incl. per-user ClickOnce installs)
   - Other remote-access / RMM tool inventory and log collection
   - Per-user registry: RunMRU (ClickFix), TypedPaths, UserAssist, proxy settings, Run keys
   - Network tampering: hosts file, WinHTTP/WinINET proxy, DNS servers, recently added root certificates
   - Defender tamper checks (exclusions, real-time protection, detections)
   - Browser artifacts (Chrome/Edge/Brave/Firefox) copied via Volume Shadow Copy, plus extension inventory
   - Mark-of-the-Web (Zone.Identifier) on downloaded files
   - Recent executable/script sweep with SHA-256, signature status and offline IOC matching (signature-base)
   - Locked system artifacts via shadow copy (registry hives, Amcache, SRUM, Prefetch, EVTX)
   - Sysinternals (autorunsc, sigcheck, tcpvcon, PsLoggedon) with hash + signature verification first
   - Incident-window event timeline
   - Findings file and SHA-256 manifest of all outputs

  Rules this module follows:
   - No network access. No Install-Module. Windows PowerShell 5.1 compatible.
   - Writes ONLY under -OutputRoot (the flash drive). Changes made to the host are logged in RunLog.txt
     (shadow copy create/delete, temporary hive load, Sysinternals EULA registry key).
   - Never decrypts or extracts saved passwords. Reusable browser credential, cookie and autofill
     stores are excluded before reading, including supporting database files.

.EXAMPLE
  Import-Module E:\Scanner\Modules\EvidenceAddons.psm1 -Force
  Invoke-EvidenceAddons -KitRoot E:\Scanner -OutputRoot E:\Evidence\LAPTOP01_20261105
#>

Set-StrictMode -Version 2.0

$script:Ctx = $null

# ----------------------------------------------------------------------------------------------
# Context, logging, findings
# ----------------------------------------------------------------------------------------------
function Initialize-AddonContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$KitRoot,
        [Parameter(Mandatory)][string]$OutputRoot,
        [string]$ConfigPath,
        $ConfigObject,
        [string]$OutputSubfolder = 'Addons_v3.5',
        [switch]$Integrated
    )
    $out = Join-Path $OutputRoot $OutputSubfolder
    New-Item -ItemType Directory -Force -Path $out | Out-Null

    $cfg = $ConfigObject
    if ($null -eq $cfg) {
        if (-not $ConfigPath) { $ConfigPath = Join-Path $KitRoot 'Config\addons.config.json' }
        if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Config not found: $ConfigPath" }
        $cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    }
    if (-not $cfg.PSObject.Properties['LoadUserHives']) { $cfg | Add-Member NoteProperty LoadUserHives $true }
    if (-not $cfg.PSObject.Properties['ExcludePaths'])  { $cfg | Add-Member NoteProperty ExcludePaths @() }
    # Never sweep the kit itself or the evidence output.
    $cfg.ExcludePaths = @(@($cfg.ExcludePaths) + @($KitRoot, $OutputRoot) | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') + '\' })

    $script:Ctx = [pscustomobject]@{
        KitRoot     = $KitRoot
        OutRoot     = $out
        Config      = $cfg
        RunLog      = Join-Path $out 'RunLog.txt'
        Findings    = New-Object System.Collections.Generic.List[object]
        ShadowLink  = $null
        ShadowId    = $null
        StartUtc    = (Get-Date).ToUniversalTime()
        WinStart    = [datetime]::Parse($cfg.IncidentWindow.Start)
        WinEnd      = [datetime]::Parse($cfg.IncidentWindow.End)
        Integrated  = [bool]$Integrated
    }
    Write-AddonLog "Add-on context initialized. Kit=$KitRoot Out=$out Host=$env:COMPUTERNAME User=$env:USERNAME"
    Write-AddonLog ("IsAdmin=" + (Test-IsAdmin) + " PSVersion=" + $PSVersionTable.PSVersion)
    return $script:Ctx
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-AddonLog {
    param([string]$Message, [ValidateSet('INFO','WARN','ERROR','HOSTCHANGE')][string]$Level = 'INFO')
    $line = '{0:u} [{1}] {2}' -f (Get-Date).ToUniversalTime(), $Level, $Message
    if ($script:Ctx) { Add-Content -LiteralPath $script:Ctx.RunLog -Value $line -Encoding UTF8 }
    Write-Verbose $line
}

function Add-Finding {
    param(
        [ValidateSet('HIGH','MEDIUM','LOW','INFO')][string]$Severity,
        [string]$Category,
        [string]$Title,
        [string]$Detail,
        [string]$Evidence = ''
    )
    $script:Ctx.Findings.Add([pscustomobject]@{
        Severity = $Severity; Category = $Category; Title = $Title; Detail = $Detail; Evidence = $Evidence
        Host = $env:COMPUTERNAME; TimeUtc = (Get-Date).ToUniversalTime().ToString('u')
    })
}

function Test-Excluded([string]$Path) {
    foreach ($x in @($script:Ctx.Config.ExcludePaths)) { if ($Path.StartsWith($x, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

function Get-OutDir([string]$Name) {
    $p = Join-Path $script:Ctx.OutRoot $Name
    New-Item -ItemType Directory -Force -Path $p | Out-Null
    return $p
}

function Export-Rows {
    param($Rows, [string]$Folder, [string]$File)
    $dir = Get-OutDir $Folder
    $path = Join-Path $dir $File
    if ($null -eq $Rows) { $Rows = @() }
    $arr=@($Rows | Where-Object {$null -ne $_})
    if($arr.Count){$arr | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8 -ErrorAction Stop}
    else{Set-Content -LiteralPath $path -Value '"(no rows)"' -Encoding UTF8 -ErrorAction Stop}
    return $path
}


# v5.2: progress inside this stage for the Case Wizard (progress.json.sub). Silent no-op from the command line.
function Write-RarSub([string]$Step,[double]$Pct,[string]$Note){
    if([string]::IsNullOrWhiteSpace($env:RAR_PROGRESS)){return}
    try{$o=[pscustomobject]@{Step=$Step;Percent=[Math]::Round([Math]::Max(0,[Math]::Min(99,$Pct)),1);Note=$Note;Updated=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')};[IO.File]::WriteAllText($env:RAR_PROGRESS+'.sub',(ConvertTo-Json -InputObject $o -Compress),[Text.Encoding]::UTF8)}catch{}
}
$script:RarAddonNo=0
function Invoke-Safely {
    # Runs one collector; a failure is logged and never stops the whole run.
    param([string]$Name, [scriptblock]$Block)
    $script:RarAddonNo++;$names=@{ShadowCopy='Opening a shadow copy for locked files';ScreenConnect='ScreenConnect audit';RemoteTools='Remote-access tools';Network='Network and proxy tampering';UserRegistry='All users: registry (Run box, UserAssist, proxy)';Defender='Defender settings';Browsers='Browser files (all users)';Downloads='Downloaded files';Executables='Recent programs vs known-bad list';System='Event logs, prefetch, system files';Timeline='Incident timeline';Sysinternals='Sysinternals snapshots';CloseShadowCopy='Closing the shadow copy'};$label=$(if($names.ContainsKey($Name)){$names[$Name]}else{$Name})
    Write-RarSub 'Banking-compromise checks' (100.0*($script:RarAddonNo-1)/13) ($label+' ('+[Math]::Min($script:RarAddonNo,13)+' of 13)')
    Write-AddonLog "START $Name"
    try { & $Block; Write-AddonLog "DONE  $Name" }
    catch { Write-AddonLog "FAIL  $Name : $($_.Exception.Message)" 'ERROR' }
}

function Get-UserProfiles {
    $list = @()
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($k in Get-ChildItem $key -ErrorAction SilentlyContinue) {
        $sid = $k.PSChildName
        # v4.5: include Microsoft Entra ID / Azure AD accounts (S-1-12-1-*).
        if ($sid -notmatch '^S-1-(5-21|12-1)-') { continue }
        $path = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if ($path) { $path = [Environment]::ExpandEnvironmentVariables([string]$path) }
        if ($path -and (Test-Path -LiteralPath $path)) {
            $list += [pscustomobject]@{ Sid = $sid; Path = $path; Name = Split-Path $path -Leaf }
        }
    }
    return $list
}

# ----------------------------------------------------------------------------------------------
# Tool integrity
# ----------------------------------------------------------------------------------------------
function Test-ToolIntegrity {
    <# Verifies every tool on the drive against tools.manifest.json (SHA-256) and checks the
       Authenticode signature. A tool that fails is NOT run. Returns hashtable name->ok #>
    $manifestPath = Join-Path $script:Ctx.KitRoot 'tools.manifest.json'
    $ok = @{}
    if (-not (Test-Path -LiteralPath $manifestPath)) {
        Write-AddonLog "tools.manifest.json missing; tools will not be run" 'WARN'
        return $ok
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    # 7.2: programs the person linked in Settings > Components (Sysinternals) are checked the same way.
    $localPath = Join-Path $script:Ctx.KitRoot 'tools.local.json'
    if (Test-Path -LiteralPath $localPath) {
        try { $local = Get-Content -LiteralPath $localPath -Raw | ConvertFrom-Json; $manifest = [pscustomobject]@{ files = @(@($manifest.files) + @($local.files)) } }
        catch { Write-AddonLog "tools.local.json could not be read: $($_.Exception.Message)" 'WARN' }
    }
    $rows = @()
    foreach ($t in $manifest.files) {
        $full = Join-Path $script:Ctx.KitRoot $t.path
        $exists = Test-Path -LiteralPath $full
        $hash = $null; $sig = $null; $signer = $null
        if ($exists) {
            $hash = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash
            if ($full -match '\.(exe|dll)$') {
                $s = Get-AuthenticodeSignature -LiteralPath $full
                $sig = [string]$s.Status
                if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject }
            }
        }
        $hashOk = $exists -and ($hash -eq $t.sha256.ToUpper())
        $unsignedOk = ($t.PSObject.Properties['unsignedAllowed'] -and $t.unsignedAllowed -and $hashOk)
        $sigOk = ($null -eq $sig) -or ($sig -eq 'Valid') -or $unsignedOk
        $ok[(Split-Path $t.path -Leaf)] = ($hashOk -and $sigOk)
        $rows += [pscustomobject]@{ Path = $t.path; Exists = $exists; ExpectedSHA256 = $t.sha256; ActualSHA256 = $hash
                                    HashOk = $hashOk; Signature = $sig; Signer = $signer }
        if ($exists -and -not ($hashOk -and $sigOk)) {
            Add-Finding 'MEDIUM' 'Kit integrity' "Tool failed integrity check: $($t.path)" "Hash or signature mismatch. Tool was not run." $full
        }
    }
    Export-Rows $rows '00_Kit' 'ToolIntegrity.csv' | Out-Null
    return $ok
}

# ----------------------------------------------------------------------------------------------
# Volume Shadow Copy access for locked files
# ----------------------------------------------------------------------------------------------
function Open-ShadowCopy {
    if (-not $script:Ctx.Config.UseShadowCopy) { return $null }
    if (-not (Test-IsAdmin)) { Write-AddonLog 'Not admin; shadow copy skipped' 'WARN'; return $null }
    $drive = $env:SystemDrive + '\'
    $res = ([wmiclass]'root\cimv2:Win32_ShadowCopy').Create($drive, 'ClientAccessible')
    if ($res.ReturnValue -ne 0) { Write-AddonLog "Shadow copy create failed rc=$($res.ReturnValue)" 'WARN'; return $null }
    $sc = Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $res.ShadowID }
    $link = Join-Path $env:SystemDrive ('EVD_VSS_' + [guid]::NewGuid().ToString('N').Substring(0,8))
    cmd /c "mklink /d `"$link`" `"$($sc.DeviceObject)\`"" | Out-Null
    $script:Ctx.ShadowLink = $link
    $script:Ctx.ShadowId = $res.ShadowID
    Write-AddonLog "Created shadow copy $($res.ShadowID) linked at $link" 'HOSTCHANGE'
    return $link
}

function Close-ShadowCopy {
    if ($script:Ctx.ShadowLink -and (Test-Path -LiteralPath $script:Ctx.ShadowLink)) {
        cmd /c "rmdir `"$($script:Ctx.ShadowLink)`"" | Out-Null
    }
    if ($script:Ctx.ShadowId) {
        $sc = Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $script:Ctx.ShadowId }
        if ($sc) { $sc.Delete() }
        Write-AddonLog "Deleted shadow copy $($script:Ctx.ShadowId) and its link" 'HOSTCHANGE'
    }
    $script:Ctx.ShadowLink = $null; $script:Ctx.ShadowId = $null
}

function Resolve-ReadPath([string]$LivePath) {
    # Map C:\x\y to the shadow copy if available, otherwise the live path.
    if ($script:Ctx.ShadowLink -and $LivePath.StartsWith($env:SystemDrive, [StringComparison]::OrdinalIgnoreCase)) {
        return $script:Ctx.ShadowLink + $LivePath.Substring($env:SystemDrive.Length)
    }
    return $LivePath
}

function Copy-Artifact {
    param([string]$LivePath, [string]$DestFolder)
    if(Test-AddonSecretStore $LivePath){Write-AddonLog ('Excluded by standard scope: '+$LivePath) 'INFO';return}
    $src = Resolve-ReadPath $LivePath
    if (-not (Test-Path -LiteralPath $src)) { return }
    $rel = $LivePath -replace '^[A-Za-z]:\\', ''
    $dest = Join-Path (Get-OutDir $DestFolder) $rel
    New-Item -ItemType Directory -Force -Path (Split-Path $dest -Parent) | Out-Null
    try { Copy-Item -LiteralPath $src -Destination $dest -Force -ErrorAction Stop }
    catch { Write-AddonLog "Copy failed $LivePath : $($_.Exception.Message)" 'WARN' }
}

function Test-AddonSecretStore {
    param([string]$Path)
    $name=($Path -replace '\\','/').Split('/')[-1]
    return $name -match '^(?i:Cookies|Login Data(?: For Account)?|(?:Account )?Web Data|Local State|cookies\.sqlite|logins\.json|key[34]\.db|formhistory\.sqlite|sessionstore\.jsonlz4)(?:[-.](?:wal|shm|journal|bak|backup|log).*)?$'
}

function Test-ScreenConnectClientFile {
    param($File)
    if($null -eq $File -or $File.PSIsContainer){return $false}
    if(($File.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){return $false}
    return [string]$File.Name -match '^(?i:ScreenConnect.*|ConnectWiseControl.*|.+\.ClientSetup)\.exe$'
}

# ----------------------------------------------------------------------------------------------
# 1. ScreenConnect allowlist audit
# ----------------------------------------------------------------------------------------------
function ConvertFrom-QueryString([string]$q) {
    $h = @{}
    foreach ($pair in ($q -split '&')) {
        if ($pair -match '^([^=]+)=(.*)$') { $h[$Matches[1]] = [uri]::UnescapeDataString($Matches[2]) }
    }
    return $h
}

function Get-ScreenConnectAudit {
    $cfg = $script:Ctx.Config.ApprovedScreenConnect
    $approvedIds   = @($cfg.InstanceIds | Where-Object { $_ -and $_ -notmatch '^REPLACE' })
    $approvedHosts = @($cfg.RelayHosts  | Where-Object { $_ -and $_ -notmatch '^REPLACE' })
    $approvedKeys  = @($cfg.PublicKeyThumbprints | Where-Object { $_ })
    if ($approvedIds.Count -eq 0 -and $approvedHosts.Count -eq 0) {
        Add-Finding 'INFO' 'ScreenConnect' 'Approved ScreenConnect instance not configured' 'Fill ApprovedScreenConnect in addons.config.json (or pass v3.0 allowlist) so rogue instances can be told apart.'
    }

    $rows = @()
    # A) Machine-wide installs (Windows service "ScreenConnect Client (<id>)")
    $svcs = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^(ScreenConnect|ConnectWise Control) Client' -or $_.PathName -match 'ScreenConnect\.ClientService\.exe' }
    foreach ($s in $svcs) {
        $id = $null
        if ($s.Name -match '\(([^)]+)\)') { $id = $Matches[1] }
        $q = @{}
        if ($s.PathName -match '\?([^"]+)') { $q = ConvertFrom-QueryString $Matches[1] }
        $relay = $q['h']; $port = $q['p']; $key = $q['k']
        $keyThumb = $null
        if ($key) {
            $sha = [Security.Cryptography.SHA256]::Create()
            $keyThumb = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($key)))) -replace '-',''
        }
        $approved = $false
        if ($id -and ($approvedIds -contains $id)) { $approved = $true }
        if ($relay -and ($approvedHosts -contains $relay)) { $approved = $true }
        if ($keyThumb -and ($approvedKeys -contains $keyThumb)) { $approved = $true }
        $rows += [pscustomobject]@{ Kind='Service'; Name=$s.Name; InstanceId=$id; RelayHost=$relay; RelayPort=$port
                                    KeyThumbprint=$keyThumb; State=$s.State; StartMode=$s.StartMode
                                    Path=$s.PathName; Approved=$approved }
        if (-not $approved) {
            Add-Finding 'HIGH' 'ScreenConnect' "Unapproved ScreenConnect instance: $($s.Name)" "Relay host '$relay' port '$port' is not in the approved list. Attackers commonly deploy their own ScreenConnect instance." $s.PathName
        }
        if ($port -and $cfg.RelayPorts -and ($cfg.RelayPorts -notcontains $port) -and $approved) {
            Add-Finding 'MEDIUM' 'ScreenConnect' "Approved instance using unexpected port $port" 'Verify instance configuration.' $s.PathName
        }
    }

    # B) Per-user ClickOnce / portable clients (no service; common in social-engineering attacks)
    $seenClientPaths=@{}
    foreach ($p in Get-UserProfiles) {
        $roots = @( (Join-Path $p.Path 'AppData\Local\Apps\2.0'), (Join-Path $p.Path 'Downloads'), (Join-Path $p.Path 'AppData\Local\Temp') )
        foreach ($r in $roots) {
            if (-not (Test-Path -LiteralPath $r)) { continue }
            # Some Windows PowerShell enumeration paths do not enforce Include. Always qualify each result.
            Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object {Test-ScreenConnectClientFile $_} |
            ForEach-Object {
                $clientKey=[IO.Path]::GetFullPath($_.FullName).ToUpperInvariant()
                if($seenClientPaths.ContainsKey($clientKey)){return}
                $seenClientPaths[$clientKey]=$true
                $rows += [pscustomobject]@{ Kind='UserFile'; Name=$_.Name; InstanceId=$null; RelayHost=$null; RelayPort=$null
                                            KeyThumbprint=$null; State=$null; StartMode=$null; Path=$_.FullName; Approved=$false }
                Add-Finding 'MEDIUM' 'ScreenConnect' "Per-user remote-support client candidate ($($p.Name))" 'The file name matches a client pattern. Installation, instance ownership and use are not established by the name. Confirm its identity and whether it belongs to your approved instance.' $_.FullName
            }
        }
    }

    # C) Config files that name the server (user.config / system.config)
    $cfgFiles = @()
    foreach ($base in @($env:ProgramData, ${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if (-not $base) { continue }
        Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'ScreenConnect|ConnectWise Control' } |
        ForEach-Object {
            Get-ChildItem -LiteralPath $_.FullName -Recurse -Force -Include 'user.config','system.config','app.config' -ErrorAction SilentlyContinue |
            ForEach-Object {
                $cfgFiles += $_.FullName
                Copy-Artifact $_.FullName '01_ScreenConnect\ConfigFiles'
            }
        }
    }

    Export-Rows $rows '01_ScreenConnect' 'ScreenConnect_Instances.csv' | Out-Null

    # D) ScreenConnect session events in the Application log (connect, file transfer, commands)
    $ev = @()
    try {
        $providers = (Get-WinEvent -ListLog Application).ProviderNames | Where-Object { $_ -match 'ScreenConnect|ConnectWise' }
        if ($providers) {
            $ev = Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName=$providers; StartTime=$script:Ctx.WinStart; EndTime=$script:Ctx.WinEnd } -ErrorAction SilentlyContinue |
                  Select-Object TimeCreated, ProviderName, Id, @{n='Message';e={ ($_.Message -replace '\s+',' ') }}
        }
    } catch { Write-AddonLog "ScreenConnect event read: $($_.Exception.Message)" 'WARN' }
    Export-Rows $ev '01_ScreenConnect' 'ScreenConnect_AppEvents_IncidentWindow.csv' | Out-Null
    foreach ($e in $ev) {
        if ($e.Message -match 'Transferred files|Ran command|Ran program|Executed') {
            Add-Finding 'MEDIUM' 'ScreenConnect' "ScreenConnect activity: $($e.TimeCreated)" $e.Message $e.ProviderName
        }
    }
}

# ----------------------------------------------------------------------------------------------
# 2. Other remote-access tools (anything other than the approved ScreenConnect is flagged)
# ----------------------------------------------------------------------------------------------
$script:RemoteTools = @(
    @{ Name='AnyDesk';        Proc='AnyDesk';                    Svc='AnyDesk';              Paths=@('%ProgramData%\AnyDesk','%APPDATA%\AnyDesk') }
    @{ Name='TeamViewer';     Proc='TeamViewer|TeamViewer_Service'; Svc='TeamViewer';        Paths=@('%ProgramFiles%\TeamViewer','%ProgramFiles(x86)%\TeamViewer','%APPDATA%\TeamViewer') }
    @{ Name='Splashtop';      Proc='SRService|SRManager|strwinclt'; Svc='SplashtopRemoteService'; Paths=@('%ProgramFiles(x86)%\Splashtop\Splashtop Remote\Server\log') }
    @{ Name='RustDesk';       Proc='rustdesk';                   Svc='RustDesk';             Paths=@('%APPDATA%\RustDesk','%ProgramData%\RustDesk') }
    @{ Name='Atera';          Proc='AteraAgent';                 Svc='AteraAgent';           Paths=@('%ProgramFiles%\ATERA Networks') }
    @{ Name='NetSupport';     Proc='client32';                   Svc='Client32';             Paths=@('%ProgramFiles(x86)%\NetSupport','%APPDATA%\NetSupport') }
    @{ Name='LogMeIn';        Proc='LogMeIn|LMIGuardianSvc';     Svc='LogMeIn';              Paths=@('%ProgramData%\LogMeIn') }
    @{ Name='GoTo/GoToAssist';Proc='g2a|GoTo';                   Svc='GoToAssist';           Paths=@('%ProgramData%\GoTo','%LOCALAPPDATA%\GoTo') }
    @{ Name='MeshCentral';    Proc='MeshAgent';                  Svc='Mesh Agent';           Paths=@('%ProgramFiles%\Mesh Agent') }
    @{ Name='Kaseya';         Proc='AgentMon|Kaseya';            Svc='Kaseya';               Paths=@('%ProgramFiles(x86)%\Kaseya') }
    @{ Name='N-able/SolarWinds'; Proc='BASupSrvc|winagent';      Svc='Advanced Monitoring Agent'; Paths=@('%ProgramFiles(x86)%\Advanced Monitoring Agent') }
    @{ Name='Action1';        Proc='action1_agent';              Svc='Action1';              Paths=@('%Windir%\Action1') }
    @{ Name='Quick Assist';   Proc='QuickAssist';                Svc='';                     Paths=@() }
    @{ Name='Chrome Remote Desktop'; Proc='remoting_host';       Svc='chromoting';           Paths=@('%ProgramFiles(x86)%\Google\Chrome Remote Desktop') }
    @{ Name='HopToDesk';      Proc='HopToDesk';                  Svc='HopToDesk';            Paths=@('%APPDATA%\HopToDesk') }
    @{ Name='Ammyy';          Proc='AA_v3|Ammyy';                Svc='';                     Paths=@('%ProgramData%\AMMYY') }
    @{ Name='DWAgent';        Proc='dwagent|dwagsvc';            Svc='DWAgent';              Paths=@('%ProgramFiles%\DWAgent') }
    @{ Name='SimpleHelp';     Proc='Remote Access|SimpleService';Svc='SimpleHelp';           Paths=@('%ProgramData%\JWrapper-Remote Access') }
    @{ Name='TightVNC/UltraVNC/RealVNC'; Proc='tvnserver|winvnc|vncserver'; Svc='vnc';      Paths=@('%ProgramFiles%\TightVNC','%ProgramFiles%\uvnc bvba','%ProgramFiles%\RealVNC') }
    @{ Name='ngrok/tunnels';  Proc='ngrok|cloudflared|frpc|localxpose'; Svc='cloudflared';   Paths=@() }
)

function Expand-ForUser([string]$p, $UserProfile) {
    $x = $p
    if ($UserProfile) {
        $x = $x.Replace('%APPDATA%', (Join-Path $UserProfile.Path 'AppData\Roaming'))
        $x = $x.Replace('%LOCALAPPDATA%', (Join-Path $UserProfile.Path 'AppData\Local'))
    }
    return [Environment]::ExpandEnvironmentVariables($x)
}

function Get-RemoteAccessInventory {
    $rows = @()
    $procs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
    $svcs  = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue
    $installed = Get-InstalledPrograms
    foreach ($t in $script:RemoteTools) {
        $hits = @()
        foreach ($pr in $procs) {
            if ($pr.Name -match ('^(' + $t.Proc + ')(\.exe)?$')) { $hits += "Process: $($pr.Name) PID $($pr.ProcessId) $($pr.ExecutablePath)" }
        }
        if ($t.Svc) {
            foreach ($s in $svcs) { if ($s.Name -match [regex]::Escape($t.Svc) -or $s.DisplayName -match [regex]::Escape($t.Svc)) { $hits += "Service: $($s.Name) [$($s.State)] $($s.PathName)" } }
        }
        foreach ($i in $installed) { if ($i.DisplayName -match [regex]::Escape(($t.Name -split '/')[0])) { $hits += "Installed: $($i.DisplayName) $($i.DisplayVersion) $($i.InstallDate)" } }
        $paths = @()
        foreach ($p in $t.Paths) {
            if ($p -match '%(APPDATA|LOCALAPPDATA)%') {
                foreach ($u in Get-UserProfiles) { $paths += Expand-ForUser $p $u }
            } else { $paths += Expand-ForUser $p $null }
        }
        foreach ($p in $paths) {
            if ($p -and (Test-Path -LiteralPath $p)) {
                $hits += "Path: $p"
                # Collect logs/traces only (small text files)
                Get-ChildItem -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue -Include '*.trace','*.txt','*.log','*.conf','*.ini','*.toml' |
                    Where-Object { $_.Length -lt 50MB } | ForEach-Object { Copy-Artifact $_.FullName ('02_RemoteTools\' + ($t.Name -replace '[\\/:*?"<>| ]','_')) }
            }
        }
        if ($hits.Count -gt 0) {
            $rows += [pscustomobject]@{ Tool=$t.Name; Evidence=($hits -join ' | ') }
            Add-Finding 'HIGH' 'Remote access' "Non-approved remote-access tool present: $($t.Name)" 'Only ScreenConnect is approved. Confirm whether this tool was installed by your team.' ($hits -join ' | ')
        }
    }
    Export-Rows $rows '02_RemoteTools' 'RemoteTools_Found.csv' | Out-Null
    Export-Rows $installed '02_RemoteTools' 'InstalledPrograms.csv' | Out-Null
}

function Get-InstalledPrograms {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
              'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($u in Get-UserProfiles) { if (Test-Path "Registry::HKEY_USERS\$($u.Sid)") { $keys += "Registry::HKEY_USERS\$($u.Sid)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" } }
    $out = @()
    foreach ($k in $keys) {
        foreach ($i in Get-ItemProperty $k -ErrorAction SilentlyContinue) {
            $dn = $null; if ($i.PSObject.Properties['DisplayName']) { $dn = $i.DisplayName }
            if (-not $dn) { continue }
            $out += [pscustomobject]@{
                DisplayName = $dn
                DisplayVersion = $(if ($i.PSObject.Properties['DisplayVersion']) { $i.DisplayVersion } else { '' })
                Publisher = $(if ($i.PSObject.Properties['Publisher']) { $i.Publisher } else { '' })
                InstallDate = $(if ($i.PSObject.Properties['InstallDate']) { $i.InstallDate } else { '' })
                InstallLocation = $(if ($i.PSObject.Properties['InstallLocation']) { $i.InstallLocation } else { '' })
                Hive = $k
            }
        }
    }
    return $out
}

# ----------------------------------------------------------------------------------------------
# 3. Per-user registry: RunMRU (ClickFix), TypedPaths, UserAssist, proxy, Run keys
# ----------------------------------------------------------------------------------------------
function ConvertFrom-Rot13([string]$s) {
    $c = $s.ToCharArray()
    for ($i = 0; $i -lt $c.Length; $i++) {
        $n = [int]$c[$i]
        if ($n -ge 65 -and $n -le 90) { $c[$i] = [char](((($n - 65) + 13) % 26) + 65) }
        elseif ($n -ge 97 -and $n -le 122) { $c[$i] = [char](((($n - 97) + 13) % 26) + 97) }
    }
    return -join $c
}

function Use-UserHive {
    <# Returns @{Root='Registry::HKEY_USERS\X'; Loaded=$bool}. Loads NTUSER.DAT temporarily if user is not logged on. #>
    param($UserProfile)
    $live = "Registry::HKEY_USERS\$($UserProfile.Sid)"
    if (Test-Path $live) { return @{ Root = $live; Loaded = $false; Name = $null } }
    if (-not $script:Ctx.Config.LoadUserHives) {
        Write-AddonLog "Hive for $($UserProfile.Name) not loaded (user not logged on; hive loading disabled)" 'WARN'
        Add-Finding 'INFO' 'Coverage gap' "Registry for $($UserProfile.Name) not examined" 'User is not logged on and host changes were disabled, so RunMRU/UserAssist/proxy for this user were skipped. Their NTUSER.DAT is still copied for offline analysis when shadow copy is enabled.'
        return $null
    }
    $nt = Join-Path $UserProfile.Path 'NTUSER.DAT'
    if (-not (Test-Path -LiteralPath $nt)) { return $null }
    $name = 'EVD_' + ($UserProfile.Sid -replace '[^0-9]','').Substring(0,10)
    & reg.exe load "HKU\$name" "$nt" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-AddonLog "Could not load hive for $($UserProfile.Name)" 'WARN'; return $null }
    Write-AddonLog "Temporarily loaded NTUSER.DAT for $($UserProfile.Name) as HKU\$name" 'HOSTCHANGE'
    return @{ Root = "Registry::HKEY_USERS\$name"; Loaded = $true; Name = $name }
}

function Close-UserHive($h) {
    if ($h -and $h.Loaded) {
        [gc]::Collect(); [gc]::WaitForPendingFinalizers()
        & reg.exe unload "HKU\$($h.Name)" 2>&1 | Out-Null
        Write-AddonLog "Unloaded HKU\$($h.Name)" 'HOSTCHANGE'
    }
}

function Get-UserRegistryArtifacts {
    $runmru = @(); $typed = @(); $ua = @(); $proxy = @(); $runk = @()
    foreach ($p in Get-UserProfiles) {
        $h = Use-UserHive $p
        if (-not $h) { continue }
        try {
            $r = $h.Root
            # RunMRU: commands typed/pasted into Win+R. ClickFix lures make victims paste powershell/mshta here.
            $k = "$r\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
            if (Test-Path $k) {
                $props = Get-ItemProperty $k
                foreach ($pp in $props.PSObject.Properties) {
                    if ($pp.Name -match '^[a-z]$') {
                        $cmd = [string]$pp.Value
                        $runmru += [pscustomobject]@{ User=$p.Name; Slot=$pp.Name; Command=$cmd; MRUList=$props.MRUList }
                        if ($cmd -match '(?i)powershell|pwsh|mshta|curl|wget|bitsadmin|certutil|iex|invoke-|frombase64|\-enc|http[s]?://|rundll32|regsvr32|msiexec.*http|cmd\s*/c') {
                            Add-Finding 'HIGH' 'ClickFix / Run box' "Suspicious command in Run box history ($($p.Name))" 'Matches the fake-CAPTCHA "ClickFix" pattern used to install infostealers.' $cmd
                        }
                    }
                }
            }
            $k = "$r\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths"
            if (Test-Path $k) { foreach ($pp in (Get-ItemProperty $k).PSObject.Properties) { if ($pp.Name -match '^url\d+$') { $typed += [pscustomobject]@{ User=$p.Name; Entry=$pp.Name; Path=$pp.Value } } } }

            # UserAssist (GUI program execution with counts and last-run time)
            $k = "$r\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
            if (Test-Path $k) {
                foreach ($g in Get-ChildItem $k -ErrorAction SilentlyContinue) {
                    $ck = Join-Path $g.PSPath 'Count'
                    if (-not (Test-Path $ck)) { continue }
                    $item = Get-Item $ck
                    foreach ($vn in $item.GetValueNames()) {
                        $data = $item.GetValue($vn)
                        $runs = $null; $last = $null
                        if ($data -is [byte[]] -and $data.Length -ge 68) {
                            $runs = [BitConverter]::ToInt32($data, 4)
                            $ft = [BitConverter]::ToInt64($data, 60)
                            if ($ft -gt 0) { try { $last = [DateTime]::FromFileTimeUtc($ft) } catch { } }
                        }
                        $ua += [pscustomobject]@{ User=$p.Name; Program=(ConvertFrom-Rot13 $vn); RunCount=$runs; LastRunUtc=$last }
                    }
                }
            }

            # Per-user proxy / PAC (used to intercept banking traffic)
            $k = "$r\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            if (Test-Path $k) {
                $is = Get-ItemProperty $k
                $pe = $null; $ps = $null; $pac = $null
                if ($is.PSObject.Properties['ProxyEnable']) { $pe = $is.ProxyEnable }
                if ($is.PSObject.Properties['ProxyServer']) { $ps = $is.ProxyServer }
                if ($is.PSObject.Properties['AutoConfigURL']) { $pac = $is.AutoConfigURL }
                $proxy += [pscustomobject]@{ User=$p.Name; ProxyEnable=$pe; ProxyServer=$ps; AutoConfigURL=$pac }
                if (($pe -eq 1 -and $ps) -or $pac) {
                    Add-Finding 'HIGH' 'Network tampering' "Browser proxy/PAC configured for $($p.Name)" 'Unexpected proxies can intercept banking sessions. Confirm this is a company setting.' "ProxyServer=$ps AutoConfigURL=$pac"
                }
            }

            foreach ($rk in @('Run','RunOnce')) {
                $k = "$r\Software\Microsoft\Windows\CurrentVersion\$rk"
                if (Test-Path $k) {
                    foreach ($pp in (Get-ItemProperty $k).PSObject.Properties) {
                        if ($pp.Name -like 'PS*') { continue }
                        $runk += [pscustomobject]@{ User=$p.Name; Key=$rk; Name=$pp.Name; Command=$pp.Value }
                    }
                }
            }
        } finally { Close-UserHive $h }
    }
    Export-Rows $runmru '03_UserRegistry' 'RunMRU.csv' | Out-Null
    Export-Rows $typed  '03_UserRegistry' 'TypedPaths.csv' | Out-Null
    Export-Rows $ua     '03_UserRegistry' 'UserAssist.csv' | Out-Null
    Export-Rows $proxy  '03_UserRegistry' 'UserProxySettings.csv' | Out-Null
    Export-Rows $runk   '03_UserRegistry' 'UserRunKeys.csv' | Out-Null
}

# ----------------------------------------------------------------------------------------------
# 4. Network tampering: hosts, WinHTTP proxy, DNS, root certificates, DNS cache & connections
# ----------------------------------------------------------------------------------------------
function Get-NetworkTamperCheck {
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    Copy-Artifact $hostsPath '04_Network'
    $entries = @(Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*[^#\s]' })
    $nonLocal = @($entries | Where-Object { $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' })
    if ($nonLocal.Count -gt 0) { Add-Finding 'MEDIUM' 'Network tampering' 'Custom entries in hosts file' 'Review for redirects of banking/Microsoft/Intuit domains.' ($nonLocal -join ' | ') }
    foreach ($d in $script:Ctx.Config.DomainsOfInterest) {
        if ($entries -match [regex]::Escape($d)) { Add-Finding 'HIGH' 'Network tampering' "hosts file redirects $d" 'A banking or login domain is redirected in the hosts file.' (($entries -match [regex]::Escape($d)) -join ' | ') }
    }

    $winhttp = (& netsh.exe winhttp show proxy) -join "`n"
    Set-Content -LiteralPath (Join-Path (Get-OutDir '04_Network') 'WinHTTP_Proxy.txt') -Value $winhttp -Encoding UTF8
    if ($winhttp -notmatch 'Direct access') { Add-Finding 'MEDIUM' 'Network tampering' 'System-wide WinHTTP proxy set' 'Confirm this is intentional.' $winhttp }

    $dns = Get-WmiObject Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' -ErrorAction SilentlyContinue |
        Select-Object Description, MACAddress, @{n='IP';e={$_.IPAddress -join ','}}, @{n='DNS';e={$_.DNSServerSearchOrder -join ','}}, @{n='Gateway';e={$_.DefaultIPGateway -join ','}}, DHCPEnabled
    Export-Rows $dns '04_Network' 'Adapters_DNS.csv' | Out-Null

    $cache = & ipconfig.exe /displaydns
    Set-Content -LiteralPath (Join-Path (Get-OutDir '04_Network') 'DNSCache.txt') -Value $cache -Encoding UTF8
    & netstat.exe -anob 2>&1 | Set-Content -LiteralPath (Join-Path (Get-OutDir '04_Network') 'netstat_anob.txt') -Encoding UTF8
    & arp.exe -a | Set-Content -LiteralPath (Join-Path (Get-OutDir '04_Network') 'arp.txt') -Encoding UTF8
    & route.exe print | Set-Content -LiteralPath (Join-Path (Get-OutDir '04_Network') 'routes.txt') -Encoding UTF8

    # Root certificates: list all, flag ones added recently (rogue CA = HTTPS interception)
    $certs = @()
    $recent = (Get-Date).AddDays(-1 * [int]$script:Ctx.Config.RecentFileDays)
    foreach ($store in @('Cert:\LocalMachine\Root','Cert:\LocalMachine\AuthRoot','Cert:\CurrentUser\Root')) {
        foreach ($c in Get-ChildItem $store -ErrorAction SilentlyContinue) {
            $certs += [pscustomobject]@{ Store=$store; Subject=$c.Subject; Issuer=$c.Issuer; Thumbprint=$c.Thumbprint; NotBefore=$c.NotBefore; NotAfter=$c.NotAfter; FriendlyName=$c.FriendlyName }
            if ($c.NotBefore -gt $recent -and $store -ne 'Cert:\LocalMachine\AuthRoot') {
                Add-Finding 'MEDIUM' 'Network tampering' "Recently issued root certificate in $store" 'Verify; a rogue root CA lets an attacker read HTTPS (banking) traffic.' "$($c.Subject) [$($c.Thumbprint)]"
            }
        }
    }
    Export-Rows $certs '04_Network' 'RootCertificates.csv' | Out-Null
}

# ----------------------------------------------------------------------------------------------
# 5. Defender tamper checks
# ----------------------------------------------------------------------------------------------
function Get-DefenderTamperCheck {
    $dir = Get-OutDir '05_Defender'
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $ex = [pscustomobject]@{
            ExclusionPath = ($pref.ExclusionPath -join '; ')
            ExclusionProcess = ($pref.ExclusionProcess -join '; ')
            ExclusionExtension = ($pref.ExclusionExtension -join '; ')
            DisableRealtimeMonitoring = $pref.DisableRealtimeMonitoring
            DisableBehaviorMonitoring = $pref.DisableBehaviorMonitoring
            DisableIOAVProtection = $pref.DisableIOAVProtection
        }
        Export-Rows @($ex) '05_Defender' 'MpPreference.csv' | Out-Null
        if ($ex.ExclusionPath -or $ex.ExclusionProcess -or $ex.ExclusionExtension) {
            Add-Finding 'MEDIUM' 'Defender' 'Defender exclusions present' 'Attackers add exclusions so malware is not scanned. Confirm each one.' ("Paths: $($ex.ExclusionPath) | Procs: $($ex.ExclusionProcess) | Ext: $($ex.ExclusionExtension)")
        }
        if ($ex.DisableRealtimeMonitoring) { Add-Finding 'HIGH' 'Defender' 'Real-time protection is disabled' '' '' }
        Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object * | Export-Csv (Join-Path $dir 'MpComputerStatus.csv') -NoTypeInformation -Encoding UTF8
        Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object * | Export-Csv (Join-Path $dir 'MpThreatDetection.csv') -NoTypeInformation -Encoding UTF8
    } catch { Write-AddonLog "Defender cmdlets unavailable: $($_.Exception.Message)" 'WARN' }

    $ev = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,1118,1119,5001,5004,5007,5010,5012,5013 } -ErrorAction SilentlyContinue |
          Select-Object TimeCreated, Id, @{n='Message';e={ ($_.Message -replace '\s+',' ') }}
    Export-Rows $ev '05_Defender' 'DefenderEvents.csv' | Out-Null
    if ($script:Ctx.Integrated) { return }  # v3 already reports Defender detection/tamper events
    foreach ($e in @($ev | Where-Object { $_.Id -in 1116,1117 -and $_.TimeCreated -ge $script:Ctx.WinStart })) {
        Add-Finding 'HIGH' 'Defender' "Defender detection $($e.TimeCreated)" $e.Message ''
    }
    foreach ($e in @($ev | Where-Object { $_.Id -in 5001,5010,5012,5013 -and $_.TimeCreated -ge $script:Ctx.WinStart })) {
        Add-Finding 'HIGH' 'Defender' "Defender protection turned off/tampered $($e.TimeCreated)" $e.Message ''
    }
    Get-ChildItem -LiteralPath (Resolve-ReadPath (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Support')) -Filter 'MPLog*.log' -ErrorAction SilentlyContinue |
        ForEach-Object { Copy-Artifact (Join-Path $env:ProgramData ('Microsoft\Windows Defender\Support\' + $_.Name)) '05_Defender' }
}

# ----------------------------------------------------------------------------------------------
# 6. Browser artifacts + extension inventory
# ----------------------------------------------------------------------------------------------
$script:ChromiumBrowsers = @(
    @{ Name='Chrome'; Rel='AppData\Local\Google\Chrome\User Data' }
    @{ Name='Edge';   Rel='AppData\Local\Microsoft\Edge\User Data' }
    @{ Name='Brave';  Rel='AppData\Local\BraveSoftware\Brave-Browser\User Data' }
    @{ Name='Opera';  Rel='AppData\Roaming\Opera Software\Opera Stable' }
)
# History and metadata only. Authentication, autofill and session-content stores are not selected.
$script:ChromiumFiles = @('History','History-journal','History-wal','History-shm','Preferences','Secure Preferences','Shortcuts','Top Sites','Bookmarks','Favicons')
$script:FirefoxFiles  = @('places.sqlite','places.sqlite-wal','places.sqlite-shm','extensions.json','addons.json','prefs.js','downloads.json')

function Get-BrowserArtifacts {
    $ext = @()
    foreach ($p in Get-UserProfiles) {
        foreach ($b in $script:ChromiumBrowsers) {
            $ud = Join-Path $p.Path $b.Rel
            if (-not (Test-Path -LiteralPath $ud)) { continue }
            $profiles = @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+|Guest Profile)$' })
            if ($b.Name -eq 'Opera') { $profiles = @(Get-Item -LiteralPath $ud) }
            foreach ($pr in $profiles) {
                foreach ($f in $script:ChromiumFiles) { Copy-Artifact (Join-Path $pr.FullName $f) '06_Browsers' }
                $extRoot = Join-Path $pr.FullName 'Extensions'
                if (Test-Path -LiteralPath $extRoot) {
                    foreach ($man in Get-ChildItem -LiteralPath $extRoot -Recurse -Filter 'manifest.json' -Depth 2 -ErrorAction SilentlyContinue) {
                        try {
                            $m = Get-Content -LiteralPath $man.FullName -Raw | ConvertFrom-Json
                            $perms = @(); if ($m.PSObject.Properties['permissions']) { $perms += $m.permissions }
                            if ($m.PSObject.Properties['host_permissions']) { $perms += $m.host_permissions }
                            $id = $man.Directory.Parent.Name
                            $name = $m.name
                            $risky = ($perms -match '<all_urls>|\*://\*/\*|cookies|webRequest|debugger|nativeMessaging|clipboardRead').Count -gt 0
                            $ext += [pscustomobject]@{ User=$p.Name; Browser=$b.Name; Profile=$pr.Name; ExtensionId=$id; Name=$name; Version=$m.version
                                                       Permissions=($perms -join ', '); BroadAccess=$risky; Installed=$man.Directory.CreationTime }
                        } catch { }
                    }
                }
            }
        }
        # Firefox
        $ffRoot = Join-Path $p.Path 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ffRoot) {
            foreach ($pr in Get-ChildItem -LiteralPath $ffRoot -Directory -ErrorAction SilentlyContinue) {
                foreach ($f in $script:FirefoxFiles) { Copy-Artifact (Join-Path $pr.FullName $f) '06_Browsers' }
            }
        }
    }
    Export-Rows $ext '06_Browsers' 'Extensions.csv' | Out-Null
    foreach ($e in @($ext | Where-Object { $_.BroadAccess -and $_.Installed -ge (Get-Date).AddDays(-1 * [int]$script:Ctx.Config.RecentFileDays) })) {
        Add-Finding 'MEDIUM' 'Browser' "Recently installed extension with broad access: $($e.Name) ($($e.Browser)/$($e.User))" 'Extensions that can read all sites or cookies can steal banking sessions.' "$($e.ExtensionId) :: $($e.Permissions)"
    }
    Set-Content -LiteralPath (Join-Path (Get-OutDir '06_Browsers') 'README_SENSITIVE.txt') -Encoding UTF8 -Value @(
        'This folder contains browser databases copied as-is.'
        'Reusable authentication, cookie, autofill and session-content stores are excluded by standard scope, including database sidecars. No credential decryption is performed.'
        'Handle as sensitive evidence. Analyze offline with Hindsight / DB Browser for SQLite (History, Downloads, visits to banking domains).'
    )
}

# ----------------------------------------------------------------------------------------------
# 7. Mark-of-the-Web on downloaded files
# ----------------------------------------------------------------------------------------------
function Get-MotwDownloads {
    $rows = @()
    $since = (Get-Date).AddDays(-1 * [int]$script:Ctx.Config.RecentFileDays)
    foreach ($p in Get-UserProfiles) {
        foreach ($sub in @('Downloads','Desktop','Documents','AppData\Local\Temp')) {
            $dir = Join-Path $p.Path $sub
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            foreach ($f in Get-ChildItem -LiteralPath $dir -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since -and -not (Test-Excluded $_.FullName) }) {
                $zi = Get-Content -LiteralPath $f.FullName -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue
                if (-not $zi) { continue }
                $txt = $zi -join "`n"
                $zone = $null; $hu = $null; $ru = $null
                if ($txt -match 'ZoneId=(\d)') { $zone = $Matches[1] }
                if ($txt -match 'HostUrl=(.+)') { $hu = $Matches[1].Trim() }
                if ($txt -match 'ReferrerUrl=(.+)') { $ru = $Matches[1].Trim() }
                $rows += [pscustomobject]@{ User=$p.Name; File=$f.FullName; Size=$f.Length; Created=$f.CreationTime; Modified=$f.LastWriteTime; ZoneId=$zone; HostUrl=$hu; ReferrerUrl=$ru }
                if ($f.Extension -match '^\.(exe|msi|js|vbs|hta|ps1|bat|cmd|scr|lnk|iso|img|zip|rar|7z)$' -and $zone -eq '3') {
                    Add-Finding 'LOW' 'Downloads' "Internet-downloaded $($f.Extension) file ($($p.Name))" "Source: $hu" $f.FullName
                }
            }
        }
    }
    Export-Rows $rows '07_Downloads' 'MarkOfTheWeb.csv' | Out-Null
}

# ----------------------------------------------------------------------------------------------
# 8. Recent executable sweep + offline IOC matching (signature-base)
# ----------------------------------------------------------------------------------------------
function Import-IocSet {
    $base = Join-Path $script:Ctx.KitRoot 'Rules\signature-base\iocs'
    $set = [pscustomobject]@{ Hashes=@{}; FileRegex=@(); C2=@{} }
    $hf = Join-Path $base 'hash-iocs.txt'
    if (Test-Path -LiteralPath $hf) {
        foreach ($l in Get-Content -LiteralPath $hf) {
            if ($l -match '^\s*#' -or $l -notmatch ';') { continue }
            $parts = $l.Split(';',2); $h = $parts[0].Trim().ToUpper()
            if ($h.Length -in 32,40,64) { $set.Hashes[$h] = $parts[1] }
        }
    }
    $ff = Join-Path $base 'filename-iocs.txt'
    if (Test-Path -LiteralPath $ff) {
        $desc = ''
        foreach ($l in Get-Content -LiteralPath $ff) {
            if ($l -match '^\s*#\s*(.+)$') { $desc = $Matches[1]; continue }
            if ($l -notmatch ';') { continue }
            $parts = $l.Split(';')
            try {
                $rx = New-Object regex($parts[0])
                $fp = $null; if ($parts.Count -ge 3 -and $parts[2]) { $fp = New-Object regex($parts[2]) }
                $set.FileRegex += [pscustomobject]@{ Rx=$rx; Score=[int]$parts[1]; Fp=$fp; Desc=$desc }
            } catch { }
        }
    }
    $cf = Join-Path $base 'c2-iocs.txt'
    if (Test-Path -LiteralPath $cf) {
        # Format: one domain/IP per line, grouped under '# description' comment lines.
        $desc = 'signature-base C2 indicator'
        foreach ($l in Get-Content -LiteralPath $cf) {
            if ($l -match '^\s*#\s*(.*)$') { if ($Matches[1]) { $desc = $Matches[1] }; continue }
            $v = ($l.Split(';')[0]).Trim().ToLower()
            if ($v) { $set.C2[$v] = $desc }
        }
    }
    Write-AddonLog ("IOCs loaded: hashes={0} filenameRegex={1} c2={2}" -f $set.Hashes.Count, $set.FileRegex.Count, $set.C2.Count)
    return $set
}

function Get-RecentExecutableSweep {
    param($Ioc)
    $since = (Get-Date).AddDays(-1 * [int]$script:Ctx.Config.RecentFileDays)
    $roots = @($env:ProgramData, (Join-Path $env:SystemDrive 'Users\Public'), (Join-Path $env:windir 'Temp'))
    foreach ($p in Get-UserProfiles) {
        $roots += (Join-Path $p.Path 'AppData'); $roots += (Join-Path $p.Path 'Downloads'); $roots += (Join-Path $p.Path 'Desktop')
    }
    $extRx = '^\.(exe|dll|scr|com|ps1|psm1|js|jse|vbs|vbe|hta|bat|cmd|msi|lnk|jar|py)$'
    $rows = @(); $n = 0; $max = [int]$script:Ctx.Config.MaxFilesToHash
    foreach ($r in $roots) {
        if (-not $r -or -not (Test-Path -LiteralPath $r)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $r -File -Recurse -Force -ErrorAction SilentlyContinue) {
            if ($f.Extension -notmatch $extRx) { continue }
            if (Test-Excluded $f.FullName) { continue }
            if ($f.CreationTime -lt $since -and $f.LastWriteTime -lt $since) { continue }
            if ($n -ge $max) { break }
            $n++
            $sha = $null; try { $sha = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
            $sig = $null; $signer = $null
            if ($f.Extension -match '^\.(exe|dll|scr|msi|ps1)$') {
                try { $s = Get-AuthenticodeSignature -LiteralPath $f.FullName; $sig = [string]$s.Status; if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject } } catch { }
            }
            $iocHit = $null
            if ($sha -and $Ioc.Hashes.ContainsKey($sha)) { $iocHit = 'HASH: ' + $Ioc.Hashes[$sha] }
            foreach ($fr in $Ioc.FileRegex) {
                if ($fr.Score -lt 60) { continue }
                if ($fr.Rx.IsMatch($f.FullName) -and -not ($fr.Fp -and $fr.Fp.IsMatch($f.FullName))) { $iocHit = "FILENAME($($fr.Score)): $($fr.Desc)"; break }
            }
            $rows += [pscustomobject]@{ Path=$f.FullName; Size=$f.Length; Created=$f.CreationTime; Modified=$f.LastWriteTime
                                        SHA256=$sha; Signature=$sig; Signer=$signer; IocMatch=$iocHit }
            if ($iocHit) { Add-Finding 'HIGH' 'Malware IOC' "Known-bad indicator match: $($f.Name)" $iocHit $f.FullName }
            elseif ($sig -and $sig -ne 'Valid' -and $f.Extension -match '^\.(exe|dll|scr)$' -and $f.FullName -match '\\AppData\\|\\Temp\\|\\ProgramData\\|\\Public\\') {
                Add-Finding 'LOW' 'Unsigned executable' "Recent unsigned $($f.Extension) in user-writable path" "Signature: $sig" $f.FullName
            }
        }
    }
    if ($n -ge $max) { Write-AddonLog "Executable sweep stopped at MaxFilesToHash=$max" 'WARN' }
    Export-Rows $rows '08_Executables' 'RecentExecutables.csv' | Out-Null

    # C2 IOC check against DNS cache and active connections
    $dnsText = ''
    $dnsFile = Join-Path $script:Ctx.OutRoot '04_Network\DNSCache.txt'
    if (Test-Path -LiteralPath $dnsFile) { $dnsText = (Get-Content -LiteralPath $dnsFile -Raw).ToLower() }
    $netFile = Join-Path $script:Ctx.OutRoot '04_Network\netstat_anob.txt'
    $netText = ''; if (Test-Path -LiteralPath $netFile) { $netText = (Get-Content -LiteralPath $netFile -Raw).ToLower() }
    foreach ($k in $Ioc.C2.Keys) {
        if ($k.Length -lt 6) { continue }
        if ($dnsText.Contains($k) -or $netText.Contains($k)) { Add-Finding 'HIGH' 'Malware IOC' "Known C2 indicator seen on host: $k" $Ioc.C2[$k] 'DNS cache / netstat' }
    }
}

# ----------------------------------------------------------------------------------------------
# 9. Locked system artifacts (via shadow copy) + event logs
# ----------------------------------------------------------------------------------------------
function Copy-SystemArtifacts {
    $sys = $env:SystemRoot
    $list = @(
        "$sys\System32\config\SYSTEM", "$sys\System32\config\SOFTWARE", "$sys\System32\config\SAM", "$sys\System32\config\SECURITY",
        "$sys\appcompat\Programs\Amcache.hve", "$sys\System32\sru\SRUDB.dat", "$sys\System32\Tasks"
    )
    foreach ($i in $list) {
        $src = Resolve-ReadPath $i
        if (Test-Path -LiteralPath $src -PathType Container) {
            Get-ChildItem -LiteralPath $src -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                Copy-Artifact ($i + $_.FullName.Substring($src.Length)) '09_System'
            }
        } else { Copy-Artifact $i '09_System' }
    }
    if (-not $script:Ctx.ShadowLink -and (Test-IsAdmin)) {
        # Fallback for hives when no shadow copy: reg save works on live hives.
        $hd = Get-OutDir '09_System\RegSave'
        foreach ($h in 'SYSTEM','SOFTWARE','SAM','SECURITY') { & reg.exe save "HKLM\$h" (Join-Path $hd "$h.hiv") /y 2>&1 | Out-Null }
    }
    Get-ChildItem -LiteralPath (Resolve-ReadPath "$sys\Prefetch") -Filter '*.pf' -ErrorAction SilentlyContinue | ForEach-Object { Copy-Artifact "$sys\Prefetch\$($_.Name)" '09_System' }
    foreach ($p in Get-UserProfiles) {
        Copy-Artifact (Join-Path $p.Path 'NTUSER.DAT') '09_System'
        Copy-Artifact (Join-Path $p.Path 'AppData\Local\Microsoft\Windows\UsrClass.dat') '09_System'
        Copy-Artifact (Join-Path $p.Path 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt') '09_System'
        foreach ($d in @('AppData\Roaming\Microsoft\Windows\Recent','AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations','AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations')) {
            $src = Resolve-ReadPath (Join-Path $p.Path $d)
            Get-ChildItem -LiteralPath $src -File -Force -ErrorAction SilentlyContinue | ForEach-Object { Copy-Artifact (Join-Path (Join-Path $p.Path $d) $_.Name) '09_System' }
        }
        $olk = Join-Path $p.Path 'AppData\Local\Microsoft\Windows\INetCache\Content.Outlook'
        if (Test-Path -LiteralPath $olk) {
            Get-ChildItem -LiteralPath $olk -Recurse -File -Force -ErrorAction SilentlyContinue |
                Select-Object FullName, Length, CreationTime, LastWriteTime |
                Export-Csv (Join-Path (Get-OutDir '09_System') "OutlookTempAttachments_$($p.Name).csv") -NoTypeInformation -Encoding UTF8
        }
    }

    # Full EVTX export (wevtutil works on live logs)
    $ed = Get-OutDir '09_System\EventLogs'
    foreach ($log in @('Security','System','Application','Windows PowerShell','Microsoft-Windows-PowerShell/Operational',
                       'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational','Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
                       'Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Sysmon/Operational',
                       'Microsoft-Windows-WMI-Activity/Operational','Microsoft-Windows-Bits-Client/Operational','Microsoft-Windows-WinRM/Operational',
                       'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall','Microsoft-Windows-DNS-Client/Operational','OpenSSH/Operational')) {
        $fn = ($log -replace '[\\/ ]','_') + '.evtx'
        & wevtutil.exe epl "$log" (Join-Path $ed $fn) 2>&1 | Out-Null
    }
}

# ----------------------------------------------------------------------------------------------
# 10. Incident-window timeline from key event IDs
# ----------------------------------------------------------------------------------------------
function Get-IncidentTimeline {
    $s = $script:Ctx.WinStart; $e = $script:Ctx.WinEnd
    $q = @(
        @{ LogName='Security'; Id=4624,4625,4634,4647,4648,4672,4688,4697,4698,4699,4702,4720,4722,4724,4728,4732,4738,4740,4776,1102 }
        @{ LogName='System'; Id=7045,7040,104,6005,6006,1074 }
        @{ LogName='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id=1149 }
        @{ LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id=21,22,23,24,25 }
        @{ LogName='Microsoft-Windows-PowerShell/Operational'; Id=4103,4104 }
        @{ LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=106,140,141,200,201 }
        @{ LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,5001,5007 }
        @{ LogName='Microsoft-Windows-Bits-Client/Operational'; Id=59,60 }
    )
    $rows = @()
    foreach ($f in $q) {
        $h = @{ LogName=$f.LogName; Id=$f.Id; StartTime=$s; EndTime=$e }
        try {
            foreach ($ev in Get-WinEvent -FilterHashtable $h -ErrorAction Stop) {
                $msg = ($ev.Message -replace '\s+',' ')
                if ($msg.Length -gt 1500) { $msg = $msg.Substring(0,1500) + '...' }
                $rows += [pscustomobject]@{ TimeLocal=$ev.TimeCreated; Log=$f.LogName; Id=$ev.Id; Provider=$ev.ProviderName; Message=$msg }
                if ($f.LogName -eq 'Security' -and $ev.Id -eq 4624 -and $msg -match 'Logon Type:\s*10') {
                    Add-Finding 'MEDIUM' 'Remote logon' "RDP logon $($ev.TimeCreated)" ($msg.Substring(0,[Math]::Min(400,$msg.Length))) ''
                }
                if ($ev.Id -eq 1102 -or ($f.LogName -eq 'System' -and $ev.Id -eq 104)) {
                    Add-Finding 'HIGH' 'Anti-forensics' "Event log cleared $($ev.TimeCreated)" $f.LogName ''
                }
                if ($f.LogName -eq 'System' -and $ev.Id -eq 7045) {
                    Add-Finding 'MEDIUM' 'Persistence' "New service installed $($ev.TimeCreated)" ($msg.Substring(0,[Math]::Min(400,$msg.Length))) ''
                }
                if ($f.LogName -match 'PowerShell' -and $ev.Id -eq 4104 -and $msg -match '(?i)frombase64string|downloadstring|invoke-expression|iex\s|net\.webclient|-enc\s|bitstransfer') {
                    Add-Finding 'HIGH' 'PowerShell' "Suspicious PowerShell script block $($ev.TimeCreated)" ($msg.Substring(0,[Math]::Min(400,$msg.Length))) ''
                }
            }
        } catch { if ($_.Exception.Message -notmatch 'No events were found') { Write-AddonLog "Timeline $($f.LogName): $($_.Exception.Message)" 'WARN' } }
    }
    $rows = $rows | Sort-Object TimeLocal
    Export-Rows $rows '10_Timeline' 'IncidentWindow_Timeline.csv' | Out-Null
}

# ----------------------------------------------------------------------------------------------
# 11. Sysinternals (only if integrity check passed)
# ----------------------------------------------------------------------------------------------
function Invoke-SysTool {
    # 7.2.1: every Sysinternals call runs with a time limit and shows what it is doing. On the 25 Nov test sigcheck sat
    # for 14+ minutes inside one user's AppData (hundreds of thousands of browser-cache files) with no sign of life.
    # Returns $true when it finished; on a timeout the tool is closed, its partial output kept and the gap logged.
    param([string]$Exe,[string[]]$ToolArgs,[string]$OutFile,[int]$Seconds,[string]$Note,[double]$Pct)
    Write-RarSub 'Banking-compromise checks' $Pct $Note
    $quoted = ($ToolArgs | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }) -join ' '
    $err = $OutFile + '.stderr.txt'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $Exe -ArgumentList $quoted -RedirectStandardOutput $OutFile -RedirectStandardError $err -NoNewWindow -PassThru
    $done = $p.WaitForExit($Seconds * 1000)
    if (-not $done) {
        try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch { }
        Write-AddonLog ("$([IO.Path]::GetFileName($Exe)) stopped after $Seconds s (time limit): $Note. Partial output kept in $([IO.Path]::GetFileName($OutFile)).") 'WARN'
        Add-Finding 'INFO' 'Coverage' ("Sysinternals time limit reached: " + $Note) ("Stopped after $Seconds seconds; the partial output is kept. Run it again by hand if this area matters to the case.") ''
    } else { Write-AddonLog ("$([IO.Path]::GetFileName($Exe)) finished in $([Math]::Round($sw.Elapsed.TotalSeconds)) s: $Note") }
    try { if ((Get-Item -LiteralPath $err).Length -eq 0) { Remove-Item -LiteralPath $err -Force } } catch { }
    return $done
}

function Invoke-SysinternalsCollection {
    param([hashtable]$ToolOk)
    if (-not $script:Ctx.Config.RunSysinternals) { return }
    $sd = Join-Path $script:Ctx.KitRoot 'Tools\Sysinternals'
    if (-not (Test-Path -LiteralPath $sd)) { $sd = Join-Path $script:Ctx.KitRoot 'tools\sysinternals' }
    $dir = Get-OutDir '11_Sysinternals'
    $is64 = [Environment]::Is64BitOperatingSystem
    function Pick($n32, $n64) { if ($is64) { return $n64 } else { return $n32 } }
    Write-AddonLog 'Sysinternals -accepteula writes HKCU\Software\Sysinternals\<tool>\EulaAccepted' 'HOSTCHANGE'
    $base = 100.0 * 11 / 13; $span = 100.0 / 13

    $t = Pick 'autorunsc.exe' 'autorunsc64.exe'
    if ($ToolOk[$t]) { [void](Invoke-SysTool (Join-Path $sd $t) @('-accepteula','-nobanner','-a','*','-c','-h','-s','-t','*') (Join-Path $dir 'autoruns_all.csv') 420 'Sysinternals: everything set to start automatically (Autoruns)' ($base + $span * 0.05)) }
    $t = Pick 'tcpvcon.exe' 'tcpvcon64.exe'
    if ($ToolOk[$t]) { [void](Invoke-SysTool (Join-Path $sd $t) @('-accepteula','-nobanner','-a','-c') (Join-Path $dir 'tcpvcon.csv') 60 'Sysinternals: open network connections (TCPView)' ($base + $span * 0.25)) }
    $t = Pick 'sigcheck.exe' 'sigcheck64.exe'
    if ($ToolOk[$t]) {
        # Unsigned programs where malware usually lives. Folders that hold only browser/app caches or Store apps (very
        # large, no programs) are left out; each folder has its own time limit and the whole check stops after 10 min.
        $skip = '^(Packages|Microsoft\\Edge\\User Data|Google\\Chrome\\User Data|Microsoft\\Windows\\(INetCache|WebCache|Explorer|Notifications)|Microsoft\\Olk|Microsoft\\Outlook|Microsoft\\Teams\\(Cache|Service Worker)|Mozilla\\Firefox\\Profiles|CrashDumps|D3DSCache|NVIDIA|Comms)$'
        $targets = New-Object 'System.Collections.Generic.List[object]'
        foreach ($p in Get-UserProfiles) {
            foreach ($root in @('Roaming','Local','LocalLow')) {
                $r = Join-Path $p.Path ('AppData\' + $root); if (-not (Test-Path -LiteralPath $r)) { continue }
                foreach ($d in @(Get-ChildItem -LiteralPath $r -Directory -Force -ErrorAction SilentlyContinue)) {
                    $rel = $d.Name; if ($rel -match $skip) { continue }
                    if ($rel -in @('Microsoft','Google')) { foreach ($d2 in @(Get-ChildItem -LiteralPath $d.FullName -Directory -Force -ErrorAction SilentlyContinue)) { if (($rel + '\' + $d2.Name) -notmatch $skip) { $targets.Add([pscustomobject]@{User=$p.Name;Path=$d2.FullName;Label=($p.Name + ' ' + $root + '\' + $rel + '\' + $d2.Name)}) } }; continue }
                    $targets.Add([pscustomobject]@{User=$p.Name;Path=$d.FullName;Label=($p.Name + ' ' + $root + '\' + $rel)})
                }
                # programs dropped straight into the AppData root folders
                $targets.Add([pscustomobject]@{User=$p.Name;Path=$r;Label=($p.Name + ' ' + $root + ' (top level only)');Flat=$true})
            }
        }
        $targets.Add([pscustomobject]@{User='';Path=$env:ProgramData;Label='ProgramData'})
        $out = Join-Path $dir 'sigcheck_unsigned.csv'; $budget = [Diagnostics.Stopwatch]::StartNew(); $i = 0; $skipped = 0
        foreach ($x in $targets) {
            $i++
            if ($budget.Elapsed.TotalSeconds -gt 600) { $skipped++; continue }
            $tmp = Join-Path $dir ('sigcheck_part_' + $i + '.csv')
            $a = @('-accepteula','-nobanner','-c','-e','-h','-u'); if (-not $x.PSObject.Properties['Flat']) { $a += '-s' }; $a += $x.Path
            [void](Invoke-SysTool (Join-Path $sd $t) $a $tmp 120 ('Sysinternals: unsigned programs in ' + $x.Label + ' (' + $i + ' of ' + $targets.Count + ')') ($base + $span * (0.3 + 0.6 * $i / [Math]::Max(1,$targets.Count))))
            try { $lines = @(Get-Content -LiteralPath $tmp -ErrorAction Stop | Where-Object { $_ -and $_ -notmatch '^\s*$' }); if ($lines.Count) { if (-not (Test-Path -LiteralPath $out)) { Set-Content -LiteralPath $out -Value $lines[0] -Encoding UTF8 }; Add-Content -LiteralPath $out -Value @($lines | Select-Object -Skip 1) -Encoding UTF8 } ; Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } catch { }
        }
        if ($skipped) { Write-AddonLog "sigcheck: 10-minute limit reached; $skipped of $($targets.Count) folders not checked" 'WARN'; Add-Finding 'INFO' 'Coverage' 'Unsigned-program check stopped at its 10-minute limit' ("$skipped of $($targets.Count) AppData/ProgramData folders were not checked. The ones checked are in 11_Sysinternals\sigcheck_unsigned.csv.") '' }
    }
    $t = Pick 'PsLoggedon.exe' 'PsLoggedon64.exe'
    if ($ToolOk[$t]) { [void](Invoke-SysTool (Join-Path $sd $t) @('-accepteula','-nobanner') (Join-Path $dir 'psloggedon.txt') 60 'Sysinternals: who is signed in (PsLoggedon)' ($base + $span * 0.95)) }
}

# ----------------------------------------------------------------------------------------------
# Output: findings + manifest
# ----------------------------------------------------------------------------------------------
function Write-AddonOutputs {
    $sevOrder = @{ HIGH=0; MEDIUM=1; LOW=2; INFO=3 }
    $f = $script:Ctx.Findings | Sort-Object @{e={$sevOrder[$_.Severity]}}, Category
    $f | Export-Csv -LiteralPath (Join-Path $script:Ctx.OutRoot 'Findings.csv') -NoTypeInformation -Encoding UTF8
    $summary = [pscustomobject]@{
        Host = $env:COMPUTERNAME; StartUtc = $script:Ctx.StartUtc.ToString('u'); EndUtc = (Get-Date).ToUniversalTime().ToString('u')
        High = @($f | Where-Object Severity -eq 'HIGH').Count; Medium = @($f | Where-Object Severity -eq 'MEDIUM').Count
        Low = @($f | Where-Object Severity -eq 'LOW').Count; Info = @($f | Where-Object Severity -eq 'INFO').Count
        IncidentWindow = "$($script:Ctx.WinStart) - $($script:Ctx.WinEnd)"
    }
    $summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $script:Ctx.OutRoot 'Summary.json') -Encoding UTF8

    $man = foreach ($file in Get-ChildItem -LiteralPath $script:Ctx.OutRoot -Recurse -File -Force) {
        if ($file.Name -eq 'Manifest_SHA256.csv') { continue }
        [pscustomobject]@{ RelativePath = $file.FullName.Substring($script:Ctx.OutRoot.Length + 1); Bytes = $file.Length
                           SHA256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
                           Sensitive = ($file.Name -match '^(Login Data|Cookies|logins\.json|key4\.db|cookies\.sqlite|SAM|SECURITY|NTUSER\.DAT|UsrClass\.dat)') }
    }
    $man | Export-Csv -LiteralPath (Join-Path $script:Ctx.OutRoot 'Manifest_SHA256.csv') -NoTypeInformation -Encoding UTF8
    Write-AddonLog "Outputs written. Findings: HIGH=$($summary.High) MEDIUM=$($summary.Medium) LOW=$($summary.Low)"
    return $summary
}

# ----------------------------------------------------------------------------------------------
# Main entry point
# ----------------------------------------------------------------------------------------------
function Invoke-EvidenceAddons {
    <#
    .SYNOPSIS  Runs all v3.5 add-on collectors. Call AFTER v3.0's volatile collection (and RAM capture).
    .PARAMETER KitRoot     Root of the flash-drive kit (contains Config, Modules, Tools, Rules, tools.manifest.json).
    .PARAMETER OutputRoot  Evidence output folder ON THE FLASH DRIVE for this host.
    .PARAMETER Skip        Optional names to skip: ScreenConnect, RemoteTools, UserRegistry, Network, Defender, Browsers,
                           Downloads, Executables, System, Timeline, Sysinternals
    .PARAMETER ApprovedScreenConnectHosts / ApprovedScreenConnectIds  Override config with v3.0's allowlist.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$KitRoot,
        [Parameter(Mandatory)][string]$OutputRoot,
        [string]$ConfigPath,
        $ConfigObject,
        [string]$OutputSubfolder = 'Addons_v3.5',
        [switch]$Integrated,
        [string[]]$Skip = @(),
        [string[]]$ApprovedScreenConnectHosts,
        [string[]]$ApprovedScreenConnectIds
    )
    Initialize-AddonContext -KitRoot $KitRoot -OutputRoot $OutputRoot -ConfigPath $ConfigPath -ConfigObject $ConfigObject -OutputSubfolder $OutputSubfolder -Integrated:$Integrated | Out-Null
    if ($Integrated -and $Skip -notcontains 'Timeline') { $Skip += 'Timeline' }  # v3 already builds the event timeline
    if ($ApprovedScreenConnectHosts) { $script:Ctx.Config.ApprovedScreenConnect.RelayHosts = $ApprovedScreenConnectHosts }
    if ($ApprovedScreenConnectIds)   { $script:Ctx.Config.ApprovedScreenConnect.InstanceIds = $ApprovedScreenConnectIds }
    if (-not (Test-IsAdmin)) { Add-Finding 'INFO' 'Collection' 'Not run as Administrator' 'Many artifacts (Security log, hives, other users) will be missing. Re-run elevated.' }

    $toolOk = Test-ToolIntegrity
    try {
        if ($Skip -notcontains 'System' -or $Skip -notcontains 'Browsers') { Invoke-Safely 'ShadowCopy' { Open-ShadowCopy | Out-Null } }
        if ($script:Ctx.Config.UseShadowCopy -and -not $script:Ctx.ShadowLink) {
            Add-Finding 'INFO' 'Coverage gap' 'Shadow copy unavailable' 'Locked files (open browser databases, Amcache, SRUM, user hives) may be missing. Hives fall back to reg save.'
        }
        if ($Skip -notcontains 'ScreenConnect') { Invoke-Safely 'ScreenConnect' { Get-ScreenConnectAudit } }
        if ($Skip -notcontains 'RemoteTools')   { Invoke-Safely 'RemoteTools'   { Get-RemoteAccessInventory } }
        if ($Skip -notcontains 'Network')       { Invoke-Safely 'Network'       { Get-NetworkTamperCheck } }
        if ($Skip -notcontains 'UserRegistry')  { Invoke-Safely 'UserRegistry'  { Get-UserRegistryArtifacts } }
        if ($Skip -notcontains 'Defender')      { Invoke-Safely 'Defender'      { Get-DefenderTamperCheck } }
        if ($Skip -notcontains 'Browsers')      { Invoke-Safely 'Browsers'      { Get-BrowserArtifacts } }
        if ($Skip -notcontains 'Downloads')     { Invoke-Safely 'Downloads'     { Get-MotwDownloads } }
        if ($Skip -notcontains 'Executables')   { Invoke-Safely 'Executables'   { $ioc = Import-IocSet; Get-RecentExecutableSweep -Ioc $ioc } }
        if ($Skip -notcontains 'System')        { Invoke-Safely 'System'        { Copy-SystemArtifacts } }
        if ($Skip -notcontains 'Timeline')      { Invoke-Safely 'Timeline'      { Get-IncidentTimeline } }
        if ($Skip -notcontains 'Sysinternals')  { Invoke-Safely 'Sysinternals'  { Invoke-SysinternalsCollection -ToolOk $toolOk } }
    } finally {
        Invoke-Safely 'CloseShadowCopy' { Close-ShadowCopy }
    }
    $summary = Write-AddonOutputs
    return [pscustomobject]@{ Summary = $summary; Findings = $script:Ctx.Findings.ToArray(); Folder = $script:Ctx.OutRoot }
}

Export-ModuleMember -Function Invoke-EvidenceAddons, Initialize-AddonContext, Test-ToolIntegrity, Get-ScreenConnectAudit,
    Get-RemoteAccessInventory, Get-UserRegistryArtifacts, Get-NetworkTamperCheck, Get-DefenderTamperCheck, Get-BrowserArtifacts,
    Get-MotwDownloads, Import-IocSet, Get-RecentExecutableSweep, Copy-SystemArtifacts, Get-IncidentTimeline,
    Invoke-SysinternalsCollection, Write-AddonOutputs
