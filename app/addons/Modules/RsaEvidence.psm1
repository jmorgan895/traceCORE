#Requires -Version 5.1
<#
.SYNOPSIS
  Evidence Review v4.5 - RSA SecurID / authenticator usage review (offline, self-contained).

.DESCRIPTION
  Answers: "How was the RSA authenticator on THIS computer used, and could it have supplied the
  security codes used in each bank sign-in?"

  Evidence read (copies only; nothing on the computer is changed except where noted in RunLog.txt):
    - RSA installs: Store app (RSASecurityLLC.RSASecurIDAuthenticate), classic RSA SecurID Software Token,
      per-user package folders (file list + SHA-256 only; token files are NEVER copied)
    - Prefetch (all programs, last 8 run times each; decompressed with Windows' own ntdll)
    - SRUM (System Resource Usage Monitor): minute-level "app on screen" (in focus) and "user clicked/typed"
      timelines for every app, plus hourly on-screen time. Read with the bundled, Microsoft-signed
      ManagedEsent library (Esent.Interop.dll) against a COPY of SRUDB.dat.
    - App activation / install event logs, process-creation events (4688) if auditing is on
    - Windows notification database and Timeline database (RSA entries and clipboard-use times only)

  Then rates every bank sign-in on a fixed scale:
      LIKELY | POSSIBLE | UNLIKELY | NOT POSSIBLE | IMPOSSIBLE | UNDETERMINED
  for two questions: (1) was this computer the device that signed in? (2) did this computer's RSA app
  supply the code for a token sign-in? The rating method is checked against the known-good sign-ins.
#>

Set-StrictMode -Version 2.0
$script:Rs = $null
$script:RatingOrder = @{ 'IMPOSSIBLE' = 0; 'NOT POSSIBLE' = 1; 'UNLIKELY' = 2; 'POSSIBLE' = 3; 'LIKELY' = 4; 'UNDETERMINED' = -1 }


function Invoke-RsExe {
    # Runs a Windows program without letting its error-stream text become a PowerShell error
    # (Windows PowerShell 5.1 turns redirected native stderr into terminating errors under ErrorAction Stop).
    param([string]$Exe, [string[]]$ArgList)
    $ErrorActionPreference = 'Continue'
    $out = @(& $Exe @ArgList 2>&1 | ForEach-Object { [string]$_ })
    return [pscustomobject]@{ Code = $LASTEXITCODE; Output = ($out -join "`n") }
}

function Write-RsLog([string]$Message) {
    if ($script:Rs) { Add-Content -LiteralPath $script:Rs.Log -Value ('{0:u} {1}' -f (Get-Date).ToUniversalTime(), $Message) -Encoding UTF8 }
}
function New-RsDir([string]$Name) { $p = Join-Path $script:Rs.Out $Name; New-Item -ItemType Directory -Force -Path $p | Out-Null; return $p }
function Save-RsCsv($Rows, [string]$Name) {
    $p = Join-Path $script:Rs.Out $Name
    $arr = @($Rows | Where-Object {$null -ne $_})
    if ($arr.Count) { $arr | Export-Csv -LiteralPath $p -NoTypeInformation -Encoding UTF8 } else { Set-Content -LiteralPath $p -Value '"(no rows)"' -Encoding UTF8 }
}

function Get-RsProfiles {
    # Local/domain accounts (S-1-5-21-*) AND Microsoft Entra ID / Azure AD accounts (S-1-12-1-*).
    $list = @()
    foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue) {
        if ($k.PSChildName -notmatch '^S-1-(5-21|12-1)-') { continue }
        $path = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if ($path) { $path = [Environment]::ExpandEnvironmentVariables([string]$path) }
        if ($path -and (Test-Path -LiteralPath $path)) { $list += [pscustomobject]@{ Sid = $k.PSChildName; Path = $path; Name = (Split-Path $path -Leaf) } }
    }
    return $list
}

function Copy-RsLockedFile([string]$Source, [string]$Dest) {
    New-Item -ItemType Directory -Force -Path (Split-Path $Dest -Parent) | Out-Null
    try { Copy-Item -LiteralPath $Source -Destination $Dest -Force -ErrorAction Stop; return $true } catch { }
    # v4.6: files another program is still writing (app logs, SQLite databases) can be read with shared access.
    try {
        # Long paths (over 260 characters, e.g. a deeply nested USB folder) need the \\?\ prefix on Windows PowerShell 5.1.
        $lp = { param($x) if ($x.Length -ge 240 -and -not $x.StartsWith('\\?\')) { '\\?\' + $x } else { $x } }
        $in = [IO.File]::Open((& $lp $Source), [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try { $out = [IO.File]::Create((& $lp $Dest)); try { $in.CopyTo($out) } finally { $out.Close() } } finally { $in.Close() }
        return $true
    } catch { }
    if ($script:Rs.NoHostChanges) { Write-RsLog "In use and shadow copy disabled (NoHostChanges): $Source"; return $false }
    try {
        [void](Invoke-RsExe "$env:SystemRoot\System32\esentutl.exe" @('/y', $Source, '/vss', '/d', $Dest, '/o'))
        if (Test-Path -LiteralPath $Dest) { Write-RsLog "HOSTCHANGE: copied in-use file via esentutl /vss (Volume Shadow Copy): $Source"; return $true }
    } catch { }
    Write-RsLog "Could not copy $Source"
    return $false
}

function ConvertTo-RsLocal([datetime]$Utc) { return [TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($Utc, 'Utc'), [TimeZoneInfo]::Local) }
function Format-RsTime($T) { if ($null -eq $T) { return '' }; return ([datetime]$T).ToString('yyyy-MM-dd HH:mm:ss') }

function Test-RsTool([string]$Rel) {
    # Bundled tools are used only when their SHA-256 matches addons\tools.manifest.json.
    $p = Join-Path $script:Rs.Kit $Rel; $man = Join-Path $script:Rs.Kit 'tools.manifest.json'
    if (-not (Test-Path -LiteralPath $p) -or -not (Test-Path -LiteralPath $man)) { return $null }
    $entry = @((Get-Content -LiteralPath $man -Raw | ConvertFrom-Json).files) | Where-Object { $_.path -eq $Rel } | Select-Object -First 1
    if (-not $entry) { Write-RsLog "Not in manifest: $Rel"; return $null }
    if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne ([string]$entry.sha256).ToUpperInvariant()) { Write-RsLog "HASH MISMATCH, not used: $Rel"; return $null }
    return $p
}

function Invoke-RsSqlite([string]$Db, [string]$Sql) {
    if (-not $script:Rs.Sqlite) { return @() }
    $tmp = Join-Path $script:Rs.Out ('q_' + [guid]::NewGuid().ToString('N') + '.sql')
    Set-Content -LiteralPath $tmp -Value $Sql -Encoding ASCII
    $res = Invoke-RsExe $script:Rs.Sqlite @('-csv', '-header', $Db, (".read '" + ($tmp -replace '\\','/') + "'"))
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    $text = @(($res.Output -split "`n") | Where-Object { $_ -ne '' })
    if (-not $text.Count -or ($text[0] -match '^(Error|Parse error|Runtime error)')) { if ($text.Count) { Write-RsLog "sqlite: $($text[0])" }; return @() }
    return @($text | ConvertFrom-Csv)
}

# ----------------------------------------------------------------------------------------------
# 1. What RSA / authenticator software is on this computer
# ----------------------------------------------------------------------------------------------
function Get-RsInstalls {
    $rx = '(?i)SecurID|RSASecurity|RSA SecurID'
    $rows = @(); $files = @()
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($i in Get-ItemProperty $k -ErrorAction SilentlyContinue) {
            if ($i.PSObject.Properties['DisplayName'] -and [string]$i.DisplayName -match $rx) {
                $rows += [pscustomobject]@{ Kind = 'Installed program'; Name = $i.DisplayName; Version = $(if ($i.PSObject.Properties['DisplayVersion']) { [string]$i.DisplayVersion } else { '' })
                    InstallDate = $(if ($i.PSObject.Properties['InstallDate']) { [string]$i.InstallDate } else { '' }); Location = $(if ($i.PSObject.Properties['InstallLocation']) { [string]$i.InstallLocation } else { '' }); Users = '' }
            }
        }
    }
    try {
        foreach ($a in @(Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { $_.Name -match $rx -or $_.Publisher -match $rx })) {
            $users = ''
            try { $users = (@($a.PackageUserInformation | ForEach-Object { [string]$_.UserSecurityId.Username + ':' + [string]$_.InstallState }) -join '; ') } catch { }
            $rows += [pscustomobject]@{ Kind = 'Store app'; Name = $a.PackageFullName; Version = [string]$a.Version; InstallDate = ''; Location = [string]$a.InstallLocation; Users = $users }
        }
    } catch { Write-RsLog "Get-AppxPackage -AllUsers failed: $($_.Exception.Message)" }
    # Per-user package data: list every file with dates and SHA-256. Token databases are NOT copied
    # (they hold the token secret); only plain-text logs are copied.
    foreach ($p in Get-RsProfiles) {
        $roots = @(Get-ChildItem -LiteralPath (Join-Path $p.Path 'AppData\Local\Packages') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $rx })
        $roots += @(Get-ChildItem -LiteralPath (Join-Path $p.Path 'AppData\Local') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $rx })
        $roots += @(Get-ChildItem -LiteralPath (Join-Path $p.Path 'AppData\Roaming') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $rx })
        foreach ($r in $roots) {
            $rows += [pscustomobject]@{ Kind = 'User data folder'; Name = $r.FullName; Version = ''; InstallDate = (Format-RsTime $r.CreationTime); Location = $r.FullName; Users = $p.Name }
            foreach ($f in @(Get-ChildItem -LiteralPath $r.FullName -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                $h = ''; try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $h = 'locked' }
                $files += [pscustomobject]@{ User = $p.Name; Path = $f.FullName; Bytes = $f.Length; CreatedLocal = (Format-RsTime $f.CreationTime); ModifiedLocal = (Format-RsTime $f.LastWriteTime); AccessedLocal = (Format-RsTime $f.LastAccessTime); SHA256 = $h }
                if ($f.Extension -match '^\.(log|txt|etl)$' -and $f.Length -lt 20MB) {
                    $dest = Join-Path (New-RsDir 'rsa-logs') ($p.Name + '_' + ($f.Name -replace '[\\/:\s]+', '_'))
                    [void](Copy-RsLockedFile $f.FullName $dest)
                }
            }
        }
    }
    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)) {
        if (-not $pf) { continue }
        foreach ($r in @(Get-ChildItem -LiteralPath $pf -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^RSA' })) {
            $rows += [pscustomobject]@{ Kind = 'Program folder'; Name = $r.FullName; Version = ''; InstallDate = (Format-RsTime $r.CreationTime); Location = $r.FullName; Users = '' }
            foreach ($f in @(Get-ChildItem -LiteralPath $r.FullName -Recurse -File -Force -Include *.log,*.txt -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 20MB })) {
                [void](Copy-RsLockedFile $f.FullName (Join-Path (New-RsDir 'rsa-logs') ('program_' + ($f.Name))))
            }
        }
    }
    $script:Rs.Installs = $rows
    Save-RsCsv $rows 'rsa-installs.csv'
    Save-RsCsv $files 'rsa-package-files.csv'
    Write-RsLog "RSA installs: $($rows.Count) rows; package files listed: $($files.Count) (token files hashed, not copied)"
}

# ----------------------------------------------------------------------------------------------
# 2. Prefetch: every program's last 8 start times (Windows 10/11 MAM compression via ntdll)
# ----------------------------------------------------------------------------------------------
function Initialize-RsNative {
    if ('RsNative' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class RsNative {
    [DllImport("ntdll.dll")] static extern uint RtlGetCompressionWorkSpaceSize(ushort format, out uint bufferWorkSpaceSize, out uint fragmentWorkSpaceSize);
    [DllImport("ntdll.dll")] static extern uint RtlDecompressBufferEx(ushort format, byte[] uncompressed, int uncompressedSize, byte[] compressed, int compressedSize, out int finalSize, byte[] workSpace);
    public static byte[] Prefetch(byte[] data) {
        if (data.Length < 8 || data[0] != 0x4D || data[1] != 0x41 || data[2] != 0x4D) return data;
        ushort format = (ushort)(data[3] & 0x0F);
        int header = ((data[3] & 0xF0) == 0x80) ? 12 : 8;
        int size = BitConverter.ToInt32(data, 4);
        uint ws1, ws2;
        uint st = RtlGetCompressionWorkSpaceSize(format, out ws1, out ws2);
        if (st != 0) throw new Exception("RtlGetCompressionWorkSpaceSize 0x" + st.ToString("X8"));
        byte[] ws = new byte[ws1];
        byte[] src = new byte[data.Length - header];
        Buffer.BlockCopy(data, header, src, 0, src.Length);
        byte[] dst = new byte[size];
        int fin;
        st = RtlDecompressBufferEx(format, dst, size, src, src.Length, out fin, ws);
        if (st != 0) throw new Exception("RtlDecompressBufferEx 0x" + st.ToString("X8"));
        return dst;
    }
}
'@
}

function Get-RsPrefetch {
    Initialize-RsNative
    $dir = Join-Path $env:SystemRoot 'Prefetch'
    $rows = New-Object System.Collections.Generic.List[object]; $bad = 0
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter *.pf -File -ErrorAction SilentlyContinue)) {
        try {
            $b = [RsNative]::Prefetch([IO.File]::ReadAllBytes($f.FullName))
            if ([Text.Encoding]::ASCII.GetString($b, 4, 4) -ne 'SCCA') { $bad++; continue }
            $ver = [BitConverter]::ToUInt32($b, 0)
            $name = [Text.Encoding]::Unicode.GetString($b, 0x10, 60).Split([char]0)[0]
            $n = if ($ver -ge 26) { 8 } else { 1 }
            $count = 0
            if ($ver -ge 30) { $countAt = if ([BitConverter]::ToUInt32($b, 0x54) -eq 0x128) { 0xC8 } else { 0xD0 }; $count = [BitConverter]::ToUInt32($b, $countAt) }
            elseif ($ver -ge 23) { $count = [BitConverter]::ToUInt32($b, 0x98) }
            for ($i = 0; $i -lt $n; $i++) {
                $ft = [BitConverter]::ToInt64($b, 0x80 + 8 * $i)
                if ($ft -le 0) { continue }
                $utc = [datetime]::FromFileTimeUtc($ft)
                $rows.Add([pscustomobject]@{ RunTimeLocal = (Format-RsTime (ConvertTo-RsLocal $utc)); RunTimeUtc = $utc.ToString('yyyy-MM-dd HH:mm:ss'); Executable = $name; PrefetchFile = $f.Name; TotalRunCount = $count; FormatVersion = $ver })
            }
        } catch { $bad++ }
    }
    $sorted = @($rows.ToArray() | Sort-Object RunTimeUtc)
    $script:Rs.Prefetch = $sorted
    Save-RsCsv $sorted 'prefetch-all-program-runs.csv'
    $rsa = @($sorted | Where-Object { $_.Executable -match '(?i)SECURID|RSA|STAUTO|TOKEN' })
    Save-RsCsv $rsa 'prefetch-rsa-runs.csv'
    Write-RsLog "Prefetch: $($sorted.Count) run times from $dir ($bad files unreadable); RSA-related: $($rsa.Count)"
}

# ----------------------------------------------------------------------------------------------
# 3. SRUM: per-app focus / input timelines and hourly on-screen time
# ----------------------------------------------------------------------------------------------
function Get-RsEseHeader([string]$Db) {
    $txt = (Invoke-RsExe "$env:SystemRoot\System32\esentutl.exe" @('/mh', $Db)).Output
    $page = 32768; if ($txt -match 'cbDbPage:\s*(\d+)') { $page = [int]$Matches[1] }
    $state = ''; if ($txt -match 'State:\s*([^\r\n]+)') { $state = $Matches[1].Trim() }
    return [pscustomobject]@{ PageSize = $page; State = $state; Raw = $txt }
}

function Open-RsSrumCopy {
    $work = Join-Path ([IO.Path]::GetTempPath()) ('EVR45_srum_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $src = Join-Path $env:SystemRoot 'System32\sru'
    $db = Join-Path $work 'SRUDB.dat'
    if (-not (Copy-RsLockedFile (Join-Path $src 'SRUDB.dat') $db)) { throw 'SRUDB.dat could not be copied.' }
    foreach ($f in @(Get-ChildItem -LiteralPath $src -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^SRU.*\.(log|chk|jrs)$' })) { [void](Copy-RsLockedFile $f.FullName (Join-Path $work $f.Name)) }
    $orig = (Get-FileHash -LiteralPath $db -Algorithm SHA256).Hash
    Set-Content -LiteralPath (Join-Path $script:Rs.Out 'srum-copy-sha256.txt') -Value ("SRUDB.dat copy (before any recovery on the copy): $orig") -Encoding ASCII
    # Also keep an untouched copy in the evidence folder.
    Copy-Item -LiteralPath $db -Destination (Join-Path (New-RsDir 'srum-original-copy') 'SRUDB.dat') -Force
    $h = Get-RsEseHeader $db
    Write-RsLog "SRUM copy state: $($h.State); page size $($h.PageSize)"
    if ($h.State -notmatch 'Clean') {
        # Bring the COPY to a clean state: replay copied logs, then repair if still dirty. The live database is untouched.
        Push-Location $work
        try {
            [void](Invoke-RsExe "$env:SystemRoot\System32\esentutl.exe" @('/r', 'SRU', '/l', $work, '/s', $work, '/d', $work, '/i', '/o'))
            $h = Get-RsEseHeader $db
            if ($h.State -notmatch 'Clean') { [void](Invoke-RsExe "$env:SystemRoot\System32\esentutl.exe" @('/p', $db, '/o')); $h = Get-RsEseHeader $db; Write-RsLog "SRUM copy repaired with esentutl /p (copy only): $($h.State)" }
            else { Write-RsLog 'SRUM copy recovered from its copied transaction logs.' }
        } finally { Pop-Location }
    }
    return [pscustomobject]@{ Db = $db; Work = $work; PageSize = $h.PageSize }
}

function Get-RsWlanProfiles {
    # SRUM L2ProfileId = WlanSvc ProfileIndex; the readable name is in the matching profile XML.
    $map = @{}
    foreach ($if in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\WlanSvc\Interfaces' -ErrorAction SilentlyContinue)) {
        foreach ($g in @(Get-ChildItem (Join-Path $if.PSPath 'Profiles') -ErrorAction SilentlyContinue)) {
            $idx = (Get-ItemProperty $g.PSPath -ErrorAction SilentlyContinue).ProfileIndex
            if ($null -eq $idx) { continue }
            $name = ''
            $xml = Join-Path $env:ProgramData ('Microsoft\Wlansvc\Profiles\Interfaces\' + $if.PSChildName + '\' + $g.PSChildName + '.xml')
            try { if (Test-Path -LiteralPath $xml) { $x = [xml](Get-Content -LiteralPath $xml -Raw); $name = [string]$x.WLANProfile.name } } catch { }
            if (-not $name) { $name = 'Wi-Fi profile ' + $g.PSChildName }
            $map[[long]$idx] = $name
        }
    }
    $script:Rs.Wlan = $map
    Save-RsCsv @($map.GetEnumerator() | ForEach-Object { [pscustomobject]@{ ProfileId = $_.Key; Network = $_.Value } }) 'wifi-profile-ids.csv'
    return $map
}

function Get-RsColumnValue($Ses, $Tbl, $Col, [int]$Type) {
    $A = [Microsoft.Isam.Esent.Interop.Api]
    switch ($Type) {
        1 { $v = $A::RetrieveColumnAsByte($Ses, $Tbl, $Col); return $v }
        2 { $v = $A::RetrieveColumnAsByte($Ses, $Tbl, $Col); return $v }
        3 { return $A::RetrieveColumnAsInt16($Ses, $Tbl, $Col) }
        4 { return $A::RetrieveColumnAsInt32($Ses, $Tbl, $Col) }
        5 { return $A::RetrieveColumnAsInt64($Ses, $Tbl, $Col) }
        6 { return $A::RetrieveColumnAsFloat($Ses, $Tbl, $Col) }
        7 { return $A::RetrieveColumnAsDouble($Ses, $Tbl, $Col) }
        8 { return $A::RetrieveColumnAsDateTime($Ses, $Tbl, $Col) }
        14 { return $A::RetrieveColumnAsUInt32($Ses, $Tbl, $Col) }
        15 { return $A::RetrieveColumnAsInt64($Ses, $Tbl, $Col) }
        16 { return $A::RetrieveColumnAsGuid($Ses, $Tbl, $Col) }
        17 { return $A::RetrieveColumnAsUInt16($Ses, $Tbl, $Col) }
        default { return $A::RetrieveColumn($Ses, $Tbl, $Col) }
    }
}

function Read-RsEseTable($Ses, $DbId, [string]$Name, [string[]]$Want, [scriptblock]$Keep) {
    # Returns hashtables of the wanted columns. $Keep (optional) filters early on the partial row.
    $A = [Microsoft.Isam.Esent.Interop.Api]
    $tbl = New-Object Microsoft.Isam.Esent.Interop.JET_TABLEID
    [void]$A::JetOpenTable($Ses, $DbId, $Name, $null, 0, [Microsoft.Isam.Esent.Interop.OpenTableGrbit]::ReadOnly, [ref]$tbl)
    $out = New-Object System.Collections.Generic.List[object]
    try {
        $cols = @{}
        foreach ($ci in $A::GetTableColumns($Ses, $tbl)) { if ($Want -contains $ci.Name) { $cols[$ci.Name] = @($ci.Columnid, [int]$ci.Coltyp) } }
        if ($A::TryMoveFirst($Ses, $tbl)) {
            do {
                $row = @{}
                foreach ($n in $Want) { if ($cols.ContainsKey($n)) { $row[$n] = Get-RsColumnValue $Ses $tbl $cols[$n][0] $cols[$n][1] } else { $row[$n] = $null } }
                if (-not $Keep -or (& $Keep $row)) { $out.Add($row) }
            } while ($A::TryMoveNext($Ses, $tbl))
        }
    } finally { [void]$A::JetCloseTable($Ses, $tbl) }
    return ,$out.ToArray()
}

function Get-RsSrum {
    $esent = Test-RsTool 'Tools\ManagedEsent\Esent.Interop.dll'
    if (-not $esent) { throw 'Bundled ManagedEsent (Esent.Interop.dll) missing or hash mismatch; SRUM not parsed (SRUDB.dat still copied by the v3.5 add-ons).' }
    $sig = Get-AuthenticodeSignature -LiteralPath $esent
    if ($sig.Status -ne 'Valid') { Write-RsLog "Esent.Interop.dll signature status: $($sig.Status) (hash verified against manifest)" }
    Add-Type -Path $esent
    $copy = Open-RsSrumCopy
    $A = [Microsoft.Isam.Esent.Interop.Api]
    $nilI = [Microsoft.Isam.Esent.Interop.JET_INSTANCE]::Nil; $nilS = [Microsoft.Isam.Esent.Interop.JET_SESID]::Nil
    $P = [Microsoft.Isam.Esent.Interop.JET_param]
    $A::JetSetSystemParameter($nilI, $nilS, $P::DatabasePageSize, [int]$copy.PageSize, $null) | Out-Null
    $inst = New-Object Microsoft.Isam.Esent.Interop.JET_INSTANCE
    $A::JetCreateInstance([ref]$inst, ('evrsrum' + [guid]::NewGuid().ToString('N').Substring(0, 8))) | Out-Null
    $wd = $copy.Work.TrimEnd('\') + '\'
    foreach ($pp in @(@($P::Recovery, 0, 'Off'), @($P::NoInformationEvent, 1, $null), @($P::CircularLog, 1, $null), @($P::TempPath, 0, $wd), @($P::LogFilePath, 0, $wd), @($P::SystemPath, 0, $wd))) {
        $A::JetSetSystemParameter($inst, $nilS, $pp[0], [int]$pp[1], $pp[2]) | Out-Null
    }
    $A::JetInit([ref]$inst) | Out-Null
    $ses = New-Object Microsoft.Isam.Esent.Interop.JET_SESID
    $dbid = New-Object Microsoft.Isam.Esent.Interop.JET_DBID
    $winStartUtc = $script:Rs.Start.ToUniversalTime(); $ftStart = $winStartUtc.ToFileTimeUtc()
    try {
        $A::JetBeginSession($inst, [ref]$ses, '', '') | Out-Null
        $A::JetAttachDatabase($ses, $copy.Db, [Microsoft.Isam.Esent.Interop.AttachDatabaseGrbit]::ReadOnly) | Out-Null
        $A::JetOpenDatabase($ses, $copy.Db, '', [ref]$dbid, [Microsoft.Isam.Esent.Interop.OpenDatabaseGrbit]::ReadOnly) | Out-Null
        # Id map: application names and user SIDs.
        $ids = @{}
        foreach ($r in (Read-RsEseTable $ses $dbid 'SruDbIdMapTable' @('IdType','IdIndex','IdBlob') $null)) {
            $b = [byte[]]$r['IdBlob']; if (-not $b) { continue }
            $s = ''
            if ([int]$r['IdType'] -eq 3) { try { $s = (New-Object Security.Principal.SecurityIdentifier($b, 0)).Value } catch { $s = [BitConverter]::ToString($b) } }
            else { $s = [Text.Encoding]::Unicode.GetString($b).TrimEnd([char]0) }
            $ids[[int]$r['IdIndex']] = $s
        }
        $userName = @{}; foreach ($p in Get-RsProfiles) { $userName[$p.Sid] = $p.Name }
        $appLabel = {
            param($id)
            $app = [string]$ids[[int]$id]; $parts = $app.Split('!')
            if (-not $app) { return 'Unknown app (id ' + $id + ')' }
            $exe = if ($parts.Count -gt 2 -and $parts[2]) { $parts[2] } else { Split-Path $app -Leaf }
            if ($app -match '(?i)RSASecurity|SecurID') { 'RSA SecurID (' + $exe + ')' } else { $exe }
        }
        # App Timeline provider: 64-slot bitmaps per record. Validated: 1 tick = 4.096 s; slot = smallest
        # power-of-two ticks so 64 slots cover the record span; bit 0 = the slot ending at EndTime.
        $want = @('AppId','UserId','EndTime','DurationMS','SpanMS','InFocusTimeline','UserInputTimeline','KeyboardInputTimeline','AudioInTimeline','AudioOutTimeline','InFocusS','UserInputS')
        $recs = Read-RsEseTable $ses $dbid '{5C8CF1C7-7257-4F13-B223-970EF5939312}' $want { param($r) $r['EndTime'] -and [long]$r['EndTime'] -ge $ftStart }
        $slots = New-Object System.Collections.Generic.List[object]
        $tick = 4.096
        foreach ($r in $recs) {
            $end = ConvertTo-RsLocal ([datetime]::FromFileTimeUtc([long]$r['EndTime']))
            $span = 0.0; if ($r['SpanMS']) { $span = [double]$r['SpanMS'] / 1000 } elseif ($r['DurationMS']) { $span = [double]$r['DurationMS'] / 1000 }
            $slot = 1; while (64 * $slot * $tick -lt $span) { $slot *= 2 }
            $sec = $slot * $tick
            $name = & $appLabel $r['AppId']
            $user = [string]$ids[[int]$r['UserId']]; if ($userName.ContainsKey($user)) { $user = $userName[$user] }
            foreach ($kind in @('InFocus','UserInput','KeyboardInput','AudioIn','AudioOut')) {
                $v = $r[$kind + 'Timeline']; if (-not $v) { continue }
                $bits = [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$v), 0)
                for ($i = 0; $i -lt 64; $i++) {
                    if ((($bits -shr $i) -band 1) -eq 1) {
                        $slots.Add([pscustomobject]@{ Start = $end.AddSeconds(-($i + 1) * $sec); End = $end.AddSeconds(-$i * $sec); Kind = $kind; App = $name; User = $user; SlotSeconds = [Math]::Round($sec, 1) })
                    }
                }
            }
        }
        $sorted = @($slots.ToArray() | Sort-Object Start)
        $script:Rs.Srum = $sorted
        $script:Rs.SrumFrom = $(if ($sorted.Count) { $sorted[0].Start } else { $null })
        $script:Rs.SrumTo = $(if ($sorted.Count) { $sorted[-1].End } else { $null })
        Save-RsCsv ($sorted | Select-Object @{n='SlotStartLocal';e={Format-RsTime $_.Start}}, @{n='SlotEndLocal';e={Format-RsTime $_.End}}, Kind, App, User, SlotSeconds) 'srum-app-activity-all-apps.csv'
        $rsa = @($sorted | Where-Object { $_.App -like 'RSA SecurID*' })
        $script:Rs.SrumRsa = $rsa
        Save-RsCsv ($rsa | Select-Object @{n='SlotStartLocal';e={Format-RsTime $_.Start}}, @{n='SlotEndLocal';e={Format-RsTime $_.End}}, Kind, App, User, SlotSeconds) 'srum-rsa-activity.csv'
        # Hourly on-screen time (Application Resource Usage provider) - longer retention than the timeline.
        $hourly = @()
        foreach ($r in (Read-RsEseTable $ses $dbid '{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}' @('TimeStamp','AppId','UserId','FaceTime','ForegroundCycleTime','BackgroundCycleTime') $null)) {
            $name = & $appLabel $r['AppId']
            if ($name -notlike 'RSA SecurID*' -and $name -notmatch '(?i)msedge|chrome|firefox|brave|opera') { continue }
            if (-not $r['TimeStamp']) { continue }
            $ts = [datetime]$r['TimeStamp']; $tsLocal = ConvertTo-RsLocal $ts
            if ($tsLocal -lt $script:Rs.Start.AddDays(-30)) { continue }
            $hourly += [pscustomobject]@{ HourEndingLocal = (Format-RsTime $tsLocal); App = ([string]$ids[[int]$r['AppId']]); Label = $name
                OnScreenMinutes = $(if ($r['FaceTime']) { [Math]::Round([double]$r['FaceTime'] / 6e8, 1) } else { 0 }); ForegroundCycles = $r['ForegroundCycleTime']; BackgroundCycles = $r['BackgroundCycleTime'] }
        }
        $script:Rs.Hourly = @($hourly | Sort-Object HourEndingLocal)
        # Which network the computer was on (SRUM Network Connectivity) and hourly data use per app per network.
        $wl = Get-RsWlanProfiles
        $pname = { param($id) if ($null -eq $id -or [long]$id -eq 0) { 'Wired / no Wi-Fi profile' } elseif ($wl.ContainsKey([long]$id)) { $wl[[long]$id] } else { 'Wi-Fi profile ' + $id } }
        $conn = @()
        foreach ($r in (Read-RsEseTable $ses $dbid '{DD6636C4-8929-4683-974E-22C046A43763}' @('TimeStamp','AppId','InterfaceLuid','L2ProfileId','ConnectedTime','ConnectStartTime') $null)) {
            if (-not $r['ConnectStartTime'] -or -not $r['L2ProfileId']) { continue }
            $cs = ConvertTo-RsLocal ([datetime]::FromFileTimeUtc([long]$r['ConnectStartTime']))
            $ce = $cs.AddSeconds([double]$r['ConnectedTime'])
            if ($ce -lt $script:Rs.Start.AddDays(-30)) { continue }
            $conn += [pscustomobject]@{ ConnectedFrom = $cs; ConnectedUntilAtLeast = $ce; ProfileId = [long]$r['L2ProfileId']; Network = (& $pname $r['L2ProfileId']); InterfaceLuid = $r['InterfaceLuid']; RecordedLocal = $(if ($r['TimeStamp']) { ConvertTo-RsLocal ([datetime]$r['TimeStamp']) } else { $null }) }
        }
        # One row per connection: keep the longest "connected until" seen for each start time.
        $merged = @($conn | Group-Object { [string]$_.ProfileId + '|' + $_.ConnectedFrom.ToString('o') } | ForEach-Object { $_.Group | Sort-Object ConnectedUntilAtLeast -Descending | Select-Object -First 1 } | Sort-Object ConnectedFrom)
        $script:Rs.SrumNet = $merged
        Save-RsCsv ($merged | Select-Object @{n='ConnectedFromLocal';e={Format-RsTime $_.ConnectedFrom}}, @{n='ConnectedUntilAtLeastLocal';e={Format-RsTime $_.ConnectedUntilAtLeast}}, Network, ProfileId, InterfaceLuid, @{n='LastRecordedLocal';e={Format-RsTime $_.RecordedLocal}}) 'srum-network-connections.csv'
        $use = @()
        foreach ($r in (Read-RsEseTable $ses $dbid '{973F5D5C-1D90-4944-BE8E-24B94231A174}' @('TimeStamp','AppId','UserId','L2ProfileId','BytesSent','BytesRecvd') $null)) {
            if (-not $r['TimeStamp']) { continue }
            $tl = ConvertTo-RsLocal ([datetime]$r['TimeStamp'])
            if ($tl -lt $script:Rs.Start -or $tl -gt $script:Rs.End.AddDays(1)) { continue }
            $use += [pscustomobject]@{ HourEndingLocal = (Format-RsTime $tl); App = (& $appLabel $r['AppId']); Network = (& $pname $r['L2ProfileId']); BytesSent = $r['BytesSent']; BytesReceived = $r['BytesRecvd'] }
        }
        Save-RsCsv ($use | Sort-Object HourEndingLocal) 'srum-network-usage-per-app.csv'
        # Remote-access tools: data sent per hour for the whole SRUM history, so a screen-sharing session
        # (which streams the screen) stands out against the agent's normal background traffic.
        $rt = @()
        foreach ($r in (Read-RsEseTable $ses $dbid '{973F5D5C-1D90-4944-BE8E-24B94231A174}' @('TimeStamp','AppId','BytesSent','BytesRecvd') $null)) {
            $an = [string]$ids[[int]$r['AppId']]
            if ($an -notmatch '(?i)screenconnect|connectwise|anydesk|teamviewer|rustdesk|splashtop|quickassist|msra|mstsc|remoting_host|logmein|gotoassist|supremo|atera|ninja|kaseya|simplehelp|rutserv|client32') { continue }
            if (-not $r['TimeStamp']) { continue }
            $rt += [pscustomobject]@{ HourEndingLocal = (Format-RsTime (ConvertTo-RsLocal ([datetime]$r['TimeStamp']))); App = (Split-Path $an -Leaf); BytesSent = [long]$r['BytesSent']; BytesReceived = [long]$r['BytesRecvd'] }
        }
        $script:Rs.RemoteNet = @($rt | Group-Object HourEndingLocal, App | ForEach-Object { [pscustomobject]@{ HourEndingLocal = $_.Group[0].HourEndingLocal; App = $_.Group[0].App; BytesSent = ($_.Group | Measure-Object BytesSent -Sum).Sum; BytesReceived = ($_.Group | Measure-Object BytesReceived -Sum).Sum } } | Sort-Object HourEndingLocal)
        Write-RsLog "SRUM network: $($merged.Count) connections, $($use.Count) hourly app usage rows" 
        Save-RsCsv $script:Rs.Hourly 'srum-hourly-rsa-and-browsers.csv'
        Write-RsLog "SRUM: $($recs.Count) timeline records, $($sorted.Count) activity slots ($($rsa.Count) RSA), coverage $(Format-RsTime $script:Rs.SrumFrom) to $(Format-RsTime $script:Rs.SrumTo); hourly rows $($hourly.Count)"
    } finally {
        try { $A::JetCloseDatabase($ses, $dbid, [Microsoft.Isam.Esent.Interop.CloseDatabaseGrbit]::None) | Out-Null } catch { }
        try { $A::JetDetachDatabase($ses, $copy.Db) | Out-Null } catch { }
        try { $A::JetEndSession($ses, [Microsoft.Isam.Esent.Interop.EndSessionGrbit]::None) | Out-Null } catch { }
        try { $A::JetTerm($inst) | Out-Null } catch { }
        Remove-Item -LiteralPath $copy.Work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ----------------------------------------------------------------------------------------------
# 4. Event logs about the app, notifications, Windows Timeline (clipboard use times)
# ----------------------------------------------------------------------------------------------
function Get-RsAppEvents {
    $rows = @()
    $logs = @('Microsoft-Windows-AppModel-Runtime/Admin','Microsoft-Windows-TWinUI/Operational','Microsoft-Windows-AppXDeploymentServer/Operational',
              'Microsoft-Windows-AppXDeployment/Operational','Microsoft-Windows-AppReadiness/Admin','Microsoft-Windows-Shell-Core/AppDefaults')
    foreach ($log in $logs) {
        try {
            foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $script:Rs.Start.AddDays(-30); EndTime = $script:Rs.End } -ErrorAction Stop) {
                $m = ''; try { $m = ([string]$e.Message) -replace '\s+', ' ' } catch { }
                $x = ''; try { $x = $e.ToXml() } catch { }
                if (($m + $x) -notmatch '(?i)SecurID|RSASecurity') { continue }
                $rows += [pscustomobject]@{ TimeLocal = (Format-RsTime $e.TimeCreated); Log = $log; EventId = $e.Id; Message = $(if ($m.Length -gt 400) { $m.Substring(0, 400) } else { $m }) }
            }
        } catch { if ($_.Exception.Message -notmatch 'No events were found') { Write-RsLog "$log : $($_.Exception.Message)" } }
    }
    try {
        foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $script:Rs.Start; EndTime = $script:Rs.End } -ErrorAction Stop) {
            $x = $e.ToXml(); if ($x -notmatch '(?i)SecurID') { continue }
            $rows += [pscustomobject]@{ TimeLocal = (Format-RsTime $e.TimeCreated); Log = 'Security'; EventId = 4688; Message = 'Process start: ' + $(if ($x -match "NewProcessName'>([^<]+)") { $Matches[1] } else { 'SecurID' }) }
        }
    } catch { Write-RsLog 'Security 4688 (process creation) not available - auditing off or no matches.' }
    $script:Rs.AppEvents = @($rows | Sort-Object TimeLocal)
    Save-RsCsv $script:Rs.AppEvents 'rsa-app-events.csv'
}

function Get-RsNotifications {
    $dir = New-RsDir 'notifications'; $rows = @()
    foreach ($p in Get-RsProfiles) {
        $db = Join-Path $p.Path 'AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db'
        if (-not (Test-Path -LiteralPath $db)) { continue }
        $c = Join-Path $dir ($p.Name + '_wpndatabase.db')
        if (-not (Copy-RsLockedFile $db $c)) { continue }
        foreach ($s in '-wal','-shm') { if (Test-Path -LiteralPath ($db + $s)) { [void](Copy-RsLockedFile ($db + $s) ($c + $s)) } }
        $sql = "SELECT h.PrimaryId AS App, datetime(n.ArrivalTime/10000000-11644473600,'unixepoch','localtime') AS ArrivalLocal, datetime(n.ExpiryTime/10000000-11644473600,'unixepoch','localtime') AS ExpiryLocal, n.Type AS Type, substr(replace(replace(CAST(n.Payload AS TEXT),char(10),' '),char(13),' '),1,400) AS Payload FROM Notification n JOIN NotificationHandler h ON n.HandlerId=h.RecordId WHERE h.PrimaryId LIKE '%SecurID%' OR h.PrimaryId LIKE '%RSASecurity%' OR CAST(n.Payload AS TEXT) LIKE '%Dollar%' ORDER BY n.ArrivalTime;"
        foreach ($r in Invoke-RsSqlite $c $sql) { $r | Add-Member NoteProperty User $p.Name; $rows += $r }
    }
    $script:Rs.Notifications = $rows
    Save-RsCsv $rows 'rsa-and-bank-notifications.csv'
}

function Get-RsTimelineDb {
    $dir = New-RsDir 'windows-timeline'; $rows = @()
    foreach ($p in Get-RsProfiles) {
        $base = Join-Path $p.Path 'AppData\Local\ConnectedDevicesPlatform'
        foreach ($db in @(Get-ChildItem -LiteralPath $base -Recurse -Filter 'ActivitiesCache.db' -File -ErrorAction SilentlyContinue)) {
            $c = Join-Path $dir ($p.Name + '_' + $db.Directory.Name + '_ActivitiesCache.db')
            if (-not (Copy-RsLockedFile $db.FullName $c)) { continue }
            foreach ($s in '-wal','-shm') { if (Test-Path -LiteralPath ($db.FullName + $s)) { [void](Copy-RsLockedFile ($db.FullName + $s) ($c + $s)) } }
            # Clipboard rows: only the time and size are reported here (the copied text itself stays in the sealed copy).
            $sql = "SELECT CASE WHEN ActivityType IN (10,16) THEN 'Clipboard / copy-paste' ELSE 'App activity' END AS Kind, substr(AppId,1,300) AS App, datetime(StartTime,'unixepoch','localtime') AS StartLocal, datetime(EndTime,'unixepoch','localtime') AS EndLocal, datetime(LastModifiedTime,'unixepoch','localtime') AS ModifiedLocal, length(ClipboardPayload) AS ClipboardBytes FROM Activity WHERE AppId LIKE '%SecurID%' OR AppId LIKE '%RSASecurity%' OR ActivityType IN (10,16) ORDER BY StartTime;"
            foreach ($r in Invoke-RsSqlite $c $sql) { $r | Add-Member NoteProperty User $p.Name; $rows += $r }
        }
    }
    $script:Rs.TimelineDb = $rows
    Save-RsCsv $rows 'windows-timeline-rsa-and-clipboard.csv'
}

function ConvertFrom-RsRot13([string]$T) {
    $c = $T.ToCharArray()
    for ($i = 0; $i -lt $c.Length; $i++) { $n = [int]$c[$i]
        if ($n -ge 65 -and $n -le 90) { $c[$i] = [char](65 + ($n - 65 + 13) % 26) } elseif ($n -ge 97 -and $n -le 122) { $c[$i] = [char](97 + ($n - 97 + 13) % 26) } }
    return -join $c
}

function Read-RsUserAssistKey([string]$HkuPath, [string]$User) {
    # Reads HKU\<path>\...\UserAssist with .NET registry handles that are always closed (so the hive can be unloaded).
    $rows = @()
    $ua = [Microsoft.Win32.Registry]::Users.OpenSubKey($HkuPath + '\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist')
    if (-not $ua) { return $rows }
    try {
        foreach ($g in $ua.GetSubKeyNames()) {
            $ck = $ua.OpenSubKey($g + '\Count'); if (-not $ck) { continue }
            try {
                foreach ($vn in $ck.GetValueNames()) {
                    $b = $ck.GetValue($vn); if (-not ($b -is [byte[]]) -or $b.Length -lt 68) { continue }
                    $ft = [BitConverter]::ToInt64($b, 60)
                    $last = $(if ($ft -gt 0) { ConvertTo-RsLocal ([datetime]::FromFileTimeUtc($ft)) } else { $null })
                    $prog = ConvertFrom-RsRot13 $vn
                    $rows += [pscustomobject]@{ User = $User; Program = $prog; RunCount = [BitConverter]::ToInt32($b, 4); FocusCount = [BitConverter]::ToInt32($b, 8)
                        FocusSeconds = [Math]::Round([BitConverter]::ToInt32($b, 12) / 1000); LastRunLocal = (Format-RsTime $last); IsRsa = ($prog -match '(?i)SecurID|RSASecurity') }
                }
            } finally { $ck.Close() }
        }
    } finally { $ua.Close() }
    return $rows
}

function Get-RsUserAssist {
    # Programs each user opened (Start menu / taskbar / Explorer): run count, focus time, last run.
    # Signed-in users are read live from HKEY_USERS. Other users: a COPY of NTUSER.DAT is loaded from a
    # temporary folder (never from the evidence folder), read, and unloaded; the copy is then deleted.
    $rows = @()
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('EVR45_ua_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    foreach ($p in Get-RsProfiles) {
        try {
            if ([Microsoft.Win32.Registry]::Users.GetSubKeyNames() -contains $p.Sid) { $rows += @(Read-RsUserAssistKey $p.Sid $p.Name); continue }
            if ($script:Rs.NoHostChanges) { Write-RsLog "UserAssist: $($p.Name) not signed in and host changes are off - skipped"; continue }
            $nt = Join-Path $p.Path 'NTUSER.DAT'; if (-not (Test-Path -LiteralPath $nt)) { continue }
            New-Item -ItemType Directory -Force -Path $tmp | Out-Null
            $copy = Join-Path $tmp ($p.Name + '_NTUSER.DAT')
            if (-not (Copy-RsLockedFile $nt $copy)) { continue }
            $mount = 'EVR46_' + ($p.Name -replace '[^A-Za-z0-9]', '') + '_' + [guid]::NewGuid().ToString('N').Substring(0, 6)
            $ld = Invoke-RsExe "$env:SystemRoot\System32\reg.exe" @('load', ('HKU\' + $mount), $copy)
            if ($ld.Code -ne 0) { Write-RsLog "UserAssist: could not load copy for $($p.Name): $($ld.Output)"; continue }
            Write-RsLog "HOSTCHANGE: loaded a COPY of $($p.Name) NTUSER.DAT at HKU\$mount (temporary folder)"
            try { $rows += @(Read-RsUserAssistKey $mount $p.Name) }
            finally {
                $ok = $false
                for ($i = 0; $i -lt 6 -and -not $ok; $i++) {
                    [gc]::Collect(); [gc]::WaitForPendingFinalizers(); Start-Sleep -Milliseconds (300 * ($i + 1))
                    $ok = ((Invoke-RsExe "$env:SystemRoot\System32\reg.exe" @('unload', ('HKU\' + $mount))).Code -eq 0)
                }
                Write-RsLog $(if ($ok) { "UserAssist: unloaded HKU\$mount" } else { "WARNING: HKU\$mount could not be unloaded; it will release at restart (copy is in $tmp, outside the evidence folder)" })
            }
        } catch { Write-RsLog "UserAssist $($p.Name): $($_.Exception.Message)" }
    }
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    $script:Rs.UserAssist = @($rows | Sort-Object LastRunLocal -Descending)
    Save-RsCsv $script:Rs.UserAssist 'userassist-programs-opened.csv'
    Save-RsCsv @($script:Rs.UserAssist | Where-Object { $_.IsRsa }) 'userassist-rsa.csv'
    Write-RsLog "UserAssist: $($rows.Count) entries ($(@($rows | Where-Object { $_.IsRsa }).Count) RSA)"
}

function Get-RsRemoteSessions {
    param($Timeline)
    # Every remote-control session record, from ANY instance or tool - including the approved ScreenConnect.
    $ev = @($Timeline | Where-Object { $_.Category -eq 'REMOTE' -and ([string]$_.Detail -match '(?i)\bConnected\b|Disconnected|Transferred files|Ran command|RDP|joined|left|Session' -or $_.State -in @('REMOTE-SESSION','REMOTE-ACTION','RDP-AUTH','REMOTE-LOGON')) })
    $rows = @()
    foreach ($e in $ev) {
        $d = [string]$e.Detail; $kind = 'Other remote record'
        if ($d -match '(?i)Disconnected') { $kind = 'Session ended' } elseif ($d -match '(?i)\bConnected\b') { $kind = 'Session started' } elseif ($d -match '(?i)Transferred files|Ran command') { $kind = 'Remote action' } elseif ($e.State -in @('RDP-AUTH','REMOTE-LOGON')) { $kind = 'Remote Desktop sign-in' }
        $who = ''; if ($d -match '^(.*?)\s+(Connected|Disconnected)') { $who = $Matches[1] }
        $rows += [pscustomobject]@{ TimeLocal = $e.Time.ToString('yyyy-MM-dd HH:mm:ss'); Record = $kind; Operator = $who; Tool = $(if ($e.Source -match 'ScreenConnect') { 'ScreenConnect' } else { [string]$e.Source }); Detail = $(if ($d.Length -gt 200) { $d.Substring(0, 200) } else { $d }) }
    }
    # Remote-tool programs started in a user session (e.g. ScreenConnect.WindowsClient.exe, which runs when a
    # technician joins - and for some background tasks). Prefetch keeps only each program's last 8 starts.
    foreach ($x in @($script:Rs.Prefetch | Where-Object { $_.Executable -match '(?i)SCREENCONNECT\.WINDOWSCLIENT|ANYDESK|TEAMVIEWER|RUSTDESK|QUICKASSIST|MSRA\.EXE|MSTSC|REMOTING_HOST|SPLASHTOP|LOGMEIN|SUPREMO' })) {
        $rows += [pscustomobject]@{ TimeLocal = $x.RunTimeLocal; Record = 'Remote-tool program started (Prefetch)'; Operator = ''; Tool = $x.Executable; Detail = 'Program start time from Prefetch (last 8 starts kept). Confirm against session records and data volume.' }
    }
    $rows = @($rows | Sort-Object TimeLocal)
    $script:Rs.RemoteSessions = $rows
    Save-RsCsv $rows 'remote-control-sessions-all-tools.csv'
    # Baseline: median data sent per hour by each remote tool; hours above 3x the median (and > 5 MB) are flagged.
    $net = @($script:Rs.RemoteNet)
    $flag = @()
    foreach ($g in ($net | Group-Object App)) {
        $vals = @($g.Group | ForEach-Object { [double]$_.BytesSent } | Sort-Object)
        $med = $(if ($vals.Count) { $vals[[int][Math]::Floor($vals.Count / 2)] } else { 0 })
        foreach ($x in $g.Group) { $flag += [pscustomobject]@{ HourEndingLocal = $x.HourEndingLocal; App = $x.App; MBSent = [Math]::Round($x.BytesSent / 1MB, 2); MBReceived = [Math]::Round($x.BytesReceived / 1MB, 2); MedianMBSentPerHour = [Math]::Round($med / 1MB, 2); LooksLikeScreenSharing = ($x.BytesSent -gt [Math]::Max(3 * $med, 5MB)) } }
    }
    $script:Rs.RemoteNetFlag = $flag
    Save-RsCsv $flag 'remote-tool-data-per-hour.csv'
}

function Get-RsNetworkAt([datetime]$T) {
    $hit = @($script:Rs.SrumNet | Where-Object { $_.ConnectedFrom -le $T -and $_.ConnectedUntilAtLeast -ge $T } | Sort-Object ConnectedFrom -Descending | Select-Object -First 1)
    if ($hit.Count) { return $hit[0].Network + ' (connected since ' + $hit[0].ConnectedFrom.ToString('MM/dd HH:mm') + ')' }
    return ''
}

function Export-RsAttackerMinutes {
    param($Bank, $Timeline)
    # Everything this computer recorded within 10 minutes of each attacker / suspect bank minute.
    $rows = @()
    foreach ($g in @($Bank | Where-Object { [string]$_.Label -match '^(ATTACKER|SUSPECT)' } | Group-Object { $_.Time.ToString('yyyy-MM-dd HH:mm') + '|' + $_.IP })) {
        $b = $g.Group[0]; $from = $b.Time.AddMinutes(-10); $to = $b.Time.AddMinutes(11)
        $tag = $b.Time.ToString('yyyy-MM-dd HH:mm') + ' ' + $b.IP + ' ' + ((@($g.Group | ForEach-Object { $_.Function }) | Select-Object -Unique) -join ', ')
        $rows += [pscustomobject]@{ BankEvent = $tag; TimeLocal = $b.Time.ToString('yyyy-MM-dd HH:mm'); Source = 'BANK LOG'; Detail = ([string]$b.Label) }
        $na = Get-RsNetworkAt $b.Time
        if ($na) { $rows += [pscustomobject]@{ BankEvent = $tag; TimeLocal = $b.Time.ToString('yyyy-MM-dd HH:mm'); Source = 'SRUM network connection'; Detail = 'Computer connected to: ' + $na } }
        foreach ($x in @($Timeline | Where-Object { $_.Time -ge $from -and $_.Time -le $to -and $_.Category -in @('POWER','USER','NETWORK','REMOTE','AGENT','EXTIP','BROWSER') -and $_.State -notin @('NET-INFO','WIFI-INFO','POWER-SOURCE','ONLINE-EVIDENCE') })) {
            $rows += [pscustomobject]@{ BankEvent = $tag; TimeLocal = $x.Time.ToString('yyyy-MM-dd HH:mm:ss'); Source = [string]$x.Source; Detail = ([string]$x.State + ' ' + [string]$x.Detail) }
        }
        foreach ($x in @($script:Rs.Prefetch | Where-Object { $t = [datetime]$_.RunTimeLocal; $t -ge $from -and $t -le $to })) { $rows += [pscustomobject]@{ BankEvent = $tag; TimeLocal = $x.RunTimeLocal; Source = 'Prefetch (program started)'; Detail = $x.Executable } }
        foreach ($x in @($script:Rs.UserAssist | Where-Object { $_.LastRunLocal -and ([datetime]$_.LastRunLocal) -ge $from -and ([datetime]$_.LastRunLocal) -le $to })) { $rows += [pscustomobject]@{ BankEvent = $tag; TimeLocal = $x.LastRunLocal; Source = 'UserAssist (last opened by ' + $x.User + ')'; Detail = $x.Program } }
        foreach ($x in @($script:Rs.Srum | Where-Object { $_.End -ge $from -and $_.Start -le $to -and $_.Kind -ne 'InFocus' -or ($_.End -ge $from -and $_.Start -le $to -and $_.App -like 'RSA SecurID*') })) {
            $rows += [pscustomobject]@{ BankEvent = $tag; TimeLocal = (Format-RsTime $x.Start); Source = 'SRUM app activity (' + $x.SlotSeconds + ' s slot)'; Detail = $x.Kind + ' ' + $x.App }
        }
    }
    Save-RsCsv ($rows | Sort-Object BankEvent, TimeLocal) 'attacker-minute-evidence.csv'
}

# ----------------------------------------------------------------------------------------------
# 5. Ratings
# ----------------------------------------------------------------------------------------------
function Get-RsOverlap($Items, [datetime]$From, [datetime]$To, [string[]]$Kinds, [string]$AppLike) {
    return @($Items | Where-Object { $_.End -ge $From -and $_.Start -le $To -and ($Kinds -contains $_.Kind) -and ($_.App -like $AppLike) })
}

function Get-RsBursts($Slots, [int]$GapSeconds = 90) {
    # Merges RSA click slots into readable "used the app from X to Y" bursts.
    $out = @(); $cur = $null
    foreach ($s in @($Slots | Where-Object { $_.Kind -in @('UserInput','KeyboardInput') -or $_.SlotSeconds -le 40 } | Sort-Object Start)) {
        if ($cur -and ($s.Start - $cur.End).TotalSeconds -le $GapSeconds) { if ($s.End -gt $cur.End) { $cur.End = $s.End }; if ($s.Kind -ne 'InFocus') { $cur.Input = $true }; continue }
        if ($cur) { $out += $cur }
        $cur = [pscustomobject]@{ Start = $s.Start; End = $s.End; Input = ($s.Kind -ne 'InFocus') }
    }
    if ($cur) { $out += $cur }
    return $out
}

function Get-RsDeviceRating($Corr) {
    if (-not $Corr) { return @('UNDETERMINED', 'Bank comparison row not available.') }
    # Correlation is a comparison of retained records, not a device/operator identity test.
    $v = [string]$Corr.Verdict
    $aliases=@{
        'RECORDED ASLEEP/OFF'='NOT THIS COMPUTER - asleep/off'
        'NO CONNECTION RETAINED'='NOT THIS COMPUTER - no network'
        'NETWORK CONTEXT DIFFERS'='NOT THIS COMPUTER - different network'
        'CONSISTENT RECORDS'='CONSISTENT WITH THIS COMPUTER'
        'NO BANK VISIT RETAINED'='NO BANK ACTIVITY ON THIS COMPUTER'
    };if($aliases.ContainsKey($v)){$v=$aliases[$v]}
    switch -Wildcard ($v) {
        'NOT THIS COMPUTER - asleep/off' { return @('UNLIKELY', 'Retained power records suggest sleep or shutdown at that minute: ' + $Corr.ComputerPower + '. Clock and coverage limits apply; this does not identify the bank device.') }
        'NOT THIS COMPUTER - no network' { return @('UNDETERMINED', 'No connection was recorded: ' + $Corr.ComputerNetwork + '. Missing connection records do not rule out connectivity.') }
        'NOT THIS COMPUTER - different network' { return @('UNDETERMINED', 'Network context differs: ' + $Corr.Reason + ' Shared connections, VPNs and clock differences limit attribution.') }
        'CONSISTENT WITH THIS COMPUTER' { return @('POSSIBLE', $Corr.Reason + ' Consistency does not identify the device or operator.') }
        'NO BANK ACTIVITY ON THIS COMPUTER' { return @('UNDETERMINED', $Corr.Reason + ' Missing browser activity does not exclude use.') }
        default { return @('UNDETERMINED', $Corr.Reason) }
    }
}

function Invoke-RsAssess {
    param($Bank, $CorrRows, $Timeline)
    $rsaInstalled = @($script:Rs.Installs | Where-Object { $_.Kind -in @('Store app','Installed program') }).Count -gt 0
    $rsaSlots = @($script:Rs.SrumRsa)
    $all = @($script:Rs.Srum)
    # Session-type remote records only (agent error noise such as EndOfStream exceptions is not a session).
    $remote = @($Timeline | Where-Object { $_.Category -eq 'REMOTE' -and ($_.State -ne 'REMOTE-TOOL' -or [string]$_.Detail -match '(?i)Disconnected') })
    $users = @($Timeline | Where-Object { $_.Category -eq 'USER' -and $_.State -in @('USER-ACTIVE','LOCKED','SIGNED-OUT') })
    $hourly = @($script:Rs.Hourly | Where-Object { $_.Label -like 'RSA SecurID*' })
    $rsaRuns = @($script:Rs.Prefetch | Where-Object { $_.Executable -match '(?i)SECURID' })
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($b in @($Bank | Sort-Object Time)) {
        if ([string]$b.Function -notmatch '(?i)Token Login|Password Login|Success Attempt|Login Fail') { continue }
        $key = $b.Time.ToString('yyyy-MM-dd HH:mm')
        $c = @($CorrRows | Where-Object { $_.BankTimeLocal -eq $key -and $_.BankIP -eq $b.IP -and $_.BankFunction -eq $b.Function } | Select-Object -First 1)
        $corr = $(if ($c.Count) { $c[0] } else { $null })
        $dev = Get-RsDeviceRating $corr
        $isToken = ([string]$b.Function -match '(?i)Token Login Successful')
        $code = ''; $codeWhy = ''
        $from = $b.Time.AddMinutes(-3); $to = $b.Time.AddMinutes(2).AddSeconds(59)
        $clicks = @(Get-RsOverlap $rsaSlots $b.Time.AddSeconds(-60) $b.Time.AddSeconds(119) @('UserInput','KeyboardInput') '*')
        if (-not $clicks.Count) { $clicks = @(Get-RsOverlap $rsaSlots $from $to @('UserInput','KeyboardInput') '*') }
        $focus = @(Get-RsOverlap $rsaSlots $from $to @('InFocus') '*')
        $browserKeys = @(Get-RsOverlap $all $b.Time.AddMinutes(-2) $to @('KeyboardInput') '*' | Where-Object { $_.App -match '(?i)msedge|chrome|firefox|brave|opera' })
        $msgApps = @(Get-RsOverlap $all $b.Time.AddMinutes(-2) $to @('UserInput','KeyboardInput') '*' | Where-Object { $_.App -match '(?i)outlook|teams|olk|whatsapp|phone|yourphone|messag' } | Select-Object -ExpandProperty App -Unique)
        $audio = @(Get-RsOverlap $all $b.Time.AddMinutes(-5) $to @('AudioIn','AudioOut') '*' | Select-Object -ExpandProperty App -Unique)
        $remoteNear = @($remote | Where-Object { [Math]::Abs(($_.Time - $b.Time).TotalMinutes) -le 15 })
        $lastUser = @($users | Where-Object { $_.Time -le $to } | Select-Object -Last 1)
        $covered = ($script:Rs.SrumFrom -and $b.Time -ge $script:Rs.SrumFrom -and $b.Time -le $script:Rs.SrumTo)
        if ($isToken) {
            if (-not $rsaInstalled) { $code = 'UNDETERMINED'; $codeWhy = 'No current RSA SecurID install was found. This does not establish historical installation or the source of a bank code.' }
            elseif ($dev[0] -eq 'IMPOSSIBLE' -and $dev[1] -like '*asleep*') { $code = 'IMPOSSIBLE'; $codeWhy = 'This computer was asleep/off, so its RSA app could not show a code.' }
            elseif ($covered -and $clicks.Count) { $code = 'POSSIBLE'; $codeWhy = 'The RSA app was on screen and clicked; this does not show which code was displayed or disclosed. Recorded interval: ' + (Format-RsTime ($clicks | Sort-Object Start | Select-Object -First 1).Start).Substring(11) + ' and ' + (Format-RsTime ($clicks | Sort-Object End | Select-Object -Last 1).End).Substring(11) + ' (SRUM).' }
            elseif ($covered -and $focus.Count) { $code = 'POSSIBLE'; $codeWhy = 'The RSA app was on screen at that time but no click/typing was recorded (SRUM).' }
            elseif ($covered) { $code = 'UNDETERMINED'; $codeWhy = 'No RSA input was retained in the covered slots within 3 minutes. This does not show where the bank code came from.' }
            else {
                $run = @($rsaRuns | Where-Object { $r = [datetime]$_.RunTimeLocal; $r -ge $from -and $r -le $to })
                $hr = @($hourly | Where-Object { $h = [datetime]$_.HourEndingLocal; $h -gt $b.Time -and $h -le $b.Time.AddMinutes(75) -and [double]$_.OnScreenMinutes -gt 0 })
                if ($run.Count) { $code = 'POSSIBLE'; $codeWhy = 'A program start does not show a code was supplied. The RSA app was started on this computer at ' + $run[0].RunTimeLocal + ' (Prefetch).' }
                elseif ($hr.Count) { $code = 'POSSIBLE'; $codeWhy = 'Minute-level data has aged out; the RSA app was on screen ' + $hr[0].OnScreenMinutes + ' min in the hour ending ' + $hr[0].HourEndingLocal + ' (SRUM hourly).' }
                else { $code = 'UNDETERMINED'; $codeWhy = 'Minute-level app data does not go back this far.' }
            }
        }
        $remoteTxt = $(if ($remoteNear.Count) { (@($remoteNear | Select-Object -First 3 | ForEach-Object { $_.Time.ToString('HH:mm:ss') + ' ' + $_.State }) -join ' | ') } else { 'none within 15 min' })
        $rows.Add([pscustomobject]@{
            BankTimeLocal = $key; BankIP = $b.IP; BankFunction = $b.Function; BankLabel = $b.Label
            ThisComputerWasTheDevice = $dev[0]; DeviceReason = $dev[1]
            RsaOnThisComputerSuppliedCode = $code; CodeReason = $codeWhy
            RsaClicksWithin3Min = $clicks.Count; RsaOnScreenWithin3Min = $focus.Count
            BrowserTypingWithin2Min = $browserKeys.Count; MessagingAppInput = ($msgApps -join ' '); AudioApps = ($audio -join ' ')
            RemoteControlNearby = $remoteTxt; WindowsUserState = $(if ($lastUser.Count) { $lastUser[0].State + ' ' + $lastUser[0].Detail + ' at ' + $lastUser[0].Time.ToString('MM/dd HH:mm:ss') } else { 'Unknown' })
            MinuteDataCovers = [bool]$covered; SrumNetworkAtThatMinute = (Get-RsNetworkAt $b.Time); ComputerPower = $(if ($corr) { $corr.ComputerPower } else { '' }); ComputerNetwork = $(if ($corr) { $corr.ComputerNetwork } else { '' }) })
    }
    $script:Rs.Ratings = $rows.ToArray()
    Save-RsCsv $script:Rs.Ratings 'bank-signin-ratings.csv'

    # Method check: known-good token sign-ins should show an RSA click if this computer is the token source.
    $good = @($script:Rs.Ratings | Where-Object { $_.BankFunction -match 'Token Login Successful' -and $_.BankLabel -notmatch '^(ATTACKER|SUSPECT|REVIEW)' -and $_.MinuteDataCovers })
    $goodHit = @($good | Where-Object { $_.RsaClicksWithin3Min -gt 0 })
    $script:Rs.Validation = [pscustomobject]@{ KnownGoodTokenLogins = $good.Count; WithRsaClickOnThisComputer = $goodHit.Count
        Reliable = ($good.Count -ge 5 -and $goodHit.Count -ge [Math]::Ceiling($good.Count * 0.9)) }

    # RSA use bursts, and which of them line up with any bank token sign-in.
    $bursts = @(Get-RsBursts $rsaSlots)
    $tokens = @($Bank | Where-Object { [string]$_.Function -match 'Token Login Successful' })
    $bRows = @()
    foreach ($u in $bursts) {
        $m = @($tokens | Where-Object { $_.Time -ge $u.Start.AddMinutes(-2) -and $_.Time -le $u.End.AddMinutes(2) } | ForEach-Object { $_.Time.ToString('HH:mm') + ' ' + $_.IP + ' (' + $(if ($_.Label) { ($_.Label -split ' ')[0] } else { 'unlabelled' }) + ')' })
        $bRows += [pscustomobject]@{ StartLocal = (Format-RsTime $u.Start); EndLocal = (Format-RsTime $u.End); Clicked = $u.Input; MatchingBankTokenLogins = ($m -join '; ') }
    }
    $script:Rs.Bursts = $bRows
    Save-RsCsv $bRows 'rsa-use-sessions.csv'
}

function Get-RsMax([string[]]$Ratings) {
    $best = 'UNDETERMINED'; $bv = -1
    foreach ($r in $Ratings) { if ($script:RatingOrder.ContainsKey($r) -and $script:RatingOrder[$r] -gt $bv) { $bv = $script:RatingOrder[$r]; $best = $r } }
    if($best -in @('IMPOSSIBLE','NOT POSSIBLE','UNLIKELY') -and @($Ratings | Where-Object {$_ -eq 'UNDETERMINED'}).Count){return 'UNDETERMINED'}
    return $best
}

function Get-RsQuestions {
    # Plain-English questions for the executive report, each with one rating and a short "why".
    $q = @()
    $rat = @($script:Rs.Ratings)
    $att = @($rat | Where-Object { $_.BankLabel -match '^(ATTACKER|SUSPECT)' })
    $attTok = @($att | Where-Object { $_.BankFunction -match 'Token Login Successful' })
    $rsaInstalled = @($script:Rs.Installs | Where-Object { $_.Kind -in @('Store app','Installed program') })
    $v = $script:Rs.Validation
    $q += [pscustomobject]@{ Id = 'Q0'; Question = 'Is the RSA SecurID authenticator installed on this computer?'
        Rating = $(if ($rsaInstalled.Count) { 'LIKELY' } else { 'NOT POSSIBLE' }); Answer = $(if ($rsaInstalled.Count) { 'Yes. ' + (($rsaInstalled | Select-Object -First 2 | ForEach-Object { $_.Name + ' ' + $_.Version }) -join '; ') + '.' } else { 'No RSA SecurID software was found.' }); Label = $(if ($rsaInstalled.Count) { 'YES' } else { 'NO' }) }
    if ($v.KnownGoodTokenLogins) {
        $q += [pscustomobject]@{ Id = 'Q1'; Question = 'Is this computer''s RSA app the one used for the normal, legitimate bank sign-ins?'
            Rating = $(if ($v.WithRsaClickOnThisComputer) { 'POSSIBLE' } else { 'UNDETERMINED' })
            Answer = "$($v.WithRsaClickOnThisComputer) of $($v.KnownGoodTokenLogins) legitimate token sign-ins in the period this computer's minute-level records cover line up with a click in its RSA app within the same few minutes."; Label = '' }
    }
    if ($att.Count) {
        $devs = @($att | Select-Object -ExpandProperty ThisComputerWasTheDevice)
        $worst = Get-RsMax $devs
        $q += [pscustomobject]@{ Id = 'Q2'; Question = 'Was this computer the device that signed in to the bank for the attacker sessions?'
            Rating = $worst; Answer = $(if ($worst -in @('NOT POSSIBLE','IMPOSSIBLE')) { 'No. At every attacker sign-in this computer was asleep or on a different internet connection. Each one is listed with its date and time in the table below.' } else { 'At least one attacker sign-in could not be ruled out for this computer. See the date-and-time table below.' }); Label = '' }
    }
    if ($attTok.Count) {
        $codes = @($attTok | Select-Object -ExpandProperty RsaOnThisComputerSuppliedCode)
        $q += [pscustomobject]@{ Id = 'Q3'; Question = 'Did this computer''s RSA app supply the security codes used in the attacker''s token sign-ins?'
            Rating = (Get-RsMax $codes); Answer = ([string]@($attTok | Where-Object { $_.RsaClicksWithin3Min -gt 0 }).Count + ' of ' + $attTok.Count + ' attacker code sign-ins have retained RSA app input within three minutes. This association does not identify the code displayed or supplied. Each one is listed with its date and time in the table below.'); Label = '' }
        $rem = @($attTok | Where-Object { $_.RemoteControlNearby -ne 'none within 15 min' })
        $q += [pscustomobject]@{ Id = 'Q4'; Question = 'Was someone controlling this computer remotely when those codes were used?'
            Rating = $(if ($rem.Count) { 'POSSIBLE' } else { 'UNDETERMINED' }); Answer = $(if ($rem.Count) { 'Remote-control records within 15 minutes: ' + (($rem | ForEach-Object { $_.BankTimeLocal.Substring(11) + ' ' + $_.RemoteControlNearby }) -join '; ') } else { 'No remote-control session, remote sign-in or other remote tool activity was recorded within 15 minutes of the attacker''s token sign-ins (the approved ScreenConnect agent''s background connection is not a session; any actual session from any instance, including ours, would be counted).' }); Label = '' }
        $present = @($attTok | Where-Object { $_.RsaClicksWithin3Min -gt 0 -and -not $rem.Count })
        $q += [pscustomobject]@{ Id = 'Q5'; Question = 'Was a person at this computer, signed in, when the attacker''s codes were used?'
            Rating = $(if ($present.Count) { 'POSSIBLE' } else { 'UNDETERMINED' }); Answer = $(if ($present.Count) { 'Input was recorded in the RSA app near these times. This does not identify a person or distinguish local from unrecorded remote input. Last retained user state: ' + $(if ($present[0].WindowsUserState -match 'USER-ACTIVE (\S+)') { $Matches[1] } else { 'the user' }) + '.' } else { 'Not shown by the records.' }); Label = '' }
        $typed = @($attTok | Where-Object { $_.BrowserTypingWithin2Min -gt 0 })
        $q += [pscustomobject]@{ Id = 'Q6'; Question = 'Was the code typed into a web browser on this computer at that moment?'
            Rating = $(if ($typed.Count) { 'POSSIBLE' } else { 'UNDETERMINED' })
            Answer = ('Typing in a web browser on this computer around ' + [string]@($typed).Count + ' of ' + $attTok.Count + ' attacker code sign-ins. ' + $(if (@($attTok | Where-Object { $_.AudioApps }).Count) { 'Audio was active in an app on this computer at some of them.' } else { 'No audio activity was retained in these records; missing or private-device audio is not excluded.' }) + ' Minute-by-minute detail: attacker-minute-evidence.csv.'); Label = '' }
    }
    $attDays = @($att | ForEach-Object { $_.BankTimeLocal.Substring(0, 10) } | Sort-Object -Unique)
    foreach ($day in $attDays) {
        $sess = @($script:Rs.RemoteSessions | Where-Object { $_.TimeLocal.StartsWith($day) -and $_.Record -in @('Session started','Remote Desktop sign-in','Remote action') })
        $hot = @($script:Rs.RemoteNetFlag | Where-Object { $_.HourEndingLocal.StartsWith($day) -and $_.LooksLikeScreenSharing })
        $maxMb = 0; foreach ($z in @($script:Rs.RemoteNetFlag | Where-Object { $_.HourEndingLocal.StartsWith($day) })) { if ([double]$z.MBSent -gt $maxMb) { $maxMb = [double]$z.MBSent } }
        $rating = $(if ($sess.Count) { 'LIKELY' } elseif ($hot.Count) { 'POSSIBLE' } else { 'UNDETERMINED' })
        $ans = $(if ($sess.Count) { 'Session records: ' + (($sess | ForEach-Object { $_.TimeLocal.Substring(11) + ' ' + $_.Tool + ' ' + $_.Record + ' ' + $_.Operator }) -join '; ') } else { 'No session start, remote action or Remote Desktop sign-in was logged by ScreenConnect (any instance, including the approved one) or any other remote tool on ' + $day + '.' })
        if (@($script:Rs.RemoteNetFlag).Count) { $ans += ' Highest remote-tool data sent in one hour that day: ' + $maxMb + ' MB' + $(if ($hot.Count) { '; hours that look like screen sharing: ' + (($hot | ForEach-Object { $_.HourEndingLocal.Substring(11) + ' ' + $_.App + ' ' + $_.MBSent + ' MB' }) -join ', ') } else { ' (volume alone cannot establish or exclude a session).' }) }
        $q += [pscustomobject]@{ Id = 'Q8'; Question = 'Did ScreenConnect or any remote tool - including our approved ScreenConnect - have an active session on this computer on ' + $day + '?'; Rating = $rating; Answer = $ans; Label = '' }
    }
    $fails = @($att | Where-Object { $_.BankFunction -match 'Password Login' } | Where-Object {
        $t = [datetime]$_.BankTimeLocal; $ip = $_.BankIP
        -not @($att | Where-Object { $_.BankIP -eq $ip -and $_.BankFunction -match 'Token Login Successful' -and ([datetime]$_.BankTimeLocal) -ge $t -and ([datetime]$_.BankTimeLocal) -le $t.AddMinutes(10) }).Count })
    if ($fails.Count) {
        $q += [pscustomobject]@{ Id = 'Q7'; Question = 'When the retained bank log has a password event without a nearby token event, what can be established about a code?'
            Rating = 'UNDETERMINED'
            Answer = 'A missing nearby token event does not establish whether a code was available or used. Review the original bank records and source coverage.'; Label = '' }
    }
    $script:Rs.Questions = $q
    Save-RsCsv $q 'executive-questions.csv'
}

# ----------------------------------------------------------------------------------------------
# Entry point
# ----------------------------------------------------------------------------------------------

# v5.2: progress inside this stage for the Case Wizard (progress.json.sub). Silent no-op from the command line.
function Write-RarSub([string]$Step,[double]$Pct,[string]$Note){
    if([string]::IsNullOrWhiteSpace($env:RAR_PROGRESS)){return}
    try{$o=[pscustomobject]@{Step=$Step;Percent=[Math]::Round([Math]::Max(0,[Math]::Min(99,$Pct)),1);Note=$Note;Updated=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')};[IO.File]::WriteAllText($env:RAR_PROGRESS+'.sub',(ConvertTo-Json -InputObject $o -Compress),[Text.Encoding]::UTF8)}catch{}
}
function Invoke-RsaEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$KitRoot,
        [Parameter(Mandatory)][string]$OutputRoot,
        [Parameter(Mandatory)]$Bank,
        $CorrelationRows = @(),
        $Timeline = @(),
        [datetime]$Start = (Get-Date).AddDays(-45),
        [datetime]$End = (Get-Date),
        [switch]$NoHostChanges,
        [string]$OutputSubfolder = 'rsa-authenticator-v4.5'
    )
    $out = Join-Path $OutputRoot $OutputSubfolder
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    $script:Rs = [pscustomobject]@{ Out = $out; Log = (Join-Path $out 'RunLog.txt'); Kit = $KitRoot; Start = $Start; End = $End; NoHostChanges = [bool]$NoHostChanges
        Sqlite = $null; Installs = @(); Prefetch = @(); UserAssist = @(); SrumNet = @(); Wlan = @{}; RemoteNet = @(); RemoteNetFlag = @(); RemoteSessions = @(); Srum = @(); SrumRsa = @(); SrumFrom = $null; SrumTo = $null; Hourly = @(); AppEvents = @(); Notifications = @(); TimelineDb = @()
        Ratings = @(); Validation = $null; Bursts = @(); Questions = @(); StepErrors = @() }
    $script:Rs.Sqlite = Test-RsTool 'Tools\SQLite\sqlite3.exe'
    Write-RsLog "RSA review window $Start to $End; sqlite verified: $([bool]$script:Rs.Sqlite)"
    $rsLabels=@{'Get-RsInstalls'='RSA app installs and files';'Get-RsPrefetch'='Program-start records (Prefetch)';'Get-RsUserAssist'='Programs opened per user (UserAssist)';'Get-RsSrum'='App usage minute by minute (SRUM, largest step)';'Get-RsAppEvents'='RSA app event logs';'Get-RsNotifications'='Windows notifications';'Get-RsTimelineDb'='Windows Timeline / clipboard'};$rsNo=0
    foreach ($step in @('Get-RsInstalls','Get-RsPrefetch','Get-RsUserAssist','Get-RsSrum','Get-RsAppEvents','Get-RsNotifications','Get-RsTimelineDb')) {
        $rsNo++;Write-RarSub 'RSA authenticator review' (@(0,5,15,25,70,78,85)[$rsNo-1]) ($rsLabels[$step]+' ('+$rsNo+' of 8)')
        try { & $step } catch { $msg = "$step failed: $($_.Exception.Message)"; Write-RsLog $msg; $script:Rs.StepErrors += $msg }
    }
    Write-RarSub 'RSA authenticator review' 90 'Rating every bank sign-in (8 of 8)'
    try { Invoke-RsAssess -Bank $Bank -CorrRows $CorrelationRows -Timeline $Timeline } catch { $msg = "Rating failed: $($_.Exception.Message)"; Write-RsLog $msg; $script:Rs.StepErrors += $msg }
    try { Get-RsRemoteSessions -Timeline $Timeline } catch { $msg = "Remote session summary failed: $($_.Exception.Message)"; Write-RsLog $msg; $script:Rs.StepErrors += $msg }
    try { Export-RsAttackerMinutes -Bank $Bank -Timeline $Timeline } catch { $msg = "Attacker-minute export failed: $($_.Exception.Message)"; Write-RsLog $msg; $script:Rs.StepErrors += $msg }
    try { Get-RsQuestions } catch { $msg = "Questions failed: $($_.Exception.Message)"; Write-RsLog $msg; $script:Rs.StepErrors += $msg }
    $summary = [pscustomobject]@{ RsaInstalled = @($script:Rs.Installs | Where-Object { $_.Kind -in @('Store app','Installed program') }).Count
        PrefetchRuns = @($script:Rs.Prefetch).Count; RsaPrefetchRuns = @($script:Rs.Prefetch | Where-Object { $_.Executable -match '(?i)SECURID' }).Count
        SrumSlots = @($script:Rs.Srum).Count; SrumRsaSlots = @($script:Rs.SrumRsa).Count; SrumFrom = (Format-RsTime $script:Rs.SrumFrom); SrumTo = (Format-RsTime $script:Rs.SrumTo)
        RatedSignIns = @($script:Rs.Ratings).Count; Validation = $script:Rs.Validation; StepErrors = $script:Rs.StepErrors }
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $out 'summary.json') -Encoding UTF8
    return [pscustomobject]@{ Summary = $summary; Ratings = $script:Rs.Ratings; Questions = $script:Rs.Questions; Bursts = $script:Rs.Bursts; Installs = $script:Rs.Installs; Prefetch = @($script:Rs.Prefetch); UserAssist = @($script:Rs.UserAssist)
        Validation = $script:Rs.Validation; RsaRuns = @($script:Rs.Prefetch | Where-Object { $_.Executable -match '(?i)SECURID' }); Folder = $out; StepErrors = $script:Rs.StepErrors }
}

Export-ModuleMember -Function Invoke-RsaEvidence
