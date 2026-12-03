# traceCORE 7.2 - evidence packing for the flash drive.
# Evidence is compressed as the run goes: each part (raw copies, recovered files, the rest of the collection) is
# fingerprinted (SHA-256) while it is written into its own ZIP, the ZIP is read back and every file's fingerprint
# checked, and only then are the loose copies removed. The readable reports stay outside the ZIPs.
# Every file is listed in evidence-SHA256.csv next to the ZIPs (part, ZIP, path, size, SHA-256, last written).
# ZIPs use standard Deflate (Zip64 for large files), so Windows Explorer and any ZIP tool can open them.

Set-StrictMode -Version 2.0

function Get-TcFreeBytes {
    param([string]$Path)
    try{return (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Path)))).AvailableFreeSpace}catch{return -1L}
}
function Get-TcDriveFormat {
    param([string]$Path)
    try{return [string](New-Object IO.DriveInfo ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Path)))).DriveFormat}catch{return ''}
}

function Test-TcPackSourcePath {
    param([string]$Root,[string]$Path)
    $base=[IO.Path]::GetFullPath($Root).TrimEnd('\','/');$full=[IO.Path]::GetFullPath($Path)
    $comparison=[StringComparison]::Ordinal
    if([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT){$comparison=[StringComparison]::OrdinalIgnoreCase}
    if(-not ($full.Equals($base,$comparison) -or $full.StartsWith($base+[IO.Path]::DirectorySeparatorChar,$comparison))){return $false}
    $cursor=$full
    while($cursor -and $cursor.Length -ge $base.Length){
        $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){return $false}
        if($cursor.Equals($base,$comparison)){break};$cursor=Split-Path $cursor -Parent
    }
    return $true
}

function Add-TcEvidencePart {
    # CaseFolder: where the ZIPs and evidence-SHA256.csv go. EvidenceRoot: the run's evidence folder; paths inside
    # the ZIP are <evidence folder name>/<path below it>, so unpacking every part rebuilds the original folder.
    # Paths: files or folders (below EvidenceRoot) to pack. Returns what happened; never throws for a failed part.
    param([string]$CaseFolder,[string]$EvidenceRoot,[string]$Part,[string[]]$Paths,[string]$Step='',[switch]$KeepLoose)
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $res=[pscustomobject]@{Part=$Part;Zip='';Files=0;Bytes=0L;ZipBytes=0L;Verified=$false;Removed=0;Error=''}
    $root=[IO.Path]::GetFullPath($EvidenceRoot).TrimEnd('\','/')
    $leaf=Split-Path $root -Leaf
    $files=New-Object 'System.Collections.Generic.List[IO.FileInfo]'
    $pathComparer=[StringComparer]::Ordinal
    if([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT){$pathComparer=[StringComparer]::OrdinalIgnoreCase}
    $seenFiles=New-Object 'System.Collections.Generic.HashSet[string]' $pathComparer
    try{foreach($p in @($Paths)){
        if(-not $p){continue}
        $full=if([IO.Path]::IsPathRooted($p)){$p}else{Join-Path $root $p}
        if(-not (Test-TcPackSourcePath $root $full)){throw 'Evidence paths must remain below their root without redirected links.'}
        $found=New-Object 'System.Collections.Generic.List[object]'
        if(Test-Path -LiteralPath $full -PathType Container){
            $folders=New-Object 'System.Collections.Generic.Stack[string]';$folders.Push($full)
            while($folders.Count){foreach($entry in @(Get-ChildItem -LiteralPath $folders.Pop() -Force -ErrorAction Stop)){
                if(($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Redirected evidence path encountered; no package was completed.'}
                if($entry.PSIsContainer){$folders.Push($entry.FullName)}else{$found.Add($entry)}
            }}
        }
        elseif(Test-Path -LiteralPath $full -PathType Leaf){$found=@(Get-Item -LiteralPath $full -Force -ErrorAction Stop)}
        foreach($f in $found){
            if(-not (Test-TcPackSourcePath $root $f.FullName)){throw 'Redirected evidence path encountered; no package was completed.'}
            if($seenFiles.Add($f.FullName)){$files.Add($f)}
        }
    }}catch{$res.Error=$_.Exception.Message;return $res}
    if(-not $files.Count){return $res}
    # Step logs stay readable outside the ZIP (run-logs\), so Diagnostics can include them; they are also packed.
    $logNames=@('RunLog.txt','stage-errors.json','module-status.csv','collection.log','packing-log.txt','toolkit-integrity-problems.csv','toolkit-antivirus-detections.csv')
    foreach($f in $files){if($logNames -contains $f.Name -or $f.Name -like '*-errors*.json'){try{$ld=Join-Path $CaseFolder 'run-logs';[void](New-Item -ItemType Directory -Force -Path $ld);Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $ld (($f.FullName.Substring($root.Length).TrimStart('\','/')) -replace '[\\/]','_')) -Force}catch{}}}
    foreach($f in $files){$res.Bytes+=$f.Length}
    $res.Files=$files.Count
    $n=@(Get-ChildItem -LiteralPath $CaseFolder -File -Filter 'Evidence-*.zip' -ErrorAction SilentlyContinue).Count+1
    $safe=($Part -replace '[^A-Za-z0-9\-]+','-').Trim('-').ToLowerInvariant()
    $zip=Join-Path $CaseFolder ('Evidence-{0:00}-{1}.zip' -f $n,$safe)
    $res.Zip=Split-Path $zip -Leaf
    $manifest=Join-Path $CaseFolder 'evidence-SHA256.csv'
    $rows=New-Object 'System.Collections.Generic.List[object]'
    $buf=New-Object byte[] (1MB)
    $done=0L;$k=0
    try{
        $zs=[IO.File]::Open($zip,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try{
            $ar=New-Object IO.Compression.ZipArchive($zs,[IO.Compression.ZipArchiveMode]::Create)
            try{
                foreach($f in $files){
                    $k++
                    $rel=$f.FullName.Substring($root.Length).TrimStart('\','/') -replace '\\','/'
                    $name=$leaf+'/'+$rel
                    $e=$ar.CreateEntry($name,[IO.Compression.CompressionLevel]::Optimal)
                    try{$e.LastWriteTime=New-Object DateTimeOffset($f.LastWriteTime)}catch{}
                    $sha=[Security.Cryptography.SHA256]::Create()
                    $in=New-Object IO.FileStream($f.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete),1MB)
                    try{
                        $out=$e.Open()
                        try{
                            $tick=0
                            while(($r=$in.Read($buf,0,$buf.Length)) -gt 0){
                                [void]$sha.TransformBlock($buf,0,$r,$null,0);$out.Write($buf,0,$r);$done+=$r
                                # 7.2.1: a 1 GB file table used to show no movement at all while it compressed
                                if($Step -and ((++$tick) % 64 -eq 0)){try{Set-CaseStepPercent $Step ([Math]::Min(80,80.0*$done/[Math]::Max([long]1,[long]$res.Bytes))) ('Compressing '+$f.Name+': '+[math]::Round($done/1MB)+' of '+[math]::Round($res.Bytes/1MB)+' MB')}catch{}}
                            }
                        }finally{$out.Dispose()}
                    }finally{$in.Dispose()}
                    [void]$sha.TransformFinalBlock($buf,0,0)
                    $h=([BitConverter]::ToString($sha.Hash) -replace '-','');$sha.Dispose()
                    $rows.Add([pscustomobject]@{Part=$Part;Zip=$res.Zip;Path=$name;Bytes=$f.Length;SHA256=$h;LastWriteUtc=$f.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')})
                    if($Step -and (Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue) -and ($k % 25 -eq 0 -or $f.Length -gt 100MB)){
                        try{Set-CaseStepPercent $Step ([Math]::Min(80,80.0*$done/[Math]::Max([long]1,[long]$res.Bytes))) ('Compressing '+$Part+': '+$k+' of '+$files.Count+' files, '+[math]::Round($done/1MB)+' of '+[math]::Round($res.Bytes/1MB)+' MB')}catch{}
                    }
                }
            }finally{$ar.Dispose()}
        }finally{$zs.Dispose()}
        # Read the ZIP back and check every file's fingerprint before anything loose is removed.
        if($Step -and (Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue)){try{Set-CaseStepPercent $Step 85 ('Checking '+$res.Zip+' against the fingerprints')}catch{}}
        $want=@{};foreach($x in $rows){$want[$x.Path]=$x.SHA256}
        $za=[IO.Compression.ZipFile]::OpenRead($zip)
        try{
            $seen=0
            foreach($e in $za.Entries){
                if(-not $want.ContainsKey($e.FullName)){throw ('Unexpected entry in the ZIP: '+$e.FullName)}
                if($Step){try{Set-CaseStepPercent $Step (85+[Math]::Min(14,14.0*$seen/[Math]::Max(1,$rows.Count))) ('Checking '+$e.Name+' ('+($seen+1)+' of '+$rows.Count+')')}catch{}}
                $sha=[Security.Cryptography.SHA256]::Create();$s=$e.Open()
                try{$h=([BitConverter]::ToString($sha.ComputeHash($s)) -replace '-','')}finally{$s.Dispose();$sha.Dispose()}
                if($h -ne $want[$e.FullName]){throw ('Fingerprint check failed for '+$e.FullName)}
                $seen++
            }
            if($seen -ne $rows.Count){throw ('The ZIP holds '+$seen+' files; '+$rows.Count+' were written.')}
        }finally{$za.Dispose()}
        $res.Verified=$true
        $res.ZipBytes=(Get-Item -LiteralPath $zip).Length
        $zh=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        [IO.File]::WriteAllText($zip+'.sha256',($zh+' *'+$res.Zip+"`r`n"),(New-Object Text.ASCIIEncoding))
        $new=-not (Test-Path -LiteralPath $manifest)
        $lines=New-Object 'System.Collections.Generic.List[string]'
        if($new){$lines.Add('"Part","Zip","Path","Bytes","SHA256","LastWriteUtc"')}
        foreach($x in $rows){$lines.Add(('"{0}","{1}","{2}","{3}","{4}","{5}"' -f $x.Part,$x.Zip,($x.Path -replace '"','""'),$x.Bytes,$x.SHA256,$x.LastWriteUtc))}
        [IO.File]::AppendAllText($manifest,(($lines -join "`r`n")+"`r`n"),(New-Object Text.UTF8Encoding $false))
        if(-not $KeepLoose){
            foreach($f in $files){try{Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop;$res.Removed++}catch{}}
            foreach($p in @($Paths)){
                $full=if([IO.Path]::IsPathRooted($p)){$p}else{Join-Path $root $p}
                if(Test-Path -LiteralPath $full -PathType Container){
                    foreach($d in @(Get-ChildItem -LiteralPath $full -Recurse -Directory -Force -ErrorAction SilentlyContinue | Sort-Object {$_.FullName.Length} -Descending)){if(-not @(Get-ChildItem -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue).Count){Remove-Item -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue}}
                    if(-not @(Get-ChildItem -LiteralPath $full -Force -ErrorAction SilentlyContinue).Count){Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue}
                }
            }
        }
    }catch{
        if(Get-Command Write-RarError -ErrorAction SilentlyContinue){Write-RarError $_ ('Packing '+$Part) $true}
        $res.Error=$_.Exception.Message
        $res.Verified=$false
        # A failed part leaves the loose files exactly as they were; the half-written ZIP is removed.
        try{if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue}}catch{}
        $res.Zip=''
    }
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog $(if($res.Error){'Warn'}else{'Info'}) 'Packing' ('Packed '+$Part+': '+$res.Files+' files, '+[math]::Round($res.Bytes/1MB,1)+' MB -> '+[math]::Round($res.ZipBytes/1MB,1)+' MB; verified '+$res.Verified+'; loose removed '+$res.Removed+$(if($res.Error){'; kept loose: '+$res.Error}else{''})) @{Zip=$res.Zip;Free=(Get-TcFreeBytes $CaseFolder)}}
    return $res
}

function Find-TcEvidenceZips {
    # The ZIPs that hold a run: next to its evidence folder (the case folder) or inside the folder given.
    param([string]$Folder)
    $out=@()
    foreach($d in @($Folder,(Split-Path $Folder -Parent))){
        if($d -and (Test-Path -LiteralPath $d -PathType Container)){$out+=@(Get-ChildItem -LiteralPath $d -File -Filter 'Evidence-*.zip' -ErrorAction SilentlyContinue)}
        if($out.Count){break}
    }
    return @($out | Sort-Object Name)
}

function Test-TcRunFolder {
    # True when the folder is (or holds) an incident trace run, loose or packed.
    param([string]$Folder)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if(Test-Path -LiteralPath (Join-Path $Folder 'events.csv')){return $true}
    foreach($z in @(Find-TcEvidenceZips $Folder)){
        try{$za=[IO.Compression.ZipFile]::OpenRead($z.FullName);try{if(@($za.Entries | Where-Object {$_.FullName -match '^(IncidentTrace|RemoteAccess)_[^/]+/events\.csv$'}).Count){return $true}}finally{$za.Dispose()}}catch{}
    }
    return $false
}

function Open-TcRunForReading {
    # Gives a folder the case timeline can read. A loose run is used as it is. A packed run is unpacked (only the
    # parts the case timeline reads) into a temporary folder on the tool drive; Close-TcRunForReading removes it.
    param([string]$Run,[string[]]$Wanted=@('events.csv','metadata.json','bank-correlation-v4/','rsa-authenticator-v4.5/','deleted-files-v7.2/','security-software-v7.2/'))
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if(Test-Path -LiteralPath (Join-Path $Run 'events.csv')){return [pscustomobject]@{Path=$Run;Temp=''}}
    $zips=@(Find-TcEvidenceZips $Run)
    if(-not $zips.Count){return [pscustomobject]@{Path=$Run;Temp=''}}
    $base=if($env:RAR_TMP){$env:RAR_TMP}elseif($env:RAR_DATA){Join-Path $env:RAR_DATA 'Reports\_temp'}elseif($env:RAR_ROOT){Join-Path $env:RAR_ROOT 'Reports\_temp'}else{[IO.Path]::GetTempPath()}
    $tmp=Join-Path $base ('read_'+[guid]::NewGuid().ToString('N').Substring(0,8))
    [void](New-Item -ItemType Directory -Force -Path $tmp)
    $leafWanted=$(if(Test-Path -LiteralPath $Run -PathType Container){if((Split-Path $Run -Leaf) -match '^(IncidentTrace|RemoteAccess)_'){Split-Path $Run -Leaf}else{''}}else{Split-Path $Run -Leaf})
    $runLeaf=''
    foreach($z in $zips){
        $za=[IO.Compression.ZipFile]::OpenRead($z.FullName)
        try{
            foreach($e in $za.Entries){
                if(-not $e.Name){continue}
                $parts=$e.FullName -split '/',2;if($parts.Count -lt 2){continue}
                if($parts[0] -notmatch '^(IncidentTrace|RemoteAccess)_'){continue}
                if($leafWanted -and $parts[0] -ne $leafWanted){continue}
                $ok=$false;foreach($w in $Wanted){if($w.EndsWith('/')){if($parts[1].StartsWith($w,[StringComparison]::OrdinalIgnoreCase)){$ok=$true}}elseif($parts[1] -ieq $w){$ok=$true}}
                if(-not $ok){continue}
                $runLeaf=$parts[0]
                $dest=Join-Path $tmp ($e.FullName -replace '/','\')
                [void](New-Item -ItemType Directory -Force -Path (Split-Path $dest -Parent))
                [IO.Compression.ZipFileExtensions]::ExtractToFile($e,$dest,$true)
            }
        }finally{$za.Dispose()}
    }
    if(-not $runLeaf){return [pscustomobject]@{Path=$Run;Temp=$tmp}}
    return [pscustomobject]@{Path=(Join-Path $tmp $runLeaf);Temp=$tmp}
}
function Close-TcRunForReading {
    param($Opened)
    if($Opened -and $Opened.Temp -and (Test-Path -LiteralPath $Opened.Temp)){try{Remove-Item -LiteralPath $Opened.Temp -Recurse -Force -ErrorAction SilentlyContinue}catch{}}
}

function Get-TcPackRequested {
    # True when the incident trace was started from the wizard with "Compress and seal evidence" on.
    param($Options)
    try{
        $p=if($Options -and $Options.PSObject.Properties['CaseRequestPath']){[string]$Options.CaseRequestPath}else{''}
        if(-not $p -or -not (Test-Path -LiteralPath $p)){return $false}
        $q=Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
        return [bool]($q.PSObject.Properties['CreatePackage'] -and $q.CreatePackage)
    }catch{return $false}
}
function Invoke-TcPackDuringRun {
    # Packs part of the evidence while the run is still going (big raw copies once the steps that read them are done),
    # so the flash drive never has to hold them loose and compressed at the same time for long.
    param([string]$Folder,$Options,[string]$Part,[string[]]$Paths,[string]$Step='')
    $sp=($Step -and (Get-Command Set-CaseProgress -ErrorAction SilentlyContinue))
    if(-not (Get-TcPackRequested $Options)){if($sp){Set-CaseProgress $Step 'Skipped' 'No evidence package was asked for in this case.'};return $null}
    $have=@($Paths | Where-Object {Test-Path -LiteralPath (Join-Path $Folder $_)})
    if(-not $have.Count){if($sp){Set-CaseProgress $Step 'Skipped' 'Nothing to compress.'};return $null}
    if($sp){Set-CaseProgress $Step 'Running'}
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Packing' ('Packing '+$Part+' started')}
    $r=Add-TcEvidencePart -CaseFolder (Split-Path $Folder -Parent) -EvidenceRoot $Folder -Part $Part -Paths $have -Step $Step
    if($sp){if($r.Error){Set-CaseProgress $Step 'Partial' ('Not compressed; the files were kept as they are: '+$r.Error)}else{Set-CaseProgress $Step 'Done' ([string]$r.Files+' files, '+[math]::Round($r.Bytes/1MB)+' MB -> '+$r.Zip+' '+[math]::Round($r.ZipBytes/1MB)+' MB, every file checked')}}
    $line=('PACK '+$Part+': '+$r.Files+' files, '+[math]::Round($r.Bytes/1MB,1)+' MB -> '+$r.Zip+' '+[math]::Round($r.ZipBytes/1MB,1)+' MB; verified '+$r.Verified+'; loose copies removed '+$r.Removed+$(if($r.Error){'; ERROR '+$r.Error}else{''}))
    try{Add-Content -LiteralPath (Join-Path $Folder 'packing-log.txt') -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+'  '+$line) -Encoding UTF8}catch{}
    return $r
}
