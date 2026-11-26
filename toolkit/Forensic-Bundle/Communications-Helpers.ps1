# MIT add-on. Discover/preserve local Outlook and Teams artifacts without launching apps.
function Find-CommunicationSources {
    param([string]$Profile,[string[]]$AdditionalMailbox=@())
    $result=New-Object 'System.Collections.Generic.List[object]';$seen=@{}
    foreach($pair in @(
        @('NewOutlook','AppData/Local/Microsoft/olk'),
        @('NewOutlook','AppData/Local/Packages/Microsoft.OutlookForWindows_8wekyb3d8bbwe'),
        @('TeamsClassic','AppData/Roaming/Microsoft/Teams'),
        @('TeamsNew','AppData/Local/Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams'),
        @('TeamsNew','AppData/Local/Microsoft/MSTeams')
    )){
        $p=Join-Path $Profile $pair[1];$result.Add([pscustomobject]@{Kind=$pair[0];OriginalPath=$p;Exists=[bool](Test-Path -LiteralPath $p -PathType Container);DiscoveryNote='Version-dependent local application data'})
    }
    # RAR 5.9 patch: classic PST/OST are read in place by the caller; skip copying them when asked.
    foreach($rel in @(if($env:RAR_SKIP_CLASSIC_OUTLOOK -eq '1'){}else{'AppData/Local/Microsoft/Outlook','Documents/Outlook Files'})){
        $p=Join-Path $Profile $rel
        if(Test-Path -LiteralPath $p -PathType Container){
            try{foreach($f in @(Get-ChildItem -LiteralPath $p -File -Force -ErrorAction Stop | Where-Object {$_.Extension -in @('.pst','.ost')})){
                if(-not $seen.ContainsKey($f.FullName)){$seen[$f.FullName]=$true;$result.Add([pscustomobject]@{Kind='ClassicOutlook';OriginalPath=$f.FullName;Exists=$true;DiscoveryNote='Default mailbox location; custom locations can be supplied separately'})}
            }}catch{$result.Add([pscustomobject]@{Kind='ClassicOutlook';OriginalPath=$p;Exists=$false;DiscoveryNote=('Discovery access failed: '+$_.Exception.Message)})}
        }else{$result.Add([pscustomobject]@{Kind='ClassicOutlook';OriginalPath=$p;Exists=$false;DiscoveryNote='Default mailbox location not found; custom/redirected locations may exist'})}
    }
    foreach($p in $AdditionalMailbox){if(-not $seen.ContainsKey($p)){$seen[$p]=$true;$result.Add([pscustomobject]@{Kind='ClassicOutlook';OriginalPath=$p;Exists=[bool](Test-Path -LiteralPath $p -PathType Leaf);DiscoveryNote='Operator-supplied acquired/local mailbox'})}}
    $result.ToArray()
}
function Copy-CommunicationSources {
    param([object[]]$Sources,[string]$CaseDirectory,[int]$MaxFiles=100000,[long]$MaxBytes=107374182400,[long]$MaxFileBytes=53687091200)
    $rows=New-Object 'System.Collections.Generic.List[object]';$index=New-Object 'System.Collections.Generic.List[object]';$total=0L;$files=0;$visited=0;$id=0
    [void](New-Item (Join-Path $CaseDirectory 'acquisition') -ItemType Directory -Force)
    foreach($s in $Sources){
        $id++;$sid='S{0:D3}' -f $id
        $r=[pscustomobject]@{Id=$sid;Kind=$s.Kind;OriginalPath=$s.OriginalPath;Path=('acquisition/'+$sid);Status='Not found';Detail=$s.DiscoveryNote;Files=0;Method='Live/local byte snapshot, not atomic';Errors=@()}
        $errs=New-Object 'System.Collections.Generic.List[string]'
        if(-not $s.Exists){$rows.Add($r);continue}
        try{
            if(-not(Test-BundleLocalPath $s.OriginalPath)){throw 'Nonlocal or redirected source rejected.'}
            $item=Get-Item -LiteralPath $s.OriginalPath -Force -ErrorAction Stop
            $destRoot=Join-Path $CaseDirectory $r.Path;[void](New-Item $destRoot -ItemType Directory)
            $queue=New-Object 'System.Collections.Generic.Stack[object]';$queue.Push($item)
            while($queue.Count){
                $entry=$queue.Pop();$visited++
                if($visited -gt $MaxFiles){$errs.Add('Global acquisition entry cap reached.');break}
                if(($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){$errs.Add('Link skipped: '+$entry.FullName);continue}
                if($entry.PSIsContainer){
                    try{foreach($child in @(Get-ChildItem -LiteralPath $entry.FullName -Force -ErrorAction Stop)){$queue.Push($child)}}catch{$errs.Add($_.Exception.Message)}
                    continue
                }
                if($files -ge $MaxFiles -or $total+$entry.Length -gt $MaxBytes){$errs.Add('Global file/byte acquisition cap reached; remaining source files not copied.');break}
                if($entry.Length -gt $MaxFileBytes){$errs.Add('File exceeds acquisition per-file cap: '+$entry.FullName);continue}
                $rel=if($item.PSIsContainer){$entry.FullName.Substring($item.FullName.TrimEnd('\','/').Length+1)}else{$entry.Name}
                $dest=Join-Path $destRoot $rel;[void](New-Item (Split-Path $dest -Parent) -ItemType Directory -Force)
                $beforeLength=$entry.Length;$beforeWrite=$entry.LastWriteTimeUtc;$inputStream=$null;$outputStream=$null
                try{
                    $inputStream=[IO.File]::Open($entry.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    $outputStream=[IO.File]::Open(($dest+'.partial'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                    $buffer=New-Object byte[] 1048576;$written=0L
                    while(($n=$inputStream.Read($buffer,0,$buffer.Length)) -gt 0){if($total+$n -gt $MaxBytes -or $written+$n -gt $MaxFileBytes){throw 'Growing source exceeded byte cap.'};$outputStream.Write($buffer,0,$n);$written+=$n;$total+=$n}
                    $outputStream.Dispose();$outputStream=$null;$inputStream.Dispose();$inputStream=$null
                    $after=Get-Item -LiteralPath $entry.FullName -Force
                    if($written -ne $beforeLength -or $after.Length -ne $beforeLength -or $after.LastWriteTimeUtc -ne $beforeWrite){throw 'Source changed during copy; partial bytes retained, excluded from analysis.'}
                    Move-Item -LiteralPath ($dest+'.partial') -Destination $dest
                    $hash=(Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash;$files++;$r.Files++
                    $index.Add([pscustomobject]@{SourceId=$sid;OriginalPath=$entry.FullName;AcquiredPath=$dest.Substring($CaseDirectory.Length+1);Bytes=$written;SHA256=$hash;SourceLastWriteUtc=$beforeWrite.ToString('o');Meaning='Byte-copy consistency check, not an atomic volume snapshot'})
                    if(-not $item.PSIsContainer){$r.Path=$dest.Substring($CaseDirectory.Length+1).Replace('\','/')}
                }catch{$errs.Add($entry.FullName+': '+$_.Exception.Message)}finally{if($outputStream){$outputStream.Dispose()};if($inputStream){$inputStream.Dispose()}}
            }
            $r.Status=if($r.Files -eq 0){'Unavailable or failed'}elseif($errs.Count){'Partial'}else{'Copied'}
        }catch{$errs.Add($_.Exception.Message);$r.Status='Unavailable or failed'}
        $r.Errors=$errs.ToArray();$r.Detail+='; '+($r.Errors -join '; ');$rows.Add($r)
    }
    ConvertTo-Json -InputObject $index.ToArray() -Depth 6 | Set-Content (Join-Path $CaseDirectory 'Acquisition-SHA256.json') -Encoding UTF8
    $index.ToArray() | Export-Csv (Join-Path $CaseDirectory 'Acquisition-SHA256.csv') -NoTypeInformation -Encoding UTF8
    $rows.ToArray()
}
function Test-CommunicationAcquisition {
    param([string]$CaseDirectory)
    $path=Join-Path $CaseDirectory 'Acquisition-SHA256.json'
    if(-not(Test-Path -LiteralPath $path)){throw 'Acquisition hash index is missing.'}
    $parsed=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json;$rows=@($parsed)  # 5.1 fix (JSON array unrolling)
    foreach($r in $rows){
        if($null -eq $r){continue}
        $rel=[string]$r.AcquiredPath
        if([IO.Path]::IsPathRooted($rel) -or $rel -match '(^|[\\/])\.\.([\\/]|$)' -or $rel -match ':'){throw 'Unsafe acquisition hash path.'}
        $f=Join-Path $CaseDirectory $rel
        if(-not(Test-BundleWithin $f (Join-Path $CaseDirectory 'acquisition')) -or -not(Test-BundleLocalPath $f)){throw 'Acquisition path is outside the local evidence root or linked.'}
        if(-not(Test-Path -LiteralPath $f -PathType Leaf) -or (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash -ne $r.SHA256){throw ('Acquired file changed or missing: '+$rel)}
    }
}
