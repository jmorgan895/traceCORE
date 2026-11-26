# v5.5: read-only helpers for a toolkit that antivirus has blocked. Nothing here changes any security
# setting: the examiner decides in Windows Security (or their antivirus) whether to allow the toolkit.

function Get-V55DefenderState {
    $s=[pscustomobject]@{Available=$false;RealTime=$false;Detail=''}
    try{$mp=Get-MpComputerStatus -ErrorAction Stop;$s.Available=[bool]$mp.AMServiceEnabled;$s.RealTime=[bool]$mp.RealTimeProtectionEnabled;$s.Detail='Microsoft Defender service '+$(if($s.Available){'on'}else{'off'})+', real-time protection '+$(if($s.RealTime){'on'}else{'off'})}
    catch{$s.Detail='Microsoft Defender is not available: '+$_.Exception.Message}
    return $s
}

function Repair-V55ToolkitFiles {
    # Puts back toolkit files that are missing or changed, from Windows-Forensic-Tools-Bundle.zip next to
    # START-HERE.cmd (or one folder up). A file is only put back if its fingerprint matches the pinned list.
    # If antivirus is still blocking the file, it will remove it again - allow it in the antivirus first.
    param([string]$Root,[string]$Bundle)
    $zip=$null;foreach($z in @((Join-Path $Root 'tools\Windows-Forensic-Tools-Bundle.zip'),(Join-Path $Root 'Windows-Forensic-Tools-Bundle.zip'))){if(Test-Path -LiteralPath $z){$zip=$z;break}}
    $out=[pscustomobject]@{Zip=$zip;Repaired=@();NotRepaired=@()}
    $chk=Test-V5BundleFiles $Bundle
    $todo=@($chk.Problems | Where-Object {$_.Problem -ne 'Unexpected file'})
    if(-not $todo.Count){return $out}
    if(-not $zip){$out.NotRepaired=@($todo | ForEach-Object {$_.File+' (tools\Windows-Forensic-Tools-Bundle.zip is missing from the tool folder)'});return $out}
    $parsed=Get-Content -LiteralPath (Join-Path $Bundle 'Payload-SHA256.json') -Raw | ConvertFrom-Json;$rows=@($parsed);$pin=@{};foreach($r in $rows){$pin[([string]$r.Path).Replace('\','/').ToLowerInvariant()]=([string]$r.SHA256).ToUpperInvariant()}
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $za=[IO.Compression.ZipFile]::OpenRead($zip)
    try{
        foreach($t in $todo){
            $key=$t.File.Replace('\','/').ToLowerInvariant()
            $e=@($za.Entries | Where-Object {$n=$_.FullName.Replace('\','/').ToLowerInvariant();$n -eq $key -or $n.EndsWith('/'+$key)} | Select-Object -First 1)
            if(-not $e.Count){$out.NotRepaired+=($t.File+' (not in the ZIP)');continue}
            $tmp=Join-Path $env:TEMP ('rar55-'+[guid]::NewGuid().ToString('N'))
            try{
                [IO.Compression.ZipFileExtensions]::ExtractToFile($e[0],$tmp,$true)
                if((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash -ne $pin[$key]){$out.NotRepaired+=($t.File+' (the ZIP copy has a different fingerprint)');continue}
                $dest=Join-Path $Bundle $t.File;[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
                Copy-Item -LiteralPath $tmp -Destination $dest -Force -ErrorAction Stop
                if(Test-Path -LiteralPath $dest){$out.Repaired+=$t.File}else{$out.NotRepaired+=($t.File+' (removed again right away - antivirus is still blocking it)')}
            }catch{$out.NotRepaired+=($t.File+': '+$_.Exception.Message)}
            finally{Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
        }
    }finally{$za.Dispose()}
    return $out
}
