# traceCORE 7.5 - artifact definitions (the registry): which pack is in use, its check, and pinning it to a case.
#
#   artifacts\artifacts-pack.json        the pack shipped with this build (checked with the app's own files)
#   definitions\artifacts\artifacts-pack.json  a newer pack fetched as a part of the signed update manifest
#   artifacts\tcdefs.py                  validator and checker (Python standard library), used by the build and here
#
# A pack is data: where evidence is and how it may be read. A newer pack never changes a case already in progress:
# the first time a case uses definitions, its version and hashes are written to definitions-pin.json in the case
# folder and to the custody log, and that case keeps using them.
# Needs V72-Mail.ps1 (Get-TcPython) and V74-Custody.ps1 (Add-TcCustody).

$script:TcDefHere=$(if($PSScriptRoot){$PSScriptRoot}else{[IO.Path]::GetDirectoryName($PSCommandPath)})
$script:TcDefCache=$null

function Get-TcDefRoot {if($env:RAR_ROOT -and (Test-Path -LiteralPath $env:RAR_ROOT)){return $env:RAR_ROOT};return $script:TcDefHere}
function Get-TcDefSha256 {param([string]$Path) $s=[Security.Cryptography.SHA256]::Create();$f=[IO.File]::OpenRead($Path);try{return ([BitConverter]::ToString($s.ComputeHash($f))).Replace('-','').ToLowerInvariant()}finally{$f.Dispose();$s.Dispose()}}
function Invoke-TcDefTool {
    # Runs tcdefs.py with fixed arguments and returns its last output line parsed as JSON (or $null).
    param([string[]]$Arguments)
    $py=$null;try{$py=Get-TcPython}catch{};if(-not $py){return $null}
    $tool=Join-Path (Get-TcDefRoot) 'artifacts\tcdefs.py'
    if(-not (Test-Path -LiteralPath $tool)){$tool=Join-Path (Get-TcDefRoot) 'artifacts/tcdefs.py'}
    $info=New-Object System.Diagnostics.ProcessStartInfo;$info.FileName=$py
    $info.Arguments=((@('-B','-s','-I',$tool)+$Arguments | ForEach-Object {'"'+([string]$_).Replace('"','\"')+'"'}) -join ' ')   # PowerShell 5.1 has no ArgumentList
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8
    $p=[System.Diagnostics.Process]::Start($info);$out=$p.StandardOutput.ReadToEnd();[void]$p.StandardError.ReadToEnd();$p.WaitForExit()
    $last=@($out -split "`r?`n" | Where-Object {$_.Trim()} | Select-Object -Last 1)
    if(-not $last.Count){return $null};try{return ($last[0] | ConvertFrom-Json)}catch{return $null}
}
function Get-TcArtifactPackFile {
    # The pack in use: a fetched one when it is newer and passes the check, otherwise the one shipped with this build.
    $root=Get-TcDefRoot
    $base=Join-Path $root 'artifacts\artifacts-pack.json';if(-not (Test-Path -LiteralPath $base)){$base=Join-Path $root 'artifacts/artifacts-pack.json'}
    $dl=Join-Path $root 'definitions\artifacts\artifacts-pack.json';if(-not (Test-Path -LiteralPath $dl)){$dl=Join-Path $root 'definitions/artifacts/artifacts-pack.json'}
    $pick=[pscustomobject]@{Path=$base;Source='bundled'}
    if(Test-Path -LiteralPath $dl){
        try{
            $bv=[string](Get-Content -LiteralPath $base -TotalCount 6 -ErrorAction Stop | Select-String '"Version"' | Select-Object -First 1)
            $v=Invoke-TcDefTool @('verify',$dl)
            if($null -ne $v -and $v.Ok -and [string]$v.Version -gt (($bv -replace '.*"Version":\s*"([^"]*)".*','$1'))){$pick=[pscustomobject]@{Path=$dl;Source='fetched'}}
        }catch{}
    }
    return $pick
}
function Get-TcArtifactPack {
    # The pack's identity (no definitions): Version, Count, ContentSha256, FileSha256, Summary, Source, Path.
    $f=Get-TcArtifactPackFile
    if(-not (Test-Path -LiteralPath $f.Path)){return $null}
    $fs=Get-TcDefSha256 $f.Path
    if($script:TcDefCache -and $script:TcDefCache.FileSha256 -eq $fs){return $script:TcDefCache}
    $j=[IO.File]::ReadAllText($f.Path) | ConvertFrom-Json
    if([string]$j.Kind -ne 'traceCORE artifact definitions'){throw 'The artifact definitions file is not a traceCORE pack.'}
    $script:TcDefCache=[pscustomobject]@{Version=[string]$j.Version;Count=[int]$j.Count;ContentSha256=[string]$j.ContentSha256;FileSha256=$fs;Summary=$j.Summary;Sources=@($j.Sources);Source=$f.Source;Path=$f.Path}
    return $script:TcDefCache
}
function Get-TcDefinitionPin {param([string]$Dir) $p=Join-Path $Dir 'definitions-pin.json';if(-not (Test-Path -LiteralPath $p)){return $null};try{return ([IO.File]::ReadAllText($p) | ConvertFrom-Json)}catch{return $null}}
function Add-TcDefinitionPin {
    # Pins the definitions in use to a case (once). Later packs do not change it; the pin is kept and reported.
    param([string]$Dir,[string]$Why='')
    if(-not $Dir -or -not (Test-Path -LiteralPath $Dir)){return $null}
    $old=Get-TcDefinitionPin $Dir;if($null -ne $old){return $old}
    $k=Get-TcArtifactPack;if($null -eq $k){return $null}
    $pin=[pscustomobject]@{Kind='traceCORE definitions pin';Version=$k.Version;Count=$k.Count;ContentSha256=$k.ContentSha256;FileSha256=$k.FileSha256;Source=$k.Source
        PinnedUtc=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+' UTC';Why=$Why}
    $tmp=Join-Path $Dir ('definitions-pin.json.'+[guid]::NewGuid().ToString('N')+'.tmp')
    [IO.File]::WriteAllText($tmp,(ConvertTo-Json -InputObject $pin),(New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination (Join-Path $Dir 'definitions-pin.json')
    if(Get-Command Add-TcCustody -ErrorAction SilentlyContinue){[void](Add-TcCustody $Dir 'Definitions pinned' ('artifact definitions '+$k.Version+' ('+$k.Count+', content SHA-256 '+$k.ContentSha256+')') $Why)}
    return $pin
}
function Get-UiArtifactsInfo {
    # For the screen and Diagnostics: the pack in use and, when Python is available, its full check.
    $k=Get-TcArtifactPack;if($null -eq $k){return [pscustomobject]@{Available=$false}}
    $v=Invoke-TcDefTool @('verify',$k.Path)
    return [pscustomobject]@{Available=$true;Version=$k.Version;Count=$k.Count;ContentSha256=$k.ContentSha256;FileSha256=$k.FileSha256;Summary=$k.Summary;Source=$k.Source
        Checked=$(if($null -eq $v){'not checked (Python not available)'}elseif($v.Ok){'ok'}else{'FAILED: '+[string]$v.Problems+' problem(s)'})}
}
function Invoke-UiArtifactsUpdate {
    # Fetches a newer pack only as a part of the newest signed release (update.json + Ed25519). Never unsigned.
    # Cases already pinned keep their pin; only cases that pin after this use the new pack.
    $haveKey=$false;if(Get-Command Get-TcUpdateKeyInfo -ErrorAction SilentlyContinue){$haveKey=(Get-TcUpdateKeyInfo).Present}
    if(-not $haveKey){throw 'This build has no update key, so definitions cannot be checked and are not fetched.'}
    $d=Join-Path (Get-TcDefRoot) 'definitions\artifacts';[void](New-Item -ItemType Directory -Force -Path $d)
    $tmp=Join-Path $d ('artifacts-pack.json.'+[guid]::NewGuid().ToString('N')+'.new')
    try{
        $r=Invoke-TcMailEngine -Arguments @('part-fetch','--repo','jmorgan895/traceCORE','--id','artifacts','--out',$tmp) -TimeoutSec 90 | ConvertFrom-Json
        if(-not $r.Ok){throw ('Definitions update refused: '+$(if([string]$r.Message){[string]$r.Message}else{'no signed release with definitions yet.'}))}
        $v=Invoke-TcDefTool @('verify',$tmp)
        if($null -eq $v -or -not $v.Ok){throw 'The fetched definitions failed the check; nothing was changed.'}
        $cur=Get-TcArtifactPack
        if($null -ne $cur -and [string]$v.Version -le [string]$cur.Version){return [pscustomobject]@{Updated=$false;Version=$cur.Version;Note='Already up to date.'}}
        Move-Item -LiteralPath $tmp -Destination (Join-Path $d 'artifacts-pack.json') -Force;$script:TcDefCache=$null
        if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Definitions' ('Artifact definitions updated to '+[string]$v.Version)}
        return [pscustomobject]@{Updated=$true;Version=[string]$v.Version;Note=('Signed by Elemental Enterprise ('+[string]$r.KeyId+'), release '+[string]$r.Release+'. Cases already pinned keep their definitions.')}
    }finally{Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
}
