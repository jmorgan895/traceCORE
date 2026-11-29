# traceCORE 7.5 - portable evidence exchange: write a package from a run, verify packages and evidence packs, import a
# verified package into a case, and one writer per case at a time.
#   exchange\tcx.py   the package format, writer and verifier (Python standard library; the same on every OS)
# A package is checked before anything is copied, copied into a staging folder, checked again there, and only then
# renamed into the case's runs folder (an interrupted import leaves no half-imported run). Its manifest SHA-256 goes
# into the case's custody log: that entry, kept outside the package, is the anchor if the package is replaced later.
# Needs V72-Mail.ps1 (Get-TcPython), V74-Custody.ps1 (Add-TcCustody).

$script:TcxHere=$(if($PSScriptRoot){$PSScriptRoot}else{[IO.Path]::GetDirectoryName($PSCommandPath)})
function Get-TcxRoot {if($env:RAR_ROOT -and (Test-Path -LiteralPath (Join-Path $env:RAR_ROOT 'exchange'))){return $env:RAR_ROOT};return $script:TcxHere}

function Invoke-TcxTool {
    # Runs tcx.py with fixed arguments; returns the last output line parsed as JSON. Throws when Python is missing.
    param([string[]]$Arguments,[int]$TimeoutSec=3600)
    $py=$null;try{$py=Get-TcPython}catch{};if(-not $py){throw 'Python is not available on this drive, so packages cannot be checked.'}
    $tool=Join-Path (Join-Path (Get-TcxRoot) 'exchange') 'tcx.py'
    $info=New-Object System.Diagnostics.ProcessStartInfo;$info.FileName=$py
    $info.Arguments=((@('-B','-s','-I',$tool)+$Arguments | ForEach-Object {'"'+([string]$_).Replace('"','\"')+'"'}) -join ' ')   # PowerShell 5.1 has no ArgumentList
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8;$info.StandardErrorEncoding=[Text.Encoding]::UTF8
    $p=[System.Diagnostics.Process]::Start($info);$eTask=$p.StandardError.ReadToEndAsync();$out=$p.StandardOutput.ReadToEnd()
    if(-not $p.WaitForExit($TimeoutSec*1000)){try{$p.Kill()}catch{};throw 'The package check took too long and was stopped.'}
    $err=$eTask.Result
    $last=@($out -split "`r?`n" | Where-Object {$_.Trim()} | Select-Object -Last 1)
    if(-not $last.Count){throw ('The package tool gave no answer. '+(@($err -split "`r?`n" | Where-Object {$_.Trim()} | Select-Object -Last 1) -join ''))}
    try{return ($last[0] | ConvertFrom-Json)}catch{throw ('The package tool said: '+$last[0])}
}
function Test-TcPackage {
    # Verifies an exchange package (folder or zip) or a 7.4 evidence pack folder. Never changes it.
    param([string]$Path)
    if(-not $Path -or -not (Test-Path -LiteralPath $Path)){throw 'That file or folder does not exist.'}
    return (Invoke-TcxTool @('verify',(Resolve-Path -LiteralPath $Path).ProviderPath))
}

# ---------------------------------------------------------------- one writer per case
function Get-TcCaseLockPath {param([string]$Dir) return (Join-Path $Dir 'case.lock')}
function Enter-TcCaseLock {
    # Takes the case for one change (import, timeline build). Another live holder blocks with a plain reason. A lock
    # left by a session that ended (same computer, process gone) or older than 12 hours is released and logged.
    param([string]$Dir,[string]$What)
    $lp=Get-TcCaseLockPath $Dir;$me=[pscustomobject]@{Computer=[string]$env:COMPUTERNAME;User=[Environment]::UserName;Pid=$PID;What=$What;SinceUtc=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+' UTC';Token=[guid]::NewGuid().ToString('N')}
    for($try=0;$try -lt 2;$try++){
        try{
            $fs=New-Object IO.FileStream($lp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$b=(New-Object Text.UTF8Encoding $false).GetBytes((ConvertTo-Json -InputObject $me -Compress));$fs.Write($b,0,$b.Length)}finally{$fs.Dispose()}
            return $me
        }catch [IO.IOException]{
            if(-not (Test-Path -LiteralPath $lp)){continue}
            $h=$null;try{$h=[IO.File]::ReadAllText($lp) | ConvertFrom-Json}catch{}
            $stale=$false;$why=''
            if($null -eq $h){$stale=$true;$why='unreadable lock'}
            else{
                $age=(Get-Date)-(Get-Item -LiteralPath $lp).LastWriteTime
                if([string]$h.Computer -eq [string]$env:COMPUTERNAME -and -not (Get-Process -Id ([int]$h.Pid) -ErrorAction SilentlyContinue)){$stale=$true;$why='the session that held it has ended'}
                elseif($age.TotalHours -ge 12){$stale=$true;$why=('held for '+[int]$age.TotalHours+' hours')}
            }
            if(-not $stale){throw ('This case is being changed by '+[string]$h.User+' on '+[string]$h.Computer+' ('+[string]$h.What+', since '+[string]$h.SinceUtc+'). Try again when that has finished.')}
            $keep=$lp+'.released-'+(Get-Date).ToString('yyyyMMdd-HHmmss');Move-Item -LiteralPath $lp -Destination $keep -Force
            if(Get-Command Add-TcCustody -ErrorAction SilentlyContinue){[void](Add-TcCustody $Dir 'Stale case lock released' ($(if($null -ne $h){[string]$h.What+' by '+[string]$h.User+' on '+[string]$h.Computer}else{'case.lock'})) $why)}
        }
    }
    throw 'The case lock could not be taken.'
}
function Exit-TcCaseLock {
    param([string]$Dir,$Lock)
    $lp=Get-TcCaseLockPath $Dir;if($null -eq $Lock -or -not (Test-Path -LiteralPath $lp)){return}
    try{$h=[IO.File]::ReadAllText($lp) | ConvertFrom-Json;if([string]$h.Token -eq [string]$Lock.Token){Remove-Item -LiteralPath $lp -Force}}catch{}
}

# ---------------------------------------------------------------- import
function Set-TcTreeReadOnly {param([string]$Dir) foreach($f in @(Get-ChildItem -LiteralPath $Dir -Recurse -File -Force)){try{$f.IsReadOnly=$true}catch{}}}
function Import-TcPackage {
    # Verifies, stages, verifies the copy, and renames it into <case>\runs. Refuses a package already in this case.
    param([string]$CaseDir,[string]$Path)
    if(-not (Test-Path -LiteralPath $CaseDir)){throw 'The case folder does not exist.'}
    $v=Test-TcPackage $Path
    if([string]$v.Kind -ne 'exchange package'){throw ('This is '+$(if($v.Kind){'an '+[string]$v.Kind}else{'not a package'})+'. Only exchange packages can be added to a case; use Verify to check an evidence pack.')}
    if(-not $v.Ok){$n=@($v.Problems).Count;throw ('The package did not verify ('+$n+' problem'+$(if($n -ne 1){'s'}else{''})+'): '+((@($v.Problems) | Select-Object -First 3 | ForEach-Object {[string]$_.Item+': '+[string]$_.Text}) -join '; ')+'. Nothing was copied.')}
    $runs=Join-Path $CaseDir 'runs';[void](New-Item -ItemType Directory -Force -Path $runs)
    foreach($d in @(Get-ChildItem -LiteralPath $runs -Directory -ErrorAction SilentlyContinue)){
        $mf=Join-Path $d.FullName 'manifest.json'
        $have='';if(Test-Path -LiteralPath $mf){try{$have=[string](([IO.File]::ReadAllText($mf) | ConvertFrom-Json).PackageId)}catch{}}
        if($have -and $have -eq [string]$v.PackageId){throw ('This package is already in the case ('+$d.Name+').')}
    }
    $lock=Enter-TcCaseLock $CaseDir 'adding an exchange package'
    try{
        $st=[string]$v.Acquisition.StartUtc;$stamp=(Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmm')
        if($st -match '^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d)'){$stamp=$Matches[1]+$Matches[2]+$Matches[3]+'-'+$Matches[4]+$Matches[5]}
        $dev=([string]$v.Source.Device) -replace '[^A-Za-z0-9._-]','_';if(-not $dev){$dev='device'}
        $name=$stamp+'_'+$dev+'_'+[string]$v.Source.Os;$dest=Join-Path $runs $name;$i=2;while(Test-Path -LiteralPath $dest){$dest=Join-Path $runs ($name+'-'+$i);$i++}
        $stage=$dest+'.importing'
        if((Get-Item -LiteralPath $Path) -is [IO.DirectoryInfo]){Copy-Item -LiteralPath $Path -Destination $stage -Recurse}
        else{$u=Invoke-TcxTool @('unpack',(Resolve-Path -LiteralPath $Path).ProviderPath,$stage);if(-not $u.Ok){throw 'The zip did not unpack cleanly; nothing was added.'}}
        $again=Invoke-TcxTool @('verify',$stage)
        if(-not $again.Ok -or [string]$again.ManifestSha256 -ne [string]$v.ManifestSha256){Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue;throw 'The copy in the case did not match the package; nothing was added.'}
        Move-Item -LiteralPath $stage -Destination $dest
        Set-TcTreeReadOnly $dest
        $item=[string]$v.PackageId+' from '+[string]$v.Source.Device+' ('+[string]$v.Source.Os+'), '+[int]$v.Checked+' files, manifest SHA-256 '+[string]$v.ManifestSha256
        [void](Add-TcCustody $CaseDir 'Package verified' $item ([string]$v.Signed))
        [void](Add-TcCustody $CaseDir 'Package imported' ('runs\'+(Split-Path $dest -Leaf)) ('collected by '+[string]$v.Acquisition.Examiner+' on '+[string]$v.Acquisition.Computer+', '+[string]$v.Acquisition.StartUtc+' to '+[string]$v.Acquisition.EndUtc))
        return [pscustomobject]@{Imported=$true;Folder=$dest;Verify=$v}
    }finally{
        foreach($s in @(Get-ChildItem -LiteralPath $runs -Directory -Filter '*.importing' -ErrorAction SilentlyContinue)){Remove-Item -LiteralPath $s.FullName -Recurse -Force -ErrorAction SilentlyContinue}
        Exit-TcCaseLock $CaseDir $lock
    }
}

# ---------------------------------------------------------------- export a run as a package
function Export-TcRunPackage {
    # A run folder of a case -> exchange package (and zip when asked), for review on another computer.
    param($CaseObj,[string]$RunDir,[string]$OutDir,[switch]$Zip,[string]$Examiner='')
    if(-not (Test-Path -LiteralPath $RunDir)){throw 'The run folder does not exist.'}
    $meta=$null;$mp=Join-Path $RunDir 'metadata.json';if(Test-Path -LiteralPath $mp){try{$meta=[IO.File]::ReadAllText($mp) | ConvertFrom-Json}catch{}}
    $gp={param($o,$n,$d) if($null -ne $o -and $o.PSObject.Properties[$n] -and $null -ne $o.$n -and [string]$o.$n){return [string]$o.$n};return $d}
    $runName=Split-Path $RunDir -Leaf;$comp=& $gp $meta 'ComputerName' (& $gp $meta 'Computer' (($runName -split '_',2)[-1]))
    $start=(Get-Item -LiteralPath $RunDir).CreationTimeUtc;$end=(Get-Item -LiteralPath $RunDir).LastWriteTimeUtc
    $pin=$null;try{$pin=Get-TcDefinitionPin ([string]$CaseObj.Path)}catch{}
    $os='windows';if((Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue) -and $IsMacOS){$os='macos'}elseif((Get-Variable -Name IsLinux -ErrorAction SilentlyContinue) -and $IsLinux){$os='linux'}
    $m=[ordered]@{
        Producer=[ordered]@{Tool='traceCORE';Version=$(if(Get-Variable -Name RarVersion -Scope Global -ErrorAction SilentlyContinue){[string]$global:RarVersion}else{'7.5'});Part='Export-TcRunPackage'}
        Acquisition=[ordered]@{Os='windows';Computer=$comp;Examiner=$(if($Examiner){$Examiner}else{[Environment]::UserName});StartUtc=$start.ToString('yyyy-MM-dd HH:mm:ss')+' UTC';EndUtc=$end.ToString('yyyy-MM-dd HH:mm:ss')+' UTC'
            Method='traceCORE incident trace run, packaged on '+$os+' from the case copy';Scope=[string](Get-TcCaseProp $CaseObj 'Name' '');TargetChanges='as recorded in the run (see its metadata.json)';Errors=@()}
        Source=[ordered]@{Os='windows';OsVersion=(& $gp $meta 'OSVersion' '');Device=$comp;Volume='';Account=''}
        Case=[ordered]@{CaseId=[string](Get-TcCaseProp $CaseObj 'Name' '');EvidenceId=$runName;Authority=''}
        Definitions=$(if($null -ne $pin){[ordered]@{Version=[string]$pin.Version;ContentSha256=[string]$pin.ContentSha256}}else{[ordered]@{}})
        Custody=@([ordered]@{Action='Run packaged';Item=$runName;Reason='exported from the case for review elsewhere'})
    }
    $mf=Join-Path ([IO.Path]::GetTempPath()) ('tcx-meta-'+[guid]::NewGuid().ToString('N')+'.json')
    [IO.File]::WriteAllText($mf,(ConvertTo-Json -InputObject $m -Depth 6),(New-Object Text.UTF8Encoding $false))
    try{
        $leaf=$runName+'_package';$pkg=Join-Path $OutDir $leaf
        $args2=@('write','--from',$RunDir,'--meta',$mf,'--out',$pkg);if($Zip){$args2+=@('--zip',($pkg+'.zip'))}
        $r=Invoke-TcxTool $args2
        if(Get-Command Add-TcCustody -ErrorAction SilentlyContinue){[void](Add-TcCustody ([string]$CaseObj.Path) 'Run exported as package' ($runName+' -> '+$leaf+', manifest SHA-256 '+[string]$r.ManifestSha256) '')}
        return $r
    }finally{Remove-Item -LiteralPath $mf -Force -ErrorAction SilentlyContinue}
}
