#requires -Version 5.1
# MIT licensed add-on helpers. No downloads, installation, collection, or live scans.
Set-StrictMode -Version 2.0
function Quote-BundleArgument {
    param([AllowEmptyString()][string]$Value)
    '"'+([regex]::Replace([regex]::Replace($Value,'(\\*)"','$1$1\"'),'(\\+)$','$1$1'))+'"'
}
function Test-BundleWithin {
    param([string]$Path,[string]$Root)
    $p=[IO.Path]::GetFullPath($Path).TrimEnd('\','/');$r=[IO.Path]::GetFullPath($Root).TrimEnd('\','/')
    return ($p.Equals($r,[StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($r+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase))
}
function Test-BundleLocalPath {
    param([string]$Path)
    if([string]::IsNullOrWhiteSpace($Path) -or $Path.StartsWith('\\')){return $false}
    $full=[IO.Path]::GetFullPath($Path);$drive=New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($full))
    if($drive.DriveType -eq [IO.DriveType]::Network){return $false}
    $cursor=$full
    while($cursor){
        if(Test-Path -LiteralPath $cursor){$i=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop;if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){return $false}}
        $parent=Split-Path -Path $cursor -Parent;if($parent -eq $cursor){break};$cursor=$parent
    }
    return $true
}
function Assert-BundleWindows {
    if($env:OS -ne 'Windows_NT'){throw 'Native tool execution requires Windows x64. Portable checks do not establish Windows compatibility.'}
    if(-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'Use 64-bit Windows PowerShell on an Intel/AMD x64 Windows computer. ARM64 and 32-bit execution are not validated.'}
}
function Test-BundleIntegrity {
    param([string]$Root)
    $manifestPath=Join-Path $Root 'Payload-SHA256.json'
    if(-not(Test-BundleLocalPath $Root)){throw 'Bundle must be on a local path without redirected links.'}
    # 5.1 fix: Windows PowerShell 5.1 returns a JSON array as ONE object; assign first, then wrap.
    $parsed=Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json;$rows=@($parsed)
    if($rows.Count -lt 10){throw 'Invalid or incomplete payload manifest.'}
    $known=@{};$checked=0
    # 5.3 patch: tool folders the Remote Access Review worker has switched off (e.g. blocked by antivirus) and will not run.
    $skip=@(([string]$env:BUNDLE_SKIP_TOOL_DIRS) -split ';' | Where-Object {$_ -match '^tools/[A-Za-z0-9_.-]+$'} | ForEach-Object {$_.ToLowerInvariant()+'/'})
    foreach($r in $rows){
        $relative=[string]$r.Path
        $rl=$relative.Replace('\','/').ToLowerInvariant();if(@($skip | Where-Object {$rl.StartsWith($_)}).Count){$known[$rl]=$true;continue}
        if([IO.Path]::IsPathRooted($relative) -or $relative -match '(^|[\\/])\.\.([\\/]|$)' -or $relative -match ':'){throw 'Unsafe path in manifest.'}
        $path=Join-Path $Root $relative
        if(-not(Test-BundleWithin $path $Root) -or -not(Test-BundleLocalPath $path)){throw ('Unsafe payload path: '+$relative)}
        if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw ('Missing payload: '+$relative)}
        $i=Get-Item -LiteralPath $path -Force
        # 5.5 patch: hash with shared read (a scanner holding the file open is not a failure) and name the file + reason.
        $h='';try{$fs=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete));try{$sha=[Security.Cryptography.SHA256]::Create();try{$h=([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-','')}finally{$sha.Dispose()}}finally{$fs.Dispose()}}catch{throw ('Cannot read toolkit file '+$relative+': '+$_.Exception.Message)}
        if($i.Length -ne [long]$r.Bytes -or $h -ne ([string]$r.SHA256).ToUpperInvariant()){throw ('Integrity mismatch: '+$relative)}
        if($known.ContainsKey($relative.ToLowerInvariant())){throw 'Duplicate manifest path.'}
        $known[$relative.ToLowerInvariant()]=$true;$checked++
    }
    foreach($folder in @('tools','runtimes','adapters')){
        $pending=New-Object 'System.Collections.Generic.Stack[string]';$pending.Push((Join-Path $Root $folder))
        while($pending.Count){
            foreach($f in @(Get-ChildItem -LiteralPath $pending.Pop() -Force -ErrorAction Stop)){
                if(($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Unexpected redirected link in runtime/tool tree.'}
                if($f.PSIsContainer){$rd=$f.FullName.Substring($Root.TrimEnd('\','/').Length+1).Replace('\','/').ToLowerInvariant()+'/';if(@($skip | Where-Object {$rd.StartsWith($_)}).Count){continue};$pending.Push($f.FullName);continue}
                $rel=$f.FullName.Substring($Root.TrimEnd('\','/').Length+1).Replace('\','/')
                if(-not $known.ContainsKey($rel.ToLowerInvariant())){throw ('Unmanifested runtime/tool file: '+$rel)}
            }
        }
    }
    [pscustomobject]@{Status='Integrity verified';Files=$checked;NativeWindowsValidation='Not established by hashing'}
}
function Get-BundleTool {
    param([string]$Root,[string]$Name)
    $config=Get-Content -LiteralPath (Join-Path $Root 'tools.json') -Raw | ConvertFrom-Json
    $tool=@($config.Tools | Where-Object {$_.Id -eq $Name})
    if($tool.Count -ne 1){throw 'Unknown tool name.'};return $tool[0]
}
function Invoke-BundleProcess {
    param([string]$Executable,[string[]]$Arguments,[string]$WorkingDirectory,[string]$Stdout,[string]$Stderr,[int]$Seconds=120,[string]$BundleRoot)
    if([IO.Path]::GetFileName($Executable) -eq 'hindsight.exe'){
        # Pin empty API configuration in our own fresh working directory so the
        # upstream optional Knowledge Graph resolver cannot load external keys.
        $config=Join-Path $WorkingDirectory 'hindsight_config.json'
        $stream=[IO.File]::Open($config,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$b=[Text.Encoding]::ASCII.GetBytes('{}');$stream.Write($b,0,$b.Length)}finally{$stream.Dispose()}
    }
    $p=New-Object Diagnostics.Process;$info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$Executable;$info.Arguments=($Arguments | ForEach-Object {Quote-BundleArgument $_}) -join ' '
    $info.WorkingDirectory=$WorkingDirectory;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    # Python CSV/text exporters otherwise inherit the Windows ANSI code page and can fail on valid Unicode.
    $info.EnvironmentVariables['PYTHONUTF8']='1'
    $info.EnvironmentVariables['PYTHONIOENCODING']='utf-8:backslashreplace'
    $info.StandardOutputEncoding=New-Object Text.UTF8Encoding $false
    $info.StandardErrorEncoding=New-Object Text.UTF8Encoding $false
    $info.EnvironmentVariables['DOTNET_CLI_TELEMETRY_OPTOUT']='1';$info.EnvironmentVariables['DOTNET_SKIP_FIRST_TIME_EXPERIENCE']='1'
    $info.EnvironmentVariables['DOTNET_MULTILEVEL_LOOKUP']='0';$info.EnvironmentVariables['DOTNET_ROOT']=(Join-Path $BundleRoot 'runtimes/dotnet')
    $info.EnvironmentVariables['PYTHONDONTWRITEBYTECODE']='1'
    $temp=Join-Path $WorkingDirectory 'process-temp';$shortTemp=$false
    # 5.7 patch: PyInstaller tools (Hindsight, SQLite Dissect) unpack ~110-character internal paths into TEMP.
    # Deep case folders pushed that past Windows' 260-character limit ("PYI-1484 Failed to extract").
    # Use a short folder on the same drive as the toolkit instead, and remove it afterwards.
    if($temp.Length -gt 80){$temp=Join-Path ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($BundleRoot))) ('~rt\'+[guid]::NewGuid().ToString('N').Substring(0,8));$shortTemp=$true}
    [void](New-Item -Path $temp -ItemType Directory -Force)
    $info.EnvironmentVariables['TEMP']=$temp;$info.EnvironmentVariables['TMP']=$temp;$p.StartInfo=$info
    $started=[datetime]::UtcNow;$timedOut=$false
    try {
        if(-not $p.Start()){throw 'Process did not start.'}
        $out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
        if(-not $p.WaitForExit($Seconds*1000)){$timedOut=$true;try{$p.Kill()}catch{};[void]$p.WaitForExit(5000)}
        if(-not $p.HasExited){throw 'Tool launcher did not terminate. Preserve partial output and investigate child processes.'}
        # Bound stream completion too, in case a descendant inherited the pipe.
        if(-not $out.Wait(5000) -or -not $err.Wait(5000)){throw 'Output stream remained open after process ended; possible child process. No success inferred.'}
        Set-Content -LiteralPath $Stdout -Value $out.Result -Encoding UTF8
        Set-Content -LiteralPath $Stderr -Value $err.Result -Encoding UTF8
        [pscustomobject]@{ExitCode=$p.ExitCode;TimedOut=$timedOut;StartedUtc=$started.ToString('o');EndedUtc=[datetime]::UtcNow.ToString('o');Stdout=$Stdout;Stderr=$Stderr;Executable=$Executable;Arguments=$Arguments}
    }finally{
        $p.Dispose()
        if($shortTemp){Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue;$rt=Split-Path $temp -Parent;if(-not @(Get-ChildItem -LiteralPath $rt -Force -ErrorAction SilentlyContinue).Count){Remove-Item -LiteralPath $rt -Force -ErrorAction SilentlyContinue}}
    }
}
function Get-BundleSmokePlan {
    param([string]$Root,$Tool)
    $exe=Join-Path $Root $Tool.Executable;$argsList=@($Tool.PrefixArguments | ForEach-Object {Join-Path $Root $_})+@($Tool.SmokeArguments)
    if($Tool.Id -eq 'CCL'){$argsList=@('-I','-B',(Join-Path $Root 'adapters/ccl_cache.py'),'--self-test')}
    [pscustomobject]@{Executable=$exe;Arguments=$argsList}
}
function New-BundleAnalysisCopy {
    param([string]$Source,[string]$Destination,[int]$MaxFiles=20000,[long]$MaxBytes=10737418240,[bool]$ExcludeCredentialStores=$false)
    # The packaged Hindsight has no artifact-selection switch. Exclude credential
    # databases from this disposable analysis copy; never alter acquired originals.
    $skip='^(?i:Login Data|Login Data For Account|Cookies|Web Data|Account Web Data|Local State)(?:-(?:wal|shm|journal))?$'
    [void](New-Item -Path $Destination -ItemType Directory)
    $stack=New-Object 'System.Collections.Generic.Stack[string]';$stack.Push([IO.Path]::GetFullPath($Source))
    $bytes=0L;$count=0;$excluded=0
    while($stack.Count){
        $dir=$stack.Pop()
        foreach($f in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)){
            if(($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Redirected link encountered; do not follow acquired evidence outside its root.'}
            if($ExcludeCredentialStores -and $f.Name -match $skip){$excluded++;continue}
            $relative=$f.FullName.Substring($Source.TrimEnd('\','/').Length+1);$dest=Join-Path $Destination $relative
            if($f.PSIsContainer){[void](New-Item -Path $dest -ItemType Directory);$stack.Push($f.FullName);continue}
            if($count -ge $MaxFiles -or $bytes+$f.Length -gt $MaxBytes){throw 'Working-copy preparation reached 20,000-file / 10-GiB cap; analysis was not started. Partial working copy retained.'}
            Copy-Item -LiteralPath $f.FullName -Destination $dest -ErrorAction Stop;$count++;$bytes+=$f.Length
        }
    }
    [pscustomobject]@{Files=$count;Bytes=$bytes;CredentialStoreFilesExcluded=$excluded;Meaning='Disposable analysis copy; original acquired profile retained separately'}
}
