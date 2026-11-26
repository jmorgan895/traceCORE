function Quote-V3Argument {param([string]$Value) '"'+([regex]::Replace([regex]::Replace($Value,'(\\*)"','$1$1\"'),'(\\+)$','$1$1'))+'"'}
function Invoke-V3Native {
    param([string]$Executable,[string[]]$Arguments,[string]$Stdout,[string]$Stderr,[int]$Seconds=900)
    $p=New-Object Diagnostics.Process;$info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$Executable;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.Arguments=($Arguments | ForEach-Object {Quote-V3Argument $_}) -join ' ';$p.StartInfo=$info
    $start=[datetime]::UtcNow;$timedOut=$false
    try {
        if(-not $p.Start()){throw 'Native process did not start.'}
        $outTask=$p.StandardOutput.ReadToEndAsync();$errTask=$p.StandardError.ReadToEndAsync()
        if(-not $p.WaitForExit($Seconds*1000)){$timedOut=$true;try{$p.Kill()}catch{};[void]$p.WaitForExit(5000)}
        if(-not $p.HasExited){throw 'Native launcher did not terminate; engine may still be running.'}
        $out=$outTask.GetAwaiter().GetResult();$err=$errTask.GetAwaiter().GetResult()
        Set-Content -LiteralPath $Stdout -Value $out -Encoding UTF8;Set-Content -LiteralPath $Stderr -Value $err -Encoding UTF8
        [pscustomobject]@{ExitCode=$p.ExitCode;TimedOut=$timedOut;StartedUtc=$start.ToString('o');EndedUtc=[datetime]::UtcNow.ToString('o');Stdout=$Stdout;Stderr=$Stderr}
    }finally{$p.Dispose()}
}
function Get-V3ScanFiles {
    param([string]$Root,[string[]]$ExcludeRoots,[int]$MaxFiles=500,[long]$MaxTotalBytes=524288000,[long]$MaxFileBytes=26214400)
    if(-not(Test-ReviewLocalPath $Root)){throw 'Scan folder must be local without redirected links.'}
    $rootItem=Get-Item -LiteralPath $Root -ErrorAction Stop;if(-not $rootItem.PSIsContainer){throw 'Choose a local scan folder.'}
    $files=New-Object 'System.Collections.Generic.List[string]';$stack=New-Object 'System.Collections.Generic.Stack[string]';$stack.Push($rootItem.FullName)
    $bytes=0L;$skipped=0;$errors=0;$limited=$false
    $prefixes=@($ExcludeRoots | ForEach-Object {[IO.Path]::GetFullPath($_).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar})
    while($stack.Count -gt 0 -and -not $limited){
        $dir=$stack.Pop()
        try {
            foreach($entry in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)){
                if(($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){$skipped++;continue}
                $excluded=$false;foreach($prefix in $prefixes){if(($entry.FullName+[IO.Path]::DirectorySeparatorChar).StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){$excluded=$true;break}}
                if($excluded){$skipped++;continue}
                if($entry.PSIsContainer){$stack.Push($entry.FullName);continue}
                if($entry.Length -gt $MaxFileBytes){$skipped++;continue}
                if($files.Count -ge $MaxFiles -or ($bytes+$entry.Length) -gt $MaxTotalBytes){$limited=$true;break}
                $files.Add($entry.FullName);$bytes+=$entry.Length
            }
        }catch{$errors++}
    }
    [pscustomobject]@{Files=$files.ToArray();Bytes=$bytes;Skipped=$skipped;DirectoryErrors=$errors;Limited=$limited;MaxFiles=$MaxFiles;MaxFileBytes=$MaxFileBytes;MaxTotalBytes=$MaxTotalBytes}
}
function Get-V3DefenderExecutable {
    $candidates=New-Object 'System.Collections.Generic.List[string]'
    $platform=Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
    if(Test-Path -LiteralPath $platform){foreach($dir in @(Get-ChildItem -LiteralPath $platform -Directory -ErrorAction Stop | Sort-Object Name -Descending)){$candidates.Add((Join-Path $dir.FullName 'MpCmdRun.exe'))}}
    $candidates.Add((Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'))
    foreach($path in $candidates){if((Test-ReviewLocalPath $path) -and (Test-Path -LiteralPath $path -PathType Leaf)){return $path}}
    throw 'Built-in Defender command-line scanner was not found. No download or protection-policy change attempted.'
}
function Invoke-V3OptionalScans {
    param([string]$Folder,[string]$ToolRoot,[bool]$RunDefender,[bool]$RunYara,[string]$ScanFolder,[int]$MaxMinutes=15)
    $rows=New-Object 'System.Collections.Generic.List[object]';$scanMatches=New-Object 'System.Collections.Generic.List[object]'
    if(-not $RunDefender -and -not $RunYara){return [pscustomobject]@{Runs=@();Matches=@();Requested=$false}}
    if($MaxMinutes -lt 1 -or $MaxMinutes -gt 60){throw 'Scan timeout must be between 1 and 60 minutes.'}
    if(-not(Test-ReviewLocalPath $ScanFolder) -or -not(Test-Path -LiteralPath $ScanFolder -PathType Container)){throw 'Optional scans require an existing local scan folder.'}
    $scanRoot=Join-Path $Folder 'current-scans';[void](New-Item -Path $scanRoot -ItemType Directory)
    foreach($name in @('Defender','YARA')){
        if(($name -eq 'Defender' -and -not $RunDefender) -or ($name -eq 'YARA' -and -not $RunYara)){continue}
        $r=[pscustomobject]@{Scanner=$name;Scope='Current scan after evidence preservation';Target=$ScanFolder;Status='Pending';StartedUtc=[datetime]::UtcNow.ToString('o');EndedUtc='';ExitCode=$null;MatchRecords=0;Detail='';Stdout=('current-scans/'+$name+'-stdout.txt');Stderr=('current-scans/'+$name+'-stderr.txt')}
        try {
            if($name -eq 'YARA'){
                if(-not [Environment]::Is64BitOperatingSystem){throw 'Bundled YARA is for 64-bit Windows; scan skipped on this architecture.'}
                $assets=Get-Content -LiteralPath (Join-Path $ToolRoot 'scanner-assets.json') -Raw | ConvertFrom-Json
                foreach($relative in @('tools/yara/yara64.exe','rules/triage.yar','rules/signature-base-curated.yar')){
                    $path=Join-Path $ToolRoot $relative
                    if(-not(Test-ReviewLocalPath $path)){throw 'Scanner asset is nonlocal or linked.'}
                    $actual=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
                    if($actual -ne $assets.PSObject.Properties[$relative].Value){throw ('Scanner asset integrity mismatch: '+$relative)}
                }
                $selection=Get-V3ScanFiles $ScanFolder @($ToolRoot,$Folder)
                Save-V3Json $selection (Join-Path $scanRoot 'YARA-selection.json')
                if($selection.Files.Count -eq 0){throw 'No files eligible under the local YARA scan selection limits.'}
                $list=Join-Path $scanRoot 'YARA-files.txt';[IO.File]::WriteAllLines($list,[string[]]$selection.Files,(New-Object Text.UTF8Encoding $false))
                $exe=Join-Path $ToolRoot 'tools/yara/yara64.exe'
                $argsList=@('--no-warnings','--no-follow-symlinks','--print-meta','--timeout=60','--scan-list',(Join-Path $ToolRoot 'rules/triage.yar'),(Join-Path $ToolRoot 'rules/signature-base-curated.yar'),$list)
                $r.Detail='Starter triage rules plus a curated offline subset of signature-base (about 1,800 crimeware/RAT/stealer/hack-tool rules, DRL 1.1). Not exhaustive; matches are indicators, not diagnoses. Selected '+$selection.Files.Count+' files; skipped '+$selection.Skipped+'; directory errors '+$selection.DirectoryErrors+'; selection limited '+$selection.Limited+'. No archive decompression or memory scan.'
            } else {
                $exe=Get-V3DefenderExecutable
                $argsList=@('-Scan','-ScanType','3','-File',$ScanFolder,'-DisableRemediation')
                $r.Detail='Custom file/folder scan with DisableRemediation. Existing real-time security policy still applies. No definition updates requested. Command output is authoritative for this non-remediating scan; detection events may not be written. Automatic named extraction supports English Threat: lines; review raw output for other formats/languages.'
            }
            $native=Invoke-V3Native $exe $argsList (Join-Path $scanRoot ($name+'-stdout.txt')) (Join-Path $scanRoot ($name+'-stderr.txt')) ($MaxMinutes*60)
            $r.ExitCode=$native.ExitCode;$r.StartedUtc=$native.StartedUtc;$r.EndedUtc=$native.EndedUtc
            if($native.TimedOut){$r.Status='Incomplete - timeout';$r.Detail+=' Launcher was terminated at timeout; a Defender engine operation may continue. No clean verdict is inferred.'}
            elseif($native.ExitCode -eq 0){$r.Status='Completed - output retained'}else{$r.Status='Findings or scan error - inspect output'}
            foreach($line in @(Get-Content -LiteralPath (Join-Path $scanRoot ($name+'-stdout.txt')))){
                if($name -eq 'YARA' -and $line -match '^([A-Za-z_][A-Za-z0-9_]*)\s+(?:\[(.*?)\]\s+)?(\S.*)$'){
                    # --print-meta: the rule's author is kept with every match (Detection Rule License 1.1 requires it).
                    $ruleName=$Matches[1];$meta=[string]$Matches[2];$res=$Matches[3];$author=if($meta -match 'author="([^"]*)"'){$Matches[1]}else{'traceCORE triage rules'}
                    $scanMatches.Add([pscustomobject]@{Scanner='YARA';TimeUtc=$r.EndedUtc;Name=$ruleName;RuleAuthor=$author;Resource=$res;Scope='Current scan';Meaning=('Rule-match indicator (rule by '+$author+'), not a malware diagnosis or proof of execution.');Evidence=$r.Stdout});$r.MatchRecords++
                }elseif($name -eq 'Defender' -and $line -match '^\s*Threat\s*:\s*(\S.*)$'){
                    $scanMatches.Add([pscustomobject]@{Scanner='Defender';TimeUtc=$r.EndedUtc;Name=$Matches[1];Resource='See command output';Scope='Current scan';Meaning='Engine-reported scan finding; not dated to the selected historical window.';Evidence=$r.Stdout});$r.MatchRecords++
                }
            }
            if($r.MatchRecords -gt 0 -and -not $native.TimedOut){$r.Status='Current scan findings recorded'}
            if($name -eq 'Defender' -and $native.ExitCode -eq 2){$r.Detail+=' Exit 2 can mean a detection requiring action OR a scan error; it is not treated as confirmed malware without supporting output.'}
        }catch{$r.Status='Unavailable or failed';$r.Detail=$_.Exception.Message;$r.EndedUtc=[datetime]::UtcNow.ToString('o')}
        $rows.Add($r)
    }
    Save-V3Json $rows.ToArray() (Join-Path $scanRoot 'scan-runs.json');Save-V3Json $scanMatches.ToArray() (Join-Path $scanRoot 'scan-findings.json')
    [pscustomobject]@{Runs=$rows.ToArray();Matches=$scanMatches.ToArray();Requested=$true}
}
