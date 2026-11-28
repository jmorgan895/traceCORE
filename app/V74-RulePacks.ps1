# traceCORE 7.4 - rule packs (LOLDrivers, LOLBAS) and YARA on unsigned programs.
#
# Packs are downloaded from their makers by the technician (Updates > Rule packs) into definitions\packs\ on the drive;
# neither ships with traceCORE. mail\tcpacks.py keeps a compact copy with the source, download time, SHA-256 and licence.
# Checks are read only and use what the case already holds:
#   drivers   live response drivers.json and driver services from startup items, against LOLDrivers (hash, then name)
#   LOLBAS    command lines from live response, startup items, the timeline and the Run box history: the program AND its
#             tell-tale switches must both appear (plain "certutil" is not a match)
#   YARA      during the incident trace, the bundled YARA rules on every UNSIGNED program that was running, loaded as a
#             driver or set to start (at most 200 files, 5 minutes); results kept in <run>\yara-unsigned.json
# Every hit is a lead for the compromise check: a known MALICIOUS driver by hash is "confirmed"; a YARA match on a file
# that was running or flagged is "likely"; everything else is "possible".

$script:TcRpNames=@{loldrivers='LOLDrivers';lolbas='LOLBAS'}
$script:TcRpCache=@{}
function Get-TcRpP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Get-TcRulePackDir {$r=$(if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot});return (Join-Path $r 'definitions\packs')}
function Read-TcRulePack {
    param([string]$Name)
    $p=Join-Path (Get-TcRulePackDir) ($Name+'.json');if(-not (Test-Path -LiteralPath $p)){return $null}
    $t=(Get-Item -LiteralPath $p).LastWriteTimeUtc.Ticks;$k=$p.ToLowerInvariant()
    if($script:TcRpCache.ContainsKey($k) -and $script:TcRpCache[$k].T -eq $t){return $script:TcRpCache[$k].P}
    $j=[IO.File]::ReadAllText($p) | ConvertFrom-Json
    if([string](Get-TcRpP $j 'Kind' '') -ne 'traceCORE rule pack'){return $null}
    $x=[pscustomobject]@{Pack=$Name;Name=[string]$j.Name;Fetched=[string]$j.Fetched;Source=[string]$j.Source;Licence=[string]$j.Licence;Entries=[int]$j.Entries;SourceSha256=[string]$j.SourceSha256;Items=@($j.Items);ByHash=@{};ByName=@{}}
    if($Name -eq 'loldrivers'){foreach($i in $x.Items){foreach($h in @($i.Sha256)){$x.ByHash[[string]$h]=$i};foreach($n in @($i.Names)){if(-not $x.ByName.ContainsKey([string]$n)){$x.ByName[[string]$n]=$i}}}}
    else{foreach($i in $x.Items){$x.ByName[[string]$i.Name]=$i}}
    $script:TcRpCache[$k]=[pscustomobject]@{T=$t;P=$x};return $x
}
function Get-TcRulePackInfo {
    return @(@('loldrivers','lolbas') | ForEach-Object {$p=Read-TcRulePack $_
        [pscustomobject]@{Id=$_;Name=$script:TcRpNames[$_];Present=($null -ne $p);Entries=$(if($p){$p.Entries}else{0});Fetched=$(if($p){$p.Fetched}else{''});Source=$(if($p){$p.Source}else{''});Licence=$(if($_ -eq 'loldrivers'){'Apache-2.0'}else{'GPL-3.0'});SourceSha256=$(if($p){$p.SourceSha256}else{''})
            AgeDays=$(if($p -and $p.Fetched){[int]([datetime]::UtcNow-[datetime]::ParseExact($p.Fetched,'yyyy-MM-dd HH:mm:ss',$null)).TotalDays}else{-1})}})
}
function Invoke-UiRulePackUpdate {
    # Downloads one pack from its maker (or reads a feed file the technician chose) and replaces the copy on the drive.
    param($A)
    $n=([string]$A.Name).ToLowerInvariant();if(-not $script:TcRpNames.ContainsKey($n)){throw ('Unknown rule pack: '+$n)}
    $d=Get-TcRulePackDir;[void](New-Item -ItemType Directory -Force -Path $d)
    $args2=@('rulepack-update','--name',$n,'--out',(Join-Path $d ($n+'.json')))
    $from=[string](Get-TcRpP $A 'From' '');if($from){if(-not (Test-Path -LiteralPath $from -PathType Leaf)){throw ('Not found: '+$from)};$args2+=@('--in',(Resolve-Path -LiteralPath $from).ProviderPath)}
    $min=[string](Get-TcRpP $A 'Min' '');if($min){$args2+=@('--kind',$min)}
    $r=Invoke-TcMailEngine -Arguments $args2 -TimeoutSec 180 | ConvertFrom-Json
    if(-not [bool](Get-TcRpP $r 'Ok' $false)){throw ([string](Get-TcRpP $r 'Message' (Get-TcRpP $r 'Error' 'The rule pack could not be updated.')))}
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Rule packs' ($script:TcRpNames[$n]+' updated: '+$r.Entries+' entries from '+$r.Source+', SHA-256 '+$r.SourceSha256)}
    return $r
}

# ---------------------------------------------------------------- LOLBAS
function Find-TcLolbasUse {
    # A command line -> the LOLBAS uses it matches: the program, plus at least two of its markers (or its only one).
    param([string]$Cmd,$Pack)
    if($null -eq $Pack -or -not $Cmd){return @()}
    $low=$Cmd.ToLowerInvariant();$out=New-Object 'System.Collections.Generic.List[object]'
    $m=[regex]::Matches($low,'(?:^|[\s"\\/''(])([a-z0-9_.-]+?)(?:\.exe)?(?=[\s"''),]|$)')
    $names=@($m | ForEach-Object {$_.Groups[1].Value} | Select-Object -Unique)
    foreach($nm in $names){$p=$Pack.ByName[$nm+'.exe'];if($null -eq $p){$p=$Pack.ByName[$nm]};if($null -eq $p){continue}
        foreach($u in @($p.Uses)){$mk=@($u.Markers);$hit=@($mk | Where-Object {$x=[string]$_
                if($x -eq 'http'){$low -match 'https?://'}elseif($x.EndsWith(':')){$low.Contains($x)}else{$low -match ('(^|[\s"])[-/]'+[regex]::Escape($x)+'(\b|:|=)')}})
            $need=[Math]::Min(2,$mk.Count)
            if($hit.Count -ge $need -and $need -gt 0){$out.Add([pscustomobject]@{Program=[string]$p.Name;Category=[string]$u.Category;Usecase=[string]$u.Usecase;Mitre=[string]$u.Mitre;Markers=@($hit);Example=[string]$u.Example});break}}}
    return $out.ToArray()
}

# ---------------------------------------------------------------- YARA on unsigned programs (during the incident trace)
function Get-TcYaraSelection {
    # Unsigned programs that were running, loaded as drivers or set to start -> {Path, Source}, at most $Max.
    param([string]$Run,[int]$Max=200)
    $seen=@{};$out=New-Object 'System.Collections.Generic.List[object]'
    $add={param([string]$p,[string]$src) if(-not $p){return};$p=$p.Trim('"');$k=$p.ToLowerInvariant();if($seen.ContainsKey($k) -or $out.Count -ge $Max){return};$seen[$k]=1;$out.Add([pscustomobject]@{Path=$p;Source=$src})}
    $rd={param([string]$f) $x=Join-Path (Join-Path $Run 'live-response') $f;if(Test-Path -LiteralPath $x){try{return @([IO.File]::ReadAllText($x) | ConvertFrom-Json | ForEach-Object {$_})}catch{}};return @()}
    foreach($pr in (& $rd 'processes.json')){if([string](Get-TcRpP $pr 'SignStatus' '') -ne 'Valid' -and [string](Get-TcRpP $pr 'Path' '')){& $add ([string]$pr.Path) 'Running at collection'}}
    foreach($dv in (& $rd 'drivers.json')){if([string](Get-TcRpP $dv 'SignStatus' '') -ne 'Valid' -and [string](Get-TcRpP $dv 'Path' '')){& $add ([string]$dv.Path) 'Driver loaded at collection'}}
    $pj=Join-Path $Run 'persistence.json'
    if(Test-Path -LiteralPath $pj){try{foreach($it in @(([IO.File]::ReadAllText($pj) | ConvertFrom-Json).Items)){if([bool](Get-TcRpP $it 'Exists' $false) -and [string](Get-TcRpP $it 'SignStatus' '') -ne 'Valid' -and [string](Get-TcRpP $it 'Target' '')){& $add ([string]$it.Target) ('Starts automatically: '+[string]$it.Name)}}}catch{}}
    return $out.ToArray()
}
function ConvertFrom-TcYaraOutput {
    # yara64 --print-meta output lines -> {Rule, Author, Path}; lines that do not end in a file path are not matches.
    param([string[]]$Lines)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($l in @($Lines)){$m=[regex]::Match([string]$l,'^([A-Za-z_][A-Za-z0-9_]*)\s+(?:\[(.*?)\]\s+)?(([A-Za-z]:\\|\\\\|/)\S.*)$');if(-not $m.Success){continue}
        $a=[regex]::Match($m.Groups[2].Value,'author="([^"]*)"')
        $out.Add([pscustomobject]@{Rule=$m.Groups[1].Value;Author=$(if($a.Success){$a.Groups[1].Value}else{'traceCORE triage rules'});Path=$m.Groups[3].Value.Trim()})}
    return $out.ToArray()
}
function Save-TcYaraUnsigned {
    # Runs the bundled, integrity-checked YARA rules on the unsigned programs; never changes them. Always writes yara-unsigned.json.
    param([string]$Run,[string]$ToolRoot,[int]$MaxMinutes=5)
    $res=[ordered]@{Ran=$false;Why='';StartedUtc=[datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss');EndedUtc='';Files=@();Matches=@();Rules='triage.yar, signature-base-curated.yar (DRL 1.1)'}
    $sel=@(Get-TcYaraSelection $Run)
    $files=@($sel | Where-Object {Test-Path -LiteralPath $_.Path -PathType Leaf} | ForEach-Object {$h='';try{$h=(Get-FileHash -LiteralPath $_.Path -Algorithm SHA256).Hash.ToLowerInvariant()}catch{};[pscustomobject]@{Path=$_.Path;Source=$_.Source;Sha256=$h}})
    $res.Files=$files
    try{
        if(-not $files.Count){throw 'No unsigned program to check.'}
        if(-not [Environment]::Is64BitOperatingSystem){throw 'Bundled YARA is for 64-bit Windows.'}
        $assets=[IO.File]::ReadAllText((Join-Path $ToolRoot 'scanner-assets.json')) | ConvertFrom-Json
        foreach($rel in @('tools/yara/yara64.exe','rules/triage.yar','rules/signature-base-curated.yar')){$p=Join-Path $ToolRoot $rel
            if(-not (Test-Path -LiteralPath $p)){throw ('YARA is not on this drive ('+$rel+').')}
            if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne [string]$assets.PSObject.Properties[$rel].Value){throw ('YARA file does not match its fingerprint: '+$rel)}}
        $dir=Join-Path $Run 'yara-unsigned';[void](New-Item -ItemType Directory -Force -Path $dir)
        $list=Join-Path $dir 'files.txt';[IO.File]::WriteAllLines($list,[string[]]@($files | ForEach-Object {$_.Path}),(New-Object Text.UTF8Encoding $false))
        $argsList=@('--no-warnings','--no-follow-symlinks','--print-meta','--timeout=60','--scan-list',(Join-Path $ToolRoot 'rules/triage.yar'),(Join-Path $ToolRoot 'rules/signature-base-curated.yar'),$list)
        $n=Invoke-V3Native (Join-Path $ToolRoot 'tools/yara/yara64.exe') $argsList (Join-Path $dir 'stdout.txt') (Join-Path $dir 'stderr.txt') ($MaxMinutes*60)
        $res.Ran=$true;if($n.TimedOut){$res.Why='Stopped at the time limit; files not reached are not checked.'}
        $hits=@(ConvertFrom-TcYaraOutput @(Get-Content -LiteralPath (Join-Path $dir 'stdout.txt')))
        $res.Matches=@($hits | ForEach-Object {$h=$_;$f=@($files | Where-Object {$_.Path -ieq $h.Path})[0];[pscustomobject]@{Rule=$h.Rule;Author=$h.Author;Path=$h.Path;Sha256=$(if($f){$f.Sha256}else{''});Source=$(if($f){$f.Source}else{''})}})
    }catch{$res.Why=$_.Exception.Message}
    $res.EndedUtc=[datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')
    [IO.File]::WriteAllText((Join-Path $Run 'yara-unsigned.json'),(ConvertTo-Json -InputObject ([pscustomobject]$res) -Depth 6),(New-Object Text.UTF8Encoding $false))
    return [pscustomobject]$res
}

# ---------------------------------------------------------------- hits for the compromise check
function Get-TcRulePackHits {
    # -> {Part (q2|q3), Level (confirmed|likely|possible), When, What, Detail, Src, Title, Why, False, Mitre, Ref, Open, Rows}
    param($C,$Recs,$Pe,$Runs)
    $out=New-Object 'System.Collections.Generic.List[object]'
    $ld=Read-TcRulePack 'loldrivers';$lb=Read-TcRulePack 'lolbas'
    $hit={param([string]$Part,[string]$Level,[string]$When,[string]$What,[string]$Detail,[string]$Src,[string]$Title,[string]$Why,[string]$Fa,[string]$Mitre,[string]$Ref,[string]$Open,$Rows)
        $out.Add([pscustomobject]@{Part=$Part;Level=$Level;When=$When;What=$What;Detail=$Detail;Src=$Src;Title=$Title;Why=$Why;False=$Fa;Mitre=$Mitre;Ref=$Ref;Open=$Open;Rows=@($Rows)})}
    $running=@{}
    foreach($r in @($Runs)){$p=[string]$r.Path
        $rd={param([string]$f) $x=Join-Path (Join-Path $p 'live-response') $f;if(Test-Path -LiteralPath $x){try{return @([IO.File]::ReadAllText($x) | ConvertFrom-Json | ForEach-Object {$_})}catch{}};return @()}
        $procs=@(& $rd 'processes.json');foreach($pr in $procs){if([string](Get-TcRpP $pr 'Path' '')){$running[([string]$pr.Path).ToLowerInvariant()]=1}}
        # drivers
        if($null -ne $ld){
            foreach($dv in (& $rd 'drivers.json')){$h=([string](Get-TcRpP $dv 'Sha256' '')).ToLowerInvariant();$leaf=(Split-Path -Leaf ([string](Get-TcRpP $dv 'Path' ''))).ToLowerInvariant()
                $e=$ld.ByHash[$h];$byName=$false;if($null -eq $e -and $leaf){$e=$ld.ByName[$leaf];$byName=($null -ne $e)}
                if($null -eq $e){continue}
                $mal=([string]$e.Category -eq 'malicious')
                $lvl=$(if($mal -and -not $byName){'confirmed'}else{'possible'})
                & $hit 'q3' $lvl '' $(if($mal){'Known malicious driver loaded: '+$leaf}else{'Known vulnerable driver loaded: '+$leaf}) ([string]$dv.Path+$(if($byName){' (matched by name only; the file hash is not in LOLDrivers)'}else{' (SHA-256 matches LOLDrivers)'})) 'LOLDrivers' 'Driver in LOLDrivers' $(if($mal){'LOLDrivers lists this driver as malicious: it is used by attackers, not by legitimate software.'}elseif($byName){'A driver with this name is in LOLDrivers; the exact file is not, so it may be a fixed version.'}else{'LOLDrivers lists this exact driver as vulnerable: attackers load it to switch off security software or gain full control ("bring your own vulnerable driver").'}) $(if($mal){'A false alarm is unlikely when the hash matches; check the signer and where it was installed from.'}else{'Some legitimate tools (hardware monitors, overclocking and old system utilities) ship vulnerable drivers. Ask whether such a tool is used here.'}) ([string]$e.Mitre) '' 'remote' @(@('Driver',[string]$dv.Path),@('SHA-256',$h),@('Signer',[string](Get-TcRpP $dv 'Signer' '')),@('LOLDrivers entry',([string]$e.Id+' ('+[string]$e.Category+')')),@('Pack',('LOLDrivers, downloaded '+$ld.Fetched+' UTC')))}}
        # LOLBAS: running programs
        if($null -ne $lb){foreach($pr in $procs){$cmd=[string](Get-TcRpP $pr 'CommandLine' '');foreach($u in @(Find-TcLolbasUse $cmd $lb)){
            & $hit 'q2' 'possible' '' ('Windows program misused: '+$u.Program+' ('+$u.Category+')') $cmd 'Live response' 'Misused Windows program (LOLBAS)' ($u.Program+' was running with the switches LOLBAS lists for "'+$u.Usecase+'".') 'Administrators sometimes use these switches for real work; check who started it and when.' $u.Mitre '' 'remote' @(@('Command line',$cmd),@('Matched',(@($u.Markers) -join ', ')),@('LOLBAS example',$u.Example),@('Pack',('LOLBAS, downloaded '+$lb.Fetched+' UTC')))}}
            $mru=Join-Path $p 'addons-v3.5\03_UserRegistry\RunMRU.csv'
            if(Test-Path -LiteralPath $mru){foreach($x in @(Microsoft.PowerShell.Utility\Import-Csv -LiteralPath $mru)){$cmd=([string]$x.Command) -replace '\\1$','';foreach($u in @(Find-TcLolbasUse $cmd $lb)){
                & $hit 'q2' 'possible' '' ('Run box: '+$u.Program+' ('+$u.Category+')') $cmd 'Run box history' 'Misused Windows program (LOLBAS)' ('Typed or pasted into the Run box with the switches LOLBAS lists for "'+$u.Usecase+'".') 'An IT person typed it. Ask who uses the Run box here.' $u.Mitre '' 'timeline' @(@('Command',$cmd),@('User',[string]$x.User),@('Matched',(@($u.Markers) -join ', ')))}}}}
        # YARA on unsigned programs
        $yj=Join-Path $p 'yara-unsigned.json'
        if(Test-Path -LiteralPath $yj){try{$y=[IO.File]::ReadAllText($yj) | ConvertFrom-Json;foreach($m in @($y.Matches)){
            $flag=($running.ContainsKey(([string]$m.Path).ToLowerInvariant()) -or [string]$m.Source -like 'Starts automatically*' -or [string]$m.Source -like 'Driver*')
            & $hit 'q3' $(if($flag){'likely'}else{'possible'}) '' ('YARA rule '+[string]$m.Rule+' matched '+(Split-Path -Leaf ([string]$m.Path))) ([string]$m.Path+' - '+[string]$m.Source) 'YARA (unsigned programs)' 'YARA match on an unsigned program' ('The YARA rule '+[string]$m.Rule+' (by '+[string]$m.Author+') matched an unsigned program that '+$(if($flag){'was running or set to start.'}else{'was found on the computer.'})) 'Rules match patterns, not intent; some legitimate tools share code with malware. Check the file with your security vendor.' '' '' 'persist' @(@('File',[string]$m.Path),@('SHA-256',[string]$m.Sha256),@('Why it was checked',[string]$m.Source),@('Rule',([string]$m.Rule+' by '+[string]$m.Author)))}}catch{}}
    }
    if($null -ne $Pe -and -not [bool]$Pe.NoRun){foreach($it in @($Pe.Items)){$cmd=[string]$it.Cmd
        if($null -ne $lb){foreach($u in @(Find-TcLolbasUse $cmd $lb)){
            & $hit 'q3' 'possible' ([string]$it.When) ('Starts automatically: '+$u.Program+' ('+$u.Category+')') $cmd 'Startup items' 'Misused Windows program set to start (LOLBAS)' ($u.Program+' is set to start by itself with the switches LOLBAS lists for "'+$u.Usecase+'".') 'Some management software does this; check what it runs.' $u.Mitre ('persist:'+[string]$Pe.Run+'#'+[string]$it.Id) 'persist' @(@('Startup item',[string]$it.Name),@('Runs',$cmd),@('Matched',(@($u.Markers) -join ', ')))}}
        if($null -ne $ld -and [string]$it.Cat -eq 'svc' -and $cmd -match '(?i)\.sys\b'){$leaf=([regex]::Match($cmd,'(?i)[^\\/"\s]+\.sys')).Value.ToLowerInvariant();$e=$ld.ByName[$leaf]
            if($null -ne $e){& $hit 'q3' 'possible' ([string]$it.When) ('Driver service in LOLDrivers: '+$leaf) $cmd 'Startup items' 'Driver service in LOLDrivers' ('A driver service is set to start with a driver whose name is in LOLDrivers ('+[string]$e.Category+').') 'Some legitimate tools ship these drivers; check the signer and the version.' ([string]$e.Mitre) ('persist:'+[string]$Pe.Run+'#'+[string]$it.Id) 'persist' @(@('Service',[string]$it.Name),@('Runs',$cmd),@('LOLDrivers entry',([string]$e.Id+' ('+[string]$e.Category+')')))}}}}
    # LOLBAS: programs run in the timeline (event logs, imports)
    if($null -ne $lb){foreach($r in @($Recs | Where-Object {@('Program run','Event log') -contains [string]$_.Kind})){$cmd=([string]$r.Action+' '+[string]$r.Detail);foreach($u in @(Find-TcLolbasUse $cmd $lb)){
        & $hit 'q2' 'possible' ([string]$r.Start) ('Windows program misused: '+$u.Program+' ('+$u.Category+')') $cmd ([string]$r.SourceCode) 'Misused Windows program (LOLBAS)' ($u.Program+' ran with the switches LOLBAS lists for "'+$u.Usecase+'".') 'Administrators sometimes use these switches; check who ran it.' $u.Mitre ('timeline:'+[string]$r.RecordId) 'timeline' @(@('Record',$cmd),@('Matched',(@($u.Markers) -join ', ')))}}}
    return $out.ToArray()
}
