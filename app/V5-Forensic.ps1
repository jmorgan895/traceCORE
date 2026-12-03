# v5 glue: runs the Windows Forensic Tools Bundle (kept intact in tools\Forensic-Bundle) on evidence this
# tool has already preserved, then normalizes the results into the master report and combined timeline.
# Dot-sourced by Review-RemoteAccess.ps1. Bundle rules kept: integrity check before any dispatch, bundled
# runtimes only, no installs/downloads, tools run on copies, output never nested in evidence or bundle,
# Hindsight working copy excludes password/cookie stores, no secret decryption, SQLECmd without --sync.

$script:V5Interest='(?i)\\(History|History-journal|Favicons|Shortcuts|Top Sites|Visited Links|Network Action Predictor|Preferences|Secure Preferences|Login Data|Web Data|Cookies)$|securid|\\RSA |RSA SecurID|screenconnect|anydesk|teamviewer|ultraviewer|logmein|splashtop|remotepc|quickassist|rustdesk|supremo|atera|\\Downloads\\|\\Temp\\.*\.(exe|ps1|bat|cmd|vbs|js|hta|msi|zip|lnk)$|\.(ps1|hta|vbs|lnk)$'
$script:V5RemnantRx='(?i)dollar.?bank|examplebank|securid|rsa\.com|screenconnect|connectwise|anydesk|teamviewer|ultraviewer|logmein|splashtop|remotepc|quickassist|rustdesk|supremo|docusign|ngrok|trycloudflare|\.top[/:]|\.xyz[/:]|\.icu[/:]|login|signin|verify|wire|ach'

function Get-V5Prop {param($Object,[string]$Name,$Default=$null) if($null -ne $Object -and $Object.PSObject.Properties[$Name] -and $null -ne $Object.$Name){return $Object.$Name};return $Default}

function Get-V5Request {
    param($Options)
    $p=[string](Get-V5Prop $Options 'CaseRequestPath' '')
    if($p -and (Test-Path -LiteralPath $p)){try{return (Get-Content -LiteralPath $p -Raw | ConvertFrom-Json)}catch{}}
    return $null
}

function Save-V5Csv {
    param([object[]]$Rows,[string]$Path)
    $Rows=@($Rows | Where-Object {$null -ne $_})
    if(@($Rows).Count){@($Rows) | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8}
    else{Set-Content -LiteralPath $Path -Value '"(no rows)"' -Encoding UTF8}
}

function Copy-V5SharedFile {
    # Shared-read copy (works while Edge/Outlook hold the file open). Long paths use the \\?\ prefix.
    param([string]$Source,[string]$Destination)
    $s=$Source;$d=$Destination
    if($s.Length -ge 240 -and -not $s.StartsWith('\\?\')){$s='\\?\'+$s}
    if($d.Length -ge 240 -and -not $d.StartsWith('\\?\')){$d='\\?\'+$d}
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($d))
    $in=New-Object IO.FileStream($s,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try{$out=New-Object IO.FileStream($d,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$in.CopyTo($out)}finally{$out.Dispose()}}finally{$in.Dispose()}
}

function Read-V5Csv {
    # Streams a (possibly very large) CSV and returns rows the filter accepts. Optional progress by file position.
    param([string]$Path,[scriptblock]$Filter,[int]$Max=20000,[string]$ProgressStep='',[double]$From=0,[double]$To=0,[string]$ProgressNote='')
    Add-Type -AssemblyName Microsoft.VisualBasic
    $out=New-Object 'System.Collections.Generic.List[object]'
    $fs=New-Object IO.FileStream($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    $len=[Math]::Max([long]1,$fs.Length)
    $p=New-Object Microsoft.VisualBasic.FileIO.TextFieldParser($fs)
    try{
        $p.TextFieldType='Delimited';$p.SetDelimiters(',');$p.HasFieldsEnclosedInQuotes=$true
        if($p.EndOfData){return $out.ToArray()}
        $head=$p.ReadFields();$n=0
        while(-not $p.EndOfData -and $out.Count -lt $Max){
            $n++
            if($ProgressStep -and $n % 20000 -eq 0){Set-CaseStepPercent $ProgressStep ($From+($To-$From)*[Math]::Min(1.0,$fs.Position/$len)) ($ProgressNote+' ('+('{0:N0}' -f $n)+' rows read)')}
            $f=$null;try{$f=$p.ReadFields()}catch{throw ('CSV parse failed near record '+$n+' in '+[IO.Path]::GetFileName($Path)+'. The source is retained; no complete parse is claimed.')}
            if($null -eq $f){continue}
            $row=[ordered]@{};for($i=0;$i -lt $head.Count;$i++){$row[$head[$i]]=$(if($i -lt $f.Count){$f[$i]}else{''})}
            if(& $Filter $row){$out.Add([pscustomobject]$row)}
        }
    }finally{$p.Close();$fs.Dispose()}
    return $out.ToArray()
}

function ConvertFrom-V5Time {
    # Accepts ISO/UTC strings, WebKit microseconds (Chromium), FILETIME and Unix epochs; returns LOCAL datetime or $null.
    param($Value)
    if($null -eq $Value){return $null}
    if($Value -is [datetime]){if($Value.Kind -eq 'Utc'){return $Value.ToLocalTime()};return $Value}
    $s=([string]$Value).Trim();if(-not $s){return $null}
    if($s -match '^\d{16,18}$'){
        $n=[decimal]$s
        if($n -ge 13200000000000000 -and $n -le 13700000000000000){return ([datetime]::new(1601,1,1,0,0,0,[DateTimeKind]::Utc)).AddTicks([long]($n*10)).ToLocalTime()}
        if($n -ge 132000000000000000 -and $n -le 137000000000000000){return [datetime]::FromFileTimeUtc([long]$n).ToLocalTime()}
        return $null
    }
    if($s -match '^\d{10}(\.\d+)?$'){$u=[double]$s;if($u -gt 1500000000 -and $u -lt 2000000000){return ([datetime]::new(1970,1,1,0,0,0,[DateTimeKind]::Utc)).AddSeconds($u).ToLocalTime()}}
    $dto=[datetimeoffset]::MinValue
    if([datetimeoffset]::TryParse($s,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$dto)){
        if($dto.Year -lt 2000 -or $dto.Year -gt 2100){return $null}
        return $dto.UtcDateTime.ToLocalTime()
    }
    return $null
}

function Invoke-V5Exe {
    # Bundle process runner plus our own environment values (used to pass paths into VQL without quoting problems).
    param([string]$Exe,[string[]]$Arguments,[string]$WorkDir,[string]$Name,[int]$Seconds,[string]$Bundle,[hashtable]$Env=@{})
    [void](New-Item -Path $WorkDir -ItemType Directory -Force)
    $saved=@{};foreach($k in $Env.Keys){$saved[$k]=[Environment]::GetEnvironmentVariable($k,'Process');[Environment]::SetEnvironmentVariable($k,[string]$Env[$k],'Process')}
    try{return (Invoke-BundleProcess $Exe $Arguments $WorkDir (Join-Path $WorkDir ($Name+'-stdout.txt')) (Join-Path $WorkDir ($Name+'-stderr.txt')) $Seconds $Bundle)}
    finally{foreach($k in $saved.Keys){[Environment]::SetEnvironmentVariable($k,$saved[$k],'Process')}}
}

$script:V5ShortRuns=New-Object 'System.Collections.Generic.List[object]'

function Get-V5ToolStatus {
    param($Native,[int]$OutputCount)
    if($Native.TimedOut){return 'Incomplete - timeout'}
    if($Native.ExitCode -ne 0){return 'Failed or partial - inspect output'}
    if($OutputCount -eq 0){return 'No structured output'}
    return 'Completed'
}

function Invoke-V5BundleTool {
    # Same contract as the bundle's Invoke-ForensicAddon.ps1 (copies, credential exclusion, run.json), but the
    # integrity check is done once for the whole case instead of once per file.
    param([string]$Bundle,[ValidateSet('Hindsight','SQLiteDissect','CCL','SQLECmd','MFTECmd','SrumECmd')][string]$Tool,[string]$EvidencePath,[string]$OutputDirectory,[string]$SoftwareHive='',[int]$TimeoutMinutes=20,[string]$BrowserType='Edge')
    foreach($path in @($EvidencePath,$OutputDirectory)){if(-not(Test-BundleLocalPath $path)){throw 'Evidence/output must be local without redirected links.'}}
    $item=Get-Item -LiteralPath $EvidencePath -Force -ErrorAction Stop;$source=$item.FullName
    [void](New-Item -Path $OutputDirectory -ItemType Directory -Force);$dest=[IO.Path]::GetFullPath($OutputDirectory)
    if((Test-BundleWithin $source $Bundle) -or (Test-BundleWithin $dest $Bundle)){throw 'Evidence and output must be outside the tool bundle.'}
    if((Test-BundleWithin $dest $source) -or (Test-BundleWithin $source $dest)){throw 'Evidence and output folders must be separate, not nested.'}
    $runName=($Tool+'_'+(Get-Date -Format 'HHmmss')+'_'+[guid]::NewGuid().ToString('N').Substring(0,4))
    $run=Join-Path $dest $runName
    # 7.2.1: browser tools write file names of 80-100 characters several folders deep; under the case folder that passed
    # Windows' 260-character path limit on the first real run (SQLECmd, SQLite Dissect and CCL all failed for one user).
    # They now run in a short folder on the same drive (Reports\_w) and are packed into <run>.zip in the case when done.
    if($Tool -notin @('MFTECmd','SrumECmd') -and ($dest.Length+120) -gt 240){
        $ri=$dest.IndexOf('\Reports\',[StringComparison]::OrdinalIgnoreCase)
        $base=if($ri -ge 0){$dest.Substring(0,$ri+9)}else{Join-Path ([IO.Path]::GetPathRoot($dest)) 'Reports\'}
        $short=Join-Path $base ('_w\'+(($Tool+'xxxx').Substring(0,4))+[guid]::NewGuid().ToString('N').Substring(0,6))
        $script:V5ShortRuns.Add([pscustomobject]@{Short=$short;Dest=$dest;Name=$runName})
        $run=$short
    }
    [void](New-Item -Path $run -ItemType Directory -Force)
    $work=Join-Path $run 'working';[void](New-Item $work -ItemType Directory)
    $resultDir=Join-Path $run 'tool-output';[void](New-Item $resultDir -ItemType Directory)
    if($item.PSIsContainer){
        $copyRoot=Join-Path $work 'input'
        $scope=New-BundleAnalysisCopy $source $copyRoot 20000 10737418240 ($Tool -eq 'Hindsight')
        $scope | ConvertTo-Json | Set-Content (Join-Path $run 'copy-scope.json') -Encoding UTF8
        $workingInput=$copyRoot
    }else{
        if($item.Length -gt 10GB){throw 'Over the 10 GiB working-copy cap.'}
        $workingInput=Join-Path $work $item.Name
        Copy-Item -LiteralPath $source -Destination $workingInput -ErrorAction Stop
        foreach($side in @('-wal','-shm','-journal')){if(Test-Path -LiteralPath ($source+$side) -PathType Leaf){Copy-Item -LiteralPath ($source+$side) -Destination ($workingInput+$side) -ErrorAction Stop}}
    }
    $softCopy=''
    if($SoftwareHive){$softCopy=Join-Path $work 'SOFTWARE';Copy-Item -LiteralPath $SoftwareHive -Destination $softCopy -ErrorAction Stop}
    $def=Get-BundleTool $Bundle $Tool;$exe=Join-Path $Bundle $def.Executable
    $prefix=@($def.PrefixArguments | ForEach-Object {Join-Path $Bundle $_})
    switch($Tool){
        'Hindsight' {$a=@('-i',$workingInput,'-b',$BrowserType,'-f','jsonl','-o',(Join-Path $resultDir 'hindsight'),'-l',(Join-Path $run 'hindsight.log'),'--temp_dir',(Join-Path $work 'hindsight-temp'))}
        'SQLiteDissect' {$a=@($workingInput,'--carve','--carve-freelists','-e','csv','-d',$resultDir)}
        'CCL' {$a=@('-I','-B',(Join-Path $Bundle 'adapters/ccl_cache.py'),'--input',$workingInput,'--output',(Join-Path $resultDir 'cache'))}
        'SQLECmd' {$a=@('-f',$workingInput,'--csv',$resultDir,'--json',$resultDir,'--maps',(Join-Path $Bundle 'tools/SQLECmd/Maps'),'--temp',(Join-Path $work 'sqle-temp'),'--noblob')}
        'MFTECmd' {$a=@('-f',$workingInput,'--csv',$resultDir)}
        'SrumECmd' {$a=@('-f',$workingInput,'--csv',$resultDir);if($softCopy){$a+=@('-r',$softCopy)}}
    }
    $native=Invoke-BundleProcess $exe ($prefix+$a) $run (Join-Path $run 'stdout.txt') (Join-Path $run 'stderr.txt') ($TimeoutMinutes*60) $Bundle
    $outputs=@(Get-ChildItem $resultDir -File -Recurse -Force -ErrorAction SilentlyContinue)
    $status=Get-V5ToolStatus $native $outputs.Count
    [pscustomobject]@{Tool=$Tool;Source=$source;Status=$status;Native=$native;OutputFiles=@($outputs | ForEach-Object {[pscustomobject]@{Path=$_.FullName.Substring($run.Length+1);Bytes=$_.Length}});Meaning='Tool output on analysis copies; not a verdict.'} | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $run 'run.json') -Encoding UTF8
    [pscustomobject]@{Status=$status;Run=$run;Output=$resultDir;Files=$outputs;Detail=($status+'; see run.json, stdout.txt and stderr.txt in '+$runName+' (the run may be archived as a ZIP).')}
}

function Complete-V5ShortRuns {
    # Packs each browser-tool run that worked in Reports\_w into <its case folder>\<run>.zip (entry names may be long;
    # the ZIP's own path is short), checks the ZIP holds every file, then removes the short working folder.
    if(-not $script:V5ShortRuns.Count){return}
    $wRoot=Split-Path $script:V5ShortRuns[0].Short -Parent
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach($x in @($script:V5ShortRuns.ToArray())){
        try{
            if(-not (Test-Path -LiteralPath $x.Short)){continue}
            [void](New-Item -ItemType Directory -Force -Path $x.Dest)
            $zip=Join-Path $x.Dest ($x.Name+'.zip')
            $n=@(Get-ChildItem -LiteralPath $x.Short -Recurse -File -Force -ErrorAction SilentlyContinue).Count
            [IO.Compression.ZipFile]::CreateFromDirectory($x.Short,$zip,[IO.Compression.CompressionLevel]::Optimal,$true)
            $za=[IO.Compression.ZipFile]::OpenRead($zip);try{$m=@($za.Entries | Where-Object {$_.Name}).Count}finally{$za.Dispose()}
            if($m -ge $n){Remove-Item -LiteralPath $x.Short -Recurse -Force -ErrorAction SilentlyContinue}
            if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'ShortPath' ('Browser tool run packed: '+$x.Name+'.zip ('+$m+' of '+$n+' files)')}
        }catch{if(Get-Command Write-RarError -ErrorAction SilentlyContinue){Write-RarError $_ ('Packing browser tool run '+$x.Name) $true}}
        [void]$script:V5ShortRuns.Remove($x)
    }
    if((Test-Path -LiteralPath $wRoot) -and -not @(Get-ChildItem -LiteralPath $wRoot -Force -ErrorAction SilentlyContinue).Count){Remove-Item -LiteralPath $wRoot -Force -ErrorAction SilentlyContinue}
}

function Get-V5FocusWindows {
    # "2026-11-02 10:30-10:40; 2026-11-02 15:00-15:10" -> windows. Falls back to +/-10 min around attacker/suspect bank rows.
    param([string]$Text,$KeyTimeline)
    $w=New-Object 'System.Collections.Generic.List[object]'
    foreach($part in @(([string]$Text) -split '[;\r\n]+')){
        $t=$part.Trim();if(-not $t){continue}
        if($t -match '^(\d{4}-\d{1,2}-\d{1,2})\s+(\d{1,2}:\d{2})\s*(?:-|to)\s*(\d{1,2}:\d{2})$'){
            try{$a=[datetime]::Parse($Matches[1]+' '+$Matches[2],[Globalization.CultureInfo]::InvariantCulture);$b=[datetime]::Parse($Matches[1]+' '+$Matches[3],[Globalization.CultureInfo]::InvariantCulture);if($b -gt $a){$w.Add([pscustomobject]@{Start=$a;End=$b;Label=$t})}}catch{}
        }
    }
    if($w.Count -eq 0){
        foreach($k in @($KeyTimeline)){
            if([string](Get-V5Prop $k 'What' '') -like 'BANK*' -and [string](Get-V5Prop $k 'Detail' '') -match 'ATTACKER|SUSPECT'){
                try{$t=[datetime]::Parse([string]$k.TimeLocal,[Globalization.CultureInfo]::InvariantCulture);$w.Add([pscustomobject]@{Start=$t.AddMinutes(-10);End=$t.AddMinutes(10);Label=('Around bank entry '+$t.ToString('MM/dd HH:mm'))})}catch{}
            }
        }
    }
    return $w.ToArray()
}

function Read-V5Statements {
    # case\statements.csv: Date,Time,Source,Person,Statement,Approximate  (written by the examiner from statements / emails)
    param([string]$Path)
    $out=New-Object 'System.Collections.Generic.List[object]'
    if(-not $Path -or -not(Test-Path -LiteralPath $Path)){return $out.ToArray()}
    foreach($r in @(Import-Csv -LiteralPath $Path)){
        $date=[string](Get-V5Prop $r 'Date' '');$time=[string](Get-V5Prop $r 'Time' '');$text=[string](Get-V5Prop $r 'Statement' '')
        if(-not $date -or -not $text){continue}
        $t=$null
        foreach($fmt in @('yyyy-MM-dd H:mm','yyyy-MM-dd h:mm tt','yyyy-MM-dd HH:mm:ss','M/d/yyyy H:mm','M/d/yyyy h:mm tt','yyyy-MM-dd')){
            $v=[datetime]::MinValue;$s=($date+' '+$time).Trim();if($fmt -eq 'yyyy-MM-dd'){$s=$date}
            if([datetime]::TryParseExact($s,$fmt,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AllowWhiteSpaces,[ref]$v)){$t=$v;break}
        }
        if($null -eq $t){continue}
        $approx=([string](Get-V5Prop $r 'Approximate' '')) -match '^(y|yes|true|1|~)'
        $out.Add([pscustomobject]@{Time=$t;HasTime=[bool]$time;Approximate=$approx;Source=[string](Get-V5Prop $r 'Source' 'Statement');Person=[string](Get-V5Prop $r 'Person' '');Text=$text})
    }
    return $out.ToArray()
}

function Get-V5BrowserProfiles {
    # Browser profile folders already preserved by the banking-compromise checks (addons-v3.5\06_Browsers).
    param([string]$Folder,[string[]]$Users)
    $root=Join-Path $Folder 'addons-v3.5\06_Browsers\Users'
    $out=@()
    if(-not(Test-Path -LiteralPath $root)){return $out}
    foreach($u in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue)){
        if(@($Users).Count -and -not (@($Users) | Where-Object {$_ -ieq $u.Name})){continue}
        foreach($b in @(@{Rel='AppData\Local\Microsoft\Edge\User Data';Type='Edge';Name='Edge'},@{Rel='AppData\Local\Google\Chrome\User Data';Type='Chrome';Name='Chrome'},@{Rel='AppData\Local\BraveSoftware\Brave-Browser\User Data';Type='Brave';Name='Brave'})){
            $ud=Join-Path $u.FullName $b.Rel
            if(-not(Test-Path -LiteralPath $ud)){continue}
            foreach($p in @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object {Test-Path -LiteralPath (Join-Path $_.FullName 'History')})){
                $out+=[pscustomobject]@{User=$u.Name;Browser=$b.Name;Type=$b.Type;Profile=$p.Name;Path=$p.FullName;Live=(Join-Path (Join-Path $env:SystemDrive ('Users\'+$u.Name)) (Join-Path $b.Rel $p.Name))}
            }
        }
    }
    return $out
}

function Get-V5UrlRows {
    # Generic normalizer for tool CSV/JSONL output: one row per URL with the best time found in the same record.
    param([string]$Dir,[string]$ToolName,[string]$ProfileLabel,[int]$Max=200000)
    $rows=New-Object 'System.Collections.Generic.List[object]'
    if(-not(Test-Path -LiteralPath $Dir)){return $rows.ToArray()}
    $urlRx=[regex]'(?i)\b(?:https?|ftp|file|chrome|edge)://[^\s"''<>\\,]{3,2000}'
    foreach($f in @(Get-ChildItem -LiteralPath $Dir -Recurse -File -Include *.csv,*.jsonl,*.json -ErrorAction SilentlyContinue)){
        if($rows.Count -ge $Max){break}
        if($f.Length -gt 1GB){continue}
        $carved=($f.Name -match '(?i)carv|freelist|unalloc|free')
        $isJsonl=$f.Extension -ieq '.jsonl'
        $reader=New-Object IO.StreamReader($f.FullName)
        try{
            $header=$null;$line=$null;$n=0
            while($null -ne ($line=$reader.ReadLine()) -and $rows.Count -lt $Max){
                $n++
                if(-not $isJsonl -and $n -eq 1 -and $f.Extension -ieq '.csv'){$header=$line;continue}
                $m=$urlRx.Matches($line);if($m.Count -eq 0){continue}
                $time=$null;$meaning=''
                if($isJsonl){
                    try{$o=$line | ConvertFrom-Json}catch{$o=$null}
                    if($o){foreach($k in @('datetime','timestamp','visit_time','last_visit_time','time','Timestamp','date')){$v=Get-V5Prop $o $k;if($null -ne $v){$time=ConvertFrom-V5Time $v;if($time){$meaning=$k;break}}}
                        $kind=[string](Get-V5Prop $o 'data_type' (Get-V5Prop $o 'type' ''));if($kind){$meaning=($kind+' / '+$meaning).Trim(' /')}}
                }else{
                    foreach($tm in [regex]::Matches($line,'(?<![\d])(1[34]\d{15})(?![\d])')){$time=ConvertFrom-V5Time $tm.Groups[1].Value;if($time){$meaning='WebKit time in same record';break}}
                    if(-not $time){foreach($tm in [regex]::Matches($line,'20\d\d-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?')){$time=ConvertFrom-V5Time $tm.Value;if($time){$meaning='Date/time text in same record';break}}}
                }
                $seen=@{}
                foreach($u in $m){
                    $url=$u.Value.TrimEnd('.',')',';');if($seen.ContainsKey($url)){continue};$seen[$url]=1
                    $rows.Add([pscustomobject]@{Tool=$ToolName;Profile=$ProfileLabel;Time=$time;TimeMeaning=$meaning;Url=$url;Carved=[bool]$carved;File=$f.FullName;Line=$n})
                }
            }
        }finally{$reader.Dispose()}
    }
    return $rows.ToArray()
}

function Invoke-V5Velociraptor {
    # 7.2: raw NTFS copies and the USN change journal with traceCORE's own reader (addons\TcNtfs.cs, no third-party
    # licence): $MFT, the SOFTWARE hive, SRUDB.dat and (optionally) the page file are read straight from the volume
    # without opening them, and the change journal is read for the case window. Read-only.
    # If the reader cannot run here and Velociraptor has been linked in Settings, the 7.1 Velociraptor queries are used.
    param([string]$Bundle,[string]$OutDir,[datetime]$StartLocal,[datetime]$EndLocal,[bool]$WantPagefile,[int]$TimeoutMinutes)
    [void](New-Item -Path $OutDir -ItemType Directory -Force)
    $log=New-Object 'System.Collections.Generic.List[string]'
    $res=[pscustomobject]@{Mft='';Software='';Srum='';Pagefile='';Usn='';UsnRows=0;UsnFirst=$null;Errors=@();Log=$log;Reader='traceCORE NTFS reader'}
    $step='Raw NTFS copy and USN journal'
    $v=$null
    try{Import-TcNtfs;$v=Open-TcVolume $env:SystemDrive}
    catch{
        $log.Add('NTFS reader not available: '+$_.Exception.Message)
        $linked=Get-V72LinkedTool $Bundle 'Velociraptor\velociraptor.exe'
        if(Test-Path -LiteralPath $linked){Set-Content -LiteralPath (Join-Path $OutDir 'RunLog.txt') -Value $log -Encoding UTF8;return (Invoke-V5VelociraptorLinked $linked $Bundle $OutDir $StartLocal $EndLocal $WantPagefile $TimeoutMinutes)}
        $res.Errors+=('The NTFS reader could not run ('+$_.Exception.Message+') and Velociraptor is not linked in Settings > Components.');return $res
    }
    try{
        $log.Add('Volume '+$env:SystemDrive+': cluster '+$v.ClusterSize+' bytes, file record '+$v.RecordSize+' bytes, '+$v.RecordCount+' records')
        $copy={param([string]$Name,[string]$Rel,[string]$Dest,[double]$Pct)
            Set-CaseStepPercent $step $Pct ('Copying '+$Name)
            try{$sw=[Diagnostics.Stopwatch]::StartNew();$f=Copy-TcNtfsFile $v $Rel $Dest;$log.Add($Name+': '+$f.Length+' bytes in '+[Math]::Round($sw.Elapsed.TotalSeconds,1)+' s');return $true}
            catch{$log.Add($Name+': '+$_.Exception.Message);return $false}}
        if(& $copy 'the file-system master table ($MFT)' '$MFT' (Join-Path $OutDir 'MFT') 2){$res.Mft=Join-Path $OutDir 'MFT'}else{$res.Errors+='Could not copy $MFT.'}
        if(& $copy 'the SOFTWARE registry hive' 'Windows\System32\config\SOFTWARE' (Join-Path $OutDir 'SOFTWARE') 25){$res.Software=Join-Path $OutDir 'SOFTWARE'}else{$res.Errors+='Could not copy the SOFTWARE registry hive.'}
        if(& $copy 'the app-usage database (SRUDB.dat)' 'Windows\System32\sru\SRUDB.dat' (Join-Path $OutDir 'SRUDB.dat') 30){$res.Srum=Join-Path $OutDir 'SRUDB.dat'}else{$res.Errors+='Could not copy SRUDB.dat.'}
        # 7.4: the program inventory (Amcache.hve) for the unified timeline; read later on the drive, never on the PC
        if(-not (& $copy 'the program inventory (Amcache.hve)' 'Windows\AppCompat\Programs\Amcache.hve' (Join-Path $OutDir 'Amcache.hve') 32)){$res.Errors+='Could not copy Amcache.hve.'}
        if($WantPagefile){
            # 7.2: the page file is the largest copy (often 4-16 GB). Copy it only when the tool drive has room for it plus 2 GB.
            $pfLen=-1L;try{$pfLen=(New-Object IO.FileInfo (Join-Path ($env:SystemDrive+'\') 'pagefile.sys')).Length}catch{}
            $freeNow=-1L;try{$freeNow=(New-Object IO.DriveInfo ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($OutDir)))).AvailableFreeSpace}catch{}
            if($pfLen -gt 0 -and $freeNow -ge 0 -and $freeNow -lt ($pfLen+2GB)){$res.Errors+=('Page file not copied: it is '+[math]::Round($pfLen/1GB,1)+' GB and the tool drive has '+[math]::Round($freeNow/1GB,1)+' GB free (2 GB is kept in reserve).');$log.Add('pagefile.sys skipped for space: '+$pfLen+' bytes, '+$freeNow+' free')}
            elseif(& $copy 'the page file (large)' 'pagefile.sys' (Join-Path $OutDir 'pagefile.sys') 35){$res.Pagefile=Join-Path $OutDir 'pagefile.sys'}else{$res.Errors+='Could not copy pagefile.sys.'}
        }
        Set-CaseStepPercent $step 50 'Reading the USN change journal for the case period'
        try{
            $u=@($v.ReadUsn($StartLocal.ToUniversalTime(),$EndLocal.ToUniversalTime(),0))
            $usnOut=Join-Path $OutDir 'usn-journal-case-window.jsonl'
            $sb=New-Object Text.StringBuilder
            $paths=@{}
            foreach($x in $u){
                $pk=[string]$x.ParentRecord+':'+$x.ParentSequence
                if(-not $paths.ContainsKey($pk)){$paths[$pk]=$env:SystemDrive+$v.PathOf($x.ParentRecord,$x.ParentSequence)}
                $o=[ordered]@{Timestamp=$x.Time.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ');OSPath=($paths[$pk]+'\'+$x.Name);Filename=$x.Name;Reason=$x.Reasons;Usn=$x.Usn;FileRecord=$x.FileRecord;FileSequence=$x.FileSequence;ParentRecord=$x.ParentRecord;Attributes=$x.Attributes}
                [void]$sb.AppendLine(($o | ConvertTo-Json -Compress))
            }
            [IO.File]::WriteAllText($usnOut,$sb.ToString(),(New-Object Text.UTF8Encoding $false))
            $res.Usn=$usnOut;$res.UsnRows=$u.Count
            $first=@($v.ReadUsn([datetime]::new(1990,1,1,0,0,0,[DateTimeKind]::Utc),[datetime]::UtcNow.AddDays(1),1))
            if($first.Count){$res.UsnFirst=$first[0].Time.ToLocalTime()}
            $log.Add('USN change journal: '+$u.Count+' records in the case window'+$(if($first.Count){'; journal reaches back to '+$res.UsnFirst.ToString('yyyy-MM-dd HH:mm:ss')}else{''}))
        }catch{$res.Errors+=('The USN change journal could not be read: '+$_.Exception.Message)}
    }finally{if($v){$v.Dispose()}}
    Set-Content -LiteralPath (Join-Path $OutDir 'RunLog.txt') -Value $log -Encoding UTF8
    $hashRows=@(foreach($p in @($res.Mft,$res.Software,$res.Srum,$res.Pagefile,$res.Usn,(Join-Path $OutDir 'Amcache.hve'))){if($p -and (Test-Path -LiteralPath $p)){[pscustomobject]@{File=(Split-Path $p -Leaf);Bytes=(Get-Item -LiteralPath $p).Length;SHA256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash}}})
    Save-V5Csv $hashRows (Join-Path $OutDir 'raw-copies-SHA256.csv')
    return $res
}

function Invoke-V5VelociraptorLinked {
    # 7.1 method, used only when the NTFS reader cannot run and you linked Velociraptor in Settings > Components.
    # Narrow, reviewed offline queries only: copy named NTFS files and read the USN change journal. No config,
    # no service, no upload, no artifacts or presets. Every query is saved in vql-queries.txt.
    param([string]$Exe,[string]$Bundle,[string]$OutDir,[datetime]$StartLocal,[datetime]$EndLocal,[bool]$WantPagefile,[int]$TimeoutMinutes)
    $exe=$Exe
    $drive=$env:SystemDrive.TrimEnd('\')
    $dev='\\.\'+$drive
    [void](New-Item -Path $OutDir -ItemType Directory -Force)
    $log=New-Object 'System.Collections.Generic.List[string]'
    $res=[pscustomobject]@{Mft='';Software='';Srum='';Pagefile='';Usn='';UsnRows=0;UsnFirst=$null;Errors=@();Log=$log}
    $queries=Join-Path $OutDir 'vql-queries.txt'
    $q={param([string]$Name,[string]$Vql,[hashtable]$Env,[int]$Sec)
        Add-Content -LiteralPath $queries -Value ('### '+$Name+"`r`n"+$Vql+"`r`n") -Encoding UTF8
        $r=Invoke-V5Exe $exe @('query','--format','jsonl',$Vql) (Join-Path $OutDir 'velociraptor-runs') $Name $Sec $Bundle $Env
        $log.Add($Name+': exit '+$r.ExitCode+$(if($r.TimedOut){' TIMEOUT'}else{''}))
        $r}
    $copy={param([string]$Name,[string]$Src,[string]$Dest,[int]$Sec)
        if(Test-Path -LiteralPath $Dest){return $true}
        $vql="SELECT copy(filename=environ(var='V5_SRC'), accessor='ntfs', dest=environ(var='V5_DST')) AS Copied FROM scope()"
        $r=& $q ('copy-'+$Name) $vql @{V5_SRC=$Src;V5_DST=$Dest} $Sec
        if(-not(Test-Path -LiteralPath $Dest)){
            # Fallback: the engine's own file-system copy command.
            $dir=Join-Path $OutDir ('fs-cp-'+$Name);[void](New-Item $dir -ItemType Directory -Force)
            $r2=Invoke-V5Exe $exe @('fs','--accessor','ntfs','cp',$Src,$dir) (Join-Path $OutDir 'velociraptor-runs') ('fscp-'+$Name) $Sec $Bundle @{}
            $log.Add('fs cp '+$Name+': exit '+$r2.ExitCode)
            $got=@(Get-ChildItem -LiteralPath $dir -Recurse -File -ErrorAction SilentlyContinue | Sort-Object Length -Descending | Select-Object -First 1)
            if($got.Count){Move-Item -LiteralPath $got[0].FullName -Destination $Dest -Force}
        }
        return (Test-Path -LiteralPath $Dest)
    }
    $sec=[Math]::Max(300,$TimeoutMinutes*60)
    Set-CaseStepPercent 'Raw NTFS copy and USN journal' 2 'Copying the file-system master table ($MFT)'
    if(& $copy 'MFT' ($dev+'\$MFT') (Join-Path $OutDir 'MFT') $sec){$res.Mft=Join-Path $OutDir 'MFT'}else{$res.Errors+='Could not copy $MFT.'}
    Set-CaseStepPercent 'Raw NTFS copy and USN journal' 25 'Copying the SOFTWARE registry hive'
    if(& $copy 'SOFTWARE' ($dev+'\Windows\System32\config\SOFTWARE') (Join-Path $OutDir 'SOFTWARE') 600){$res.Software=Join-Path $OutDir 'SOFTWARE'}else{$res.Errors+='Could not copy the SOFTWARE registry hive.'}
    Set-CaseStepPercent 'Raw NTFS copy and USN journal' 30 'Copying the app-usage database (SRUDB.dat)'
    if(& $copy 'SRUDB' ($dev+'\Windows\System32\sru\SRUDB.dat') (Join-Path $OutDir 'SRUDB.dat') 600){$res.Srum=Join-Path $OutDir 'SRUDB.dat'}else{$res.Errors+='Could not copy SRUDB.dat.'}
    if(-not (& $copy 'Amcache' ($dev+'\Windows\AppCompat\Programs\Amcache.hve') (Join-Path $OutDir 'Amcache.hve') 600)){$res.Errors+='Could not copy Amcache.hve.'}
    if($WantPagefile){
        Set-CaseStepPercent 'Raw NTFS copy and USN journal' 35 'Copying the page file (large)'
        if(& $copy 'pagefile' ($dev+'\pagefile.sys') (Join-Path $OutDir 'pagefile.sys') $sec){$res.Pagefile=Join-Path $OutDir 'pagefile.sys'}else{$res.Errors+='Could not copy pagefile.sys.'}
    }
    # USN change journal, limited to the case window (local -> UTC epoch seconds).
    $a=[long]([datetimeoffset]$StartLocal).ToUnixTimeSeconds();$b=[long]([datetimeoffset]$EndLocal).ToUnixTimeSeconds()
    $usnOut=Join-Path $OutDir 'usn-journal-case-window.jsonl'
    $variants=@(
        "SELECT * FROM parse_usn(accessor='ntfs', filename=environ(var='V5_J')) WHERE Timestamp >= timestamp(epoch=$a) AND Timestamp < timestamp(epoch=$b)",
        "SELECT * FROM parse_usn(device=environ(var='V5_DEV')) WHERE Timestamp >= timestamp(epoch=$a) AND Timestamp < timestamp(epoch=$b)"
    )
    $firsts=@("SELECT Timestamp FROM parse_usn(accessor='ntfs', filename=environ(var='V5_J')) LIMIT 1","SELECT Timestamp FROM parse_usn(device=environ(var='V5_DEV')) LIMIT 1")
    $env2=@{V5_J=($dev+'\$Extend\$UsnJrnl:$J');V5_DEV=($dev+'\')}
    for($i=0;$i -lt $variants.Count;$i++){
        Set-CaseStepPercent 'Raw NTFS copy and USN journal' 50 ('Reading the USN change journal for the case period'+$(if($i){' (second method)'}else{''}))
        $r=& $q ('usn-window-'+$i) $variants[$i] $env2 $sec
        $text=''
        if(Test-Path -LiteralPath $r.Stdout){$text=[IO.File]::ReadAllText($r.Stdout)}
        if($r.ExitCode -eq 0 -and $text -match '"Timestamp"'){
            [IO.File]::WriteAllText($usnOut,$text,[Text.Encoding]::UTF8);$res.Usn=$usnOut
            $res.UsnRows=@($text -split "`n" | Where-Object {$_.Trim()}).Count
            $f=& $q ('usn-first-'+$i) $firsts[$i] $env2 600
            try{$line=@([IO.File]::ReadAllLines($f.Stdout) | Where-Object {$_ -match 'Timestamp'})[0];$res.UsnFirst=ConvertFrom-V5Time (($line | ConvertFrom-Json).Timestamp)}catch{}
            break
        }
    }
    if(-not $res.Usn){$res.Errors+='The USN change journal could not be read with either query form (see velociraptor-runs).'}
    Set-Content -LiteralPath (Join-Path $OutDir 'RunLog.txt') -Value $log -Encoding UTF8
    $hashRows=@(foreach($p in @($res.Mft,$res.Software,$res.Srum,$res.Pagefile,$res.Usn,(Join-Path $OutDir 'Amcache.hve'))){if($p -and (Test-Path -LiteralPath $p)){[pscustomobject]@{File=(Split-Path $p -Leaf);Bytes=(Get-Item -LiteralPath $p).Length;SHA256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash}}})
    Save-V5Csv $hashRows (Join-Path $OutDir 'raw-copies-SHA256.csv')
    return $res
}

function Get-V5UsnRows {
    param([string]$Path,[string]$ProgressStep='',[double]$From=0,[double]$To=0)
    $rows=New-Object 'System.Collections.Generic.List[object]'
    if(-not $Path -or -not(Test-Path -LiteralPath $Path)){return $rows.ToArray()}
    $reader=New-Object IO.StreamReader($Path)
    try{
        $line=$null
        $len=[Math]::Max([long]1,$reader.BaseStream.Length);$n=0
        while($null -ne ($line=$reader.ReadLine())){
            $n++;if($ProgressStep -and $n % 5000 -eq 0){Set-CaseStepPercent $ProgressStep ($From+($To-$From)*[Math]::Min(1.0,$reader.BaseStream.Position/$len)) ('Reading change-journal records ('+('{0:N0}' -f $n)+' so far)')}
            if(-not $line.Trim()){continue}
            try{$o=$line | ConvertFrom-Json}catch{continue}
            $t=ConvertFrom-V5Time (Get-V5Prop $o 'Timestamp');if(-not $t){continue}
            $osPath=[string](Get-V5Prop $o 'OSPath' (Get-V5Prop $o 'FullPath' (Get-V5Prop $o '_FullPath' '')))
            $name=[string](Get-V5Prop $o 'Filename' (Get-V5Prop $o 'Name' ''))
            if(-not $osPath){$osPath=$name}
            $reason=Get-V5Prop $o 'Reason' '';if($reason -is [array]){$reason=($reason -join ',')}
            $rows.Add([pscustomobject]@{Time=$t;Path=$osPath;Name=$name;Reason=[string]$reason;Usn=[string](Get-V5Prop $o 'Usn' '')})
        }
    }finally{$reader.Dispose()}
    return $rows.ToArray()
}


# ---------------- v5.3: per-file toolkit check, antivirus blocks, per-tool availability ----------------
function Get-V5ModuleToolDirs {
    # Which toolkit folders each check needs. Files outside tools/ (runtimes, adapters, scripts) are needed by all.
    @{RawNtfs=@();MftTimeline=@('tools/MFTECmd');SrumCheck=@('tools/SrumECmd');Hindsight=@('tools/hindsight')
      SqliteCarve=@('tools/sqlite-dissect');SqleParse=@('tools/SQLECmd');CacheDecode=@('tools/ccl','tools/ccl-snappy-source')
      Communications=@('tools/ccl','tools/ccl-snappy-source');MemoryRemnants=@()}
}
function Get-V5FileGroup {param([string]$Rel) $r=$Rel.Replace('\','/');if($r -match '^(tools/[^/]+)/'){return $Matches[1]};return 'shared'}
function Test-V5BundleFiles {
    # Like the toolkit's own integrity check, but it checks EVERY file and says why each problem file failed,
    # instead of stopping at the first one. Read with sharing so a scanner holding a file open is not a failure.
    param([string]$Root,[string]$Step='')
    $parsed=Get-Content -LiteralPath (Join-Path $Root 'Payload-SHA256.json') -Raw -ErrorAction Stop | ConvertFrom-Json;$rows=@($parsed)
    if($rows.Count -lt 10){throw 'The toolkit file list (Payload-SHA256.json) is missing or incomplete.'}
    $problems=New-Object 'System.Collections.Generic.List[object]';$known=@{};$n=0
    $sha=[Security.Cryptography.SHA256]::Create()
    try{
        foreach($r in $rows){
            $n++;if($Step -and $n % 25 -eq 0){Set-CaseStepPercent $Step (90.0*$n/$rows.Count) ('Checking toolkit file '+$n+' of '+$rows.Count)}
            $rel=[string]$r.Path;$known[$rel.Replace('\','/').ToLowerInvariant()]=$true
            $path=Join-Path $Root $rel;$grp=Get-V5FileGroup $rel
            if(-not(Test-Path -LiteralPath $path -PathType Leaf)){$problems.Add([pscustomobject]@{File=$rel;Group=$grp;Problem='Missing';Detail='The file is not there (removed, quarantined by antivirus, or not extracted).'});continue}
            try{
                $fs=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                try{$len=$fs.Length;$h=([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-','')}finally{$fs.Dispose()}
                if($len -ne [long]$r.Bytes -or $h -ne ([string]$r.SHA256).ToUpperInvariant()){$problems.Add([pscustomobject]@{File=$rel;Group=$grp;Problem='Changed';Detail=('Size/fingerprint differs from the pinned list (expected '+$r.Bytes+' bytes).')})}
            }catch{
                $m=$_.Exception.Message;if($_.Exception.InnerException){$m+=' '+$_.Exception.InnerException.Message}
                $kind=$(if($m -match '(?i)virus|potentially unwanted|malware|0x800700E1|0x800700E2|threat'){'Blocked by antivirus'}elseif($m -match '(?i)being used by another process|sharing violation'){'Locked by another program'}elseif($m -match '(?i)denied'){'Access denied'}else{'Unreadable'})
                $problems.Add([pscustomobject]@{File=$rel;Group=$grp;Problem=$kind;Detail=$m})
            }
        }
    }finally{$sha.Dispose()}
    foreach($folder in @('tools','runtimes','adapters')){
        $base=Join-Path $Root $folder;if(-not(Test-Path -LiteralPath $base)){continue}
        foreach($f in @(Get-ChildItem -LiteralPath $base -Recurse -File -Force -ErrorAction SilentlyContinue)){
            # 7.2: macOS metadata (._name, .DS_Store) left by copying from a Mac is not part of the toolkit and is not a problem.
            if($f.Name -like '._*' -or $f.Name -eq '.DS_Store' -or $f.FullName -match '[\\/]__MACOSX[\\/]'){continue}
            $rel=$f.FullName.Substring($Root.TrimEnd('\','/').Length+1).Replace('\','/')
            if(-not $known.ContainsKey($rel.ToLowerInvariant())){$problems.Add([pscustomobject]@{File=$rel;Group=(Get-V5FileGroup $rel);Problem='Unexpected file';Detail='A file that is not in the pinned list is inside the toolkit.'})}
        }
    }
    [pscustomobject]@{Checked=$rows.Count;Problems=$problems.ToArray()}
}
function Get-V5AvBlocks {
    # Microsoft Defender detections that name a file inside THIS toolkit folder and in its current file list
    # (read-only lookup). -History returns the others: detections from older copies of the tool, or of files
    # this version no longer ships (e.g. XstExport.exe from 5.7 and earlier). Defender keeps those in its history.
    param([string]$Root,[switch]$History)
    $out=@()
    $full=[IO.Path]::GetFullPath($Root).TrimEnd('\','/')
    $current=@{};try{$parsed=Get-Content -LiteralPath (Join-Path $Root 'Payload-SHA256.json') -Raw | ConvertFrom-Json;foreach($r in @($parsed)){$current[([string]$r.Path).Replace('/','\').ToLowerInvariant()]=$true}}catch{}
    try{
        $names=@{};foreach($t in @(Get-MpThreat -ErrorAction Stop)){$names[[string]$t.ThreatID]=[string]$t.ThreatName}
        foreach($d in @(Get-MpThreatDetection -ErrorAction Stop)){
            foreach($res in @($d.Resources)){
                $p=[string]$res -replace '^[a-z]+:_',''
                $inThis=$p.StartsWith($full+'\',[StringComparison]::OrdinalIgnoreCase)
                $isCurrent=$inThis -and $current.ContainsKey($p.Substring($full.Length+1).ToLowerInvariant())
                $related=$inThis -or $p -match '(?i)Forensic-Bundle|Remote-Access-Review|traceCORE|\\RAR5'
                if(($History -and $related -and -not $isCurrent) -or (-not $History -and $isCurrent)){
                    $out+=[pscustomobject]@{Time=$d.InitialDetectionTime;Threat=$(if($names.ContainsKey([string]$d.ThreatID)){$names[[string]$d.ThreatID]}else{'ThreatID '+$d.ThreatID});File=$p;Action=[string]$d.ActionSuccess}
                }
            }
        }
    }catch{}
    return $out
}
function Get-V72LinkedTool {
    # 7.2: copyleft programs are not shipped; they are linked by the user in Settings > Components (addons\Tools\<folder>).
    param([string]$Bundle,[string]$Rel)
    $root=$(if($env:RAR_ROOT){$env:RAR_ROOT}else{Split-Path (Split-Path $Bundle -Parent) -Parent})
    return (Join-Path $root ('addons\Tools\'+$Rel))
}
function Test-V5ToolReadable {
    # Fast check used by the wizard: can each check's main program be opened? (Antivirus blocks show up here.)
    param([string]$Root)
    $main=@{MftTimeline='tools/MFTECmd/MFTECmd.dll';SrumCheck='tools/SrumECmd/SrumECmd.dll';Hindsight='tools/hindsight/hindsight.exe';SqliteCarve='tools/sqlite-dissect/sqlite_dissect.exe';SqleParse='tools/SQLECmd/SQLECmd.dll';CacheDecode='runtimes/python/python.exe'}
    $linkedMain=@{Communications='libpff\pypff.cp313-win_amd64.pyd';MemoryRemnants='bulk_extractor\bulk_extractor64.exe'}
    $res=@{}
    foreach($k in @($main.Keys)+@($linkedMain.Keys)){
        if($linkedMain.ContainsKey($k)){$p=Get-V72LinkedTool $Root $linkedMain[$k];if(-not(Test-Path -LiteralPath $p)){$res[$k]='Not linked (Settings > Components)';continue}}
        else{$p=Join-Path $Root $main[$k]}
        if(-not(Test-Path -LiteralPath $p)){$res[$k]='Program missing (quarantined?)';continue}
        try{$fs=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite);try{$b=New-Object byte[] 4096;[void]$fs.Read($b,0,4096)}finally{$fs.Dispose()}}
        catch{$res[$k]=$(if($_.Exception.Message -match '(?i)virus|potentially unwanted|malware'){'Blocked by antivirus'}else{'Cannot be opened'})}
    }
    return $res
}

function Invoke-V5Forensic {
    param([string]$Folder,[string]$ToolRoot,$Meta,$Options,$Model)
    $out=Join-Path $Folder 'forensic-v5';[void](New-Item -Path $out -ItemType Directory -Force)
    $res=[pscustomobject]@{Status='Collected';Detail='';Modules=@();Findings=@();Timeline=@();Comms=@();CommsReports=@();Recovered=@();Remnants=@();Statements=@();Focus=@();UsnCoverage='';Folder='forensic-v5';Bundle=''}
    $req=Get-V5Request $Options;$v5=Get-V5Prop $req 'V5'
    $selected=@(Get-V5Prop $v5 'Modules' @());$users=@(Get-V5Prop $v5 'Profiles' @() | ForEach-Object {Split-Path ([string]$_) -Leaf})
    $timeout=[int](Get-V5Prop $v5 'ToolTimeoutMinutes' 30);if($timeout -lt 5 -or $timeout -gt 120){$timeout=30}
    $start=[datetime]::Parse($Meta.StartUtc).ToLocalTime();$end=[datetime]::Parse($Meta.EndUtc).ToLocalTime()
    $mods=New-Object 'System.Collections.Generic.List[object]';$findings=New-Object 'System.Collections.Generic.List[object]';$tl=New-Object 'System.Collections.Generic.List[object]'
    $catalog=@(Get-V5ModuleCatalog)
    $setMod={param([string]$Id,[string]$Status,[string]$Detail,[string]$Output='')
        $c=@($catalog | Where-Object {$_.Id -eq $Id})[0]
        $mods.Add([pscustomobject]@{Id=$Id;Name=$c.Step;Plain=$c.Plain;Status=$Status;Detail=$Detail;Output=$Output})
        $ps=switch -Regex ($Status){'^Done'{'Done'}'^Partial'{'Partial'}'^Skipped'{'Skipped'}'^Unavailable'{'Unavailable'}default{'Failed'}}
        Set-CaseProgress $c.Step $ps $Detail}
    $kt=@();if($Model -and $Model.PSObject.Properties['RsaReview'] -and $Model.RsaReview){$kt=@(Get-V5Prop $Model.RsaReview 'KeyTimeline' @())}
    $res.Focus=@(Get-V5FocusWindows ([string](Get-V5Prop $v5 'FocusTimes' '')) $kt)
    $stmPath=[string](Get-V5Prop $v5 'StatementsPath' '')
    $res.Statements=@(Read-V5Statements $stmPath)
    if($res.Statements.Count){Copy-Item -LiteralPath $stmPath -Destination (Join-Path $out 'statements-as-entered.csv') -Force -ErrorAction SilentlyContinue}

    if($selected.Count){
        $bundle=Join-Path $ToolRoot 'tools\Forensic-Bundle';$res.Bundle=$bundle
        $ok=$true
        Set-CaseProgress 'Forensic toolkit integrity check' 'Running'
        try{
            if(-not(Test-Path -LiteralPath (Join-Path $bundle 'Payload-SHA256.json'))){throw 'Forensic toolkit not set up (tools\Forensic-Bundle is missing). Open START-HERE.cmd and use "Set up toolkit".'}
            . (Join-Path $bundle 'Bundle-Common.ps1')
            Assert-BundleWindows
            # v5.3: check every file and only switch off the checks whose own programs are affected.
            $chk=Test-V5BundleFiles $bundle 'Forensic toolkit integrity check'
            $av=@(Get-V5AvBlocks $bundle)
            Save-V5Csv @($chk.Problems) (Join-Path $out 'toolkit-integrity-problems.csv')
            Save-V5Csv @($av | Select-Object @{n='TimeLocal';e={if($_.Time){$_.Time.ToString('yyyy-MM-dd HH:mm:ss')}else{''}}},Threat,File,Action) (Join-Path $out 'toolkit-antivirus-detections.csv')
            $probs=@($chk.Problems)
            if($probs.Count -eq 0){Set-CaseProgress 'Forensic toolkit integrity check' 'Done' ([string]$chk.Checked+' toolkit files verified')}
            else{
                $shared=@($probs | Where-Object {$_.Group -eq 'shared'})
                $avText=$(if($av.Count){' Microsoft Defender detections in the toolkit folder: '+((@($av | Select-Object -First 4 | ForEach-Object {(Split-Path $_.File -Leaf)+' = '+$_.Threat})) -join '; ')+'.'}else{''})
                $fix=$(if(@($probs | Where-Object {$_.Problem -in @('Blocked by antivirus','Missing')}).Count -or $av.Count){' Antivirus has most likely blocked or removed these toolkit programs. They are well-known forensic tools; to use them, allow them in Windows Security > Protection history (or in your antivirus) or add the folder '+$bundle+' as an exclusion, then run again. This tool never changes antivirus settings itself.'}else{' Re-extract the package to get clean copies.'})
                $summary=((@($probs | Group-Object Problem | ForEach-Object {[string]$_.Count+' '+$_.Name.ToLower()})) -join ', ')+': '+((@($probs | Select-Object -First 4 | ForEach-Object {$_.File})) -join ', ')+$(if($probs.Count -gt 4){' ...'}else{''})
                if($shared.Count){throw ('Shared toolkit files failed the check ('+$summary+').'+$avText+$fix)}
                $badGroups=@($probs | ForEach-Object {$_.Group} | Sort-Object -Unique)
                $dirs=Get-V5ModuleToolDirs;$off=@()
                foreach($id in @($dirs.Keys)){
                    $hit=@($dirs[$id] | Where-Object {$badGroups -contains $_})
                    if($hit.Count -and ($selected -contains $id)){$off+=$id;& $setMod $id 'Unavailable' ('Its toolkit program failed the safety check ('+((@($probs | Where-Object {$hit -contains $_.Group} | Select-Object -First 2 | ForEach-Object {(Split-Path $_.File -Leaf)+': '+$_.Problem})) -join '; ')+').'+$avText+$fix)}
                }
                $selected=@($selected | Where-Object {$off -notcontains $_})
                if(($badGroups -contains 'tools/pypff') -and ($selected -contains 'Communications')){$script:V57ClassicOutlookOff=$true}
                # 7.2: libpff (LGPL) is not shipped; classic Outlook PST/OST reading needs it linked in Settings > Components.
                $pffLinked=Get-V72LinkedTool $bundle 'libpff\pypff.cp313-win_amd64.pyd'
                if(($selected -contains 'Communications') -and -not (Test-Path -LiteralPath $pffLinked)){$script:V57ClassicOutlookOff=$true;$script:V72PffMissing=$true}
                # The toolkit's own scripts (Outlook/Teams) re-check the files; tell them to leave out the switched-off tools.
                $env:BUNDLE_SKIP_TOOL_DIRS=(($badGroups) -join ';')
                Set-CaseProgress 'Forensic toolkit integrity check' 'Partial' ($summary+'. Switched off: '+$(if($off.Count){($off -join ', ')}else{'none of the selected checks'})+'.'+$avText+$fix+' List: forensic-v5\toolkit-integrity-problems.csv')
            }
        }catch{$ok=$false;Set-CaseProgress 'Forensic toolkit integrity check' 'Failed' $_.Exception.Message;$res.Detail='Forensic toolkit unavailable: '+$_.Exception.Message}
        $isAdmin=$false;try{$isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}catch{}
        $want={param($Id) $selected -contains $Id}
        $profiles=@(Get-V5BrowserProfiles $Folder $users)
        $raw=$null;$usn=@()
        foreach($c in $catalog){if((& $want $c.Id) -and -not $ok){& $setMod $c.Id 'Unavailable' $res.Detail}}
        if($ok){
            # ---- Raw NTFS + USN journal ------------------------------------------------------------------
            if((& $want 'RawNtfs') -or (& $want 'MftTimeline') -or (& $want 'MemoryRemnants')){
                $step=@($catalog | Where-Object {$_.Id -eq 'RawNtfs'})[0].Step
                if(-not $isAdmin){foreach($id in @('RawNtfs','MftTimeline','MemoryRemnants')){if(& $want $id){& $setMod $id 'Unavailable' 'Needs administrator rights (accept the Windows prompt when START-HERE.cmd opens).'}}}
                else{
                    Set-CaseProgress $step 'Running'
                    try{
                        $free=(New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($out))).AvailableFreeSpace
                        $pfWanted=(& $want 'MemoryRemnants')
                        $pfSize=0L;try{$pfSize=(Get-Item -LiteralPath (Join-Path $env:SystemDrive 'pagefile.sys') -Force -ErrorAction Stop).Length}catch{}
                        if($pfWanted -and $pfSize -gt 0 -and $free -lt ($pfSize*1.3+3GB)){$pfWanted=$false;& $setMod 'MemoryRemnants' 'Skipped' ('Not enough free space on the evidence drive: page file is '+[math]::Round($pfSize/1GB,1)+' GB; need about '+[math]::Round(($pfSize*1.3+3GB)/1GB,1)+' GB free.')}
                        if($free -lt 4GB){throw ('Only '+[math]::Round($free/1GB,1)+' GB free on the evidence drive; raw copies need at least 4 GB.')}
                        $raw=Invoke-V5Velociraptor $bundle (Join-Path $out 'raw-ntfs') $start $end $pfWanted $timeout
                        $usn=@(Get-V5UsnRows $raw.Usn $step 75 97)
                        if($raw.UsnFirst){try{[IO.File]::WriteAllText((Join-Path (Join-Path $out 'raw-ntfs') 'usn-coverage.json'),('{"FirstUtc":"'+$raw.UsnFirst.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+'"}'))}catch{}}
                        if($raw.UsnFirst){$res.UsnCoverage='The change journal on this computer reaches back to '+$raw.UsnFirst.ToString('ddd MM/dd/yyyy h:mm tt')+'. Changes before that time have been overwritten by Windows.'}
                        $st=$(if($raw.Mft -and $raw.Usn){'Done'}elseif($raw.Mft -or $raw.Usn){'Partial'}else{'Failed'})
                        if(& $want 'RawNtfs'){& $setMod 'RawNtfs' $st (('$MFT '+$(if($raw.Mft){'copied'}else{'NOT copied'})+'; USN journal rows in window: '+$raw.UsnRows+'. '+(@($raw.Errors) -join ' ')).Trim()) 'forensic-v5\raw-ntfs'}
                        else{Set-CaseProgress $step $st}
                    }catch{if(& $want 'RawNtfs'){& $setMod 'RawNtfs' 'Failed' $_.Exception.Message}else{Set-CaseProgress $step 'Failed' $_.Exception.Message}}
                    # USN: browser-history and key-file changes
                    if($usn.Count){
                        $key=@($usn | Where-Object {$_.Path -match $script:V5Interest -or $_.Name -match $script:V5Interest})
                        Save-V5Csv @($key | Select-Object @{n='TimeLocal';e={$_.Time.ToString('yyyy-MM-dd HH:mm:ss')}},Path,Reason,Usn) (Join-Path $out 'usn-key-file-changes.csv')
                        $hist=@($usn | Where-Object {($_.Path+'\'+$_.Name) -match '(?i)\\User Data\\[^\\]+\\History(-journal)?$|\\User Data\\[^\\]+\\History(-journal)?\\?$' -or ($_.Name -match '^(?i)History(-journal)?$' -and $_.Path -match '(?i)User Data')})
                        $byMin=@($hist | Group-Object {$_.Time.ToString('yyyy-MM-dd HH:mm')} | Sort-Object Name)
                        Save-V5Csv @($byMin | ForEach-Object {[pscustomobject]@{Minute=$_.Name;Changes=$_.Count;Reasons=((@($_.Group | ForEach-Object {$_.Reason -split ','} | ForEach-Object {$_.Trim()} | Where-Object {$_} | Sort-Object -Unique)) -join ', ');Files=((@($_.Group | ForEach-Object {$_.Path} | Sort-Object -Unique)) -join ' | ')}}) (Join-Path $out 'browser-history-file-changes-per-minute.csv')
                        foreach($g in @($byMin | Where-Object {$_.Count -ge 8})){
                            $rs=((@($g.Group | ForEach-Object {$_.Reason -split ','} | ForEach-Object {$_.Trim()} | Where-Object {$_} | Sort-Object -Unique)) -join ', ')
                            $first=@($g.Group | Sort-Object Time)[0].Time
                            $tl.Add([pscustomobject]@{Time=$first;Source='FILE SYSTEM';What=('Browser history file rewritten '+$g.Count+' times in this minute');Detail=('Change journal reasons: '+$rs);Flag=$(if($rs -match 'TRUNCAT|DELETE|OVERWRITE'){'REVIEW'}else{''})})
                        }
                        foreach($d in @($key | Where-Object {$_.Reason -match 'DELETE' -and $_.Path -match '(?i)\\User Data\\'} | Select-Object -First 40)){
                            $tl.Add([pscustomobject]@{Time=$d.Time;Source='FILE SYSTEM';What='Browser file deleted';Detail=($d.Path);Flag='REVIEW'})
                        }
                        # When was the Edge history wiped? Largest rewrite burst before the first entry the browser kept.
                        foreach($c in @($kt | Where-Object {[string](Get-V5Prop $_ 'What' '') -like 'BROWSER HISTORY CLEARED*'})){
                            try{$kept=[datetime]::Parse([string]$c.TimeLocal,[Globalization.CultureInfo]::InvariantCulture)}catch{continue}
                            $cand=@($byMin | Where-Object {$m=[datetime]::ParseExact($_.Name,'yyyy-MM-dd HH:mm',$null);$m -le $kept -and $m -ge $kept.AddHours(-6)} | Sort-Object Count -Descending)
                            if($cand.Count){
                                $findings.Add([pscustomobject]@{Area='Browser history';Question=('When exactly was the browser history erased before '+$kept.ToString('h:mm tt')+' on '+$kept.ToString('ddd MM/dd')+'?');Rating='LIKELY';Answer=('The biggest burst of changes to the history file in the six hours before the first entry the browser kept was at '+([datetime]::ParseExact($cand[0].Name,'yyyy-MM-dd HH:mm',$null)).ToString('h:mm tt')+' ('+$cand[0].Count+' changes). Clearing history rewrites this file in one burst, so that minute is the most likely time it was erased. Other bursts: '+((@($cand | Select-Object -Skip 1 -First 3 | ForEach-Object {([datetime]::ParseExact($_.Name,'yyyy-MM-dd HH:mm',$null)).ToString('h:mm tt')+' ('+$_.Count+')'})) -join ', ')+'.')})
                            }elseif($raw -and $raw.UsnFirst -and $raw.UsnFirst -gt $kept){
                                $findings.Add([pscustomobject]@{Area='Browser history';Question=('When exactly was the browser history erased before '+$kept.ToString('h:mm tt')+' on '+$kept.ToString('ddd MM/dd')+'?');Rating='UNDETERMINED';Answer=('The change journal no longer reaches back that far (it starts '+$raw.UsnFirst.ToString('MM/dd h:mm tt')+'), so the exact minute cannot be read from it.')})
                            }
                        }
                    }
                }
            }
            # ---- MFTECmd ---------------------------------------------------------------------------------------
            if((& $want 'MftTimeline') -and $isAdmin){
                $c=@($catalog | Where-Object {$_.Id -eq 'MftTimeline'})[0];Set-CaseProgress $c.Step 'Running'
                if(-not $raw -or -not $raw.Mft){& $setMod 'MftTimeline' 'Skipped' 'No $MFT copy (see the raw NTFS step).'}
                else{
                    try{
                        Set-CaseStepPercent $c.Step 5 'MFTECmd is building the file-system table (one long step; progress is estimated until it finishes)'
                        $r=Invoke-V5BundleTool -Bundle $bundle -Tool MFTECmd -EvidencePath $raw.Mft -OutputDirectory (Join-Path $out 'mft') -TimeoutMinutes ([Math]::Max($timeout,30))
                        $csv=@($r.Files | Where-Object {$_.Extension -ieq '.csv'} | Sort-Object Length -Descending | Select-Object -First 1)
                        if($csv.Count){
                            $tcols=@('Created0x10','Created0x30','LastModified0x10','LastModified0x30','LastRecordChange0x10','LastAccess0x10');Set-CaseStepPercent $c.Step 70 'Picking out key files from the file-system table'
                            $hits=@(Read-V5Csv $csv[0].FullName {param($row) $p=([string]$row['ParentPath']+'\'+[string]$row['FileName']);if($p -notmatch $script:V5Interest){return $false};foreach($k in $tcols){if($row.Contains($k)){$t=ConvertFrom-V5Time $row[$k];if($t -and $t -ge $start -and $t -lt $end){return $true}}};return $false} 20000 $c.Step 70 92 'Picking out key files')
                            Save-V5Csv $hits (Join-Path $out 'mft-key-files-in-window.csv')
                            $hf=@(Read-V5Csv $csv[0].FullName {param($row) ([string]$row['FileName'] -match '^(?i)History$') -and ([string]$row['ParentPath'] -match '(?i)User Data')} 200)
                            Save-V5Csv $hf (Join-Path $out 'mft-browser-history-files.csv')
                            foreach($h in $hf){
                                $cr=ConvertFrom-V5Time $h.Created0x10
                                if($cr -and $cr -ge $start -and $cr -lt $end){$tl.Add([pscustomobject]@{Time=$cr;Source='FILE SYSTEM';What='Browser History database file created (new file)';Detail=([string]$h.ParentPath);Flag='REVIEW'})}
                            }
                            & $setMod 'MftTimeline' $(if($r.Status -eq 'Completed'){'Done'}else{'Partial'}) ($r.Status+'; '+$hits.Count+' key-file rows in the case period.') 'forensic-v5\mft'
                        }else{& $setMod 'MftTimeline' 'Failed' ($r.Status+'; no CSV produced.')}
                    }catch{& $setMod 'MftTimeline' 'Failed' $_.Exception.Message}
                }
            }
            # ---- SrumECmd ----------------------------------------------------------------------------------------
            if(& $want 'SrumCheck'){
                $c=@($catalog | Where-Object {$_.Id -eq 'SrumCheck'})[0];Set-CaseProgress $c.Step 'Running'
                try{
                    $srum=$(if($raw -and $raw.Srum){$raw.Srum}else{Join-Path $Folder 'rsa-authenticator-v4.5\srum-original-copy\SRUDB.dat'})
                    if(-not(Test-Path -LiteralPath $srum)){& $setMod 'SrumCheck' 'Skipped' 'No SRUDB.dat copy was available.'}
                    else{
                        $soft=$(if($raw -and $raw.Software){$raw.Software}else{''})
                        Set-CaseStepPercent $c.Step 10 'SrumECmd is reading the app-usage database'
                        $r=Invoke-V5BundleTool -Bundle $bundle -Tool SrumECmd -EvidencePath $srum -OutputDirectory (Join-Path $out 'srum') -SoftwareHive $soft -TimeoutMinutes $timeout
                        $rows=New-Object 'System.Collections.Generic.List[object]'
                        foreach($f in @($r.Files | Where-Object {$_.Extension -ieq '.csv'})){
                            foreach($x in (Read-V5Csv $f.FullName {param($row) $t=$null;foreach($k in @('Timestamp','EndTime','ConnectStartTime')){if($row.Contains($k)){$t=ConvertFrom-V5Time $row[$k];if($t){break}}};if(-not $t -or $t -lt $start -or $t -ge $end){return $false};$s=(@($row.Values) -join ' ');return ($s -match '(?i)securid|rsa|screenconnect|anydesk|teamviewer|msedge|chrome|outlook|olk|teams')} 20000)){
                                $x | Add-Member NoteProperty SrumTable ($f.BaseName) -Force;$rows.Add($x)
                            }
                        }
                        Save-V5Csv $rows.ToArray() (Join-Path $out 'srum-crosscheck-in-window.csv')
                        $rsaRows=@($rows | Where-Object {(@($_.PSObject.Properties | ForEach-Object {[string]$_.Value}) -join ' ') -match '(?i)securid|\brsa\b'})
                        $inFocus=0;foreach($x in $rsaRows){$t=$null;foreach($k in @('Timestamp','EndTime')){if($x.PSObject.Properties[$k]){$t=ConvertFrom-V5Time $x.$k;if($t){break}}};foreach($w in $res.Focus){if($t -and $t -ge $w.Start.AddHours(-1) -and $t -le $w.End.AddHours(1)){$inFocus++;break}}}
                        $findings.Add([pscustomobject]@{Area='App usage (SRUM)';Question='Does a second, independent SRUM reader agree that the RSA app was in use around the times of interest?';Rating=$(if($inFocus){'LIKELY'}elseif($rsaRows.Count){'POSSIBLE'}else{'UNDETERMINED'});Answer=$(if($rsaRows.Count){'SrumECmd found '+$rsaRows.Count+' RSA app usage records in the case period, '+$inFocus+' of them in the hour around a time of interest. SRUM records hourly totals, so it confirms use in that hour, not the exact minute (the minute comes from the v4.5 review).'}else{'SrumECmd found no RSA app rows in the case period. Check srum-crosscheck-in-window.csv and the tool output; this does not override the v4.5 minute-level review.'})})
                        & $setMod 'SrumCheck' $(if($r.Status -eq 'Completed'){'Done'}else{'Partial'}) ($r.Status+'; '+$rows.Count+' rows of interest in the case period.') 'forensic-v5\srum'
                    }
                }catch{& $setMod 'SrumCheck' 'Failed' $_.Exception.Message}
            }
            # ---- Browser tools --------------------------------------------------------------------------------
            $live=New-Object 'System.Collections.Generic.HashSet[string]'
            $allUrls=New-Object 'System.Collections.Generic.List[object]'
            if((& $want 'Hindsight') -or (& $want 'SqleParse') -or (& $want 'SqliteCarve') -or (& $want 'CacheDecode')){
                if(-not $profiles.Count){foreach($id in @('Hindsight','SqleParse','SqliteCarve','CacheDecode')){if(& $want $id){& $setMod $id 'Skipped' 'No preserved browser profiles were found (turn on the banking-compromise checks).'}}}
            }
            $dbNames=@('History','Favicons','Shortcuts','Top Sites','Network Action Predictor')
            if((& $want 'Hindsight') -and $profiles.Count){
                $c=@($catalog | Where-Object {$_.Id -eq 'Hindsight'})[0];Set-CaseProgress $c.Step 'Running'
                $n=0;$errs=@()
                $pn=0
                foreach($p in $profiles){
                    $pn++;Set-CaseStepPercent $c.Step (100.0*($pn-1)/$profiles.Count) ($p.User+' - '+$p.Browser+' '+$p.Profile+' ('+$pn+' of '+$profiles.Count+')')
                    try{$r=Invoke-V5BundleTool -Bundle $bundle -Tool Hindsight -EvidencePath $p.Path -OutputDirectory (Join-Path $out ('hindsight\'+$p.User+'_'+$p.Browser+'_'+($p.Profile -replace '[^A-Za-z0-9]','')) ) -TimeoutMinutes $timeout -BrowserType $p.Type
                        $u=@(Get-V5UrlRows $r.Output 'Hindsight' ($p.User+' '+$p.Browser+' '+$p.Profile));foreach($x in $u){$allUrls.Add($x);[void]$live.Add($x.Url)};$n+=$u.Count
                        if($r.Status -ne 'Completed'){$errs+=($p.User+' '+$p.Browser+': '+$r.Status)}
                    }catch{$errs+=($p.User+' '+$p.Browser+': '+$_.Exception.Message)}
                }
                & $setMod 'Hindsight' $(if(-not $errs.Count){'Done'}elseif($n){'Partial'}else{'Failed'}) (($profiles.Count.ToString()+' profiles; '+$n+' web addresses read. '+($errs -join ' | ')).Trim()) 'forensic-v5\hindsight'
            }
            if((& $want 'SqleParse') -and $profiles.Count){
                $c=@($catalog | Where-Object {$_.Id -eq 'SqleParse'})[0];Set-CaseProgress $c.Step 'Running'
                $n=0;$errs=@();$runs=0
                $sqTotal=0;foreach($p in $profiles){foreach($db in $dbNames){if(Test-Path -LiteralPath (Join-Path $p.Path $db)){$sqTotal++}}}
                foreach($p in $profiles){foreach($db in $dbNames){$f=Join-Path $p.Path $db;if(-not(Test-Path -LiteralPath $f)){continue};$runs++
                    Set-CaseStepPercent $c.Step (100.0*($runs-1)/[Math]::Max(1,$sqTotal)) ($p.User+' '+$p.Browser+' '+$db+' ('+$runs+' of '+$sqTotal+')')
                    try{$r=Invoke-V5BundleTool -Bundle $bundle -Tool SQLECmd -EvidencePath $f -OutputDirectory (Join-Path $out ('sqlecmd\'+$p.User+'_'+$p.Browser+'_'+($p.Profile -replace '[^A-Za-z0-9]',''))) -TimeoutMinutes $timeout
                        $u=@(Get-V5UrlRows $r.Output 'SQLECmd' ($p.User+' '+$p.Browser+' '+$p.Profile+' '+$db));foreach($x in $u){$allUrls.Add($x);[void]$live.Add($x.Url)};$n+=$u.Count
                        if($r.Status -ne 'Completed'){$errs+=($db+': '+[string](Get-V5Prop $r 'Detail' $r.Status))}}catch{$errs+=($db+': '+$_.Exception.Message)}}}
                & $setMod 'SqleParse' $(if(-not $errs.Count){'Done'}elseif($n){'Partial'}else{'Failed'}) (($runs.ToString()+' databases; '+$n+' web addresses. '+(($errs | Select-Object -First 4) -join ' | ')).Trim()) 'forensic-v5\sqlecmd'
            }
            if((& $want 'SqliteCarve') -and $profiles.Count){
                $c=@($catalog | Where-Object {$_.Id -eq 'SqliteCarve'})[0];Set-CaseProgress $c.Step 'Running'
                $n=0;$errs=@();$runs=0;$carvedRows=New-Object 'System.Collections.Generic.List[object]'
                $targets=@(foreach($p in $profiles){foreach($db in $dbNames){$f=Join-Path $p.Path $db;if(Test-Path -LiteralPath $f){[pscustomobject]@{File=$f;Label=($p.User+' '+$p.Browser+' '+$p.Profile+' '+$db);Dir=($p.User+'_'+$p.Browser+'_'+($p.Profile -replace '[^A-Za-z0-9]',''))}}}})
                # History copies recovered from shadow copies by v4.6 are carved too.
                foreach($f in @(Get-ChildItem -LiteralPath (Join-Path $Folder 'bank-correlation-v4\browser') -Recurse -File -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '(?i)_History_shadow_'})){$targets+=[pscustomobject]@{File=$f.FullName;Label=('Shadow-copy '+$f.Name);Dir='shadowcopy'}}
                foreach($t in $targets){$runs++
                    Set-CaseStepPercent $c.Step (95.0*($runs-1)/[Math]::Max(1,$targets.Count)) ($t.Label+' ('+$runs+' of '+$targets.Count+')')
                    try{$r=Invoke-V5BundleTool -Bundle $bundle -Tool SQLiteDissect -EvidencePath $t.File -OutputDirectory (Join-Path $out ('sqlite-dissect\'+$t.Dir)) -TimeoutMinutes $timeout
                        $u=@(Get-V5UrlRows $r.Output 'SQLite Dissect' $t.Label);foreach($x in $u){$carvedRows.Add($x)};$n+=$u.Count
                        if($r.Status -ne 'Completed'){$errs+=($t.Label+': '+[string](Get-V5Prop $r 'Detail' $r.Status))}}catch{$errs+=($t.Label+': '+$_.Exception.Message)}}
                # Recovered = found by carving but not in the browser's current records.
                $haveLive=($live.Count -gt 0)
                $rec=@($carvedRows | Where-Object {$_.Carved -or ($haveLive -and -not $live.Contains($_.Url)) -or $_.Profile -like 'Shadow-copy*'} | Group-Object Url | ForEach-Object {$g=@($_.Group | Sort-Object @{e={if($_.Time){0}else{1}}},Time);[pscustomobject]@{Url=$_.Name;Time=$g[0].Time;TimeMeaning=$g[0].TimeMeaning;Profile=$g[0].Profile;CarvedRecord=[bool](@($g | Where-Object {$_.Carved}).Count);NotInCurrentHistory=$(if($haveLive){[string](-not $live.Contains($_.Name))}else{'not checked'});Copies=$_.Count;File=$g[0].File}})
                Save-V5Csv @($rec | Select-Object @{n='TimeLocal';e={if($_.Time){$_.Time.ToString('yyyy-MM-dd HH:mm:ss')}else{''}}},TimeMeaning,Url,Profile,CarvedRecord,NotInCurrentHistory,Copies,File) (Join-Path $out 'recovered-browser-records.csv')
                $res.Recovered=@($rec)
                $inWin=@($rec | Where-Object {$_.Time -and $_.Time -ge $start -and $_.Time -lt $end})
                foreach($x in @($inWin | Sort-Object Time | Select-Object -First 60)){$tl.Add([pscustomobject]@{Time=$x.Time;Source='BROWSER (recovered)';What='Deleted browser record recovered';Detail=$x.Url;Flag=$(if($x.Url -match $script:V5RemnantRx){'REVIEW'}else{''})})}
                $bankRec=@($rec | Where-Object {$_.Url -match '(?i)dollar.?bank|securid|rsa\.com'})
                $findings.Add([pscustomobject]@{Area='Browser history';Question='Could any of the deleted browser history be recovered?';Rating=$(if($inWin.Count){'LIKELY'}elseif($rec.Count){'POSSIBLE'}else{'UNDETERMINED'});Answer=$(if($rec.Count){([string]$rec.Count)+' web addresses were found in deleted space or are no longer in the current history; '+$inWin.Count+' carry a time inside the case period and '+$bankRec.Count+' mention Example Bank or RSA. They are listed in recovered-browser-records.csv and on the timeline. A recovered address shows the page was recorded, not who opened it.'}else{'No deleted records with web addresses were recovered from the free space of the preserved browser databases. Clearing history in Edge often overwrites them; the browser cache and page-file steps are other places to look.'})})
                & $setMod 'SqliteCarve' $(if(-not $errs.Count){'Done'}elseif($n){'Partial'}else{'Failed'}) (($runs.ToString()+' databases; '+$rec.Count+' recovered/no-longer-listed addresses. '+(($errs | Select-Object -First 3) -join ' | ')).Trim()) 'forensic-v5\sqlite-dissect'
            }
            if((& $want 'CacheDecode') -and $profiles.Count){
                $c=@($catalog | Where-Object {$_.Id -eq 'CacheDecode'})[0];Set-CaseProgress $c.Step 'Running'
                $n=0;$errs=@();$runs=0;$cacheRows=New-Object 'System.Collections.Generic.List[object]'
                $pn=0
                foreach($p in $profiles){
                    $pn++;Set-CaseStepPercent $c.Step (100.0*($pn-1)/$profiles.Count) ('Copying and decoding cache: '+$p.User+' '+$p.Browser+' '+$p.Profile+' ('+$pn+' of '+$profiles.Count+')')
                    $src=Join-Path $p.Live 'Cache\Cache_Data'
                    if(-not(Test-Path -LiteralPath $src)){continue}
                    $dst=Join-Path $out ('browser-cache-preserved\'+$p.User+'_'+$p.Browser+'_'+($p.Profile -replace '[^A-Za-z0-9]',''))
                    try{
                        $files=@(Get-ChildItem -LiteralPath $src -File -Force -ErrorAction Stop);$bytes=0L;$copied=0
                        foreach($f in $files){if($copied -ge 20000 -or $bytes+$f.Length -gt 1GB){$errs+=($p.User+' '+$p.Browser+': cache copy capped at 1 GB / 20,000 files');break};try{Copy-V5SharedFile $f.FullName (Join-Path $dst $f.Name);$copied++;$bytes+=$f.Length}catch{}}
                        @($files | Select-Object Name,Length,LastWriteTime) | Export-Csv (Join-Path $out ('browser-cache-preserved\'+(Split-Path $dst -Leaf)+'-listing.csv')) -NoTypeInformation -Encoding UTF8
                        $runs++
                        $r=Invoke-V5BundleTool -Bundle $bundle -Tool CCL -EvidencePath $dst -OutputDirectory (Join-Path $out ('ccl-cache\'+(Split-Path $dst -Leaf))) -TimeoutMinutes $timeout
                        $u=@(Get-V5UrlRows $r.Output 'CCL cache' ($p.User+' '+$p.Browser+' '+$p.Profile));foreach($x in $u){$cacheRows.Add($x)};$n+=$u.Count
                        if($r.Status -ne 'Completed'){$errs+=($p.User+' '+$p.Browser+': '+$r.Status)}
                    }catch{$errs+=($p.User+' '+$p.Browser+': '+$_.Exception.Message)}
                }
                $cacheUniq=@($cacheRows | Group-Object Url | ForEach-Object {$g=@($_.Group | Sort-Object @{e={if($_.Time){0}else{1}}},Time);[pscustomobject]@{Url=$_.Name;Time=$g[0].Time;Profile=$g[0].Profile;NotInCurrentHistory=$(if($live.Count){[string](-not $live.Contains($_.Name))}else{'not checked'})}})
                Save-V5Csv @($cacheUniq | Select-Object @{n='TimeLocal';e={if($_.Time){$_.Time.ToString('yyyy-MM-dd HH:mm:ss')}else{''}}},Url,Profile,NotInCurrentHistory) (Join-Path $out 'browser-cache-addresses.csv')
                $bankCache=@($cacheUniq | Where-Object {$_.Url -match '(?i)dollar.?bank'})
                foreach($x in @($cacheUniq | Where-Object {$_.Time -and $_.Time -ge $start -and $_.Time -lt $end -and $_.Url -match $script:V5RemnantRx} | Sort-Object Time | Select-Object -First 40)){$tl.Add([pscustomobject]@{Time=$x.Time;Source='BROWSER (cache)';What='URL retained in browser cache (not proof of a visit)';Detail=$x.Url;Flag='REVIEW'})}
                if($runs){$findings.Add([pscustomobject]@{Area='Browser history';Question='Does the browser cache show pages that are missing from the history?';Rating=$(if(@($cacheUniq | Where-Object {$_.NotInCurrentHistory -eq 'True'}).Count){'LIKELY'}elseif($cacheUniq.Count){'POSSIBLE'}else{'UNDETERMINED'});Answer=([string]$cacheUniq.Count+' addresses decoded from the cache, '+$(if($live.Count){[string]@($cacheUniq | Where-Object {$_.NotInCurrentHistory -eq 'True'}).Count+' of them not in the current history, '}else{'(not compared with the history because the history parse step was not selected), '})+$bankCache.Count+' for Example Bank. Cached times are when the page was stored or served, not proof of who viewed it. See browser-cache-addresses.csv.')})}
                & $setMod 'CacheDecode' $(if($runs -eq 0){'Skipped'}elseif(-not $errs.Count){'Done'}elseif($n){'Partial'}else{'Failed'}) $(if($runs -eq 0){'No live browser cache folders were found for the selected users.'}else{($runs.ToString()+' caches; '+$cacheUniq.Count+' addresses. '+(($errs | Select-Object -First 3) -join ' | ')).Trim()}) 'forensic-v5\ccl-cache'
            }
            if($allUrls.Count){
                $inW=@($allUrls | Where-Object {$_.Time -and $_.Time -ge $start -and $_.Time -lt $end} | Group-Object Url | ForEach-Object {$g=@($_.Group | Sort-Object Time);[pscustomobject]@{TimeLocal=$g[0].Time.ToString('yyyy-MM-dd HH:mm:ss');Url=$_.Name;Tools=((@($_.Group | ForEach-Object {$_.Tool} | Sort-Object -Unique)) -join ', ');Profile=$g[0].Profile}})
                Save-V5Csv @($inW | Sort-Object TimeLocal) (Join-Path $out 'browser-addresses-in-case-period.csv')
            }
            try{Complete-V5ShortRuns}catch{}
            # ---- Outlook and Teams (v5.9: selective export; mailboxes are read in place and never copied whole) ----
            if(& $want 'Communications'){
                $c=@($catalog | Where-Object {$_.Id -eq 'Communications'})[0];Set-CaseProgress $c.Step 'Running'
                $profPaths=@(Get-V5Prop $v5 'Profiles' @() | ForEach-Object {[string]$_} | Where-Object {$_ -and (Test-Path -LiteralPath $_)})
                if(-not $profPaths.Count){& $setMod 'Communications' 'Skipped' 'No Windows user profile was selected in the wizard.'}
                else{
                    $errs=@();$read=0;$inPer=0;$met=0;$exported=0;$notExp=0;$boxes=0
                    $selRoot=Join-Path $out 'email-selected';[void](New-Item $selRoot -ItemType Directory -Force)
                    $termsFile=Join-Path $selRoot 'examiner-search-terms.txt'
                    $terms=[string](Get-V5Prop $v5 'MailTerms' '')
                    [IO.File]::WriteAllText($termsFile,(($terms -split '[;\r\n]' | ForEach-Object {$_.Trim()} | Where-Object {$_}) -join "`r`n"),(New-Object Text.UTF8Encoding $false))
                    $tempOk=[bool](Get-V5Prop $v5 'MailTempCopy' $true)
                    $python=Join-Path $bundle 'runtimes\python\python.exe';$reader=Join-Path $bundle 'adapters\read_pst.py'
                    $su=$start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ',[Globalization.CultureInfo]::InvariantCulture);$eu=$end.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ',[Globalization.CultureInfo]::InvariantCulture)
                    $selArgs=@('--start',$su,'--end',$eu,'--terms-file',$termsFile,'--lookback-days','60','--max-export','500')
                    $tempBase=$env:TEMP;if(-not $tempBase){$tempBase=Join-Path $Folder '_temp'}
                    $addRows={param($file,$user,$app)
                        if(-not(Test-Path -LiteralPath $file)){return}
                        foreach($line in [IO.File]::ReadLines($file)){
                            try{$m=$line | ConvertFrom-Json}catch{continue}
                            $t=ConvertFrom-V5Time (Get-V5Prop $m 'TimeUtc');if(-not $t){continue}
                            $snd=[string](Get-V5Prop $m 'From' '');if(-not $snd){$snd=[string](Get-V5Prop $m 'Sender' '')};if(-not $snd){$snd=[string](Get-V5Prop $m 'Author' '')}
                            $subj=[string](Get-V5Prop $m 'Subject' '');if(-not $subj){$b=[string](Get-V5Prop $m 'Body' '');$subj=$b.Substring(0,[Math]::Min(80,$b.Length))}
                            $why=@(Get-V5Prop $m 'SelectedBecause' @() | Where-Object {$_ -notmatch '^date:'})
                            $a2=[string](Get-V5Prop $m 'SourceApplication' '');if(-not $a2){$a2=$app}
                            $res.Comms+=[pscustomobject]@{Time=$t;User=$user;App=$a2;Sender=$snd;Subject=$subj;Hint=($why -join '; ');Hot=$true;EvidenceId=$(if(Get-V5Prop $m 'File' ''){[string]$m.File}else{[string](Get-V5Prop $m 'EvidenceId' '')})}
                        }
                    }
                    $count={param($sumFile)
                        if(-not(Test-Path -LiteralPath $sumFile)){return $null}
                        $sm=Get-Content -LiteralPath $sumFile -Raw -Encoding UTF8 | ConvertFrom-Json;$k=$sm.Counts
                        $script:v59r=[int](Get-V5Prop $k 'MessagesRead' (Get-V5Prop $k 'ItemsRead' 0));$script:v59i=[int](Get-V5Prop $k 'InPeriod' 0);$script:v59m=[int](Get-V5Prop $k 'MetRules' 0);$script:v59e=[int](Get-V5Prop $k 'Exported' 0);$script:v59n=[int](Get-V5Prop $k 'MetRulesNotExported' 0)
                        $sm
                    }
                    $pn=0
                    foreach($pp in $profPaths){
                        $pn++;$user=Split-Path $pp -Leaf
                        Set-CaseStepPercent $c.Step (100.0*($pn-1)/$profPaths.Count) ('Email and Teams for '+$user+' ('+$pn+' of '+$profPaths.Count+'; reading the mailbox in place, exporting only matching messages)')
                        $uo=Join-Path $selRoot $user;[void](New-Item $uo -ItemType Directory -Force)
                        # A) Classic Outlook PST/OST: read where it sits (read-only). No copy unless Outlook has it locked and the examiner allowed a temporary copy.
                        $mbx=@()
                        foreach($rel in @('AppData\Local\Microsoft\Outlook','Documents\Outlook Files')){
                            $d=Join-Path $pp $rel
                            if(Test-Path -LiteralPath $d -PathType Container){$mbx+=@(Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object {$_.Extension -in @('.pst','.ost') -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)})}
                        }
                        if((Get-Variable -Name V57ClassicOutlookOff -Scope Script -ErrorAction SilentlyContinue) -and $script:V57ClassicOutlookOff){$mbx=@();$errs+=($user+': classic Outlook files not read '+$(if((Get-Variable -Name V72PffMissing -Scope Script -ErrorAction SilentlyContinue) -and $script:V72PffMissing){'(libpff is not linked: Settings > Components)'}else{'(PST/OST reader failed the safety check)'}))}
                        $bn=0
                        foreach($mf in $mbx){
                            $bn++;$boxes++
                            $mo=Join-Path $uo ('outlook-'+$bn+'_'+($mf.BaseName -replace '[^A-Za-z0-9._-]','_').Substring(0,[Math]::Min(40,($mf.BaseName -replace '[^A-Za-z0-9._-]','_').Length)))
                            [void](New-Item $mo -ItemType Directory -Force);$wk=Join-Path $mo '_reader';[void](New-Item $wk -ItemType Directory -Force)
                            Set-CaseStepPercent $c.Step (100.0*($pn-1)/$profPaths.Count) ('Reading '+$mf.Name+' for '+$user+' ('+[Math]::Round($mf.Length/1MB)+' MB) in place')
                            $nat=Invoke-BundleProcess $python (@('-I','-B',$reader,'--mode','select','--input',$mf.FullName,'--output',$mo,'--source-label',$mf.FullName)+$selArgs) $wk (Join-Path $wk 'stdout.txt') (Join-Path $wk 'stderr.txt') ([Math]::Max(3600,$timeout*60*3)) $bundle
                            if($nat.ExitCode -eq 3){
                                if($tempOk){
                                    $tmpDir=Join-Path $tempBase ('mail-'+[guid]::NewGuid().ToString('N').Substring(0,8));$tmp=Join-Path $tmpDir $mf.Name;$copied=$false
                                    try{
                                        [void](New-Item $tmpDir -ItemType Directory -Force)
                                        $in=[IO.File]::Open($mf.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                                        try{$o2=[IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$in.CopyTo($o2,4MB)}finally{$o2.Dispose()}}finally{$in.Dispose()};$copied=$true
                                        $nat=Invoke-BundleProcess $python (@('-I','-B',$reader,'--mode','select','--input',$tmp,'--output',$mo,'--source-label',$mf.FullName,'--read-method','temporary working copy on the tool drive (Outlook had the file locked); copy deleted after reading')+$selArgs) $wk (Join-Path $wk 'stdout2.txt') (Join-Path $wk 'stderr2.txt') ([Math]::Max(3600,$timeout*60*3)) $bundle
                                    }catch{$errs+=($user+' '+$mf.Name+': locked by Outlook and a temporary copy could not be made ('+$_.Exception.Message+'). Close Outlook and run again.')}
                                    finally{
                                        if(Test-Path -LiteralPath $tmpDir){Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue}
                                        $gone=-not(Test-Path -LiteralPath $tmpDir)
                                        Add-Content -LiteralPath (Join-Path $mo 'read-note.txt') -Encoding UTF8 -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+' '+$mf.FullName+' could not be opened in place (Outlook may have it locked). Temporary working copy made: '+$copied+'. Temporary copy deleted afterwards: '+$gone+' ('+$tmpDir+').')
                                        if(-not $gone){$errs+=($user+': temporary mailbox copy could not be deleted: '+$tmpDir+' - delete it by hand.')}
                                    }
                                }else{$errs+=($user+' '+$mf.Name+': Outlook has the file locked; close Outlook and run again (temporary copy was turned off).')}
                            }
                            $sm=& $count (Join-Path $mo 'scan-summary.json')
                            if($sm){$read+=$script:v59r;$inPer+=$script:v59i;$met+=$script:v59m;$exported+=$script:v59e;$notExp+=$script:v59n;if(@($sm.Errors).Count -and $nat.ExitCode -ne 0){$errs+=($user+' '+$mf.Name+': '+([string]@($sm.Errors)[0]))}}
                            else{$errs+=($user+' '+$mf.Name+': reader did not finish (exit '+$nat.ExitCode+')')}
                            & $addRows (Join-Path $mo 'selected.jsonl') $user 'Classic Outlook'
                        }
                        # B) New Outlook and Teams caches: the toolkit needs a working copy to decode them. It is made in the tool drive's temporary
                        #    folder, only matching items are kept, and the working copy is deleted. Classic PST/OST are skipped here (done above).
                        $tw=Join-Path $tempBase ('comms-'+[guid]::NewGuid().ToString('N').Substring(0,8))
                        try{
                            [void](New-Item $tw -ItemType Directory -Force)
                            $env:RAR_SKIP_CLASSIC_OUTLOOK='1'
                            $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                            $argsList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $bundle 'Scan-Communications.ps1'),'-UserProfilePath',$pp,'-OutputDirectory',$tw,'-Start',$start.ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture),'-End',$end.ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture),'-TimeZoneId',[TimeZoneInfo]::Local.Id,'-MailboxTimeoutMinutes',[string]$timeout)
                            $nat=Invoke-BundleProcess $ps $argsList $tw (Join-Path $tw 'scan-stdout.txt') (Join-Path $tw 'scan-stderr.txt') ([Math]::Max(3600,$timeout*60*3)) $bundle
                            $case=@(Get-ChildItem -LiteralPath $tw -Directory -Filter 'Communications_*' | Sort-Object CreationTime | Select-Object -Last 1)
                            $msgs=if($case.Count){Join-Path $case[0].FullName 'communications\messages.jsonl'}else{''}
                            if($msgs -and (Test-Path -LiteralPath $msgs)){
                                $to=Join-Path $uo 'new-outlook-teams';[void](New-Item $to -ItemType Directory -Force);$wk=Join-Path $to '_reader';[void](New-Item $wk -ItemType Directory -Force)
                                $n2=Invoke-BundleProcess $python (@('-I','-B',$reader,'--select-jsonl',$msgs,'--output',$to,'--source-label',('New Outlook / Teams caches in '+$pp))+$selArgs) $wk (Join-Path $wk 'stdout.txt') (Join-Path $wk 'stderr.txt') 3600 $bundle
                                foreach($keep in @('collection.json','Acquisition-SHA256.csv')){$kp=Join-Path $case[0].FullName $keep;if(Test-Path -LiteralPath $kp){Copy-Item -LiteralPath $kp -Destination (Join-Path $to ('working-copy-'+$keep)) -ErrorAction SilentlyContinue}}
                                $sm=& $count (Join-Path $to 'scan-summary.json')
                                if($sm){$read+=$script:v59r;$inPer+=$script:v59i;$met+=$script:v59m;$exported+=$script:v59e;$notExp+=$script:v59n}else{$errs+=($user+': Teams/new Outlook selection did not finish (exit '+$n2.ExitCode+')')}
                                & $addRows (Join-Path $to 'selected.jsonl') $user 'Teams / new Outlook'
                            }elseif($nat.ExitCode -ne 0){$errs+=($user+': Teams/new Outlook decode did not finish (exit '+$nat.ExitCode+')')}
                        }catch{$errs+=($user+': '+$_.Exception.Message)}
                        finally{
                            Remove-Item Env:\RAR_SKIP_CLASSIC_OUTLOOK -ErrorAction SilentlyContinue
                            if(Test-Path -LiteralPath $tw){Remove-Item -LiteralPath $tw -Recurse -Force -ErrorAction SilentlyContinue}
                            $gone=-not(Test-Path -LiteralPath $tw)
                            Add-Content -LiteralPath (Join-Path $uo 'working-copy-log.txt') -Encoding UTF8 -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+' Teams/new Outlook working copy '+$tw+' deleted after selection: '+$gone)
                            if(-not $gone){$errs+=($user+': working copy could not be deleted: '+$tw+' - delete it by hand.')}
                        }
                    }
                    Save-V5Csv @($res.Comms | Sort-Object Time | Select-Object @{n='TimeLocal';e={$_.Time.ToString('yyyy-MM-dd HH:mm:ss')}},User,App,Sender,Subject,@{n='SelectedBecause';e={$_.Hint}},@{n='File';e={$_.EvidenceId}}) (Join-Path $selRoot 'selected-messages-all-users.csv')
                    [IO.File]::WriteAllText((Join-Path $selRoot 'README.txt'),("Selected email and Teams items (traceCORE 7.2)`r`n`r`nMailboxes were read where they are (read-only). Nothing in any mailbox was moved, flagged, marked read or deleted.`r`nOnly items meeting the incident rules were exported: inside the case period and matching the bank, code/sign-in, remote-support, payment-change, share/sign-lure, IP-address-link, risky-attachment or SPF/DKIM/DMARC-failure rules, or the examiner's search terms (examiner-search-terms.txt). Bank and examiner-term matches are also taken from the 60 days before the period.`r`nEach user folder has: messages\*.eml (classic Outlook, rebuilt from the stored headers, text and attachments), selected.csv / selected.jsonl (why each item was selected), scan-summary.json (counts only, mailbox size/time/SHA-256 before and after reading).`r`nItems that did not match were counted, not copied. A Microsoft 365 message trace is still the authoritative record of what the server delivered.`r`n"),(New-Object Text.UTF8Encoding $false))
                    foreach($x in @($res.Comms | Sort-Object Time | Select-Object -First 80)){$tl.Add([pscustomobject]@{Time=$x.Time;Source=$(if($x.App -match '(?i)teams'){'TEAMS'}else{'EMAIL'});What=(($x.Sender+' : '+$x.Subject).Trim(' :'));Detail=$x.Hint;Flag='REVIEW'})}
                    $findings.Add([pscustomobject]@{Area='Email and Teams';Question='Do the Outlook and Teams data on this computer contain messages about the bank, codes, sign-ins, payments or remote support around the case period?';Rating=$(if($exported){'POSSIBLE'}elseif($read){'UNLIKELY'}else{'UNDETERMINED'});Answer=$(if($read){([string]$read)+' items were read in place ('+$inPer+' in the case period); '+$met+' met the incident rules and '+$exported+' were exported to forensic-v5\email-selected'+$(if($notExp){' ('+$notExp+' lower-scoring matches over the 500-per-mailbox cap were counted, not exported)'}else{''})+'. Nothing else was copied. Local data is not the full mailbox; a Microsoft 365 message trace is still needed.'}else{'No Outlook or Teams items could be read on this computer. This is not proof that no such messages existed.'})})
                    & $setMod 'Communications' $(if(-not $errs.Count){'Done'}elseif($read){'Partial'}else{'Failed'}) (($profPaths.Count.ToString()+' profiles; '+$boxes+' Outlook data files read in place; '+$read+' items read; '+$exported+' exported (matching incident rules only). '+(($errs | Select-Object -First 3) -join ' | ')).Trim()) 'forensic-v5\email-selected'
                }
            }
            # ---- Page file / bulk_extractor -----------------------------------------------------------------------
            if((& $want 'MemoryRemnants') -and $isAdmin -and -not (@($mods | Where-Object {$_.Id -eq 'MemoryRemnants'}).Count)){
                $c=@($catalog | Where-Object {$_.Id -eq 'MemoryRemnants'})[0];Set-CaseProgress $c.Step 'Running'
                if(-not $raw -or -not $raw.Pagefile){& $setMod 'MemoryRemnants' 'Skipped' 'The page file could not be copied (see the raw NTFS step).'}
                else{
                    try{
                        $be=Join-Path $out 'pagefile-bulk_extractor'
                        $exe=Get-V72LinkedTool $bundle 'bulk_extractor\bulk_extractor64.exe'
                        if(-not(Test-Path -LiteralPath $exe)){throw 'TCNOTLINKED'}
                        Set-CaseStepPercent $c.Step 3 ('bulk_extractor is searching the page file ('+[math]::Round((Get-Item -LiteralPath $raw.Pagefile).Length/1GB,1)+' GB; one long step, progress is estimated)')
                        $nat=Invoke-V5Exe $exe @('-E','email','-j','2','-o',$be,$raw.Pagefile) (Join-Path $out 'pagefile-run') 'bulk_extractor' ([Math]::Max(1800,$timeout*60*2)) $bundle @{}
                        $hits=New-Object 'System.Collections.Generic.List[object]'
                        foreach($fn in @('url.txt','email.txt','domain.txt')){
                            $f=Join-Path $be $fn;if(-not(Test-Path -LiteralPath $f)){continue}
                            foreach($line in [IO.File]::ReadLines($f)){
                                if($line.StartsWith('#')){continue};$parts=$line -split "`t";if($parts.Count -lt 2){continue}
                                if($parts[1] -match $script:V5RemnantRx -and $hits.Count -lt 5000){$hits.Add([pscustomobject]@{Kind=$fn.Replace('.txt','');Offset=$parts[0];Value=$parts[1]})}
                            }
                        }
                        $uniq=@($hits | Group-Object Value | Sort-Object Count -Descending | ForEach-Object {[pscustomobject]@{Value=$_.Name;Kind=$_.Group[0].Kind;Times=$_.Count;FirstOffset=$_.Group[0].Offset}})
                        Save-V5Csv $uniq (Join-Path $out 'pagefile-remnants-of-interest.csv')
                        $res.Remnants=@($uniq | Select-Object -First 40)
                        $sha=(Get-FileHash -LiteralPath $raw.Pagefile -Algorithm SHA256).Hash
                        Add-Content -LiteralPath (Join-Path $out 'raw-ntfs\RunLog.txt') -Value ('pagefile.sys working copy SHA-256 '+$sha+' bytes '+(Get-Item -LiteralPath $raw.Pagefile).Length) -Encoding UTF8
                        if(-not [bool](Get-V5Prop $v5 'KeepPagefileCopy' $false)){Remove-Item -LiteralPath $raw.Pagefile -Force -ErrorAction SilentlyContinue;Add-Content -LiteralPath (Join-Path $out 'raw-ntfs\RunLog.txt') -Value 'pagefile.sys working copy removed after the search to save space (option "Keep page file copy" was off).' -Encoding UTF8}
                        $bankHits=@($uniq | Where-Object {$_.Value -match '(?i)dollar.?bank'});$remote=@($uniq | Where-Object {$_.Value -match '(?i)screenconnect|connectwise|anydesk|teamviewer|ultraviewer|logmein|splashtop|remotepc|quickassist|rustdesk|supremo|ngrok|trycloudflare'})
                        $findings.Add([pscustomobject]@{Area='Memory remnants';Question='Did pieces of memory left in the page file show remote-support, bank or code-related web addresses?';Rating=$(if($remote.Count){'POSSIBLE'}else{'UNLIKELY'});Answer=([string]$uniq.Count+' distinct addresses of interest were found; '+$bankHits.Count+' mention Example Bank and '+$remote.Count+' mention a remote-support or tunnelling service. The page file has no reliable dates, so these show the address was in memory at some point, not when or by whom. See pagefile-remnants-of-interest.csv.')})
                        & $setMod 'MemoryRemnants' $(if($nat.TimedOut){'Partial'}elseif($nat.ExitCode -eq 0){'Done'}else{'Partial'}) ('Exit '+$nat.ExitCode+$(if($nat.TimedOut){' (time limit reached)'}else{''})+'; '+$uniq.Count+' addresses of interest.') 'forensic-v5\pagefile-bulk_extractor'
                    }catch{if($_.Exception.Message -eq 'TCNOTLINKED'){& $setMod 'MemoryRemnants' 'Skipped' 'bulk_extractor is not linked (Settings > Components). Its licence (GPL) means traceCORE does not include it.'}else{& $setMod 'MemoryRemnants' 'Failed' $_.Exception.Message}}
                }
            }
        }
    }
    # Statements are added to the timeline whether or not toolkit modules ran.
    foreach($s in $res.Statements){
        $who=$(if($s.Person){(($s.Person -split '[\s,]+')[0]).ToUpperInvariant()}else{'PERSON'})
        $tl.Add([pscustomobject]@{Time=$s.Time;Source=('STATEMENT: '+$who);What=$s.Text;Detail=($s.Source+$(if($s.Approximate){' - time is the person''s estimate'}else{''}));Flag='STATEMENT';HasTime=$s.HasTime})
    }
    $res.Modules=$mods.ToArray();$res.Findings=$findings.ToArray();$res.Timeline=$tl.ToArray()
    Save-V5Csv @($res.Modules | Select-Object Name,Status,Detail,Output) (Join-Path $out 'module-status.csv')
    Save-V5Csv @($res.Findings) (Join-Path $out 'enhanced-findings.csv')
    return $res
}
