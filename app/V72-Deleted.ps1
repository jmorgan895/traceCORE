# traceCORE 7.2 - deleted files in the case period (our own code: addons\TcNtfs.cs, no third-party licence).
# Finds files deleted during the period from the NTFS change journal (exact time), the master file table (name, path,
# size, times of records no longer in use) and the Recycle Bin ($I files: original path and deletion time).
# Files that give context (browser and app history and caches, user files and downloads, temp files and traces,
# programs and scripts) are recovered when possible, in this order:
#   1. the Recycle Bin copy ($R), 2. the newest shadow copy that still has the file, 3. the data still held in the file
#   record (small files) or in clusters $Bitmap still shows as free (not overwritten). Nothing is carved.
# Routine updates (Windows Update, Defender and other definition updates, Office, browsers) are not listed file by
# file: they become "update activity" rows (when, how many files), so the timeline shows when the system updated.
# Read-only: the volume is opened for reading; recovered copies are written to the evidence folder on the tool drive.

$script:TcNtfsLoaded=$false
function Import-TcNtfs {
    # Loads the NTFS reader: the signed TcNtfs.dll of a release build if present, otherwise compiled from TcNtfs.cs.
    if($script:TcNtfsLoaded -or ('TraceCore.Volume' -as [type])){$script:TcNtfsLoaded=$true;return}
    if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){throw ('PowerShell is in '+$ExecutionContext.SessionState.LanguageMode+' mode (an application control policy), so the NTFS reader cannot load.')}
    $root=if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot}
    $dll=Join-Path $root 'addons\TcNtfs.dll';$cs=Join-Path $root 'addons\TcNtfs.cs'
    if(Test-Path -LiteralPath $dll){Add-Type -LiteralPath $dll}
    elseif(Test-Path -LiteralPath $cs){Add-Type -TypeDefinition ([IO.File]::ReadAllText($cs)) -Language CSharp}
    else{throw 'addons\TcNtfs.cs is missing.'}
    $script:TcNtfsLoaded=$true
}
function Open-TcVolume {
    # \\.\C: for a drive letter, or a shadow copy / image path as given.
    param([string]$Target)
    Import-TcNtfs
    $p=if($Target -match '^[A-Za-z]:?\\?$'){'\\.\'+$Target.Substring(0,1)+':'}else{$Target}
    New-Object TraceCore.Volume $p
}
function Copy-TcNtfsFile {
    # Copies an in-use file that Windows keeps locked (hive, SRUDB.dat, page file, $MFT) by reading the volume directly.
    param($Volume,[string]$RelativePath,[string]$Dest,[long]$MaxBytes=0)
    $e=if($RelativePath -eq '$MFT'){$Volume.ReadRecord(0)}else{$Volume.FindPath($RelativePath)}
    if(-not $e){throw ('Not found on the volume: '+$RelativePath)}
    [void]$Volume.CopyTo($e,$Dest,$MaxBytes)
    return (Get-Item -LiteralPath $Dest)
}

function Get-TcRecoveryDestination {
    # Preserve the original path in the existing manifest. Shorten only the derived copy path when needed.
    param([string]$Root,[string]$Original)
    $base=[IO.Path]::GetFullPath($Root).TrimEnd('\','/')
    $safe=(($Original -replace '^[A-Za-z]:[\\/]','') -replace '[:*?"<>|]','_') -replace '\\','/'
    if($safe.StartsWith('/') -or @($safe.Split('/') | Where-Object {$_ -in @('.','..')}).Count){throw 'Unsafe recovery path; the original is listed but was not recovered.'}
    $candidate=Join-Path $base $safe
    if($candidate.Length -ge 235){
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$key=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Original))) -replace '-','').Substring(0,20).ToLowerInvariant()}finally{$sha.Dispose()}
        $leaf=($safe -split '/')[-1];if($leaf.Length -gt 60){$leaf=$leaf.Substring(0,60)}
        $candidate=Join-Path (Join-Path $base '_long-paths') ($key+'_'+$leaf)
    }
    $stem=$candidate;$n=1
    while(Test-Path -LiteralPath $candidate){$n++;$candidate=$stem+'~'+$n}
    if($candidate.Length -ge 248){throw 'The recovery output path is too long. Choose a shorter evidence destination; the original remains listed.'}
    return $candidate
}

# ---------- what a path is ----------
$script:TcDelUpdates=@(
    @('Windows Update','(?i)\\Windows\\(SoftwareDistribution|WinSxS|servicing|Installer\\\$PatchCache\$|CbsTemp|Logs\\CBS|SystemTemp\\.*\.(cab|msu|psf))\\|\\Windows\\Temp\\[0-9A-F-]{36}\\|\\\$WinREAgent\\|\\Windows\\System32\\DriverStore\\Temp'),
    @('Microsoft Defender definitions','(?i)\\ProgramData\\Microsoft\\Windows Defender\\(Definition Updates|Scans\\mpcache|Platform\\[\d.]+-\d+\\)|\\Windows Defender\\Definition Updates'),
    @('Malwarebytes rules and databases','(?i)\\ProgramData\\Malwarebytes\\MBAMService\\(rules|dbs|ArwControllerTempFiles|config\\Temp)'),
    @('Other security definitions','(?i)\\ProgramData\\(Sophos|ESET|Bitdefender|Norton|McAfee|Trend Micro|Avast Software|AVG|Kaspersky Lab|WRData|SentinelOne|Huntress)\\.*(update|defs|definition|signature|pattern|temp)'),
    @('Microsoft Office updates','(?i)\\Program Files( \(x86\))?\\(Common Files\\)?Microsoft (Shared\\ClickToRun|Office\\Updates|Office\\PackageManifests)|\\ProgramData\\Microsoft\\ClickToRun\\'),
    @('Browser updates','(?i)\\(Microsoft\\Edge|Microsoft\\EdgeUpdate|Microsoft\\EdgeWebView|Google\\Chrome|Google\\Update|Mozilla Firefox|Mozilla Maintenance Service)\\(Application\\)?(\d+\.\d+\.\d+\.\d+|Temp|Download|Install|updates)\\'),
    @('.NET and Visual C++ runtimes','(?i)\\Windows\\(Microsoft\.NET\\Framework(64)?\\v[\d.]+\\(NativeImages|Temporary ASP\.NET)|assembly\\NativeImages_)'),
    @('Microsoft Store apps','(?i)\\Program Files\\WindowsApps\\|\\AppData\\Local\\Packages\\[^\\]+\\(AC\\Temp|TempState)\\|\\ProgramData\\Microsoft\\Windows\\AppRepository\\'),
    @('Search index and caches','(?i)\\ProgramData\\Microsoft\\Search\\Data\\|\\Windows\\(Prefetch\\ReadyBoot|SystemTemp\\)|\\AppData\\Local\\Microsoft\\Windows\\(Explorer\\(iconcache|thumbcache)|Caches)\\|\\Windows\\ServiceProfiles\\.*\\(Temp|Cache)')
)
$script:TcDelKeep=@(
    @('Browser and app history/cache','(?i)\\AppData\\(Local|Roaming)\\(Microsoft\\Edge|Google\\Chrome|BraveSoftware|Opera Software|Vivaldi|Mozilla\\Firefox)\\|\\AppData\\Local\\Microsoft\\(Windows\\(INetCache|WebCache|History|INetCookies)|Olk|Outlook|Teams|OneDrive\\logs)\\|\\AppData\\(Local|Roaming)\\(Microsoft\\Teams|Packages\\MSTeams_[^\\]+|Packages\\Microsoft\.OutlookForWindows_[^\\]+|Zoom|Slack|Discord|WhatsApp|Telegram Desktop|Signal)\\|\.(ost|pst|nst)$'),
    @('Temp and traces','(?i)\\AppData\\Local\\Temp\\|\\Windows\\Temp\\|\\AppData\\Roaming\\Microsoft\\(Windows\\(Recent|PowerShell\\PSReadLine)|Office\\Recent)\\|\\AppData\\Local\\Microsoft\\Terminal Server Client\\Cache\\|\\ProgramData\\(ScreenConnect|ConnectWise|AnyDesk|TeamViewer|Splashtop|RustDesk|LogMeIn|GoTo|NetSupport|Atera|NinjaRMM)|\\AppData\\(Roaming|Local)\\(AnyDesk|TeamViewer|RustDesk|ScreenConnect)|\\Windows\\(Prefetch|System32\\winevt\\Logs|System32\\Tasks)\\|ConsoleHost_history\.txt$|\.(lnk|automaticDestinations-ms|customDestinations-ms|evtx|etl)$'),
    @('Programs and scripts','(?i)\.(exe|dll|sys|scr|com|msi|msix|appx|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|jar|py|lnk)$'),
    @('User files and downloads','(?i)\\Users\\[^\\]+\\(Desktop|Documents|Downloads|Pictures|Videos|Music|OneDrive[^\\]*|Dropbox|Google Drive|Box)\\|\.(zip|rar|7z|tar|gz|iso|img|pdf|docx?|xlsx?|pptx?|csv|txt|rtf|odt|ods|png|jpe?g|gif|bmp|heic|mp4|mov|eml|msg|vcf|kdbx|key|pem|pfx|ovpn|rdp)$')
)
function Get-TcDeletedCategory {
    # Returns @(Category, UpdateKind). UpdateKind is set for routine update files (summarized, not listed).
    param([string]$Path)
    foreach($u in $script:TcDelUpdates){if($Path -match $u[1]){return @('Routine update',$u[0])}}
    foreach($k in $script:TcDelKeep){if($Path -match $k[1]){return @($k[0],'')}}
    return @('Other','')
}

# ---------- Recycle Bin ----------
function Read-TcRecycleInfo {
    # $I file -> original path, size and deletion time (version 1: Vista-8.1, version 2: Windows 10/11).
    param([string]$Path)
    try{
        $b=[IO.File]::ReadAllBytes($Path);if($b.Length -lt 28){return $null}
        $ver=[BitConverter]::ToInt64($b,0);$size=[BitConverter]::ToInt64($b,8);$ft=[BitConverter]::ToInt64($b,16)
        $name=if($ver -ge 2 -and $b.Length -ge 28){$n=[BitConverter]::ToInt32($b,24);[Text.Encoding]::Unicode.GetString($b,28,[Math]::Min($n*2,$b.Length-28)).TrimEnd([char]0)}else{[Text.Encoding]::Unicode.GetString($b,24,[Math]::Min(520,$b.Length-24)).TrimEnd([char]0)}
        $t=[datetime]::FromFileTimeUtc($ft)
        [pscustomobject]@{InfoFile=$Path;DataFile=($Path -replace '\\\$I([^\\]+)$','\$R$1');OriginalPath=$name;Size=$size;DeletedUtc=$t}
    }catch{return $null}
}
function Get-TcRecycleBin {
    param([string]$DriveRoot)
    $rb=Join-Path $DriveRoot '$Recycle.Bin'
    @(Get-ChildItem -LiteralPath $rb -Force -Recurse -Filter '$I*' -File -ErrorAction SilentlyContinue | ForEach-Object {Read-TcRecycleInfo $_.FullName} | Where-Object {$_})
}

# ---------- shadow copies ----------
function Get-TcShadowCopies {
    # Shadow copies of the volume holding DriveRoot, newest first: DeviceObject (\\?\GLOBALROOT\Device\...) and time.
    param([string]$DriveRoot)
    $out=@()
    try{
        $vol=@(Get-CimInstance Win32_Volume -ErrorAction Stop | Where-Object {$_.DriveLetter -and $DriveRoot.StartsWith($_.DriveLetter,[StringComparison]::OrdinalIgnoreCase)})
        if(-not $vol.Count){return @()}
        $id=[string]$vol[0].DeviceID
        $out=@(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop | Where-Object {[string]$_.VolumeName -eq $id} | ForEach-Object {[pscustomobject]@{Device=[string]$_.DeviceObject;Created=$(try{[Management.ManagementDateTimeConverter]::ToDateTime([string]$_.InstallDate)}catch{$_.InstallDate})}} | Sort-Object Created -Descending)
    }catch{}
    return $out
}

# ---------- the scan ----------
function Invoke-TcDeletedScan {
    # Target: drive letter (C:) of a running or attached Windows volume. Start/End: local times of the case period.
    # Collect: categories whose deleted files are recovered as evidence. OutDir: folder on the tool drive.
    # VolumePath: read this device or image instead of the drive letter (shadow copy, disk image, tests).
    # DisplayTz: the zone Start/End are in and local times are written in (the examined computer's zone offline).
    param([string]$Target,[datetime]$Start,[datetime]$End,[string]$OutDir,[string]$VolumePath='',$DisplayTz=$null,
          [string[]]$Collect=@('Browser and app history/cache','User files and downloads','Temp and traces','Programs and scripts'),
          [int]$MaxFileMB=200,[int]$MaxTotalMB=4096,[switch]$NoShadowCopies,[string]$ProgressStep='')
    $say={param([double]$P,[string]$T) if($ProgressStep -and (Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue)){Set-CaseStepPercent $ProgressStep $P $T};if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' 'Deleted' $T}}}
    [void](New-Item -ItemType Directory -Force -Path $OutDir);$rec=Join-Path $OutDir 'recovered';[void](New-Item -ItemType Directory -Force -Path $rec)
    $drive=$Target.Substring(0,1).ToUpperInvariant()+':';$root=$drive+'\'
    if($null -eq $DisplayTz){$DisplayTz=[TimeZoneInfo]::Local}
    $fromU=[TimeZoneInfo]::ConvertTimeToUtc([datetime]::SpecifyKind($Start,'Unspecified'),$DisplayTz);$toU=[TimeZoneInfo]::ConvertTimeToUtc([datetime]::SpecifyKind($End,'Unspecified'),$DisplayTz)
    $toL={param($u) [TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind([datetime]$u,'Utc'),$DisplayTz)}
    $res=[pscustomobject]@{Status='Collected';Detail='';Volume=$drive;Files=@();Updates=@();Recovered=0;RecoveredBytes=0;Gaps=@();Folder=$OutDir}
    $gaps=New-Object 'System.Collections.Generic.List[string]'
    & $say 2 ('Opening '+$drive+' for reading')
    $v=Open-TcVolume $(if($VolumePath){$VolumePath}else{$drive})
    try{
        & $say 5 'Reading the change journal for the case period'
        $usn=@();try{$usn=@($v.ReadUsn($fromU,$toU,2000000))}catch{$gaps.Add('Change journal: '+$_.Exception.Message)}
        if(-not $usn.Count){
            # 7.2.1: say when the journal starts, so "no records" reads as "the journal is newer than the case period".
            $jf='';try{$f1=@($v.ReadUsn([datetime]::new(1990,1,1,0,0,0,[DateTimeKind]::Utc),[datetime]::UtcNow.AddDays(1),1));if($f1.Count){$jf=(& $toL $f1[0].Time).ToString('yyyy-MM-dd HH:mm')}}catch{}
            if($jf -and ([datetime]$jf) -gt (& $toL $toU)){$gaps.Add('The change journal on this computer only reaches back to '+$jf+', after the case period ended, so it has no deletion records for the case period (Windows overwrites the oldest entries). Deletion times come from the Recycle Bin only; files no longer in use in the file table are listed without a deletion time.')}
            elseif($jf){$gaps.Add('No change-journal records in the case period, although the journal reaches back to '+$jf+' (it may have been cleared or turned off during the period). Deletion times come from the Recycle Bin only.')}
            else{$gaps.Add('No change-journal records in the case period (the journal may have wrapped, been deleted, or be turned off). Deletion times come from the Recycle Bin only.')}
        }
        $delUsn=@($usn | Where-Object {($_.Reason -band 0x200) -ne 0})
        & $say 25 ('Reading the file table ('+('{0:N0}' -f $v.RecordCount)+' records)')
        $del=@($v.ReadAll($true))
        $byRec=@{};foreach($e in $del){$byRec[[long]$e.Record]=$e}
        $items=New-Object 'System.Collections.Generic.List[object]';$seen=@{}
        & $say 45 ('Matching '+$delUsn.Count+' deletions with the file table')
        foreach($u in $delUsn){
            $k=[string]$u.FileRecord+':'+$u.FileSequence;if($seen.ContainsKey($k)){continue};$seen[$k]=1
            $e=$null;if($byRec.ContainsKey([long]$u.FileRecord)){$c=$byRec[[long]$u.FileRecord];if($c.Sequence -eq $u.FileSequence -or $c.Sequence -eq $u.FileSequence+1){$e=$c}}
            $path=if($e){$drive+$e.Path}else{$drive+$v.PathOf($u.ParentRecord,$u.ParentSequence)+'\'+$u.Name}
            $items.Add([pscustomobject]@{Path=$path;Name=$u.Name;DeletedUtc=$u.Time;When='Change journal';Entry=$e;Directory=(($u.Attributes -band 0x10) -ne 0);Recycle=$null})
        }
        # deleted records with no journal entry: deletion time unknown; kept when they changed inside or after the period
        foreach($e in $del){
            $k=[string]$e.Record+':'+($e.Sequence-1);$k2=[string]$e.Record+':'+$e.Sequence;if($seen.ContainsKey($k) -or $seen.ContainsKey($k2)){continue}
            $last=@($e.Modified,$e.MftModified,$e.Created) | Sort-Object -Descending | Select-Object -First 1
            if($last -lt $fromU){continue}
            $items.Add([pscustomobject]@{Path=($drive+$e.Path);Name=$e.Name;DeletedUtc=$null;When=('Not in the change journal; last changed '+(& $toL $last).ToString('yyyy-MM-dd HH:mm:ss'));Entry=$e;Directory=$e.Directory;Recycle=$null})
        }
        & $say 55 'Reading the Recycle Bin'
        foreach($r in @($(if($VolumePath){@()}else{Get-TcRecycleBin $root}))){
            if($r.DeletedUtc -lt $fromU -or $r.DeletedUtc -ge $toU){continue}
            $items.Add([pscustomobject]@{Path=$r.OriginalPath;Name=([IO.Path]::GetFileName($r.OriginalPath));DeletedUtc=$r.DeletedUtc;When='Recycle Bin';Entry=$null;Directory=(Test-Path -LiteralPath $r.DataFile -PathType Container);Recycle=$r})
        }
        $shadows=@();if(-not $NoShadowCopies){$shadows=@(Get-TcShadowCopies $root)}
        $openShadow=@{}
        $total=0L;$maxFile=[long]$MaxFileMB*1MB;$maxTotal=[long]$MaxTotalMB*1MB
        $files=New-Object 'System.Collections.Generic.List[object]';$updates=New-Object 'System.Collections.Generic.List[object]'
        $i=0;$n=[Math]::Max(1,$items.Count)
        foreach($it in $items){
            $i++;if($i % 200 -eq 0){& $say (60+30*$i/$n) ('Checking deleted files ('+$i+' of '+$items.Count+')')}
            $cat=Get-TcDeletedCategory $it.Path
            $loc=if($it.DeletedUtc){(& $toL $it.DeletedUtc).ToString('yyyy-MM-dd HH:mm:ss')}else{''}
            if($cat[0] -eq 'Routine update'){$updates.Add([pscustomobject]@{Kind=$cat[1];DeletedUtc=$it.DeletedUtc;Path=$it.Path});continue}
            $e=$it.Entry
            $row=[ordered]@{DeletedLocal=$loc;DeletedUtc=$(if($it.DeletedUtc){([datetime]$it.DeletedUtc).ToString('yyyy-MM-dd HH:mm:ss')}else{''});When=$it.When;Category=$cat[0];Path=$it.Path;Name=$it.Name
                Folder=[bool]$it.Directory;Size=$(if($e){[long]$e.Size}elseif($it.Recycle){[long]$it.Recycle.Size}else{''});MftRecord=$(if($e){[long]$e.Record}else{''})
                Created=$(if($e -and $e.Created -gt [datetime]::MinValue){(& $toL $e.Created).ToString('yyyy-MM-dd HH:mm:ss')}else{''});Modified=$(if($e -and $e.Modified -gt [datetime]::MinValue){(& $toL $e.Modified).ToString('yyyy-MM-dd HH:mm:ss')}else{''})
                Recovered='';Method='';RecoveredFile='';SHA256='';Note=''}
            $want=($Collect -contains $cat[0]) -and -not $it.Directory
            if($want){
                try{$dest=Get-TcRecoveryDestination $rec $it.Path;[void](New-Item -ItemType Directory -Force -Path (Split-Path $dest -Parent) -ErrorAction Stop)}
                catch{$row.Recovered='no';$row.Note=$_.Exception.Message;$files.Add([pscustomobject]$row);continue}
                $done=$false
                if($total -ge $maxTotal){$row.Note='Not recovered: the total limit ('+$MaxTotalMB+' MB) was reached'}
                else{
                    # 1. Recycle Bin copy
                    if($it.Recycle -and (Test-Path -LiteralPath $it.Recycle.DataFile -PathType Leaf)){
                        if((Get-Item -LiteralPath $it.Recycle.DataFile -Force).Length -le $maxFile){Copy-Item -LiteralPath $it.Recycle.DataFile -Destination $dest -Force;$row.Method='Recycle Bin ('+[IO.Path]::GetFileName($it.Recycle.DataFile)+')';$done=$true}
                        else{$row.Note='Larger than the per-file limit ('+$MaxFileMB+' MB)'}
                    }
                    # 2. newest shadow copy that still has it
                    if(-not $done -and $shadows.Count -and $it.Path -match '^[A-Za-z]:\\(.+)$'){
                        $rel=$Matches[1]
                        foreach($sc in $shadows){
                            try{
                                if(-not $openShadow.ContainsKey($sc.Device)){$openShadow[$sc.Device]=Open-TcVolume $sc.Device}
                                $se=$openShadow[$sc.Device].FindPath($rel)
                                if($se -and -not $se.Directory){[void]$openShadow[$sc.Device].CopyTo($se,$dest,$maxFile);$row.Method=('Shadow copy of '+([datetime]$sc.Created).ToString('yyyy-MM-dd HH:mm'));$done=$true;break}
                            }catch{$row.Note=('Shadow copy: '+$_.Exception.Message)}
                        }
                    }
                    # 3. the file record and free clusters
                    if(-not $done -and $e){
                        try{
                            if($e.Compressed -or $e.Encrypted){$row.Note=$(if($e.Compressed){'Compressed by NTFS: not recovered'}else{'Encrypted (EFS): not recovered'})}
                            elseif($e.Resident){[void]$v.CopyTo($e,$dest,$maxFile);$row.Method='Data held in the file record';$done=$true}
                            else{
                                $ow=$v.OverwrittenShare($e)
                                if($ow -gt 0){$row.Note=('Not recovered: '+[Math]::Round($ow*100)+'% of its clusters have been reused')}
                                elseif([long]$e.Size -gt $maxFile){$row.Note='Larger than the per-file limit ('+$MaxFileMB+' MB)'}
                                else{[void]$v.CopyTo($e,$dest,$maxFile);$row.Method='Free clusters, not overwritten ($Bitmap)';$done=$true}
                            }
                        }catch{$row.Note=('Not recovered: '+$_.Exception.Message)}
                    }
                    if(-not $done -and -not $row.Note){$row.Note='Not recovered: the file record has been reused and no copy was found'}
                }
                if($done -and (Test-Path -LiteralPath $dest)){
                    $fi=Get-Item -LiteralPath $dest;$total+=$fi.Length
                    $row.Recovered='yes';$row.RecoveredFile=$fi.FullName.Substring($OutDir.TrimEnd('\','/').Length+1);$row.SHA256=(Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
                    $res.Recovered++
                }elseif(-not $row.Recovered){$row.Recovered='no'}
            }else{$row.Recovered=$(if($it.Directory){'folder'}else{'listed only'})}
            $files.Add([pscustomobject]$row)
        }
        foreach($s in $openShadow.Values){try{$s.Dispose()}catch{}}
        # routine updates: one row per kind and burst of activity (a gap of 30 minutes starts a new burst)
        foreach($g in @($updates | Group-Object Kind)){
            $timed=@($g.Group | Where-Object {$_.DeletedUtc} | Sort-Object DeletedUtc)
            $burst=$null
            foreach($x in $timed){
                $t=& $toL $x.DeletedUtc
                if($burst -and ($t-$burst.To).TotalMinutes -le 30){$burst.To=$t;$burst.Files++}
                else{if($burst){$res.Updates+=$burst};$burst=[pscustomobject]@{Kind=$g.Name;From=$t;To=$t;Files=1;Example=(Split-Path $x.Path -Parent)}}
            }
            if($burst){$res.Updates+=$burst}
            $untimed=@($g.Group | Where-Object {-not $_.DeletedUtc}).Count
            if($untimed){$res.Updates+=[pscustomobject]@{Kind=$g.Name;From=$null;To=$null;Files=$untimed;Example='deletion time not recorded'}}
        }
        $res.Files=@($files.ToArray() | Sort-Object @{e={if($_.DeletedUtc){$_.DeletedUtc}else{'9999'}}},Path)
        $res.RecoveredBytes=$total
    }finally{$v.Dispose()}
    @($res.Files) | Export-Csv -LiteralPath (Join-Path $OutDir 'deleted-files.csv') -NoTypeInformation -Encoding UTF8
    @($res.Updates | ForEach-Object {[pscustomobject]@{Kind=$_.Kind;FromLocal=$(if($_.From){$_.From.ToString('yyyy-MM-dd HH:mm:ss')}else{''});ToLocal=$(if($_.To){$_.To.ToString('yyyy-MM-dd HH:mm:ss')}else{''});FromUtc=$(if($_.From){[TimeZoneInfo]::ConvertTimeToUtc([datetime]::SpecifyKind($_.From,'Unspecified'),$DisplayTz).ToString('yyyy-MM-dd HH:mm:ss')}else{''});Files=$_.Files;Example=$_.Example}}) | Export-Csv -LiteralPath (Join-Path $OutDir 'update-activity.csv') -NoTypeInformation -Encoding UTF8
    $hash=@(Get-ChildItem -LiteralPath $rec -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {[pscustomobject]@{File=$_.FullName.Substring($OutDir.TrimEnd('\','/').Length+1);Bytes=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}})
    $hash | Export-Csv -LiteralPath (Join-Path $OutDir 'recovered-SHA256.csv') -NoTypeInformation -Encoding UTF8
    $res.Gaps=$gaps.ToArray()
    $res.Detail=(@($res.Files).Count.ToString()+' deleted files and folders listed, '+$res.Recovered+' recovered ('+[Math]::Round($res.RecoveredBytes/1MB,1)+' MB), '+@($res.Updates).Count+' update bursts summarized.')
    if($gaps.Count){$res.Detail+=' '+($gaps -join ' ')}
    [pscustomobject]@{Volume=$drive;TimeZone=$DisplayTz.Id;Start=$Start.ToString('yyyy-MM-dd HH:mm:ss');End=$End.ToString('yyyy-MM-dd HH:mm:ss');Files=@($res.Files).Count;Recovered=$res.Recovered;RecoveredMB=[Math]::Round($res.RecoveredBytes/1MB,1);UpdateBursts=@($res.Updates).Count;Collect=$Collect;Gaps=$gaps.ToArray();ShadowCopies=$shadows.Count} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $OutDir 'summary.json') -Encoding UTF8
    return $res
}

# ---------- incident trace stage ----------
$script:V72DelStep='Deleted files (case period)'
function Invoke-V72Deleted {
    param([string]$Folder,$Meta,$Options=$null)
    $out=Join-Path $Folder 'deleted-files-v7.2'
    $start=[datetime]::Parse($Meta.StartUtc).ToLocalTime();$end=[datetime]::Parse($Meta.EndUtc).ToLocalTime()
    $r=Invoke-TcDeletedScan -Target $env:SystemDrive -Start $start -End $end -OutDir $out -ProgressStep $script:V72DelStep
    $tl=New-Object 'System.Collections.Generic.List[object]'
    # 7.2.1: programs, scripts and user files are listed one by one (up to 1,500); browser cache/history and temp files,
    # which Windows and browsers delete by the thousand, become one summary row per hour per category. Every file is
    # still in deleted-files.csv.
    $one=0;$hours=@{}
    foreach($f in @($r.Files | Where-Object {$_.DeletedLocal -and $_.Category -ne 'Other' -and -not $_.Folder})){
        $t=[datetime]$f.DeletedLocal
        if($f.Category -in 'Programs and scripts','User files and downloads' -and $one -lt 1500){
            $one++
            $tl.Add([pscustomobject]@{Time=$t;Source='DELETED FILE';What=('Deleted: '+$f.Path);Detail=($f.Category+'; '+$(if($f.Recovered -eq 'yes'){'recovered ('+$f.Method+')'}else{[string]$f.Note}));Flag=$(if($f.Category -eq 'Programs and scripts'){'REVIEW'}else{''})})
            continue
        }
        $k=$f.Category+'|'+$t.ToString('yyyy-MM-dd HH')
        if(-not $hours.ContainsKey($k)){$hours[$k]=[pscustomobject]@{Category=$f.Category;From=$t;To=$t;Files=0;Recovered=0;Apps=@{}}}
        $g=$hours[$k];$g.Files++;if($t -lt $g.From){$g.From=$t};if($t -gt $g.To){$g.To=$t};if($f.Recovered -eq 'yes'){$g.Recovered++}
        $app=([string]$f.Path -split '\\')[[Math]::Min(5,([string]$f.Path -split '\\').Count-1)];if($g.Apps.Count -lt 4 -and $app){$g.Apps[$app]=1}
    }
    foreach($g in @($hours.Values | Sort-Object From)){
        $tl.Add([pscustomobject]@{Time=$g.From;Source='DELETED FILES';What=($g.Category+': '+$g.Files+' file'+$(if($g.Files -ne 1){'s'}else{''})+' deleted'+$(if($g.To -gt $g.From){' until '+$g.To.ToString('h:mm tt')}else{''}));Detail=('Summary of one hour; every file is in deleted-files.csv'+$(if($g.Recovered){'; '+$g.Recovered+' recovered'}else{''})+$(if($g.Apps.Count){'; e.g. '+((@($g.Apps.Keys)) -join ', ')}else{''}));Flag=''})
    }
    foreach($u in @($r.Updates | Where-Object {$_.From})){$tl.Add([pscustomobject]@{Time=$u.From;Source='SYSTEM UPDATE';What=($u.Kind+': '+$u.Files+' files removed or replaced'+$(if($u.To -gt $u.From){' until '+$u.To.ToString('h:mm tt')}else{''}));Detail=$u.Example;Flag=''})}
    $r | Add-Member -NotePropertyName Timeline -NotePropertyValue $tl.ToArray() -Force
    if($r.Gaps.Count){$r.Detail='Partial: '+$r.Detail}
    return $r
}
function Add-V72DelToModel {
    param($Model,$Del)
    $Model | Add-Member NoteProperty Deleted $Del -Force
    if($Del.Detail -like 'Partial*' -or $Del.Status -ne 'Collected'){$Model.Gaps=@(@('Deleted files: '+$Del.Detail)+@($Model.Gaps))}
    return $Model
}
function Add-V72DelPdfSection {
    param($D,$M,[string]$Subtitle)
    if(-not $M.PSObject.Properties['Deleted'] -or $null -eq $M.Deleted){return}
    $x=$M.Deleted
    Add-ReviewPdfPage $D 'Files deleted during the case period' $Subtitle
    Add-PdfParagraph $D ([string]$x.Detail+' Times come from the NTFS change journal unless noted. Recovered copies and their SHA-256 are in deleted-files-v7.2\.') 9.5
    foreach($cat in @('Programs and scripts','User files and downloads','Browser and app history/cache','Temp and traces')){
        $rows=@($x.Files | Where-Object {$_.Category -eq $cat -and -not $_.Folder});if(-not $rows.Count){continue}
        Add-PdfHeading $D ($cat+' ('+$rows.Count+')')
        foreach($f in @($rows | Select-Object -First 40)){Add-PdfParagraph $D ($(if($f.DeletedLocal){$f.DeletedLocal}else{'time not recorded'})+'  '+$f.Path+'  -  '+$(if($f.Recovered -eq 'yes'){'recovered: '+$f.Method}else{[string]$f.Note})) 8.3}
        if($rows.Count -gt 40){Add-PdfParagraph $D ('... and '+($rows.Count-40)+' more in deleted-files.csv') 8.3}
    }
    if(@($x.Updates).Count){
        Add-PdfHeading $D 'Routine update activity (files removed or replaced; not listed one by one)'
        foreach($u in @($x.Updates)){Add-PdfParagraph $D ($(if($u.From){$u.From.ToString('MM/dd/yyyy h:mm tt')+$(if($u.To -gt $u.From){' - '+$u.To.ToString('h:mm tt')}else{''})}else{'time not recorded'})+'  '+$u.Kind+': '+$u.Files+' files') 8.3}
    }
}
