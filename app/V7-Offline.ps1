# traceCORE - offline mode: examine a Windows installation that is not running
# (booted from the USB in WinPE, or a disk from another computer attached to this one).
#  1. Evidence copy: event logs, registry hives, SRUM, Amcache, Prefetch, scheduled tasks, firewall logs, Defender logs,
#     user registry, PowerShell history, browser history, remote-access tool logs. Each file is opened read-only,
#     fingerprinted (SHA-256) before and after copying, and listed with its times in evidence-manifest.csv.
#  2. Offline IT health check: the same findings engine, fed from the copied logs and from the COPIED registry hives
#     (the originals are never loaded). Checks that need the running Windows are listed as "not available offline".
# Limit: WinPE can write to the disk; this tool only reads. For court-grade preservation use a hardware write blocker
# and a full disk image first; this collection is a targeted logical copy.

# 7.2: deleted files on the examined disk (traceCORE's own NTFS reader).
. (Join-Path $PSScriptRoot 'V72-Deleted.ps1')
function Get-OffTargetTz {
    # The examined Windows' own time zone, from a copy of its SYSTEM hive (the original is never loaded).
    param([string]$Vol,[string]$Out,[string]$Root)
    $dir=Join-Path $Out 'evidence\Windows\System32\config'
    if(-not (Test-Path -LiteralPath (Join-Path $dir 'SYSTEM'))){
        $dir=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$Root}) ('Reports\_temp\tz-'+[guid]::NewGuid().ToString('N').Substring(0,8));[void](New-Item -ItemType Directory -Force -Path $dir)
        foreach($x in @('','.LOG1','.LOG2')){$p=Join-Path $Vol ('Windows\System32\config\SYSTEM'+$x);if(Test-Path -LiteralPath $p){Copy-Item -LiteralPath $p -Destination (Join-Path $dir ('SYSTEM'+$x)) -Force}}
    }
    $tz=[TimeZoneInfo]::Local
    try{
        $m=Mount-OffHives $dir
        if($m.ContainsKey('CCS')){$n=[string](Get-HcRegValue ($m['CCS']+'\Control\TimeZoneInformation') 'TimeZoneKeyName');if($n){try{$tz=[TimeZoneInfo]::FindSystemTimeZoneById($n.Trim([char]0))}catch{}}}
    }catch{}finally{Dismount-OffHives}
    return $tz
}
function Get-OffSha {param([string]$Path) try{(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash}catch{''}}
function Test-OffExcludedSourcePath {
    # Standard offline acquisition has no restricted-hive opt-in. Protect direct
    # copy calls as well as enumeration, including backups and supporting files.
    param([string]$Path)
    $normal=[IO.Path]::GetFullPath($Path.Replace([char]92,[IO.Path]::DirectorySeparatorChar))
    if($normal -match '(?i)[\\/]Windows[\\/]System32[\\/]config[\\/](?:RegBack[\\/])?(?:SAM|SECURITY)(?:$|[.{])'){return $true}
    # Browser history does not authorize collecting saved form/autofill values.
    return [bool]($normal -match '(?i)[\\/]Users[\\/][^\\/]+[\\/]AppData[\\/]Local[\\/](?:Microsoft[\\/]Edge|Google[\\/]Chrome|BraveSoftware[\\/]Brave-Browser)[\\/]User Data[\\/][^\\/]+[\\/]Web Data(?:$|[-.])')
}
function Get-OffCollectionScopeNote {
    return 'Standard offline collection excludes SAM and SECURITY hives and their supporting files; restricted acquisition is not available in this workflow. Browser history excludes the Web Data autofill database and its supporting files.'
}
function Copy-OffFile {
    param([string]$Source,[string]$Dest,$Manifest,[string]$Category)
    try{
      if(Test-OffExcludedSourcePath $Source){
        # Do not open or fingerprint excluded files, even if a caller supplies one.
        $Manifest.Add([pscustomobject]@{Category=$Category;Source=$Source;Copy='';Bytes=0;CreatedUtc='';ModifiedUtc='';AccessedUtc='';SHA256='';CopyVerified='Not copied: excluded by standard offline scope (restricted hive, autofill database or supporting file).'})
        return $false
      }
        $fi=Get-Item -LiteralPath $Source -Force -ErrorAction Stop
        [void](New-Item -ItemType Directory -Force -Path (Split-Path $Dest -Parent))
        $h1=''
        $in=[IO.File]::Open($Source,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try{
            $sha=[Security.Cryptography.SHA256]::Create();$out=[IO.File]::Create($Dest)
            try{$buf=New-Object byte[] 1048576;while(($n=$in.Read($buf,0,$buf.Length)) -gt 0){$out.Write($buf,0,$n);[void]$sha.TransformBlock($buf,0,$n,$null,0)};[void]$sha.TransformFinalBlock($buf,0,0);$h1=([BitConverter]::ToString($sha.Hash)).Replace('-','')}finally{$out.Close();$sha.Dispose()}
        }finally{$in.Close()}
        $h2=Get-OffSha $Dest
        $Manifest.Add([pscustomobject]@{Category=$Category;Source=$Source;Copy=$Dest;Bytes=$fi.Length;CreatedUtc=$fi.CreationTimeUtc.ToString('o');ModifiedUtc=$fi.LastWriteTimeUtc.ToString('o');AccessedUtc=$fi.LastAccessTimeUtc.ToString('o');SHA256=$h1;CopyVerified=$(if($h1 -and $h1 -eq $h2){'yes'}else{'NO - hashes differ'})})
        return $true
    }catch{
        $Manifest.Add([pscustomobject]@{Category=$Category;Source=$Source;Copy='';Bytes=0;CreatedUtc='';ModifiedUtc='';AccessedUtc='';SHA256='';CopyVerified=('Not copied: '+$_.Exception.Message)})
        return $false
    }
}
function Get-OffSources {
    # The evidence list: category, file pattern, recurse. Paths are relative to the Windows volume root.
    param([string]$Vol,[bool]$Browsers=$true,[bool]$UpdateDb=$false)
    $W=Join-Path $Vol 'Windows'
    $list=New-Object 'System.Collections.Generic.List[object]'
    $addDir={param($cat,$dir,$filter,$rec) if(Test-Path -LiteralPath $dir){foreach($f in @(Get-ChildItem -LiteralPath $dir -Filter $filter -File -Force -Recurse:$rec -ErrorAction SilentlyContinue)){$list.Add([pscustomobject]@{Category=$cat;Path=$f.FullName})}}}
    $addFile={param($cat,$p) if(Test-Path -LiteralPath $p){$list.Add([pscustomobject]@{Category=$cat;Path=$p})}}
    & $addDir 'Event logs' (Join-Path $W 'System32\winevt\Logs') '*.evtx' $false
    # SAM/SECURITY and their logs require a separately approved restricted scope.
    foreach($h in @('SYSTEM','SOFTWARE','DEFAULT')){foreach($x in @('','.LOG1','.LOG2')){& $addFile 'Registry (system)' (Join-Path $W ('System32\config\'+$h+$x))}}
    & $addDir 'App usage (SRUM)' (Join-Path $W 'System32\sru') '*' $false
    foreach($x in @('Amcache.hve','Amcache.hve.LOG1','Amcache.hve.LOG2')){& $addFile 'Program inventory (Amcache)' (Join-Path $W ('AppCompat\Programs\'+$x))}
    & $addDir 'Prefetch' (Join-Path $W 'Prefetch') '*.pf' $false
    & $addDir 'Scheduled tasks' (Join-Path $W 'System32\Tasks') '*' $true
    & $addDir 'Firewall logs' (Join-Path $W 'System32\LogFiles\Firewall') '*' $false
    & $addDir 'Defender logs' (Join-Path $Vol 'ProgramData\Microsoft\Windows Defender\Support') '*.log' $false
    & $addDir 'Remote-access tool logs' (Join-Path $Vol 'ProgramData\AnyDesk') '*' $false
    foreach($tv in @('Program Files\TeamViewer','Program Files (x86)\TeamViewer')){& $addDir 'Remote-access tool logs' (Join-Path $Vol $tv) '*.log' $false;& $addFile 'Remote-access tool logs' (Join-Path $Vol ($tv+'\Connections_incoming.txt'))}
    & $addFile 'Setup and driver log' (Join-Path $W 'INF\setupapi.dev.log')
    if($UpdateDb){& $addFile 'Windows Update database' (Join-Path $W 'SoftwareDistribution\DataStore\DataStore.edb')}
    $users=Join-Path $Vol 'Users'
    foreach($u in @(Get-ChildItem -LiteralPath $users -Directory -Force -ErrorAction SilentlyContinue | Where-Object {$_.Name -notin 'Public','Default','Default User','All Users'})){
        $c='User '+$u.Name
        foreach($x in @('NTUSER.DAT','ntuser.dat.LOG1','ntuser.dat.LOG2')){& $addFile ($c+' registry') (Join-Path $u.FullName $x)}
        foreach($x in @('UsrClass.dat','UsrClass.dat.LOG1','UsrClass.dat.LOG2')){& $addFile ($c+' registry') (Join-Path $u.FullName ('AppData\Local\Microsoft\Windows\'+$x))}
        & $addFile ($c+' PowerShell history') (Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt')
        & $addDir ($c+' recent files (shortcuts)') (Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Recent') '*.lnk' $false
        & $addDir ($c+' remote-access tool logs') (Join-Path $u.FullName 'AppData\Roaming\AnyDesk') '*' $false
        if($Browsers){
            foreach($b in @('Microsoft\Edge\User Data','Google\Chrome\User Data','BraveSoftware\Brave-Browser\User Data')){
                $root=Join-Path $u.FullName ('AppData\Local\'+$b)
                foreach($pr in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue | Where-Object {$_.Name -eq 'Default' -or $_.Name -like 'Profile *'})){foreach($x in @('History','History-journal','Preferences')){& $addFile ($c+' browser history') (Join-Path $pr.FullName $x)}}
            }
            foreach($pr in @(Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles') -Directory -Force -ErrorAction SilentlyContinue)){foreach($x in @('places.sqlite','places.sqlite-wal')){& $addFile ($c+' browser history') (Join-Path $pr.FullName $x)}}
        }
    }
    return $list.ToArray()
}
function Invoke-OffCollect {
    param([string]$Vol,[string]$Out,[bool]$Browsers=$true,[bool]$UpdateDb=$false,[scriptblock]$Progress=$null)
    $ev=Join-Path $Out 'evidence';[void](New-Item -ItemType Directory -Force -Path $ev)
    $man=New-Object 'System.Collections.Generic.List[object]'
    $src=@(Get-OffSources $Vol $Browsers $UpdateDb);$i=0
    foreach($s in $src){
        $i++;if($Progress -and ($i % 25 -eq 0)){& $Progress (5+45*$i/[double]$src.Count) ('Copying evidence ('+$i+' of '+$src.Count+')')}
        $rel=$s.Path.Substring($Vol.TrimEnd('\').Length).TrimStart('\')
        [void](Copy-OffFile $s.Path (Join-Path $ev $rel) $man $s.Category)
    }
    # 7.5: Wi-Fi profiles are not copied (they hold the network keys). Only name, SSID, security type and connection
    # mode are written to wlan-profiles.json; the key is never read.
    $wd=Join-Path $Vol 'ProgramData\Microsoft\Wlansvc\Profiles\Interfaces'
    if((Test-Path -LiteralPath $wd) -and (Get-Command Get-TcWlanProfiles -ErrorAction SilentlyContinue)){
        try{$wp=@(Get-TcWlanProfiles $wd);$wj=Join-Path $ev 'wlan-profiles.json'
            [IO.File]::WriteAllText($wj,(ConvertTo-Json -Depth 4 -InputObject ([pscustomobject]@{Kind='traceCORE Wi-Fi profile names';Note='Network keys are not read or kept.';Source=$wd;Profiles=$wp})),(New-Object Text.UTF8Encoding $false))
            $fi=Get-Item -LiteralPath $wj;$h=Get-OffSha $wj
            $man.Add([pscustomobject]@{Category='Wi-Fi profile names (keys not read)';Source=$wd;Copy=$wj;Bytes=$fi.Length;CreatedUtc=$fi.CreationTimeUtc.ToString('o');ModifiedUtc=$fi.LastWriteTimeUtc.ToString('o');AccessedUtc='';SHA256=$h;CopyVerified=('extract of '+$wp.Count+' profile(s); the SHA-256 of each source file is in the extract')})
        }catch{$man.Add([pscustomobject]@{Category='Wi-Fi profile names (keys not read)';Source=$wd;Copy='';Bytes=0;CreatedUtc='';ModifiedUtc='';AccessedUtc='';SHA256='';CopyVerified=('Not read: '+$_.Exception.Message)})}
    }
    $man.ToArray() | Export-Csv -LiteralPath (Join-Path $Out 'evidence-manifest.csv') -NoTypeInformation -Encoding UTF8
    return $man.ToArray()
}
function Mount-OffHives {
    # Loads COPIES of the hives under HKLM\RAR_OFF_*; returns the mapping used by the offline checks.
    param([string]$HiveDir)
    $map=@{}
    foreach($h in @('SOFTWARE','SYSTEM')){
        $f=Join-Path $HiveDir $h;if(-not (Test-Path -LiteralPath $f)){continue}
        $name='RAR_OFF_'+$h
        & reg.exe unload ('HKLM\'+$name) 2>$null | Out-Null
        $r=& reg.exe load ('HKLM\'+$name) $f 2>&1
        if($LASTEXITCODE -eq 0){$map[$h]='HKLM:\'+$name}else{Write-HcLog ('reg load '+$h+' failed: '+($r -join ' '))}
    }
    if($map.ContainsKey('SYSTEM')){$cs=1;try{$cs=[int](Get-ItemProperty -LiteralPath ($map['SYSTEM']+'\Select')).Current}catch{};$map['CCS']=$map['SYSTEM']+('\ControlSet{0:000}' -f $cs)}
    return $map
}
function Dismount-OffHives {
    foreach($h in @('SOFTWARE','SYSTEM')){[GC]::Collect();[GC]::WaitForPendingFinalizers();& reg.exe unload ('HKLM\RAR_OFF_'+$h) 2>$null | Out-Null}
}
function Get-OffPath {
    # Maps a live registry path to the loaded offline copy.
    param([string]$Live)
    $m=$script:Hc.Hives
    if($Live -like 'HKLM:\SOFTWARE\*' -and $m.ContainsKey('SOFTWARE')){return ($m['SOFTWARE']+$Live.Substring(14))}
    if($Live -like 'HKLM:\SYSTEM\CurrentControlSet\*' -and $m.ContainsKey('CCS')){return ($m['CCS']+$Live.Substring(30))}
    return $null
}
function Get-OffValue {param([string]$Live,[string]$Name) $p=Get-OffPath $Live;if(-not $p){return $null};Get-HcRegValue $p $Name}
function Invoke-HcOfflineChecks {
    param([string[]]$Areas)
    $A='System'
    Invoke-HcStep 'Updates' 'Offline Windows: version, computer name, time zone' {
        $cv='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $name=[string](Get-OffValue $cv 'ProductName');$disp=[string](Get-OffValue $cv 'DisplayVersion');if(-not $disp){$disp=[string](Get-OffValue $cv 'ReleaseId')}
        $build=[string](Get-OffValue $cv 'CurrentBuild');$ubr=Get-OffValue $cv 'UBR';$ed=[string](Get-OffValue $cv 'EditionID')
        if([int]('0'+$build) -ge 22000 -and $name -match 'Windows 10'){$name=$name -replace 'Windows 10','Windows 11'}
        $script:Hc.Facts['OsName']=$name;$script:Hc.Facts['OsVersion']=$disp;$script:Hc.Facts['OsBuild']=($build+$(if($null -ne $ubr){'.'+$ubr}else{''}));$script:Hc.Facts['OsEdition']=$ed
        $cn=[string](Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' 'ComputerName');if($cn){$script:Hc.Facts['ComputerName']=$cn}
        $st=Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Windows' 'ShutdownTime'
        if($st -is [byte[]] -and $st.Length -eq 8){$script:Hc.Facts['LastShutdown']=Format-HcTime (ConvertTo-HcTargetTime ([datetime]::FromFileTimeUtc([BitConverter]::ToInt64($st,0))))}
        Add-HcCheck 'Updates' 'Last clean shut-down of the examined Windows' $(if($script:Hc.Facts.Contains('LastShutdown')){$script:Hc.Facts['LastShutdown']}else{'Unknown'}) 'Info' '' 'LastShutdown'
        Add-HcCheck 'Updates' 'Examined computer''s time zone' ((Get-HcTargetTz).Id) 'Info' 'All times in this report are in this time zone' 'TargetTz'
        $fam=if([int]('0'+$build) -ge 22000){'Windows 11'}else{'Windows 10'};$grp=if($ed -match 'Enterprise|Education|IoT'){'Enterprise'}else{'Home/Pro'}
        $end=$null;foreach($s in @(Read-HcSupportTable)){if($s.Type -eq 'Windows' -and $s.Product -eq $fam -and $s.Version -eq $disp -and ($s.Editions -eq 'All' -or $s.Editions -eq $grp)){$end=[datetime]$s.LastDay}}
        $status='Unknown';$note='Version not in case\v7-support-dates.csv'
        if($end){$days=($end-(Get-Date).Date).TotalDays;if($days -lt 0){$status='Problem';$note='Security updates ended '+$end.ToString('MM/dd/yyyy')}elseif($days -lt 120){$status='Warning';$note='Support ends '+$end.ToString('MM/dd/yyyy')}else{$status='Good';$note='Supported until '+$end.ToString('MM/dd/yyyy')}}
        Add-HcCheck 'Updates' 'Windows version' ($name+' '+$disp+' (build '+$script:Hc.Facts['OsBuild']+')') $status $note 'OsSupport'
        1
    }
    if($Areas -contains 'Updates'){
        Invoke-HcStep 'Updates' 'Offline: installed programs, Windows Update settings, pending restart' {
            $sup=@(Read-HcSupportTable | Where-Object {$_.Type -eq 'Software'});$n=0;$seen=@{}
            foreach($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
                $p=Get-OffPath $root;if(-not $p){continue}
                foreach($k in @(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue)){
                    $i=Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue;$dn=[string](Get-HcProp $i 'DisplayName' '');if(-not $dn -or [int](Get-HcProp $i 'SystemComponent' 0) -eq 1){continue}
                    $ver=[string](Get-HcProp $i 'DisplayVersion' '');if($seen.ContainsKey($dn+$ver)){continue};$seen[$dn+$ver]=1
                    $eosDay='';$eos='';foreach($s in $sup){if($dn -match $s.Match){$eos=$s.Product;$eosDay=$s.LastDay}}
                    Add-HcRow 'installed-programs' ([pscustomobject]@{Program=$dn;Version=$ver;Publisher=[string](Get-HcProp $i 'Publisher' '');Installed=[string](Get-HcProp $i 'InstallDate' '');For='All users';SupportEnded=$(if($eosDay -and [datetime]$eosDay -lt (Get-Date).Date){$eosDay}else{''});SupportEnds=$eosDay;Product=$eos});$n++
                }
            }
            $old=@(Get-HcProp ([pscustomobject]$script:Hc.Tables) 'installed-programs' @() | Where-Object {$_.SupportEnded})
            Add-HcCheck 'Updates' 'Programs past end of support' $old.Count $(if($old.Count){'Problem'}else{'Good'}) ((@($old | ForEach-Object {$_.Program}) | Select-Object -First 8) -join '; ') 'EosSoftware'
            $wu=Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv' 'Start'
            Add-HcCheck 'Updates' 'Windows Update service' $(switch([int]('0'+$wu)){2{'Automatic'}3{'Manual'}4{'Disabled'}default{'Unknown'}}) $(if([int]('0'+$wu) -eq 4){'Problem'}else{'Good'}) '' 'WuService'
            $last=@(@($script:Hc.Events) | Where-Object {$_.Kind -eq 'UpdateInstalled'} | Sort-Object Time | Select-Object -Last 1)
            if($last.Count){$age=((Get-Date)-$last[0].Time).TotalDays;Add-HcCheck 'Updates' 'Last update installed (from the Windows Update log in the period)' (Format-HcTime $last[0].Time) $(if($age -gt 45){'Problem'}elseif($age -gt 35){'Warning'}else{'Good'}) ('{0:0} days ago' -f $age) 'LastUpdate'}
            else{Add-HcCheck 'Updates' 'Last update installed' 'None in the period checked' 'Warning' 'Widen the period or check the Windows Update log' 'LastUpdate'}
            $pend=@();if(Get-OffPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'){if(Test-Path -LiteralPath (Get-OffPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')){$pend+='Windows components'}}
            Add-HcCheck 'Updates' 'Restart was needed to finish updates' $(if($pend.Count){'Yes'}else{'No'}) 'Info' '' 'RebootPendingOff'
            $n
        }
    }
    if($Areas -contains 'Security'){
        Invoke-HcStep 'Security' 'Offline: security software installed on the examined Windows' {
            # 7.2: Security Center cannot be asked on a disk that is not running, so security software is found from the
            # registry copies (installed programs, services and their start type) and Program Files / ProgramData folders.
            $S='Security'
            $sw=$script:Hc.Hives['SOFTWARE'];$svc=$(if($script:Hc.Hives.ContainsKey('CCS')){$script:Hc.Hives['CCS']+'\Services'}else{''})
            $inst=@(Get-TcSecInstalled -SoftwareKey $sw -ServicesKey $svc -Volume $script:Hc.OfflineRoot)
            foreach($i in $inst){
                Add-HcRow 'security-products' ([pscustomobject]@{Type='Installed';Name=$i.Name;Registered=$false;On=$null;Mode=$(if($i.ServiceDisabled){'Service disabled'}else{'Service enabled'});UpToDate=$null;Program='';Signature='';Source=('Installed programs, services and folders: '+((@($i.Programs)+@($i.Services)+@($i.Folders)) -join '; '))})
                Add-HcCheck $S ('Security software: '+$i.Name) $(if($i.ServiceDisabled){'Installed, service disabled'}else{'Installed'}) $(if($i.ServiceDisabled -and -not $i.IsDefender){'Warning'}else{'Info'}) ((@($i.Services) -join '; ')) ('SecInst:'+$i.Name)
            }
            $real=@($inst | Where-Object {-not $_.ServiceDisabled})
            if(-not $real.Count){Add-HcCheck $S 'Security software found' 'None with an enabled service' 'Problem' 'No known security software is installed with its service enabled on the examined Windows.' 'AvNone'}
            $multi=@($real | Where-Object {-not $_.IsDefender})
            if($multi.Count -gt 1){Add-HcCheck $S 'More than one security product installed' ((@($multi | ForEach-Object {$_.Name})) -join ' + ') 'Warning' 'Whether each was switched on cannot be read from a disk that is not running.' 'AvMulti'}
            Add-HcCheck $S 'Windows Security Center' 'Not available offline' 'Info' 'On/off and definitions state are only known while Windows runs; the history below comes from the copied logs.' 'SecNoCenter'
            $h=Get-TcSecurityHistory $script:Hc.Start $script:Hc.End $script:Hc.EvtxDir
            foreach($r in @($h.Rows)){
                Add-HcRow 'security-history' $r
                $script:Hc.Events.Add([pscustomobject]@{Time=[datetime]$r.TimeLocal;Area='Security';Kind=('Sec'+$r.Kind);Severity=$(if($r.Kind -eq 'Off'){'Warning'}else{'Info'});What=($r.Product+' '+$r.Change);Detail=$r.Detail;Source=$r.Source;Record='';Data=$null})
            }
            $off=@(Get-TcSecHistoryNotes $h.Rows)
            Add-HcCheck $S 'Security software switched off, paused or changed (period)' $off.Count $(if($off.Count){'Warning'}else{'Good'}) $(if($off.Count){'Last: '+$off[-1].TimeLocal+' '+$off[-1].Product+' '+$off[-1].Change}else{''}) 'SecOffHist'
            $inst.Count
        }
        Invoke-HcStep 'Security' 'Offline: Windows security settings from the registry copy' {
            $S='Security'
            $lua=Get-OffValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA';$cpb=Get-OffValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'
            Add-HcCheck $S 'User Account Control' $(if($lua -eq 0){'Off'}else{'On'}) $(if($lua -eq 0){'Problem'}elseif($cpb -eq 0){'Warning'}else{'Good'}) '' 'Uac'
            $deny=Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections';$nla=Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
            Add-HcCheck $S 'Remote Desktop' $(if($deny -eq 0){'Allowed'}else{'Off'}) $(if($deny -eq 0 -and $nla -ne 1){'Problem'}elseif($deny -eq 0){'Warning'}else{'Good'}) $(if($deny -eq 0 -and $nla -ne 1){'Network Level Authentication is off'}else{''}) 'Rdp'
            $s1=Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start';$s1s=Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
            $on=(($null -ne $s1 -and [int]$s1 -ne 4) -or $s1s -eq 1)
            Add-HcCheck $S 'SMB version 1 (old file sharing)' $(if($on){'Enabled'}else{'Disabled'}) $(if($on){'Problem'}else{'Good'}) '' 'Smb1'
            $wd=Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
            Add-HcCheck $S 'WDigest plain-text passwords in memory' $(if($wd -eq 1){'Enabled'}else{'Disabled'}) $(if($wd -eq 1){'Problem'}else{'Good'}) '' 'WDigest'
            $ppl=Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL';Add-HcCheck $S 'LSA protection' $(if($ppl -ge 1){'On'}else{'Off'}) $(if($ppl -ge 1){'Good'}else{'Info'}) '' 'LsaPpl'
            $lm=Get-OffValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel';if($null -ne $lm){Add-HcCheck $S 'NTLM level' $lm $(if([int]$lm -lt 3){'Warning'}else{'Good'}) '' 'LmLevel'}
            $wl='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon';$auto=[string](Get-OffValue $wl 'AutoAdminLogon');$hasPw=$false;$wp=Get-OffPath $wl;if($wp){$hasPw=Test-HcRegValueName $wp 'DefaultPassword'}
            Add-HcCheck $S 'Automatic sign-in' $(if($auto -eq '1'){'On'+$(if($hasPw){' with a saved password'}else{''})}else{'Off'}) $(if($auto -eq '1' -and $hasPw){'Problem'}elseif($auto -eq '1'){'Warning'}else{'Good'}) 'The saved password was not read' 'AutoLogon'
            foreach($pf in @(@('Domain','DomainProfile'),@('Private','StandardProfile'),@('Public','PublicProfile'))){
                $v=Get-OffValue ('HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\'+$pf[1]) 'EnableFirewall';$pol=Get-OffValue ('HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\'+$pf[1]) 'EnableFirewall'
                $eff=if($null -ne $pol){$pol}else{$v}
                Add-HcCheck $S ('Firewall: '+$pf[0]+' networks') $(if($eff -eq 0){'Off'}else{'On'}) $(if($eff -eq 0){'Problem'}else{'Good'}) $(if($null -ne $pol){'Set by policy'}else{''}) ('Fw:'+$pf[0])
            }
            $dis=Get-OffValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware';$rt=Get-OffValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' 'DisableRealtimeMonitoring'
            if($dis -eq 1 -or $rt -eq 1){Add-HcCheck $S 'Defender turned off by policy' $(if($dis -eq 1){'Defender disabled'}else{'Real-time protection disabled'}) 'Problem' 'Common malware tactic unless another antivirus is in charge' 'DefRtp'}
            $ex=@();foreach($t in @('Paths','Processes','Extensions')){$p=Get-OffPath ('HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\'+$t);if($p -and (Test-Path -LiteralPath $p)){foreach($n2 in @((Get-Item -LiteralPath $p).GetValueNames())){if($n2){$ex+=[pscustomobject]@{Type=$t;Value=$n2}}}}}
            foreach($e in $ex){Add-HcRow 'defender-exclusions' $e}
            $risky=@($ex | Where-Object {$_.Value -match '^[A-Za-z]:\\?$|\\Users\\?$|\\Temp|\\Downloads|\\AppData\\?$|^\*?\.?(exe|dll|ps1|bat|cmd|vbs|js)$|powershell|cmd\.exe|rundll32|mshta'})
            Add-HcCheck $S 'Defender exclusions (items not scanned)' $ex.Count $(if($risky.Count){'Problem'}elseif($ex.Count){'Warning'}else{'Good'}) $(if($risky.Count){'Includes broad or risky exclusions: '+(@($risky | ForEach-Object {$_.Value}) -join '; ')}else{''}) 'DefExcl'
            $laps=[bool](Get-OffPath 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' | Where-Object {Test-Path -LiteralPath $_})
            Add-HcCheck $S 'LAPS (unique local admin password)' $(if($laps){'Configured'}else{'Not configured'}) $(if($laps){'Good'}else{'Info'}) '' 'Laps'
            $pat='(?i)(screenconnect|connectwise control|anydesk|teamviewer|splashtop|rustdesk|logmein|gotoassist|bomgar|beyondtrust|netsupport|supremo|ultraviewer|vnc|meshagent|dwagent|atera|ninja|remotepc|zoho assist|kaseya|datto|syncro)'
            $rt2=0
            foreach($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){$p=Get-OffPath $root;if(-not $p){continue};foreach($k in @(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue)){$dn=[string](Get-HcProp (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue) 'DisplayName' '');if($dn -match $pat){Add-HcRow 'remote-access-tools' ([pscustomobject]@{Program=$dn;Source='Installed programs (offline)'});$rt2++}}}
            Add-HcCheck $S 'Remote-access programs found' $rt2 $(if($rt2){'Warning'}else{'Good'}) 'Each one should be approved and needed' 'RemoteTools'
            $svc=Get-OffPath 'HKLM:\SYSTEM\CurrentControlSet\Services';$odd=0
            if($svc){foreach($k in @(Get-ChildItem -LiteralPath $svc -ErrorAction SilentlyContinue)){$i=Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue;$img=[string](Get-HcProp $i 'ImagePath' '');$st2=[int](Get-HcProp $i 'Start' 3);$ty=[int](Get-HcProp $i 'Type' 0);if($img -and $st2 -le 2 -and ($ty -band 0x30) -and $img -notmatch '(?i)\\Windows\\|\\Program Files|SystemRoot|%windir%'){Add-HcRow 'services-unusual-path' ([pscustomobject]@{Service=$k.PSChildName;Path=$img;Start=$st2});$odd++}}}
            Add-HcCheck $S 'Automatic services running from unusual folders' $odd $(if($odd){'Warning'}else{'Good'}) 'Malware and unapproved tools often install as services outside Program Files' 'OddServices'
            $runs=0;foreach($rk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')){$p=Get-OffPath $rk;if($p -and (Test-Path -LiteralPath $p)){$it=Get-Item -LiteralPath $p;foreach($vn in @($it.GetValueNames())){if($vn){Add-HcRow 'startup-programs' ([pscustomobject]@{Name=$vn;Command=[string]$it.GetValue($vn);Location=$rk;User='All users'});$runs++}}}}
            Add-HcCheck 'Performance' 'Programs that start with Windows (all users)' $runs $(if($runs -gt 20){'Warning'}else{'Good'}) 'Per-user start-up items are in each user''s registry copy' 'StartupCount'
            10
        }
        Invoke-HcStep 'Security' 'Scheduled tasks (task files)' {
            $tdir=Join-Path $script:Hc.OfflineRoot 'Windows\System32\Tasks';$n=0
            foreach($f in @(Get-ChildItem -LiteralPath $tdir -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {$_.FullName -notmatch '\\Tasks\\Microsoft\\'})){
                $x=$null;try{[xml]$x=[IO.File]::ReadAllText($f.FullName)}catch{continue}
                $act=(@($x.SelectNodes("//*[local-name()='Exec']") | ForEach-Object {(([string]$_.SelectSingleNode("*[local-name()='Command']").InnerText)+' '+([string](@($_.SelectNodes("*[local-name()='Arguments']") | ForEach-Object {$_.InnerText}) -join ' '))).Trim()})) -join ' | '
                $sus=($act -match '(?i)powershell.*(-enc|-e |downloadstring|iex|hidden)|mshta|rundll32.*,|regsvr32.*/i:http|\\AppData\\|\\Temp\\|\\Users\\Public\\')
                Add-HcRow 'scheduled-tasks' ([pscustomobject]@{Task=$f.FullName.Substring($tdir.Length);Action=$act;LooksUnusual=$sus});$n++
            }
            $odd=@(Get-HcProp ([pscustomobject]$script:Hc.Tables) 'scheduled-tasks' @() | Where-Object {$_.LooksUnusual})
            Add-HcCheck 'Security' 'Scheduled tasks that look unusual' $odd.Count $(if($odd.Count){'Warning'}else{'Good'}) '' 'OddTasks'
            $n
        }
        Invoke-HcStep 'Security' 'Drive encryption of the examined disk' {
            $vol=$script:Hc.OfflineRoot.TrimEnd('\')
            $v=@(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop | Where-Object {$_.DriveLetter -eq $vol})
            if($v.Count){$on=($v[0].ProtectionStatus -eq 1 -or [bool](Get-HcProp $script:Hc 'WasUnlocked' $false));Add-HcCheck 'Security' ('BitLocker on the examined Windows drive') $(if($on){'Protected'}else{'Not protected'}) $(if($on){'Good'}else{'Warning'}) $(if(Get-HcProp $script:Hc 'WasUnlocked' $false){'Unlocked for this examination with the key provided'}else{''}) 'Bl:Windows'}
            $v.Count
        }
        foreach($nm in @('Antivirus live status, tamper protection, definitions age','Local accounts and administrators (needs the running Windows)','Open network ports and shared folders','Autoruns signatures and service permissions')){Add-HcCoverage 'Security' $nm 'Not available offline' 0 'Run the IT health check inside Windows for these'}
    }
    if($Areas -contains 'Hardware'){Set-HcProgress 70 'Hardware: disks, battery, devices (read live from this computer)';Get-HcHardware}
    Add-HcCoverage 'Network' 'Network checks' 'Not available offline' 0 'They need the running Windows'
    if($Areas -contains 'Performance'){foreach($nm in @('Live load sample and busiest programs','Reliability Monitor stability index','Page file')){Add-HcCoverage 'Performance' $nm 'Not available offline' 0 ''}}
}
function Invoke-OfflineRun {
    # Request: WindowsVolume (D:\), Areas, Start, End, Collect, Health, Browsers, UpdateDb, FindDeleted, CaseNumber, Examiner, OutputDirectory, WasUnlocked
    param([string]$RequestPath,[string]$Root)
    $q=Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json
    $out=[string]$q.OutputDirectory;[void](New-Item -ItemType Directory -Force -Path $out)
    $log=Join-Path $out 'run-log.txt';$prog=Join-Path $out 'progress.json'
    $script:Hc=[pscustomobject]@{Log=$log;Progress=$prog}
    try{
        $vol=([string]$q.WindowsVolume).TrimEnd('\')+'\'
        Write-HcLog ('Offline examination of '+$vol+' started; tool running on '+$env:COMPUTERNAME+' ('+$(if($env:SystemDrive -eq 'X:'){'WinPE'}else{'Windows'})+')')
        Write-HcLog (Get-OffCollectionScopeNote)
        $man=@()
        if([bool](Get-HcProp $q 'Collect' $true)){
            Set-HcProgress 3 'Copying evidence (read-only; SAM and SECURITY excluded)'
            $man=@(Invoke-OffCollect $vol $out ([bool](Get-HcProp $q 'Browsers' $true)) ([bool](Get-HcProp $q 'UpdateDb' $false)) {param($p,$t) Set-HcProgress $p $t})
            Write-HcLog ('Evidence copied: '+@($man | Where-Object {$_.CopyVerified -eq 'yes'}).Count+' files verified, '+@($man | Where-Object {$_.CopyVerified -ne 'yes'}).Count+' not copied')
        }
        if([bool](Get-HcProp $q 'FindDeleted' $false)){
            Set-HcProgress 40 'Searching the examined disk for files deleted in the period (read-only)'
            try{
                $ttz=Get-OffTargetTz $vol $out $Root
                $d=Invoke-TcDeletedScan -Target $vol.Substring(0,2) -Start ([datetime]$q.Start) -End ([datetime]$q.End) -OutDir (Join-Path $out 'deleted-files') -DisplayTz $ttz
                Write-HcLog ('Deleted files ('+$ttz.Id+'): '+$d.Detail)
            }catch{Write-HcLog ('Deleted files search failed: '+$_.Exception.Message)}
        }
        if([bool](Get-HcProp $q 'Health' $true)){
            $ev=Join-Path $out 'evidence';$evtx=Join-Path $ev 'Windows\System32\winevt\Logs';$hives=Join-Path $ev 'Windows\System32\config'
            if(-not (Test-Path -LiteralPath $evtx)){
                # Health only, no saved copy: work from temporary copies on the tool drive.
                $tmp=Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$Root}) ('Reports\_temp\off-'+[guid]::NewGuid().ToString('N').Substring(0,8));$mm=New-Object 'System.Collections.Generic.List[object]'
                foreach($f in @(Get-ChildItem -LiteralPath (Join-Path $vol 'Windows\System32\winevt\Logs') -Filter '*.evtx' -File -Force -ErrorAction SilentlyContinue)){[void](Copy-OffFile $f.FullName (Join-Path $tmp ('logs\'+$f.Name)) $mm 'Event logs')}
                foreach($h in @('SYSTEM','SOFTWARE')){foreach($x in @('','.LOG1','.LOG2')){$p=Join-Path $vol ('Windows\System32\config\'+$h+$x);if(Test-Path -LiteralPath $p){[void](Copy-OffFile $p (Join-Path $tmp ('hives\'+$h+$x)) $mm 'Registry')}}}
                $evtx=Join-Path $tmp 'logs';$hives=Join-Path $tmp 'hives'
            }
            $hreq=[pscustomobject]@{Areas=@($q.Areas);Start=$q.Start;End=$q.End;Options=[pscustomobject]@{FixScript=$false};CaseNumber=[string](Get-HcProp $q 'CaseNumber' '');Examiner=[string](Get-HcProp $q 'Examiner' '');Purpose='Offline examination';OutputDirectory=$out
                Offline=[pscustomobject]@{Root=$vol;Evtx=$evtx;Hives=$hives;WasUnlocked=[bool](Get-HcProp $q 'WasUnlocked' $false)}}
            $hp=Join-Path $out 'health-request.json';[IO.File]::WriteAllText($hp,($hreq|ConvertTo-Json -Depth 5),(New-Object Text.UTF8Encoding $false))
            Invoke-HealthCheck -RequestPath $hp -Root $Root
        }else{
            $done=[pscustomobject]@{Percent=100;Text=('Evidence copied: '+@($man).Count+' files. See evidence-manifest.csv.');Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$true;Report=(Join-Path $out 'evidence-manifest.csv');Error=''}
            [IO.File]::WriteAllText($prog,($done|ConvertTo-Json),[Text.Encoding]::UTF8)
        }
        $coc=@('CHAIN OF CUSTODY - offline examination','Examined volume: '+$vol,'Tool: traceCORE 7.2 running on '+$env:COMPUTERNAME+$(if($env:SystemDrive -eq 'X:'){' (WinPE, booted from the tool USB)'}else{''}),'Examiner: '+[string](Get-HcProp $q 'Examiner' ''),'Case: '+[string](Get-HcProp $q 'CaseNumber' ''),'Started/finished (UTC): '+(Get-Date).ToUniversalTime().ToString('u'),'Files copied: '+@($man | Where-Object {$_.CopyVerified -eq 'yes'}).Count+' (SHA-256 of each source and copy in evidence-manifest.csv)','BitLocker: '+$(if([bool](Get-HcProp $q 'WasUnlocked' $false)){'the volume was unlocked for this examination with a key supplied by the examiner (key not recorded)'}else{'not unlocked by this tool'}),'Method: files opened read-only; registry examined from copies only; no software installed on the examined disk.','Limit: not a full disk image; WinPE does not hardware-block writes.')
        $coc+=('Collection scope: '+(Get-OffCollectionScopeNote))
        [IO.File]::WriteAllLines((Join-Path $out 'Chain-of-Custody.txt'),$coc)
    }catch{
        Write-HcLog ('FAILED: '+$_.Exception.Message+' '+$_.ScriptStackTrace)
        [IO.File]::WriteAllText($prog,([pscustomobject]@{Percent=100;Text='Stopped';Done=$true;Report='';Error=$_.Exception.Message}|ConvertTo-Json),[Text.Encoding]::UTF8)
    }
}
