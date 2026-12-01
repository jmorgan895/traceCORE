# traceCORE 7.5 Phase F2: "Collect from this computer" on macOS and Linux. Runs tccollect (src/collectors/tccollect)
# on the computer traceCORE is running on, read-only, into an exchange package, then verifies it and adds it to the
# open case (Import-TcPackage: checked before and after the copy, custody entries, read-only in the case).
# Administrator rights only when the examiner asks for them: the system's own prompt (macOS osascript, Linux pkexec)
# asks for the password; traceCORE never sees or keeps it. State is kept in files (Reports/_collect/<run>) because the
# window's requests can reach any of its engine processes.
Set-StrictMode -Version 2.0

$script:TcCollectProfiles=[ordered]@{'triage'='Triage';'wire-fraud'='Wire fraud';'bec'='Business email compromise';'account-takeover'='Account takeover';'remote-access'='Remote access';'ransomware'='Ransomware';'insider'='Insider';'ip-loss'='Data or IP loss';'misconduct'='Misconduct'}

function Get-TcCollectOs {
    if((Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue) -and $IsMacOS){return 'macos'}
    if((Get-Variable -Name IsLinux -ErrorAction SilentlyContinue) -and $IsLinux){return 'linux'}
    return 'windows'
}
function Get-TcCollectDataRoot {
    if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){return $env:RAR_DATA.TrimEnd('\','/')}
    return (Split-Path $PSScriptRoot -Parent)
}
function Get-TcCollectorExe {
    # The drive's tccollect for this computer: traceCORE/platform/<macos|linux>-<arm64|x64>/tccollect on the 7.5
    # universal drive (TC_PLATFORM_DIR when the launcher staged it), else the F2 places platform/macos/tccollect or
    # platform/linux-<x64|arm64>/tccollect.
    if($env:TC_TCCOLLECT -and (Test-Path -LiteralPath $env:TC_TCCOLLECT)){return $env:TC_TCCOLLECT}
    $os=Get-TcCollectOs
    $arch=$(if([string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64'){'arm64'}else{'x64'})
    if($env:TC_PLATFORM_DIR -and (Test-Path -LiteralPath (Join-Path $env:TC_PLATFORM_DIR 'tccollect'))){return (Join-Path $env:TC_PLATFORM_DIR 'tccollect')}
    $u=Join-Path $PSScriptRoot ('platform/'+$os+'-'+$arch+'/tccollect');if(Test-Path -LiteralPath $u){return $u}
    $rel=$(if($os -eq 'macos'){'platform/macos/tccollect'}else{'platform/linux-'+$arch+'/tccollect'})
    foreach($base in @((Get-TcCollectDataRoot),(Split-Path $PSScriptRoot -Parent),$PSScriptRoot)){$p=Join-Path $base $rel;if(Test-Path -LiteralPath $p){return $p}}
    return $null
}
function Get-TcCollectDefs {
    # The definitions pack traceCORE itself uses (the app folder's), so the plan matches the artifact library.
    $p=Join-Path $PSScriptRoot 'artifacts/artifacts-pack.json'
    if(-not (Test-Path -LiteralPath $p)){throw 'The artifact definitions pack is missing from the traceCORE folder.'}
    return $p
}
function ConvertTo-TcPosixQuoted {
    # One shell word: 'it'\''s' - used only inside the macOS administrator prompt, whose command is a shell string.
    param([string]$Text)
    return "'"+($Text -replace "'","'\''")+"'"
}
function Get-TcCollectCommand {
    # What to start. Without administrator rights: tccollect itself. With them: macOS osascript "do shell script ...
    # with administrator privileges" (every word quoted), Linux pkexec tccollect. No other shell is involved.
    param([string]$Exe,[string[]]$Arguments,[bool]$Admin,[string]$Os)
    if(-not $Admin){return [pscustomobject]@{File=$Exe;Args=@($Arguments)}}
    if($Os -eq 'macos'){
        $cmd=((@($Exe)+@($Arguments)) | ForEach-Object {ConvertTo-TcPosixQuoted $_}) -join ' '
        $as=$cmd.Replace('\','\\').Replace('"','\"')
        return [pscustomobject]@{File='/usr/bin/osascript';Args=@('-e',('do shell script "'+$as+' >/dev/null 2>&1" with administrator privileges with prompt "traceCORE needs administrator rights to collect from this Mac (read-only)."'))}
    }
    return [pscustomobject]@{File='pkexec';Args=(@($Exe)+@($Arguments))}
}
function Get-TcCollectUsers {
    param([string]$Root='/')
    $os=Get-TcCollectOs;if($env:TC_COLLECT_TESTPLATFORM){$os=$env:TC_COLLECT_TESTPLATFORM}
    $base=Join-Path $Root $(if($os -eq 'macos'){'Users'}else{'home'})
    $skip=@('Shared','Guest','.localized','lost+found')
    return @(Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | Where-Object {$skip -notcontains $_.Name -and $_.Name -match '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$'} | ForEach-Object {$_.Name})
}
function Get-TcCollectAdminInfo {
    # Is the signed-in account an administrator (may elevate), and can this computer show the system's password prompt?
    $os=Get-TcCollectOs;$groups=''
    try{$groups=[string](& id -Gn 2>$null)}catch{}
    $uid='';$gid='';try{$uid=([string](& id -u 2>$null)).Trim();$gid=([string](& id -g 2>$null)).Trim()}catch{}
    $isRoot=$uid -eq '0'
    $isAdmin=$isRoot -or $(if($os -eq 'macos'){$groups -match '(^| )admin( |$)'}else{$groups -match '(^| )(sudo|wheel|admin)( |$)'})
    $canPrompt=$(if($os -eq 'macos'){Test-Path -LiteralPath '/usr/bin/osascript'}else{[bool](Get-Command pkexec -ErrorAction SilentlyContinue) -and [bool]($env:DISPLAY -or $env:WAYLAND_DISPLAY)})
    return [pscustomobject]@{Root=$isRoot;Admin=[bool]$isAdmin;CanPrompt=[bool]$canPrompt;Uid=$uid;Gid=$gid}
}
function Invoke-TcCollectorQuick {
    # preflight and plan: quick, read-only, answered on standard output.
    param([string[]]$Arguments)
    $exe=Get-TcCollectorExe;if(-not $exe){throw 'The collector for this computer (tccollect) is not on this drive.'}
    $a=@($Arguments)+@('--defs',(Get-TcCollectDefs))
    if($env:TCCOLLECT_TEST -eq '1' -and $env:TC_COLLECT_TESTROOT){$a+=@('--root',$env:TC_COLLECT_TESTROOT,'--platform',$(if($env:TC_COLLECT_TESTPLATFORM){$env:TC_COLLECT_TESTPLATFORM}else{'linux'}))}
    $out=@(& $exe @a 2>$null)
    $l=@($out | Where-Object {"$_".Trim().StartsWith('{')} | Select-Object -Last 1)
    if(-not $l.Count){throw 'The collector gave no answer.'}
    $r=([string]$l[0] | ConvertFrom-Json)
    if(-not $r.Ok){throw ('The collector refused: '+[string](Get-TcCaseProp $r 'Refused' (Get-TcCaseProp $r 'Error' 'no reason given')))}
    return $r
}
function Get-TcCollectRunDir {
    param([string]$Run)
    if($Run -notmatch '^[0-9]{8}-[0-9]{6}-[a-f0-9]{6}$'){throw 'Unknown collection.'}
    $d=Join-Path (Join-Path (Join-Path (Get-TcCollectDataRoot) 'Reports') '_collect') $Run
    if(-not (Test-Path -LiteralPath $d)){throw 'Unknown collection.'}
    return $d
}

function Get-UiCollectSetup {
    param($A)
    $os=Get-TcCollectOs;if($env:TC_COLLECT_TESTPLATFORM){$os=$env:TC_COLLECT_TESTPLATFORM}
    $oc=Get-TcOpenCase
    $exe=Get-TcCollectorExe
    $profiles=@($script:TcCollectProfiles.Keys | ForEach-Object {[pscustomobject]@{Id=$_;Name=$script:TcCollectProfiles[$_]}})
    $base=[pscustomobject]@{Os=$os;HasCase=($null -ne $oc);HasCollector=[bool]$exe;Profiles=$profiles}
    if($null -eq $oc -or -not $exe){return $base}
    # 7.5 H3a: the case's investigation profile picks the collection profile unless the examiner chose one
    $cp='triage';$inv=Get-TcCaseProp $oc.CaseObj 'Investigation' $null
    if($null -ne $inv -and (Get-Command Get-TcArtifactProfiles -ErrorAction SilentlyContinue)){try{foreach($pp in @((Get-TcArtifactProfiles).Profiles)){if([string]$pp.id -eq [string]$inv.Profile -and $script:TcCollectProfiles.Contains([string]$pp.collect)){$cp=[string]$pp.collect}}}catch{}}
    $profile=[string](Get-TcCaseProp $A 'Profile' $cp);if(-not $script:TcCollectProfiles.Contains($profile)){$profile='triage'}
    $live=[bool](Get-TcCaseProp $A 'Live' $true);$priv=[bool](Get-TcCaseProp $A 'Private' $false)
    $out=Join-Path (Join-Path (Get-TcCollectDataRoot) 'Reports') '_collect'
    [void](New-Item -ItemType Directory -Force -Path $out)   # the drive check needs the folder to exist
    $pre=(Invoke-TcCollectorQuick @('preflight','--out',(Join-Path $out 'x'))).Preflight
    $pa=@('plan','--profile',$profile);if($live){$pa+='--live'};if($priv){$pa+='--private'}
    $plan=Invoke-TcCollectorQuick $pa
    $root=$(if($env:TCCOLLECT_TEST -eq '1' -and $env:TC_COLLECT_TESTROOT){$env:TC_COLLECT_TESTROOT}else{'/'})
    $me=[string]$env:USERNAME
    $users=@(Get-TcCollectUsers $root | ForEach-Object {[pscustomobject]@{Name=$_;Me=($_ -eq $me)}})
    $ai=Get-TcCollectAdminInfo
    $settings=$null;try{$settings=Get-TcSettings}catch{}
    $examiner=[string](Get-TcCaseProp $settings 'Examiner' '');if(-not $examiner){$examiner=$me}
    $auth='';try{$auth=Format-TcAuthorityText (Get-TcAuthority $oc.MatterObj)}catch{}
    $fda=[string](Get-TcCaseProp $pre 'FullDiskAccess' '')
    $free=[long](Get-TcCaseProp $pre 'DestinationFreeBytes' 0)
    return [pscustomobject]@{
        Os=$os;HasCase=$true;HasCollector=$true;Profiles=$profiles;Profile=$profile;ProfileName=$script:TcCollectProfiles[$profile]
        Matter=[string]$oc.Matter;Case=[string]$oc.Case;CaseName=[string](Get-TcCaseProp $oc.CaseObj 'Name' $oc.Case);MatterName=[string](Get-TcCaseProp $oc.MatterObj 'Name' $oc.Matter)
        Client=$(if($oc.Client){[string]$oc.Client.Name}else{''})
        Users=$users;Me=$me;Examiner=$examiner;Authority=$auth
        Sources=@($plan.Collect).Count;Definitions=[string]$plan.Definitions;Plan=@($plan.Collect | ForEach-Object {[pscustomobject]@{Id=[string]$_.Id;Name=[string]$_.Name}})
        FullDiskAccess=$fda;FdaOff=($os -eq 'macos' -and $fda -notlike 'yes*')
        Admin=$ai.Admin;IsRoot=$ai.Root;CanPrompt=$ai.CanPrompt
        OnTarget=([bool](Get-TcCaseProp $pre 'DestinationOnTargetVolume' $false) -and $env:TCCOLLECT_TEST -ne '1');FreeGB=[math]::Round($free/1GB,1)
        OsVersion=[string](Get-TcCaseProp $pre 'Version' '');Journal=[string](Get-TcCaseProp $pre 'Journal' '');TimeZone=[string](Get-TcCaseProp $pre 'TimeZone' '')
        SELinux=[string](Get-TcCaseProp $pre 'SELinux' '');AppArmor=[string](Get-TcCaseProp $pre 'AppArmor' '');Computer=[string](Get-TcCaseProp $pre 'Host' '')
    }
}
function Invoke-UiCollectStart {
    param($A)
    $oc=Get-TcOpenCase;if($null -eq $oc){throw 'Open a case first: the package, its custody entries and the authority are recorded together.'}
    $exe=Get-TcCollectorExe;if(-not $exe){throw 'The collector for this computer (tccollect) is not on this drive.'}
    $os=Get-TcCollectOs
    $profile=[string](Get-TcCaseProp $A 'Profile' 'triage');if(-not $script:TcCollectProfiles.Contains($profile)){throw 'Unknown profile.'}
    $days=[int](Get-TcCaseProp $A 'LogDays' 7);if($days -lt 1 -or $days -gt 30){throw 'Logs: 1 to 30 days.'}
    $users=@(Get-TcCaseProp $A 'Users' @() | ForEach-Object {[string]$_} | Where-Object {$_})
    foreach($u in $users){if($u -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$'){throw ('Not an account name: '+$u)}}
    $admin=[bool](Get-TcCaseProp $A 'Admin' $false)
    $ai=Get-TcCollectAdminInfo
    if($admin -and $ai.Root){$admin=$false}
    if($admin -and -not $ai.CanPrompt){throw 'This computer cannot show the system password prompt; collect without administrator rights.'}
    $stamp=(Get-Date).ToString('yyyyMMdd-HHmmss');$run=$stamp+'-'+([guid]::NewGuid().ToString('N').Substring(0,6))
    $dir=Join-Path (Join-Path (Join-Path (Get-TcCollectDataRoot) 'Reports') '_collect') $run
    [void](New-Item -ItemType Directory -Force -Path $dir)
    $comp=([string]$env:COMPUTERNAME) -replace '[^A-Za-z0-9._-]','_'
    $pkg=Join-Path $dir ($comp+'_'+$stamp);$prog=Join-Path $dir 'progress.jsonl';$stop=Join-Path $dir 'stop'
    $settings=$null;try{$settings=Get-TcSettings}catch{}
    $examiner=[string](Get-TcCaseProp $settings 'Examiner' '');if(-not $examiner){$examiner=[string]$env:USERNAME}
    $auth='';try{$auth=Format-TcAuthorityText (Get-TcAuthority $oc.MatterObj)}catch{}
    $a=@('collect','--defs',(Get-TcCollectDefs),'--out',$pkg,'--examiner',$examiner,'--case',([string]$oc.Matter+'/'+[string]$oc.Case),'--authority',$auth,'--profile',$profile,'--log-days',[string]$days,'--progress-file',$prog,'--stop-file',$stop)
    foreach($u in $users){$a+=@('--user',$u)}
    if([bool](Get-TcCaseProp $A 'Live' $true)){$a+='--live'}
    if([bool](Get-TcCaseProp $A 'Private' $false)){$a+='--private'}
    if($admin -and $ai.Uid -and $ai.Gid){$a+=@('--owner',($ai.Uid+':'+$ai.Gid))}
    if($env:TCCOLLECT_TEST -eq '1' -and $env:TC_COLLECT_TESTROOT){$a+=@('--root',$env:TC_COLLECT_TESTROOT,'--platform',$(if($env:TC_COLLECT_TESTPLATFORM){$env:TC_COLLECT_TESTPLATFORM}else{'linux'}))}
    $cmd=Get-TcCollectCommand -Exe $exe -Arguments $a -Admin $admin -Os $os
    $psi=New-Object Diagnostics.ProcessStartInfo $cmd.File
    foreach($x in @($cmd.Args)){$psi.ArgumentList.Add([string]$x)}
    $psi.UseShellExecute=$false;$psi.RedirectStandardOutput=$false;$psi.RedirectStandardError=$false;$psi.WorkingDirectory=$dir
    $p=[Diagnostics.Process]::Start($psi)
    $state=[pscustomobject]@{Run=$run;Pid=$p.Id;StartedUnix=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();Matter=[string]$oc.Matter;Case=[string]$oc.Case;Package=$pkg;Progress=$prog;Stop=$stop
        Profile=$profile;ProfileName=$script:TcCollectProfiles[$profile];Users=$users;LogDays=$days;Admin=$admin;Live=[bool](Get-TcCaseProp $A 'Live' $true);Private=[bool](Get-TcCaseProp $A 'Private' $false)}
    [IO.File]::WriteAllText((Join-Path $dir 'state.json'),(ConvertTo-Json -InputObject $state -Depth 4))
    [void](Add-TcCustody ([string]$oc.CaseObj.Path) 'Collection started' ('this computer ('+[string]$env:COMPUTERNAME+'), profile '+$profile+$(if($admin){', with administrator rights'}else{''})) $auth)
    return [pscustomobject]@{Run=$run}
}
function Read-TcCollectProgress {
    param([string]$Path)
    $ev=@();if(Test-Path -LiteralPath $Path){foreach($l in @([IO.File]::ReadAllLines($Path))){if($l.Trim().StartsWith('{')){try{$ev+=,($l | ConvertFrom-Json)}catch{}}}}
    return $ev
}
function Get-UiCollectStatus {
    param($A)
    $dir=Get-TcCollectRunDir ([string](Get-TcCaseProp $A 'Run' ''))
    $st=[IO.File]::ReadAllText((Join-Path $dir 'state.json')) | ConvertFrom-Json
    # Is the collector still running? Asked before the progress file is read: a collector that writes its result
    # and exits between the two reads is then seen as finished, not as stopped without a result.
    $alive=$false;try{$pp=[Diagnostics.Process]::GetProcessById([int]$st.Pid);$alive=-not $pp.HasExited}catch{}
    $ev=@(Read-TcCollectProgress ([string]$st.Progress))
    $count=0;$last=[ordered]@{};$result=$null;$current=$null
    foreach($e in $ev){
        $k=[string](Get-TcCaseProp $e 'Event' '')
        if($k -eq 'start'){$count=[int]$e.Count}
        elseif($k -eq 'source'){$last[[string]$e.Id]=$e;$current=$(if([string]$e.Status -eq 'running'){$e}else{$null})}
        elseif($k -eq 'result'){$result=$e}
    }
    $done=@($last.Values | Where-Object {[string]$_.Status -ne 'running'}).Count
    $state=$(if($result){if($result.Ok){'done'}else{'failed'}}elseif($alive){'running'}else{'failed'})
    $msg=''
    if($state -eq 'failed'){
        if($result){$msg=[string](Get-TcCaseProp $result 'Refused' (Get-TcCaseProp $result 'Error' 'The collection failed.'))}
        elseif($st.Admin -and $ev.Count -eq 0){$msg='The collection did not start: the administrator password was not given, or the system refused.'}
        else{$msg='The collector stopped without finishing. What it wrote is kept in '+$dir+'.'}
    }
    $lastEv=@($last.Values | Select-Object -Last 1)
    $stage=$(if($current){[string]$current.Stage}elseif($state -eq 'running' -and $lastEv.Count -and $done -lt $count){[string]$lastEv[0].Stage}elseif($state -eq 'running' -and $count -gt 0 -and $done -ge $count){'seal'}elseif($state -eq 'running' -and $ev.Count -eq 0){'starting'}else{''})
    $recent=@($last.Values | Select-Object -Last 8 | ForEach-Object {[pscustomobject]@{Id=[string]$_.Id;Name=[string]$_.Name;Status=[string]$_.Status;Stage=[string]$_.Stage}})
    return [pscustomobject]@{Run=[string]$st.Run;State=$state;Message=$msg;Count=$count;Done=$done;Current=$(if($current){[string]$current.Name}else{''});Stage=$stage
        Recent=$recent;Seconds=[int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[long]$st.StartedUnix);Stopping=(Test-Path -LiteralPath ([string]$st.Stop))
        Profile=[string]$st.ProfileName;Users=@($st.Users);LogDays=[int]$st.LogDays;Admin=[bool]$st.Admin;Live=[bool]$st.Live}
}
function Invoke-UiCollectStop {
    param($A)
    $dir=Get-TcCollectRunDir ([string](Get-TcCaseProp $A 'Run' ''))
    $st=[IO.File]::ReadAllText((Join-Path $dir 'state.json')) | ConvertFrom-Json
    if(-not (Test-Path -LiteralPath ([string]$st.Stop))){[IO.File]::WriteAllText([string]$st.Stop,'stop requested by the examiner '+(Get-Date).ToUniversalTime().ToString('o'))}
    return $true
}
function Get-UiCollectResult {
    # After the collector finished: verify and add the package to the case it was started for (once), and report coverage.
    param($A)
    $dir=Get-TcCollectRunDir ([string](Get-TcCaseProp $A 'Run' ''))
    $st=[IO.File]::ReadAllText((Join-Path $dir 'state.json')) | ConvertFrom-Json
    $s=Get-UiCollectStatus $A
    if($s.State -ne 'done'){throw $(if($s.Message){$s.Message}else{'The collection has not finished.'})}
    $mark=Join-Path $dir 'imported.json'
    if(Test-Path -LiteralPath $mark){$imp=[IO.File]::ReadAllText($mark) | ConvertFrom-Json}
    else{
        $c=Get-TcCaseObj ([string]$st.Matter) ([string]$st.Case)
        $r=Import-TcPackage ([string]$c.Path) ([string]$st.Package)
        $imp=[pscustomobject]@{Folder=[string]$r.Folder;Files=[int]$r.Verify.Files;Bytes=[long]$r.Verify.Bytes;Checked=[int]$r.Verify.Checked;ManifestSha256=[string]$r.Verify.ManifestSha256;PackageId=[string]$r.Verify.PackageId;CustodyEntries=[int]$r.Verify.CustodyEntries;Signed=[string]$r.Verify.Signed;CaseName=[string](Get-TcCaseProp $c 'Name' $st.Case)}
        [IO.File]::WriteAllText($mark,(ConvertTo-Json -InputObject $imp -Depth 4))
    }
    $m=[IO.File]::ReadAllText((Join-Path ([string]$imp.Folder) 'manifest.json')) | ConvertFrom-Json
    $cov=@($m.Coverage | Where-Object {[string]$_.Definition})
    $n=[ordered]@{collected=0;partial=0;denied=0;absent=0;skipped=0;failed=0}
    foreach($c in $cov){$k=[string]$c.Status;if($k -eq 'skipped by scope'){$k='skipped'};if($n.Contains($k)){$n[$k]++}else{$n['failed']++}}
    $pick={param($s) @($cov | Where-Object {[string]$_.Status -eq $s} | ForEach-Object {[pscustomobject]@{Id=[string]$_.Definition;Name=[string]$_.Name;Why=[string]$_.Why}})}
    return [pscustomobject]@{Folder=[string]$imp.Folder;Files=[int]$imp.Files;Bytes=[long]$imp.Bytes;MB=[math]::Round([long]$imp.Bytes/1MB,1);ManifestSha256=[string]$imp.ManifestSha256;PackageId=[string]$imp.PackageId
        Signed=[string]$imp.Signed;CaseName=[string]$imp.CaseName;Counts=[pscustomobject]$n;Denied=(& $pick 'denied');Partial=(& $pick 'partial');Failed=(& $pick 'failed');Absent=(& $pick 'absent')
        Cancelled=[bool](Get-TcCaseProp (Get-TcCaseProp $m 'Acquisition' $null) 'Errors' @() | Where-Object {"$_" -like '*stopped by the examiner*'})
        Os=[string]$m.Source.Os;FdaDenied=([string]$m.Source.Os -eq 'macos' -and (& $pick 'denied').Count -gt 0 -and [string](Get-TcCaseProp $m.Acquisition 'FullDiskAccess' '') -notlike 'yes*');Tree=(Get-UiCasesJson).Json}
}
