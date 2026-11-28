# traceCORE 7.4 - live response first, and memory capture.
#
# Save-TcLiveResponse runs as the very first step of every incident trace, before any log is read: what is running,
# who is connected and who is signed in disappears at the next restart. It only reads. Output: <run>\live-response\.
# Save-TcMemoryCapture (optional, off by default) runs WinPmem from the drive into <run>\memory\memory.raw. WinPmem
# loads its signed driver for the capture and removes it after; Windows records that (System 7045). This is the one
# collection step that changes the PC, so it needs the technician's choice and is stated in every record.
# Each capture is an acquisition: <run>\acquisitions.jsonl (method, tool and its hash, operator, UTC start and end,
# every output file with its SHA-256). Sync-TcAcquisitions copies new ones into the case custody log.

function Get-TcLrP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Get-TcLrSha {param([string]$P) try{return (Get-FileHash -LiteralPath $P -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}catch{return ''}}
function Write-TcLrJson {param([string]$Path,$Obj) [IO.File]::WriteAllText($Path,(ConvertTo-Json -InputObject $Obj -Depth 6),(New-Object Text.UTF8Encoding $false))}
function Add-TcAcquisition {
    param([string]$Run,$Acq)
    $line=ConvertTo-Json -InputObject $Acq -Depth 6 -Compress
    [IO.File]::AppendAllText((Join-Path $Run 'acquisitions.jsonl'),($line+"`n"),(New-Object Text.UTF8Encoding $false))
}

# ---------------------------------------------------------------- live response (read only)
function Save-TcLiveResponse {
    param([string]$Run,[string]$Operator='')
    $dir=Join-Path $Run 'live-response';[void](New-Item -ItemType Directory -Force -Path $dir)
    $t0=[DateTime]::UtcNow;$notes=New-Object 'System.Collections.Generic.List[string]';$files=New-Object 'System.Collections.Generic.List[string]'
    $save={param([string]$name,[scriptblock]$sb) try{$x=@(& $sb);Write-TcLrJson (Join-Path $dir $name) $x;$files.Add($name);return $x.Count}catch{$notes.Add($name+': '+$_.Exception.Message);return 0}}
    $fileCache=@{}
    $facts={param([string]$p) if(-not $p){return $null};$k=$p.ToLowerInvariant();if($fileCache.ContainsKey($k)){return $fileCache[$k]}
        $o=[pscustomobject]@{Sha256='';Signer='';SignStatus=''}
        try{if(Test-Path -LiteralPath $p -PathType Leaf){$fi=Get-Item -LiteralPath $p -Force;if($fi.Length -le 200MB){$o.Sha256=Get-TcLrSha $p}
            try{$s=Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop;$o.SignStatus=[string]$s.Status;if($null -ne $s.SignerCertificate -and $s.SignerCertificate.Subject -match 'O="?([^",]+)'){$o.Signer=$Matches[1].Trim()}elseif($null -ne $s.SignerCertificate -and $s.SignerCertificate.Subject -match 'CN="?([^",]+)'){$o.Signer=$Matches[1].Trim()}}catch{}}}catch{}
        $fileCache[$k]=$o;return $o}
    $counts=[ordered]@{}
    $owners=@{}
    $counts.Processes=& $save 'processes.json' {
        foreach($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)){
            $own='';try{$r=Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop;if($r.User){$own=$(if($r.Domain){[string]$r.Domain+'\'+[string]$r.User}else{[string]$r.User})}}catch{}
            $f=& $facts ([string]$p.ExecutablePath)
            [pscustomobject]@{Pid=[int]$p.ProcessId;ParentPid=[int]$p.ParentProcessId;Name=[string]$p.Name;Path=[string]$p.ExecutablePath;CommandLine=[string]$p.CommandLine;Owner=$own;SessionId=[int]$p.SessionId
                StartUtc=$(if($p.CreationDate){([datetime]$p.CreationDate).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}else{''});Sha256=$(if($f){$f.Sha256}else{''});Signer=$(if($f){$f.Signer}else{''});SignStatus=$(if($f){$f.SignStatus}else{''})}}
    }
    $pn=@{};try{foreach($x in [IO.File]::ReadAllText((Join-Path $dir 'processes.json')) | ConvertFrom-Json){foreach($y in @($x)){$pn[[int]$y.Pid]=[string]$y.Name}}}catch{}
    $counts.Connections=& $save 'network.json' {
        foreach($c in @(Get-NetTCPConnection -ErrorAction Stop)){[pscustomobject]@{Protocol='TCP';State=[string]$c.State;Local=([string]$c.LocalAddress+':'+$c.LocalPort);Remote=([string]$c.RemoteAddress+':'+$c.RemotePort);RemoteAddress=[string]$c.RemoteAddress;RemotePort=[int]$c.RemotePort;Pid=[int]$c.OwningProcess;Process=[string]$pn[[int]$c.OwningProcess];SinceUtc=$(if($c.CreationTime){([datetime]$c.CreationTime).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}else{''})}}
        foreach($u in @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue)){[pscustomobject]@{Protocol='UDP';State='Listen';Local=([string]$u.LocalAddress+':'+$u.LocalPort);Remote='';RemoteAddress='';RemotePort=0;Pid=[int]$u.OwningProcess;Process=[string]$pn[[int]$u.OwningProcess];SinceUtc=$(if($u.CreationTime){([datetime]$u.CreationTime).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}else{''})}}
    }
    $counts.DnsCache=& $save 'dns-cache.json' {foreach($d in @(Get-DnsClientCache -ErrorAction Stop)){[pscustomobject]@{Name=[string]$d.Entry;Type=[string]$d.Type;Data=[string]$d.Data;TtlSeconds=[int]$d.TimeToLive}}}
    $counts.Neighbours=& $save 'arp-neighbours.json' {foreach($n in @(Get-NetNeighbor -ErrorAction Stop | Where-Object {$_.State -ne 'Unreachable' -and $_.LinkLayerAddress})){[pscustomobject]@{Address=[string]$n.IPAddress;Mac=[string]$n.LinkLayerAddress;State=[string]$n.State;Interface=[string]$n.InterfaceAlias}}}
    $counts.Routes=& $save 'routes.json' {foreach($r in @(Get-NetRoute -ErrorAction Stop)){[pscustomobject]@{Destination=[string]$r.DestinationPrefix;NextHop=[string]$r.NextHop;Interface=[string]$r.InterfaceAlias;Metric=[int]$r.RouteMetric}}}
    $counts.Shares=& $save 'smb.json' {
        foreach($s in @(Get-SmbSession -ErrorAction SilentlyContinue)){[pscustomobject]@{Kind='Session into this PC';From=[string]$s.ClientComputerName;User=[string]$s.ClientUserName;Detail=('open files '+[string]$s.NumOpens)}}
        foreach($m in @(Get-SmbMapping -ErrorAction SilentlyContinue)){[pscustomobject]@{Kind='Mapped drive';From=[string]$m.LocalPath;User='';Detail=[string]$m.RemotePath}}
        foreach($c in @(Get-SmbConnection -ErrorAction SilentlyContinue)){[pscustomobject]@{Kind='Connection from this PC';From=[string]$c.ServerName;User=[string]$c.UserName;Detail=[string]$c.ShareName}}
    }
    $counts.Sessions=& $save 'sessions.json' {
        $q=@();try{$q=@(& quser.exe 2>$null)}catch{}
        foreach($l in @($q | Select-Object -Skip 1)){$t=([string]$l).TrimStart('>',' ');$cur=([string]$l).StartsWith('>')
            if($t -match '^(\S+)\s+(\S*)\s+(\d+)\s+(Active|Disc|Conn|Listen|Idle|Down)\s+(\S+)\s+(.+)$'){[pscustomobject]@{Kind='Windows session';User=$Matches[1];Session=$Matches[2];Id=[int]$Matches[3];State=$Matches[4];Idle=$Matches[5];SignedIn=$Matches[6].Trim();ThisSession=$cur}}
            elseif($t -match '^(\S+)\s+(\d+)\s+(Disc)\s+(\S+)\s+(.+)$'){[pscustomobject]@{Kind='Windows session';User=$Matches[1];Session='';Id=[int]$Matches[2];State=$Matches[3];Idle=$Matches[4];SignedIn=$Matches[5].Trim();ThisSession=$cur}}}
        foreach($s in @(Get-CimInstance Win32_LogonSession -ErrorAction SilentlyContinue | Where-Object {@(2,10,11) -contains [int]$_.LogonType})){
            $u='';try{$a=@(Get-CimAssociatedInstance -InputObject $s -ResultClassName Win32_Account -ErrorAction Stop)[0];if($a){$u=[string]$a.Domain+'\'+[string]$a.Name}}catch{}
            [pscustomobject]@{Kind='Sign-in session';User=$u;Session=[string]$s.LogonId;Id=0;State=@{2='At the keyboard';10='Remote Desktop';11='Cached'}[[int]$s.LogonType];Idle='';SignedIn=$(if($s.StartTime){([datetime]$s.StartTime).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+' UTC'}else{''});ThisSession=$false}}
    }
    $counts.Services=& $save 'services-running.json' {foreach($s in @(Get-CimInstance Win32_Service -Filter "State='Running'" -ErrorAction Stop)){[pscustomobject]@{Name=[string]$s.Name;DisplayName=[string]$s.DisplayName;Pid=[int]$s.ProcessId;Path=[string]$s.PathName;Account=[string]$s.StartName}}}
    $counts.Drivers=& $save 'drivers.json' {foreach($d in @(Get-CimInstance Win32_SystemDriver -Filter "State='Running'" -ErrorAction Stop)){$p=[string]$d.PathName;$p=$p -replace '^\\\?\?\\','' -replace '^(?i)\\SystemRoot',$env:SystemRoot -replace '^(?i)system32',(Join-Path $env:SystemRoot 'System32');$f=& $facts $p
        [pscustomobject]@{Name=[string]$d.Name;DisplayName=[string]$d.DisplayName;Path=$p;Sha256=$(if($f){$f.Sha256}else{''});Signer=$(if($f){$f.Signer}else{''});SignStatus=$(if($f){$f.SignStatus}else{''})}}}
    $t1=[DateTime]::UtcNow
    $out=@($files | ForEach-Object {[pscustomobject]@{File=('live-response\'+$_);Sha256=(Get-TcLrSha (Join-Path $dir $_))}})
    $acq=[pscustomobject]@{Id=('LR-'+$t0.ToString('yyyyMMddHHmmss'));Kind='Live response';Method='Read only: Windows management (CIM) and built-in commands (quser); nothing installed or changed';Tool=('traceCORE V74-LiveResponse.ps1 (SHA-256 '+(Get-TcLrSha $PSCommandPath).Substring(0,16)+')')
        Computer=$env:COMPUTERNAME;Operator=$(if($Operator){$Operator}else{[Security.Principal.WindowsIdentity]::GetCurrent().Name});StartUtc=$t0.ToString('yyyy-MM-dd HH:mm:ss');EndUtc=$t1.ToString('yyyy-MM-dd HH:mm:ss');Counts=[pscustomobject]$counts;Notes=$notes.ToArray();Files=$out;ChangedThePc=$false}
    Add-TcAcquisition $Run $acq
    return $acq
}

# ---------------------------------------------------------------- memory capture (WinPmem, optional)
function Get-TcWinPmemSha {
    # The fingerprint the components catalog pins for WinPmem; a program with any other fingerprint is never run.
    foreach($r in @($env:RAR_ROOT,$PSScriptRoot)){if(-not $r){continue};$f=Join-Path $r 'addons\components.json'
        if(Test-Path -LiteralPath $f){try{$c=@(([IO.File]::ReadAllText($f) | ConvertFrom-Json).components | Where-Object {[string]$_.id -eq 'winpmem'});if($c.Count){return ([string]@($c[0].files)[0].sha256).ToUpperInvariant()}}catch{}}}
    return ''
}
function Get-TcWinPmemInfo {
    # -> Path, Ok, Why. Linked in Settings > Components (addons\Tools\WinPmem) or bundled in a release (tools\WinPmem).
    $root=$(if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot})
    $p='';foreach($c in @((Join-Path $root 'addons\Tools\WinPmem\winpmem_mini_x64_rc2.exe'),(Join-Path $root 'tools\WinPmem\winpmem_mini_x64_rc2.exe'))){if(Test-Path -LiteralPath $c){$p=$c;break}}
    if(-not $p){return [pscustomobject]@{Path='';Ok=$false;Why='WinPmem is not on this drive (Settings > Components)'}}
    $want=Get-TcWinPmemSha;$have=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToUpperInvariant()
    if(-not $want -or $have -ne $want){return [pscustomobject]@{Path=$p;Ok=$false;Why=('WinPmem on this drive does not match the fingerprint in the components list (SHA-256 '+$have.Substring(0,16).ToLowerInvariant()+'...); link it again in Settings > Components')}}
    return [pscustomobject]@{Path=$p;Ok=$true;Why=''}
}
function Get-TcWinPmemPath {$i=Get-TcWinPmemInfo;return $(if($i.Ok){$i.Path}else{''})}
function Test-TcMemoryCapture {
    # -> Ready, Why, NeedBytes. Needs: administrator, WinPmem on the drive, room for all of RAM plus 1 GB.
    param([string]$Run,[bool]$Admin)
    $ram=0L;try{$ram=[long](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).TotalPhysicalMemory}catch{}
    $need=$ram+1GB;$free=-1L;try{$free=Get-TcFreeBytes $Run}catch{try{$free=[long](New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($Run))).AvailableFreeSpace}catch{}}
    if(-not $Admin){return [pscustomobject]@{Ready=$false;Why='Needs administrator';NeedBytes=$need}}
    $wp=Get-TcWinPmemInfo;if(-not $wp.Ok){return [pscustomobject]@{Ready=$false;Why=$wp.Why;NeedBytes=$need}}
    if($free -ge 0 -and $free -lt $need){return [pscustomobject]@{Ready=$false;Why=('Needs '+[Math]::Ceiling($need/1GB)+' GB free on the drive, has '+[Math]::Floor($free/1GB)+' GB');NeedBytes=$need}}
    return [pscustomobject]@{Ready=$true;Why='';NeedBytes=$need}
}
function Save-TcMemoryCapture {
    param([string]$Run,[string]$Operator='',[bool]$Admin=$true)
    $chk=Test-TcMemoryCapture $Run $Admin
    $t0=[DateTime]::UtcNow;$id='MEM-'+$t0.ToString('yyyyMMddHHmmss')
    $base=[ordered]@{Id=$id;Kind='Memory capture';Method='WinPmem raw physical memory image; loads its signed driver for the capture and removes it after (Windows records the service install, System 7045)';Computer=$env:COMPUTERNAME;Operator=$(if($Operator){$Operator}else{[Security.Principal.WindowsIdentity]::GetCurrent().Name});StartUtc=$t0.ToString('yyyy-MM-dd HH:mm:ss');ChangedThePc=$true}
    if(-not $chk.Ready){$base.Kind='Memory capture (skipped)';$base.ChangedThePc=$false;$base['Notes']=@($chk.Why);$base['EndUtc']=$base.StartUtc;$base['Files']=@();$base['Tool']='WinPmem';Add-TcAcquisition $Run ([pscustomobject]$base);return [pscustomobject]$base}
    $exe=Get-TcWinPmemPath;$dir=Join-Path $Run 'memory';[void](New-Item -ItemType Directory -Force -Path $dir);$img=Join-Path $dir 'memory.raw'
    $base['Tool']=('WinPmem '+(Split-Path -Leaf $exe)+' (SHA-256 '+(Get-TcLrSha $exe)+')')
    $log=Join-Path $dir 'winpmem.log'
    $p=Start-Process -FilePath $exe -ArgumentList @(('"'+$img+'"')) -NoNewWindow -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError ($log+'.err')
    $t1=[DateTime]::UtcNow;$base['EndUtc']=$t1.ToString('yyyy-MM-dd HH:mm:ss');$base['ExitCode']=$p.ExitCode
    $files=New-Object 'System.Collections.Generic.List[object]'
    if(Test-Path -LiteralPath $img){$files.Add([pscustomobject]@{File='memory\memory.raw';Sha256=(Get-TcLrSha $img);Bytes=(Get-Item -LiteralPath $img).Length})}
    foreach($f in @($log,($log+'.err'))){if(Test-Path -LiteralPath $f){$files.Add([pscustomobject]@{File=('memory\'+(Split-Path -Leaf $f));Sha256=(Get-TcLrSha $f);Bytes=(Get-Item -LiteralPath $f).Length})}}
    $base['Files']=$files.ToArray()
    $base['Notes']=@($(if($p.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $img)){'WinPmem ended with code '+$p.ExitCode+'; see winpmem.log'}else{'Image complete'}))
    Add-TcAcquisition $Run ([pscustomobject]$base)
    return [pscustomobject]$base
}

# ---------------------------------------------------------------- reading it back
function Read-TcAcquisitions {
    param([string]$Run)
    $f=Join-Path $Run 'acquisitions.jsonl';if(-not (Test-Path -LiteralPath $f)){return @()}
    return @([IO.File]::ReadAllLines($f) | Where-Object {$_.Trim()} | ForEach-Object {$_ | ConvertFrom-Json})
}
function Sync-TcAcquisitions {
    # Adds each acquisition of the case's runs to the custody log once (matched on its ID).
    param($C)
    $have=@{};foreach($e in @((Read-TcCustody $C.Path).Entries)){if([string]$e.Action -like 'Acquisition*' -and [string]$e.Item -match '^(\S+)'){$have[$Matches[1]]=$true}}
    $n=0
    $dirs=@(Get-TcCaseRunFolders $C);if(Get-Command Get-TcM365Runs -ErrorAction SilentlyContinue){$dirs+=@(Get-TcM365Runs $C)}
    foreach($d in $dirs){foreach($a in (Read-TcAcquisitions $d.FullName)){
        if($have.ContainsKey([string]$a.Id)){continue}
        $files=@(Get-TcLrP $a 'Files' @());$ix=((@($files | ForEach-Object {[string]$_.File+' '+[string]$_.Sha256}) -join "`n"))
        $item=([string]$a.Id+' '+[string]$a.Kind+' on '+[string]$a.Computer+', '+[string]$a.StartUtc+' to '+[string]$a.EndUtc+' UTC; '+$files.Count+' file(s), list SHA-256 '+(Get-RcHash $ix).Substring(0,16).ToLowerInvariant())
        [void](Add-TcCustody $C.Path ('Acquisition: '+[string]$a.Kind) $item ([string]$a.Method+$(if([bool](Get-TcLrP $a 'ChangedThePc' $false)){' (changed the PC: see method)'}else{''})))
        $have[[string]$a.Id]=$true;$n++}}
    return $n
}
function Get-TcLiveSnapshot {
    # The newest live response of a run (processes, connections, sessions) or $null.
    param([string]$Run)
    $d=Join-Path $Run 'live-response';if(-not (Test-Path -LiteralPath $d)){return $null}
    $rd={param([string]$n) $p=Join-Path $d $n;if(-not (Test-Path -LiteralPath $p)){return @()};$j=[IO.File]::ReadAllText($p) | ConvertFrom-Json;return @($j | ForEach-Object {$_})}
    $acq=@(Read-TcAcquisitions $Run | Where-Object {[string]$_.Kind -eq 'Live response'})
    return [pscustomobject]@{Processes=@(& $rd 'processes.json');Network=@(& $rd 'network.json');Sessions=@(& $rd 'sessions.json');Drivers=@(& $rd 'drivers.json');Dns=@(& $rd 'dns-cache.json');Taken=$(if($acq.Count){[string]$acq[-1].StartUtc}else{''})}
}
function ConvertFrom-TcLiveTimeline {
    # Timeline records: programs running at collection (at their start time), open connections and sessions (at collection).
    param($Case,[string]$Run,[string]$Code)
    $s=Get-TcLiveSnapshot $Run;if($null -eq $s){return @()}
    $out=New-Object 'System.Collections.Generic.List[object]';$taken=ConvertFrom-TcTlUtc $s.Taken
    foreach($p in $s.Processes){$u=ConvertFrom-TcTlUtc ([string]$p.StartUtc);if($null -eq $u -or -not [string]$p.Path){continue}
        if([string]$p.SignStatus -eq 'Valid' -and @('Microsoft Windows','Microsoft Corporation','Microsoft Windows Publisher') -contains [string]$p.Signer -and [string]$p.Path -match '(?i)^c:\\windows\\'){continue}
        $out.Add((New-TcTlRec $Case $u 'Program running' ('Running at collection: '+[string]$p.Name+' (PID '+[string]$p.Pid+')') ((@('Path '+[string]$p.Path,'Command '+[string]$p.CommandLine,$(if([string]$p.Signer){'Signed by '+[string]$p.Signer}else{'Not signed'}),$(if([string]$p.Sha256){'SHA-256 '+[string]$p.Sha256}else{''}),'Time = when the program started') | Where-Object {$_}) -join '; ') $Code ('live-response\processes.json PID '+[string]$p.Pid) 'second' ([string]$p.Owner)))}
    if($null -ne $taken){
        foreach($c in @($s.Network | Where-Object {[string]$_.Protocol -eq 'TCP' -and [string]$_.State -eq 'Established' -and [string]$_.RemoteAddress -notmatch '^(127\.|::1$|0\.0\.0\.0)'})){
            $since=ConvertFrom-TcTlUtc ([string]$c.SinceUtc)
            $out.Add((New-TcTlRec $Case $(if($null -ne $since){$since}else{$taken}) 'Connection open' ('Connected at collection: '+[string]$c.Process+' to '+[string]$c.Remote) ('Local '+[string]$c.Local+'; PID '+[string]$c.Pid+'; time = '+$(if($null -ne $since){'when the connection opened'}else{'when live response ran'})) $Code ('live-response\network.json '+[string]$c.Local+' to '+[string]$c.Remote) 'second' '' ([string]$c.RemoteAddress)))}
        foreach($x in @($s.Sessions | Where-Object {[string]$_.Kind -eq 'Windows session'})){
            $out.Add((New-TcTlRec $Case $taken 'Signed in at collection' ([string]$x.User+' signed in ('+[string]$x.State+$(if([string]$x.Session){', '+[string]$x.Session}else{''})+')') ('Signed in since '+[string]$x.SignedIn+' (as Windows shows it); idle '+[string]$x.Idle) $Code ('live-response\sessions.json session '+[string]$x.Id) 'second' ([string]$x.User)))}
    }
    return $out.ToArray()
}
function Get-TcRunningRemote {
    # Remote-access programs running when live response ran, with their open connections: "are they still here?"
    param([string]$Run,$Catalog)
    $s=Get-TcLiveSnapshot $Run;if($null -eq $s){return @()}
    $out=New-Object 'System.Collections.Generic.List[object]'
    $remote=@($Catalog.Apps | Where-Object {[string]$_.Group -match '(?i)remote' -or [string]$_.Match -eq 'instance'})
    foreach($p in $s.Processes){$leaf=[string]$p.Name
        $app=@($remote | Where-Object {$pg=@(Get-TcItList $_.Programs);@($pg | Where-Object {$leaf -ieq [string]$_}).Count -gt 0})
        if(-not $app.Count){continue}
        $conn=@($s.Network | Where-Object {[int]$_.Pid -eq [int]$p.Pid -and [string]$_.State -eq 'Established' -and [string]$_.RemoteAddress -notmatch '^(127\.|::1$)'})
        $out.Add([pscustomobject]@{App=[string]$app[0].Name;AppId=[string]$app[0].Id;Process=$leaf;Pid=[int]$p.Pid;Path=[string]$p.Path;Started=[string]$p.StartUtc;Connections=@($conn | ForEach-Object {[string]$_.Remote});Taken=$s.Taken})}
    return $out.ToArray()
}
