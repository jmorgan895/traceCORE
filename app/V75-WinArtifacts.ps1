# traceCORE 7.5 - Windows artifacts read from copies on the drive (any OS that runs PowerShell 7 or 5.1):
#   USB storage devices   SYSTEM (Enum\USBSTOR, MountedDevices), NTUSER.DAT (MountPoints2), setupapi.dev.log
#   Networks joined       SOFTWARE (NetworkList\Profiles and Signatures), Wi-Fi profile names (wlan-profiles.json)
#   Remote Desktop client NTUSER.DAT (Terminal Server Client\Servers and Default)
# Registry copies are read with TraceCore.Hive (addons\TcTimeline.cs); nothing is mounted or loaded into the
# registry. Transaction logs (.LOG1/.LOG2) are not applied: when a hive was not closed cleanly the result says so.
# Wi-Fi keys are never read: Get-TcWlanProfiles keeps the name, SSID, security type and connection mode only.
# Definitions: TC-WIN-DEV-0001, TC-WIN-NET-0004, TC-WIN-NET-0005, TC-WIN-RA-0004 (artifacts-pack.json).

$script:TcWaUsbProps='{83da6326-97a6-4088-9453-a1923f573b29}'

function Get-TcWaFileTime {param($V) if($V -is [byte[]] -and $V.Length -ge 8){$t=[BitConverter]::ToInt64($V,0);if($t -gt 0 -and $t -lt 2650467743999999999){return [DateTime]::FromFileTimeUtc($t)}};return $null}
function Get-TcWaSystemTime {
    # SYSTEMTIME (16 bytes: year, month, weekday, day, hour, minute, second, ms), a local time without a zone.
    param($V)
    if(-not ($V -is [byte[]]) -or $V.Length -lt 16){return $null}
    $f=@(0,1,2,3,4,5,6,7 | ForEach-Object {[BitConverter]::ToUInt16($V,$_*2)})
    try{return (New-Object DateTime -ArgumentList @([int]$f[0],[int]$f[1],[int]$f[3],[int]$f[4],[int]$f[5],[int]$f[6],[int]$f[7],[DateTimeKind]::Unspecified))}catch{return $null}
}
function Get-TcWaV {param($Vals,[string]$N,$D='') if($null -ne $Vals -and $Vals.ContainsKey($N) -and $null -ne $Vals[$N]){return ,$Vals[$N]};return ,$D}   # the comma keeps byte[] whole
function Open-TcWaHive {param([string]$Path) Import-TcTimelineLib;return (New-Object TraceCore.Hive $Path)}
function Get-TcWaControlSet {
    param($H)
    $sel=$H.Open('Select');$n=1;if($null -ne $sel){$v=$sel.Values();$c=Get-TcWaV $v 'Current' 1;if($c -is [uint32] -and $c -gt 0){$n=[int]$c}}
    $cs=$H.Open(('ControlSet{0:000}' -f $n));if($null -eq $cs){$cs=$H.Open('ControlSet001')};return $cs
}
function Get-TcWaZone {
    # The examined computer's time zone from its SYSTEM hive (TimeZoneKeyName), or $null.
    param([string]$System)
    try{$cs=Get-TcWaControlSet (Open-TcWaHive $System);$k=$cs.Sub('Control');if($null -ne $k){$k=$k.Sub('TimeZoneInformation')}
        if($null -ne $k){$n=[string](Get-TcWaV $k.Values() 'TimeZoneKeyName' '');$n=$n.Trim([char]0).Trim();if($n){return [TimeZoneInfo]::FindSystemTimeZoneById($n)}}}catch{}
    return $null
}
function ConvertFrom-TcWaLocal {
    # A local time of the examined computer -> UTC. Without its zone, the case zone is used and the note says so.
    param([datetime]$T,$Zone,$Case)
    $z=$Zone;$note='';if($null -eq $z){$z=Get-RcTz $Case;$note=' (computer time zone unknown: case zone assumed)'}
    try{return [pscustomobject]@{Utc=[TimeZoneInfo]::ConvertTimeToUtc([DateTime]::SpecifyKind($T,'Unspecified'),$z);Note=$note}}catch{return [pscustomobject]@{Utc=$null;Note=' (time not valid in that zone: held)'}}
}
function Get-TcWaUserOf {
    # The Windows user a copied NTUSER.DAT belongs to: the folder it was copied from (...\Users\<name>\NTUSER.DAT).
    param([string]$Path)
    return (Split-Path (Split-Path $Path -Parent) -Leaf)
}
function Get-TcWaDirtyNote {param($H,[string]$Name) if($H.Dirty){return ($Name+' was not closed cleanly; its transaction logs were not applied, so changes from the last minutes before the copy may be missing.')};return ''}

function Get-TcSetupApiInstalls {
    # setupapi.dev.log: "Device Install ... - USBSTOR\...\<serial>" followed by ">>>  Section start yyyy/MM/dd HH:mm:ss.fff" (local time).
    param([string]$Path)
    $o=New-Object 'System.Collections.Generic.List[object]';if(-not $Path -or -not (Test-Path -LiteralPath $Path)){return $o.ToArray()}
    $dev=$null;$n=0
    foreach($l in [IO.File]::ReadLines($Path)){
        $n++
        if($l -match '^>>>\s+\[Device Install[^\]]*-\s*(USBSTOR\\[^\]]+)\]'){$dev=$Matches[1];continue}
        if($null -ne $dev -and $l -match '^>>>\s+Section start (\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)'){
            try{$o.Add([pscustomobject]@{Device=$dev;Local=(New-Object DateTime -ArgumentList @([int]$Matches[1],[int]$Matches[2],[int]$Matches[3],[int]$Matches[4],[int]$Matches[5],[int]$Matches[6]));Line=$n})}catch{}
            $dev=$null
        }
    }
    return $o.ToArray()
}
function Get-TcUsbDevices {
    # One row per USB storage device instance: name, serial, first install, last arrival and removal (UTC),
    # drive letter and volume GUID (MountedDevices), and the users whose MountPoints2 has that volume.
    param([string]$System,[string[]]$Ntusers=@(),[string]$SetupApi='')
    $h=Open-TcWaHive $System;$cs=Get-TcWaControlSet $h;$out=New-Object 'System.Collections.Generic.List[object]'
    $usb=$null;if($null -ne $cs){$e=$cs.Sub('Enum');if($null -ne $e){$usb=$e.Sub('USBSTOR')}}
    $md=$h.Open('MountedDevices');$letters=@{};$vols=@{}
    if($null -ne $md){$vals=$md.Values();foreach($k in @($vals.Keys)){$b=$vals[$k];if(-not ($b -is [byte[]]) -or $b.Length -lt 20){continue}
        $s=[Text.Encoding]::Unicode.GetString($b);if($s -notmatch '(?i)USBSTOR#[^#]+#([^#]+)#'){continue};$ser=(($Matches[1] -split '&')[0]).ToUpperInvariant()
        if($k -match '^\\DosDevices\\([A-Z]:)$'){$letters[$ser]=$Matches[1]}elseif($k -match '^\\\?\?\\Volume(\{[0-9a-fA-F-]+\})$'){$vols[$ser]=$Matches[1].ToLowerInvariant()}}}
    $mp=@{}
    foreach($nt in $Ntusers){try{$uh=Open-TcWaHive $nt;$k=$uh.Open('Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2')
        if($null -ne $k){foreach($g in $k.SubKeys()){if($g.Name -match '^\{[0-9a-fA-F-]+\}$'){$gk=$g.Name.ToLowerInvariant();if(-not $mp.ContainsKey($gk)){$mp[$gk]=New-Object 'System.Collections.Generic.List[object]'};$mp[$gk].Add([pscustomobject]@{User=(Get-TcWaUserOf $nt);LastWriteUtc=$g.LastWriteUtc})}}}}catch{}}
    $sa=@(Get-TcSetupApiInstalls $SetupApi)
    if($null -eq $usb){return [pscustomobject]@{Devices=@();Note=(Get-TcWaDirtyNote $h 'SYSTEM');Found=$false}}
    foreach($d in $usb.SubKeys()){
        foreach($i in $d.SubKeys()){
            $v=$i.Values();$ser=(($i.Name -split '&')[0]).ToUpperInvariant()
            $first=$null;$arr=$null;$rem=$null;$p=$i.Sub('Properties');if($null -ne $p){$p=$p.Sub($script:TcWaUsbProps)}
            if($null -ne $p){foreach($x in @(@('0064','first'),@('0066','arr'),@('0067','rem'))){$q=$p.Sub($x[0]);if($null -ne $q){$t=Get-TcWaFileTime (Get-TcWaV $q.Values() '(default)' $null);if($x[1] -eq 'first'){$first=$t}elseif($x[1] -eq 'arr'){$arr=$t}else{$rem=$t}}}}
            $ven='';$prod='';if($d.Name -match '(?i)Ven_([^&]*)&Prod_([^&]*)'){$ven=$Matches[1];$prod=$Matches[2]}
            $vg=$(if($vols.ContainsKey($ser)){$vols[$ser]}else{''})
            $setup=@($sa | Where-Object {$_.Device -like ('*\'+$i.Name)} | Sort-Object Local | Select-Object -First 1)
            $out.Add([pscustomobject]@{Device=$d.Name;Instance=$i.Name;Serial=$ser;Name=[string](Get-TcWaV $v 'FriendlyName' ($ven+' '+$prod).Trim());Vendor=$ven;Product=$prod
                FirstInstallUtc=$first;LastArrivalUtc=$arr;LastRemovalUtc=$rem;KeyLastWriteUtc=$i.LastWriteUtc;Letter=$(if($letters.ContainsKey($ser)){$letters[$ser]}else{''});Volume=$vg
                Users=$(if($vg -and $mp.ContainsKey($vg)){$mp[$vg].ToArray()}else{@()});SetupApiLocal=$(if($setup.Count){$setup[0].Local}else{$null});SetupApiLine=$(if($setup.Count){$setup[0].Line}else{0})})
        }
    }
    return [pscustomobject]@{Devices=$out.ToArray();Note=(Get-TcWaDirtyNote $h 'SYSTEM');Found=$true}
}
function Get-TcWlanProfiles {
    # Wi-Fi profile XML files -> name, SSID, security and connection mode. keyMaterial is never read or kept.
    param([string]$Dir)
    $o=New-Object 'System.Collections.Generic.List[object]';if(-not $Dir -or -not (Test-Path -LiteralPath $Dir)){return $o.ToArray()}
    $st=New-Object System.Xml.XmlReaderSettings;$st.DtdProcessing=[System.Xml.DtdProcessing]::Prohibit;$st.XmlResolver=$null;$st.MaxCharactersInDocument=1048576
    foreach($f in @(Get-ChildItem -LiteralPath $Dir -Filter '*.xml' -File -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName)){
        try{
            $r=[System.Xml.XmlReader]::Create($f.FullName,$st);$x=New-Object System.Xml.XmlDocument;$x.XmlResolver=$null;$x.Load($r);$r.Close()
            $ns=New-Object System.Xml.XmlNamespaceManager $x.NameTable;$ns.AddNamespace('w','http://www.microsoft.com/networking/WLAN/profile/v1')
            $g={param($q) $n=$x.SelectSingleNode($q,$ns);if($null -ne $n){return $n.InnerText};return ''}
            $o.Add([pscustomobject]@{Name=(& $g '/w:WLANProfile/w:name');Ssid=(& $g '/w:WLANProfile/w:SSIDConfig/w:SSID/w:name');Authentication=(& $g '//w:authEncryption/w:authentication')
                Encryption=(& $g '//w:authEncryption/w:encryption');ConnectionMode=(& $g '/w:WLANProfile/w:connectionMode');Interface=(Split-Path (Split-Path $f.FullName -Parent) -Leaf);Sha256=((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant());File=$f.Name})
        }catch{$o.Add([pscustomobject]@{Name='';Ssid='';Authentication='';Encryption='';ConnectionMode='';Interface='';Sha256='';File=$f.Name;Error='not readable'})}
    }
    return $o.ToArray()
}
function Get-TcNetworkList {
    # SOFTWARE NetworkList: every network profile with its type, first and last connection (local times) and the
    # gateway MAC and DNS suffix from its signature.
    param([string]$Software)
    $h=Open-TcWaHive $Software;$base=$h.Open('Microsoft\Windows NT\CurrentVersion\NetworkList');$out=New-Object 'System.Collections.Generic.List[object]'
    if($null -eq $base){return [pscustomobject]@{Profiles=@();Note=(Get-TcWaDirtyNote $h 'SOFTWARE');Found=$false}}
    $sig=@{}
    foreach($kind in @('Unmanaged','Managed')){$s=$base.Sub('Signatures');if($null -ne $s){$s=$s.Sub($kind)};if($null -eq $s){continue}
        foreach($x in $s.SubKeys()){$v=$x.Values();$pg=[string](Get-TcWaV $v 'ProfileGuid' '');$mac=Get-TcWaV $v 'DefaultGatewayMac' $null
            $sig[$pg.ToLowerInvariant()]=[pscustomobject]@{Gateway=$(if($mac -is [byte[]] -and $mac.Length -eq 6){($mac | ForEach-Object {$_.ToString('x2')}) -join ':'}else{''});Dns=[string](Get-TcWaV $v 'DnsSuffix' '');Managed=($kind -eq 'Managed')}}}
    $pr=$base.Sub('Profiles')
    if($null -ne $pr){foreach($p in $pr.SubKeys()){$v=$p.Values();$t=[uint32](Get-TcWaV $v 'NameType' ([uint32]0))
        $s=$(if($sig.ContainsKey($p.Name.ToLowerInvariant())){$sig[$p.Name.ToLowerInvariant()]}else{$null})
        $out.Add([pscustomobject]@{Guid=$p.Name;Name=[string](Get-TcWaV $v 'ProfileName' '');Description=[string](Get-TcWaV $v 'Description' '');Type=$(switch($t){71{'Wi-Fi'}6{'wired'}23{'mobile broadband'}243{'mobile broadband'}default{'type '+$t}})
            CreatedLocal=(Get-TcWaSystemTime (Get-TcWaV $v 'DateCreated' $null));LastLocal=(Get-TcWaSystemTime (Get-TcWaV $v 'DateLastConnected' $null));Gateway=$(if($null -ne $s){$s.Gateway}else{''});Dns=$(if($null -ne $s){$s.Dns}else{''})})}}
    return [pscustomobject]@{Profiles=$out.ToArray();Note=(Get-TcWaDirtyNote $h 'SOFTWARE');Found=$true}
}
function Get-TcRdpClient {
    # NTUSER.DAT Terminal Server Client: computers this user connected to with Remote Desktop, the user name saved
    # for each, and the most-recent list. The Servers\<host> key time is the last time that entry was written.
    param([string]$Ntuser)
    $h=Open-TcWaHive $Ntuser;$k=$h.Open('Software\Microsoft\Terminal Server Client');$out=New-Object 'System.Collections.Generic.List[object]'
    if($null -eq $k){return [pscustomobject]@{Servers=@();Mru=@();User=(Get-TcWaUserOf $Ntuser);Note=(Get-TcWaDirtyNote $h 'NTUSER.DAT')}}
    $mru=@();$def=$k.Sub('Default');if($null -ne $def){$v=$def.Values();$mru=@(0..9 | ForEach-Object {[string](Get-TcWaV $v ('MRU'+$_) '')} | Where-Object {$_})}
    $sv=$k.Sub('Servers');if($null -ne $sv){foreach($s in $sv.SubKeys()){$out.Add([pscustomobject]@{Host=$s.Name;UserHint=[string](Get-TcWaV $s.Values() 'UsernameHint' '');LastWriteUtc=$s.LastWriteUtc;MruRank=[array]::IndexOf([string[]]$mru,$s.Name)})}}
    return [pscustomobject]@{Servers=$out.ToArray();Mru=$mru;User=(Get-TcWaUserOf $Ntuser);Note=(Get-TcWaDirtyNote $h 'NTUSER.DAT')}
}

# ---------------------------------------------------------------- timeline records (same shape as V74-Timeline)
function ConvertFrom-TcUsbTimeline {
    param($Case,[string]$System,[string[]]$Ntusers,[string]$SetupApi,[string]$Code)
    $r=Get-TcUsbDevices $System $Ntusers $SetupApi;$zone=Get-TcWaZone $System;$out=New-Object 'System.Collections.Generic.List[object]'
    $lim='a connection does not show that files were copied'+$(if($r.Note){'; '+$r.Note}else{''})
    foreach($d in $r.Devices){
        $who=@($d.Users | ForEach-Object {$_.User} | Sort-Object -Unique);$acct=($who -join ', ')
        $desc=$d.Name+' (serial '+$d.Serial+')'+$(if($d.Letter){', drive '+$d.Letter}else{''})+$(if($who.Count){', opened by '+$acct+' (MountPoints2)'}else{''})
        $ref='SYSTEM Enum\USBSTOR\'+$d.Device+'\'+$d.Instance
        if($null -ne $d.SetupApiLocal){$c=ConvertFrom-TcWaLocal $d.SetupApiLocal $zone $Case;if($null -ne $c.Utc){$out.Add((New-TcTlRec $Case $c.Utc 'Device' ('USB storage first installed: '+$desc) ('setupapi.dev.log, local time of the computer'+$c.Note+'; '+$lim) $Code ('setupapi.dev.log line '+$d.SetupApiLine) 'second' $acct))}}
        elseif($null -ne $d.FirstInstallUtc){$out.Add((New-TcTlRec $Case $d.FirstInstallUtc 'Device' ('USB storage first installed: '+$desc) ('device property 0064; '+$lim) $Code ($ref+'\Properties 0064') 'second' $acct))}
        if($null -ne $d.LastArrivalUtc){$out.Add((New-TcTlRec $Case $d.LastArrivalUtc 'Device' ('USB storage last connected: '+$desc) ('device property 0066; '+$lim) $Code ($ref+'\Properties 0066') 'second' $acct))}
        if($null -ne $d.LastRemovalUtc){$out.Add((New-TcTlRec $Case $d.LastRemovalUtc 'Device' ('USB storage last removed: '+$desc) ('device property 0067; '+$lim) $Code ($ref+'\Properties 0067') 'second' $acct))}
        foreach($u in $d.Users){$out.Add((New-TcTlRec $Case $u.LastWriteUtc 'Device' ('Volume of '+$d.Name+' last written in '+$u.User+'''s Explorer settings') ('MountPoints2 key last written; it shows the volume was used in that account, not when files were opened; '+$lim) $Code ('NTUSER.DAT ('+$u.User+') MountPoints2\'+$d.Volume) 'second' $u.User))}
    }
    return $out.ToArray()
}
function ConvertFrom-TcNetworkTimeline {
    param($Case,[string]$Software,[string]$System,[string]$Wlan,[string]$Code)
    $r=Get-TcNetworkList $Software;$zone=$null;if($System){$zone=Get-TcWaZone $System};$out=New-Object 'System.Collections.Generic.List[object]'
    $wl=@();if($Wlan -and (Test-Path -LiteralPath $Wlan)){try{$wl=@(([IO.File]::ReadAllText($Wlan) | ConvertFrom-Json).Profiles)}catch{}}
    foreach($p in $r.Profiles){
        $w=@($wl | Where-Object {[string]$_.Name -eq $p.Name -or [string]$_.Ssid -eq $p.Name} | Select-Object -First 1)
        $d=$p.Type+' network'+$(if($p.Gateway){'; gateway MAC '+$p.Gateway}else{''})+$(if($p.Dns){'; DNS suffix '+$p.Dns}else{''})+$(if($w.Count){'; Wi-Fi security '+[string]$w[0].Authentication+' ('+[string]$w[0].ConnectionMode+'), key not read'}else{''})
        $d+='; local time of the computer'+$(if($r.Note){'; '+$r.Note}else{''})+'; a network name does not identify a place'
        foreach($x in @(@($p.CreatedLocal,'Network first joined: ','DateCreated'),@($p.LastLocal,'Network last connected: ','DateLastConnected'))){
            if($null -eq $x[0]){continue};$c=ConvertFrom-TcWaLocal $x[0] $zone $Case;if($null -eq $c.Utc){continue}
            $out.Add((New-TcTlRec $Case $c.Utc 'Network' ($x[1]+$p.Name) ($d+$c.Note) $Code ('SOFTWARE NetworkList\Profiles\'+$p.Guid+' '+$x[2]) 'second'))
        }
    }
    return $out.ToArray()
}
function ConvertFrom-TcRdpTimeline {
    param($Case,[string[]]$Ntusers,[string]$Code)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($nt in $Ntusers){
        try{$r=Get-TcRdpClient $nt}catch{continue}
        foreach($s in $r.Servers){$out.Add((New-TcTlRec $Case $s.LastWriteUtc 'Remote session' ('Remote Desktop from this computer to '+$s.Host) ('user '+$r.User+$(if($s.UserHint){' signed in as '+$s.UserHint}else{''})+'; time = Servers key last written (last connection that saved settings), not every connection'+$(if($r.Note){'; '+$r.Note}else{''})) $Code ('NTUSER.DAT ('+$r.User+') Terminal Server Client\Servers\'+$s.Host) 'second' $r.User $s.Host))}
    }
    return $out.ToArray()
}
function Add-TcWinArtifactParts {
    # Called by Add-TcTimelineRunParts: registry copies in a run folder (offline examination or raw copies).
    param($Case,[string]$Run,$Add)
    $sys=@(Find-TcTlFile $Run 'SYSTEM' 6 | Where-Object {(Split-Path $_.DirectoryName -Leaf) -eq 'config'});$soft=@(Find-TcTlFile $Run 'SOFTWARE' 6 | Where-Object {(Split-Path $_.DirectoryName -Leaf) -eq 'config'})
    $nts=@(Find-TcTlFile $Run 'NTUSER.DAT' 6 | ForEach-Object {$_.FullName});$sa=@(Find-TcTlFile $Run 'setupapi.dev.log' 6);$wl=@(Find-TcTlFile $Run 'wlan-profiles.json' 3)
    if($sys.Count){& $Add 'USB storage devices (SYSTEM, MountPoints2, setupapi)' {ConvertFrom-TcUsbTimeline $Case $sys[0].FullName $nts $(if($sa.Count){$sa[0].FullName}else{''}) 'Laptop USB devices'}}
    if($soft.Count){& $Add 'Networks joined (NetworkList, Wi-Fi profiles)' {ConvertFrom-TcNetworkTimeline $Case $soft[0].FullName $(if($sys.Count){$sys[0].FullName}else{''}) $(if($wl.Count){$wl[0].FullName}else{''}) 'Laptop networks'}}
    if($nts.Count){& $Add 'Remote Desktop client history' {ConvertFrom-TcRdpTimeline $Case $nts 'Laptop Remote Desktop client'}}
}
