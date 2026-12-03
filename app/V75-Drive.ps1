# traceCORE 7.5 Phase H1b - this drive: copy traceCORE to a drive, earlier versions (go back), prepare a new drive.
#
# Program files are what the release lists: traceCORE\PACKAGE-SHA256.json, each traceCORE\platform\<p>\MANIFEST.json,
# the Windows toolkit and runtime folders, and the launchers at the drive root. Everything else on a drive is the
# drive's own: Cases, Reports, case\, traceCORE\config (saved keys, sign-ins), settings.json, linked tools. A copy never
# writes to those (it adds its log under Reports\_drive) and checks them before and after.
#
# A copy writes into traceCORE\.staging on the destination, reads every file back, then switches over with a journal
# (traceCORE\.staging\switch.json): the old program moves to traceCORE\versions\<old version>\, the new one moves in.
# Pulled out mid-copy, the drive still starts the old version; the next copy finishes the switch or the staging.
# Going back on the running drive is done by a small script that waits for traceCORE to close (files in use).
# Formatting (Prepare a new drive) is experimental and only for a removable disk that is identified twice.

$script:TcDrvHere=$PSScriptRoot
function Get-TcDrvAppRoot {return $(if($env:RAR_ROOT){$env:RAR_ROOT.TrimEnd('\','/')}else{$script:TcDrvHere})}
function Get-TcDrvDataRoot {return $(if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){$env:RAR_DATA.TrimEnd('\','/')}else{Split-Path (Get-TcDrvAppRoot) -Parent})}
function Get-TcDrvProgramRoot {$p=Join-Path (Get-TcDrvDataRoot) 'traceCORE';if(Test-Path -LiteralPath (Join-Path $p 'edition.json')){return $p};return (Get-TcDrvAppRoot)}
function Get-TcDrvOs {if(Get-Command Get-UiHostOs -ErrorAction SilentlyContinue){return (Get-UiHostOs)};if((Test-Path variable:IsMacOS) -and $IsMacOS){return 'macos'};if((Test-Path variable:IsLinux) -and $IsLinux){return 'linux'};return 'windows'}
function Get-TcDrvJsonText {param([string]$Text) if(Get-Command ConvertFrom-TcImJsonText -ErrorAction SilentlyContinue){return (ConvertFrom-TcImJsonText $Text)};if($PSVersionTable.PSVersion.Major -ge 7 -and $PSVersionTable.PSVersion.Minor -ge 5){return (Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $Text -DateKind String)};return ($Text | ConvertFrom-Json)}
function Read-TcDrvJson {param([string]$Path) if(-not (Test-Path -LiteralPath $Path)){return $null};try{return (Get-TcDrvJsonText ([IO.File]::ReadAllText($Path)))}catch{return $null}}
function Write-TcDrvJson {param($Obj,[string]$Path) $d=Split-Path $Path -Parent;if($d -and -not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)};$t=$Path+'.tmp';[IO.File]::WriteAllText($t,($Obj | ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding $false));Move-Item -LiteralPath $t -Destination $Path -Force}
function Get-TcDrvP {param($O,[string]$N,$D) if($null -eq $O){return $D};if($O -is [hashtable]){if($O.ContainsKey($N)){return $O[$N]};return $D};$p=$O.PSObject.Properties[$N];if($null -eq $p -or $null -eq $p.Value){return $D};return $p.Value}
function Get-TcDrvSha {param([string]$Path) $s=[IO.File]::OpenRead($Path);try{$h=[Security.Cryptography.SHA256]::Create();return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose()}}
function Join-TcDrvPath {param([string]$Root,[string]$Rel) return (Join-Path $Root ($Rel.Replace('/',[IO.Path]::DirectorySeparatorChar)))}
function Format-TcDrvSize {
    param([double]$Bytes)
    if($Bytes -ge 1e12){return ('{0:0.#} TB' -f ($Bytes/1e12))};if($Bytes -ge 1e9){return ('{0:0.#} GB' -f ($Bytes/1e9))}
    if($Bytes -ge 1e6){return ('{0:0} MB' -f ($Bytes/1e6))};return ('{0:0} KB' -f [math]::Max(1,$Bytes/1e3))
}
function Get-TcDrvSizeLabel {
    # what the box says: 64 GB, 256 GB, 2 TB (decimal, nearest common size within 8 percent)
    param([double]$Bytes)
    foreach($g in @(1,2,4,8,16,32,64,128,256,500,512,1000,1024,2000,2048,4000,4096,5000,8000)){if([math]::Abs($Bytes/1e9-$g) -le $g*0.08){return $(if($g -ge 1000){([string]([math]::Round($g/1000)))+' TB'}else{([string]$g)+' GB'})}}
    if($Bytes -lt 1e9){return ('{0:0} MB' -f ($Bytes/1e6))};return ('{0:0} GB' -f ($Bytes/1e9))
}
function Get-TcDrvConfirmText {
    param($Disk)
    $s=(([string](Get-TcDrvP $Disk 'Serial' '')) -replace '[^A-Za-z0-9]','').ToUpperInvariant()
    if(-not $s){$s=((Split-Path ([string](Get-TcDrvP $Disk 'Id' 'disk')) -Leaf) -replace '[^A-Za-z0-9]','').ToUpperInvariant()}
    $tail=$(if($s.Length -ge 4){$s.Substring($s.Length-4)}else{$s})
    return ((Get-TcDrvSizeLabel ([double](Get-TcDrvP $Disk 'SizeBytes' 0)))+' '+$tail)
}

# ---------------------------------------------------------------- what counts as program, what is the drive's own
$script:TcDrvRootItems=@('traceCORE.exe','Start traceCORE.cmd','READ-ME.txt','Start-traceCORE-linux.sh','Start traceCORE.app/')
$script:TcDrvKeep=@('config/','settings.json','addons/tools.local.json','versions/','.staging/','updates/')
$script:TcDrvUpdatable=@('definitions/','itcatalog/','artifacts/')   # kept up to date on the drive by Updates; may differ from the build
$script:TcDrvNoManifest=@('tools/Forensic-Bundle/','runtime/','platform/')
$script:TcDrvPlatforms=[ordered]@{'windows-x64'='Windows x64';'macos-arm64'='Mac '+[char]0x00B7+' Apple silicon';'macos-x64'='Mac '+[char]0x00B7+' Intel';'linux-x64'='Linux x64'}
function Test-TcDrvStartsWith {param([string]$Rel,[string[]]$List) foreach($x in $List){if($x.EndsWith('/')){if($Rel.StartsWith($x,[StringComparison]::OrdinalIgnoreCase)){return $true}}elseif([string]::Equals($Rel,$x,[StringComparison]::OrdinalIgnoreCase)){return $true}};return $false}
function Test-TcDrvKeep {param([string]$AppRel) return (Test-TcDrvStartsWith $AppRel $script:TcDrvKeep)}
function Get-TcDrvPlatformOf {
    # drive-root relative path -> the platform it belongs to ('' = shared)
    param([string]$Rel)
    if($Rel -match '^traceCORE/platform/([^/]+)/'){return $Matches[1]}
    if($Rel -eq 'traceCORE.exe' -or $Rel -eq 'Start traceCORE.cmd' -or (Test-TcDrvStartsWith $Rel @('traceCORE/bin/','traceCORE/tools/','traceCORE/runtime/','traceCORE/WinPE/'))){return 'windows-x64'}
    if($Rel.StartsWith('Start traceCORE.app/')){return 'macos'}
    if($Rel -eq 'Start-traceCORE-linux.sh'){return 'linux'}
    if($Rel -eq 'traceCORE/platform/launch.sh'){return 'unix'}
    return ''
}
function Test-TcDrvWanted {
    param([string]$Rel,[string[]]$Platforms)
    $p=Get-TcDrvPlatformOf $Rel
    switch($p){
        '' {return $true}
        'macos' {return [bool](@($Platforms | Where-Object {$_ -like 'macos-*'}).Count)}
        'linux' {return [bool](@($Platforms | Where-Object {$_ -like 'linux-*'}).Count)}
        'unix' {return [bool](@($Platforms | Where-Object {$_ -notlike 'windows-*'}).Count)}
        default {return ($Platforms -contains $p)}
    }
}

# ---------------------------------------------------------------- the source: this drive or a signed release ZIP
function Get-TcDrvEdition {param([string]$AppDir) $e=Read-TcDrvJson (Join-Path $AppDir 'edition.json');return [pscustomobject]@{Version=[string](Get-TcDrvP $e 'Version' '');Edition=[string](Get-TcDrvP $e 'Edition' '')}}
function Get-TcDrvManifestMap {
    # expected SHA-256 by drive-root relative path, from PACKAGE-SHA256.json and the platform manifests, read through $Read (rel -> text or $null)
    param([scriptblock]$Read)
    $map=@{}
    $t=& $Read 'traceCORE/PACKAGE-SHA256.json'
    if($t){$j=Get-TcDrvJsonText $t;foreach($p in $j.PSObject.Properties){$map['traceCORE/'+$p.Name.Replace('\','/')]=([string]$p.Value).ToLowerInvariant()}}
    foreach($pl in @($script:TcDrvPlatforms.Keys)){
        $m=& $Read ('traceCORE/platform/'+$pl+'/MANIFEST.json');if(-not $m){continue}
        $j=Get-TcDrvJsonText $m;$files=Get-TcDrvP $j 'Files' $null;if($null -eq $files){continue}
        foreach($p in $files.PSObject.Properties){$rel=$(if($pl -eq 'windows-x64'){$p.Name}else{'traceCORE/platform/'+$pl+'/'+$p.Name});$map[$rel]=([string](Get-TcDrvP $p.Value 'sha256' '')).ToLowerInvariant()}
    }
    return $map
}
function Get-TcDrvSourceFromDrive {
    param([string]$Root)
    $app=Join-Path $Root 'traceCORE';$ed=Get-TcDrvEdition $app
    if(-not (Test-Path -LiteralPath (Join-Path $app 'PACKAGE-SHA256.json'))){throw 'This drive has no traceCORE\PACKAGE-SHA256.json, so its program files cannot be checked. Copy from a release ZIP instead.'}
    $map=Get-TcDrvManifestMap {param($r) $p=Join-TcDrvPath $Root $r;if(Test-Path -LiteralPath $p){[IO.File]::ReadAllText($p)}else{$null}}
    $items=New-Object 'System.Collections.Generic.List[object]'
    $add={param($full) $rel=$full.Substring($Root.Length).TrimStart('\','/').Replace('\','/');$fi=Get-Item -LiteralPath $full -Force;$items.Add([pscustomobject]@{Rel=$rel;Size=[long]$fi.Length;Path=$full;Entry=$null;Expect=$(if($map.ContainsKey($rel)){$map[$rel]}else{''})})}
    foreach($n in $script:TcDrvRootItems){
        $p=Join-TcDrvPath $Root $n.TrimEnd('/')
        if($n.EndsWith('/')){if(Test-Path -LiteralPath $p -PathType Container){foreach($f in @(Get-ChildItem -LiteralPath $p -Recurse -File -Force)){& $add $f.FullName}}}
        elseif(Test-Path -LiteralPath $p -PathType Leaf){& $add $p}
    }
    foreach($f in @(Get-ChildItem -LiteralPath $app -Recurse -File -Force -ErrorAction SilentlyContinue)){
        $ar=$f.FullName.Substring($app.Length).TrimStart('\','/').Replace('\','/')
        if(Test-TcDrvKeep $ar){if($ar -ne 'versions/components.json'){continue}}
        if(-not ($map.ContainsKey('traceCORE/'+$ar) -or $ar -eq 'PACKAGE-SHA256.json' -or (Test-TcDrvStartsWith $ar $script:TcDrvNoManifest) -or $ar -eq 'tools/Windows-Forensic-Tools-Bundle.zip' -or $ar -eq 'versions/components.json')){continue}
        & $add $f.FullName
    }
    return [pscustomobject]@{Kind='drive';Path=$Root;Version=$ed.Version;Edition=$ed.Edition;Items=$items.ToArray();Platforms=@(Get-TcDrvSourcePlatforms $items.ToArray())}
}
function Get-TcDrvSourcePlatforms {
    param($Items)
    $out=@();foreach($k in @($script:TcDrvPlatforms.Keys)){
        $b=[long]0;$n=0;foreach($i in @($Items)){if((Get-TcDrvPlatformOf $i.Rel) -eq $k){$b+=$i.Size;$n++}}
        if($n){$out+=[pscustomobject]@{Id=$k;Name=$script:TcDrvPlatforms[$k];Bytes=$b;Files=$n}}
    }
    return $out
}
function Test-TcDrvZipName {
    param([string]$Name)
    if(-not $Name -or $Name.Contains('\') -or $Name.StartsWith('/') -or $Name -match '^[A-Za-z]:' -or $Name -match '(^|/)\.\.(/|$)'){return $false}
    foreach($c in [char[]]'"*:<>?|'){if($Name.IndexOf($c) -ge 0){return $false}};foreach($ch in $Name.ToCharArray()){if([int]$ch -lt 32){return $false}}
    return $true
}
function Get-TcDrvSourceFromZip {
    # A release ZIP checked against update.json + update.json.sig beside it (signed with the key this drive trusts).
    param([string]$Zip,[switch]$NoHash)
    Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    if(-not (Test-Path -LiteralPath $Zip -PathType Leaf)){throw 'The ZIP was not found.'}
    $dir=Split-Path $Zip -Parent;$um=Join-Path $dir 'update.json';$us=Join-Path $dir 'update.json.sig'
    if(-not ((Test-Path -LiteralPath $um) -and (Test-Path -LiteralPath $us))){throw 'Put update.json and update.json.sig from the same release page in the folder with the ZIP. They prove the ZIP came from Elemental Enterprise unchanged.'}
    $v=Test-TcDrvSignedManifest $um $us
    if(-not [bool](Get-TcDrvP $v 'Ok' $false)){throw ('The release manifest is not trusted: '+[string](Get-TcDrvP $v 'Message' 'signature check failed'))}
    $zsha=$(if($NoHash){''}else{Get-TcDrvSha $Zip})
    $part=@(@(Get-TcDrvP $v 'PartList' @()) | Where-Object {[string](Get-TcDrvP $_ 'Kind' '') -eq 'App' -and ($NoHash -or ([string](Get-TcDrvP $_ 'Sha256' '')).ToLowerInvariant() -eq $zsha)})
    if(-not $part.Count){throw 'This ZIP is not the one the signed release manifest lists (its SHA-256 differs). Download it again from the release page.'}
    $za=[IO.Compression.ZipFile]::OpenRead($Zip)
    try{
        $prefix='';$items=New-Object 'System.Collections.Generic.List[object]';$byRel=@{}
        foreach($e in $za.Entries){if($e.FullName.EndsWith('/')){continue};$i=$e.FullName.IndexOf('/');if($i -le 0){throw ('Unexpected file at the top of the ZIP: '+$e.FullName)};$pf=$e.FullName.Substring(0,$i);if(-not $prefix){$prefix=$pf}elseif($pf -ne $prefix){throw 'The ZIP has more than one top folder.'}
            $rel=$e.FullName.Substring($i+1);if(-not (Test-TcDrvZipName $rel)){throw ('Refused: unsafe name in the ZIP: '+$e.FullName)};$byRel[$rel]=$e}
        $read={param($r) if($byRel.ContainsKey($r)){$s=New-Object IO.StreamReader($byRel[$r].Open());try{$s.ReadToEnd()}finally{$s.Dispose()}}else{$null}}
        $map=Get-TcDrvManifestMap $read
        $edT=& $read 'traceCORE/edition.json';$ed=$(if($edT){Get-TcDrvJsonText $edT}else{$null})
        foreach($rel in @($byRel.Keys | Sort-Object)){
            $isRoot=$false;foreach($n in $script:TcDrvRootItems){if(($n.EndsWith('/') -and $rel.StartsWith($n)) -or $rel -eq $n){$isRoot=$true}}
            if(-not $isRoot){if(-not $rel.StartsWith('traceCORE/')){continue};if(Test-TcDrvKeep $rel.Substring(10)){if($rel -ne 'traceCORE/versions/components.json'){continue}}}
            $items.Add([pscustomobject]@{Rel=$rel;Size=[long]$byRel[$rel].Length;Path='';Entry=$byRel[$rel].FullName;Expect=$(if($map.ContainsKey($rel)){$map[$rel]}else{''})})
        }
    }finally{$za.Dispose()}
    $edition=[string](Get-TcDrvP $ed 'Edition' '');$mEd=[string](Get-TcDrvP $v 'Edition' '')
    if($mEd -and $edition -and $mEd -ne $edition.ToLowerInvariant()){throw ('The signed manifest is for the '+$mEd+' edition but the ZIP holds '+$edition+'.')}
    return [pscustomobject]@{Kind='zip';Path=$Zip;Sha256=$zsha;Version=[string](Get-TcDrvP $ed 'Version' '');Edition=$edition;KeyId=[string](Get-TcDrvP $v 'KeyId' '');Items=$items.ToArray();Platforms=@(Get-TcDrvSourcePlatforms $items.ToArray())}
}
function Test-TcDrvSignedManifest {
    param([string]$Manifest,[string]$Signature)
    $key=Join-TcDrvPath (Get-TcDrvProgramRoot) 'addons/update-key.json'
    if(Get-Command Invoke-TcMailEngine -ErrorAction SilentlyContinue){return (Get-TcDrvJsonText ([string](Invoke-TcMailEngine -Arguments @('verify-manifest','--in',$Manifest,'--out',$Signature,'--report',$key) -TimeoutSec 60)))}
    throw 'The signature checker is not available.'
}

# ---------------------------------------------------------------- disks on this computer
function ConvertFrom-TcPlist {
    # Apple XML property list -> hashtables, arrays, strings, numbers, booleans
    param($Node)
    if($Node -is [xml]){return (ConvertFrom-TcPlist $Node.DocumentElement)}
    switch($Node.LocalName){
        'plist' {foreach($c in $Node.ChildNodes){if($c.NodeType -eq 'Element'){return (ConvertFrom-TcPlist $c)}};return $null}
        'dict' {$h=@{};$k=$null;foreach($c in $Node.ChildNodes){if($c.NodeType -ne 'Element'){continue};if($c.LocalName -eq 'key'){$k=$c.InnerText}else{$h[$k]=(ConvertFrom-TcPlist $c)}};return $h}
        'array' {$a=New-Object 'System.Collections.Generic.List[object]';foreach($c in $Node.ChildNodes){if($c.NodeType -eq 'Element'){$a.Add((ConvertFrom-TcPlist $c))}};return ,($a.ToArray())}
        'integer' {return [long]$Node.InnerText}
        'real' {return [double]$Node.InnerText}
        'true' {return $true}
        'false' {return $false}
        default {return [string]$Node.InnerText}
    }
}
function New-TcDrvDisk {
    param([string]$Id,[string]$Model,[string]$Serial,[double]$Size,[string]$Bus,[bool]$Removable,[bool]$System,[bool]$ReadOnly,$Parts)
    return [pscustomobject]@{Id=$Id;Model=$Model.Trim();Serial=$Serial.Trim();SizeBytes=$Size;Bus=$Bus;Removable=$Removable;System=$System;ReadOnly=$ReadOnly;Partitions=@($Parts)}
}
function New-TcDrvPart {param([string]$Dev,[string]$Mount,[string]$Label,[string]$Fs,[double]$Size,[double]$Free,[bool]$ReadOnly) return [pscustomobject]@{Device=$Dev;Mount=$Mount;Label=$Label;FileSystem=$Fs;SizeBytes=$Size;FreeBytes=$Free;ReadOnly=$ReadOnly}}
function ConvertFrom-TcLsblk {
    # lsblk -J -b -o NAME,PATH,SIZE,TYPE,TRAN,RM,HOTPLUG,RO,MODEL,SERIAL,FSTYPE,LABEL,MOUNTPOINT,FSAVAIL
    param([string]$Json,[switch]$AllowLoop)
    $j=Get-TcDrvJsonText $Json;$out=@()
    $flag={param($v) $s=([string]$v).ToLowerInvariant();return ($s -eq 'true' -or $s -eq '1')}
    foreach($d in @(Get-TcDrvP $j 'blockdevices' @())){
        $type=[string](Get-TcDrvP $d 'type' '');if($type -ne 'disk' -and -not ($AllowLoop -and $type -eq 'loop')){continue}
        $parts=New-Object 'System.Collections.Generic.List[object]';$sys=$false
        $walk=$null;$walk={param($n) foreach($c in @(Get-TcDrvP $n 'children' @())){$mp=[string](Get-TcDrvP $c 'mountpoint' '');if($mp -in @('/','/boot','/boot/efi','/usr','/var','[SWAP]')){$Script:__tcSys=$true}
            if([string](Get-TcDrvP $c 'fstype' '') -or $mp){$parts.Add((New-TcDrvPart ([string](Get-TcDrvP $c 'path' ('/dev/'+[string](Get-TcDrvP $c 'name' '')))) $mp ([string](Get-TcDrvP $c 'label' '')) ([string](Get-TcDrvP $c 'fstype' '')) ([double](Get-TcDrvP $c 'size' 0)) ([double](Get-TcDrvP $c 'fsavail' 0)) (& $flag (Get-TcDrvP $c 'ro' $false))))}
            & $walk $c}}
        $Script:__tcSys=$false;& $walk $d;$sys=$Script:__tcSys
        $mp0=[string](Get-TcDrvP $d 'mountpoint' '');if($mp0 -in @('/','/boot')){$sys=$true}
        if([string](Get-TcDrvP $d 'fstype' '') -or $mp0){$parts.Add((New-TcDrvPart ([string](Get-TcDrvP $d 'path' '')) $mp0 ([string](Get-TcDrvP $d 'label' '')) ([string](Get-TcDrvP $d 'fstype' '')) ([double](Get-TcDrvP $d 'size' 0)) ([double](Get-TcDrvP $d 'fsavail' 0)) (& $flag (Get-TcDrvP $d 'ro' $false))))}
        $tran=[string](Get-TcDrvP $d 'tran' '');$rem=($tran -eq 'usb' -or $tran -eq 'mmc' -or (& $flag (Get-TcDrvP $d 'rm' $false)) -or (& $flag (Get-TcDrvP $d 'hotplug' $false)) -or ($AllowLoop -and $type -eq 'loop'))
        $out+=New-TcDrvDisk ([string](Get-TcDrvP $d 'path' ('/dev/'+[string](Get-TcDrvP $d 'name' '')))) ([string](Get-TcDrvP $d 'model' '')) ([string](Get-TcDrvP $d 'serial' '')) ([double](Get-TcDrvP $d 'size' 0)) $(if($tran){$tran.ToUpperInvariant()}else{$type}) $rem $sys (& $flag (Get-TcDrvP $d 'ro' $false)) $parts.ToArray()
    }
    return $out
}
function ConvertFrom-TcDiskutil {
    # $List: diskutil list -plist external physical; $Info: hashtable id -> diskutil info -plist <id> (text); $Usb: system_profiler SPUSBDataType -json (text, optional)
    param([string]$List,[hashtable]$Info,[string]$Usb)
    $l=ConvertFrom-TcPlist ([xml]$List);$serials=@{}
    if($Usb){try{$u=Get-TcDrvJsonText $Usb;$walk=$null;$walk={param($n,$ser) foreach($x in @($n)){if($null -eq $x){continue};$s=[string](Get-TcDrvP $x 'serial_num' $ser);foreach($m in @(Get-TcDrvP $x 'Media' @())){$b=[string](Get-TcDrvP $m 'bsd_name' '');if($b){$serials[$b]=$s}};& $walk @(Get-TcDrvP $x '_items' @()) $s}};& $walk @(Get-TcDrvP $u 'SPUSBDataType' @()) ''}catch{}}
    $out=@()
    foreach($d in @($l['AllDisksAndPartitions'])){
        $id=[string]$d['DeviceIdentifier'];$di=$(if($Info.ContainsKey($id)){ConvertFrom-TcPlist ([xml]$Info[$id])}else{@{}})
        $parts=@()
        foreach($p in @(@($d['Partitions'])+@($d['APFSVolumes']))){
            if($null -eq $p){continue};$pid2=[string]$p['DeviceIdentifier'];$pi=$(if($Info.ContainsKey($pid2)){ConvertFrom-TcPlist ([xml]$Info[$pid2])}else{@{}})
            $mp=[string]$(if($p.ContainsKey('MountPoint')){$p['MountPoint']}else{Get-TcDrvP $pi 'MountPoint' ''})
            $fs=[string](Get-TcDrvP $pi 'FilesystemType' (Get-TcDrvP $p 'Content' ''))
            $free=[double](Get-TcDrvP $pi 'FreeSpace' (Get-TcDrvP $pi 'APFSContainerFree' 0))
            $parts+=New-TcDrvPart ('/dev/'+$pid2) $mp ([string](Get-TcDrvP $p 'VolumeName' (Get-TcDrvP $pi 'VolumeName' ''))) $fs ([double](Get-TcDrvP $p 'Size' 0)) $free (-not [bool](Get-TcDrvP $pi 'WritableVolume' $true))
        }
        $internal=[bool](Get-TcDrvP $di 'Internal' $false);$bus=[string](Get-TcDrvP $di 'BusProtocol' '')
        $rem=(-not $internal) -or [bool](Get-TcDrvP $di 'Removable' $false) -or [bool](Get-TcDrvP $di 'RemovableMedia' $false)
        $out+=New-TcDrvDisk ('/dev/'+$id) ([string](Get-TcDrvP $di 'MediaName' '')) $(if($serials.ContainsKey($id)){[string]$serials[$id]}else{''}) ([double](Get-TcDrvP $d 'Size' (Get-TcDrvP $di 'Size' 0))) $bus $rem $internal (-not [bool](Get-TcDrvP $di 'WritableMedia' $true)) $parts
    }
    return $out
}
function ConvertFrom-TcWinDisks {
    # Get-Disk, Get-Partition and Get-Volume objects (or the same as JSON in tests)
    param($Disks,$Partitions,$Volumes)
    $out=@()
    foreach($d in @($Disks)){
        $n=[int](Get-TcDrvP $d 'Number' -1);$parts=@()
        foreach($p in @($Partitions | Where-Object {[int](Get-TcDrvP $_ 'DiskNumber' -2) -eq $n})){
            $l=[string](Get-TcDrvP $p 'DriveLetter' '');if($l -and [int][char]$l[0] -eq 0){$l=''}
            $v=$null;if($l){$v=@($Volumes | Where-Object {[string](Get-TcDrvP $_ 'DriveLetter' '') -eq $l})[0]}
            $parts+=New-TcDrvPart ('disk'+$n+'p'+[string](Get-TcDrvP $p 'PartitionNumber' '')) $(if($l){$l+':\'}else{''}) ([string](Get-TcDrvP $v 'FileSystemLabel' '')) ([string](Get-TcDrvP $v 'FileSystem' '')) ([double](Get-TcDrvP $p 'Size' 0)) ([double](Get-TcDrvP $v 'SizeRemaining' 0)) $false
        }
        $bus=[string](Get-TcDrvP $d 'BusType' '')
        $out+=New-TcDrvDisk ([string]$n) ([string](Get-TcDrvP $d 'FriendlyName' '')) ([string](Get-TcDrvP $d 'SerialNumber' '')) ([double](Get-TcDrvP $d 'Size' 0)) $bus ($bus -in @('USB','SD','MMC')) ([bool](Get-TcDrvP $d 'IsSystem' $false) -or [bool](Get-TcDrvP $d 'IsBoot' $false)) ([bool](Get-TcDrvP $d 'IsReadOnly' $false)) $parts
    }
    return $out
}
function Get-TcDrvDisks {
    if($env:TC_DRIVE_TEST -eq '1' -and $env:TC_DRIVE_FIXTURE){return @((Read-TcDrvJson $env:TC_DRIVE_FIXTURE).Disks)}
    switch(Get-TcDrvOs){
        'windows' {return @(ConvertFrom-TcWinDisks @(Get-Disk) @(Get-Partition -ErrorAction SilentlyContinue) @(Get-Volume -ErrorAction SilentlyContinue))}
        'linux' {$t=(& lsblk -J -b -o NAME,PATH,SIZE,TYPE,TRAN,RM,HOTPLUG,RO,MODEL,SERIAL,FSTYPE,LABEL,MOUNTPOINT,FSAVAIL 2>$null) -join "`n";if(-not $t){return @()};return @(ConvertFrom-TcLsblk $t -AllowLoop:($env:TC_DRIVE_TEST -eq '1' -and $env:TC_DRIVE_ALLOW_LOOP -eq '1'))}
        'macos' {
            $list=(& diskutil list -plist external physical 2>$null) -join "`n";if(-not $list){return @()}
            $info=@{};$l=ConvertFrom-TcPlist ([xml]$list)
            foreach($d in @($l['AllDisksAndPartitions'])){foreach($id in @(@([string]$d['DeviceIdentifier'])+@(@(@($d['Partitions'])+@($d['APFSVolumes'])) | Where-Object {$null -ne $_} | ForEach-Object {[string]$_['DeviceIdentifier']}))){$info[$id]=(& diskutil info -plist $id 2>$null) -join "`n"}}
            $usb='';try{$usb=(& system_profiler SPUSBDataType -json 2>$null) -join "`n"}catch{}
            return @(ConvertFrom-TcDiskutil $list $info $usb)
        }
    }
    return @()
}
function Get-TcDrvMountOf {
    # the partition mount that holds a path (longest match)
    param($Disks,[string]$Path)
    $best=$null;$bl=-1;$p=$Path.Replace('\','/').TrimEnd('/')+'/'
    foreach($d in @($Disks)){foreach($pt in @($d.Partitions)){$m=([string]$pt.Mount).Replace('\','/').TrimEnd('/')+'/';if([string]$pt.Mount -and $p.StartsWith($m,[StringComparison]::OrdinalIgnoreCase) -and $m.Length -gt $bl){$best=[pscustomobject]@{Disk=$d;Part=$pt};$bl=$m.Length}}}
    return $best
}
function Get-TcDrvPartInfo {
    # what is on a mounted partition: traceCORE (version, edition, cases), a computer's operating system, the old flat layout
    param([string]$Mount)
    $r=[pscustomobject]@{TraceCore=$false;Version='';Edition='';Cases=0;OldLayout=$false;Os='';Pending=''}
    if(-not $Mount -or -not (Test-Path -LiteralPath $Mount)){return $r}
    $ed=Join-Path (Join-Path $Mount 'traceCORE') 'edition.json'
    if(Test-Path -LiteralPath $ed){$e=Get-TcDrvEdition (Join-Path $Mount 'traceCORE');$r.TraceCore=$true;$r.Version=$e.Version;$r.Edition=$e.Edition}
    elseif((Test-Path -LiteralPath (Join-Path $Mount 'UI-Bridge.ps1')) -or (Test-Path -LiteralPath (Join-Path $Mount 'Start-Menu.ps1'))){$r.TraceCore=$true;$r.OldLayout=$true;$r.Version='before 7.2'}
    $cr=Join-Path $Mount 'Cases';if(Test-Path -LiteralPath $cr){$r.Cases=@(Get-ChildItem -LiteralPath $cr -Directory -ErrorAction SilentlyContinue | ForEach-Object {Get-ChildItem -LiteralPath $_.FullName -Directory -ErrorAction SilentlyContinue} | Where-Object {Test-Path -LiteralPath (Join-Path $_.FullName 'case.json')}).Count}
    foreach($o in @(@('Windows','Windows\System32\config\SOFTWARE'),@('macOS','System/Library/CoreServices/SystemVersion.plist'),@('Linux','etc/os-release'))){if(Test-Path -LiteralPath (Join-TcDrvPath $Mount ($o[1].Replace('\','/')))){$r.Os=$o[0];break}}
    $j=Join-TcDrvPath $Mount 'traceCORE/.staging/switch.json';if(Test-Path -LiteralPath $j){$r.Pending='switch'}elseif(Test-Path -LiteralPath (Join-TcDrvPath $Mount 'traceCORE/.staging/new')){$r.Pending='copy'}
    return $r
}
function Get-TcDrvFsNote {
    param([string]$Fs)
    if(-not $Fs){return ''}
    switch -Regex ($Fs.ToLowerInvariant()){
        '^exfat$' {return ''}
        '^(fat32|vfat|msdos|fat)$' {return 'FAT32 cannot hold files over 4 GB, so large evidence (disk images, memory) would not fit; fine for the program and small cases.'}
        '^ntfs$' {return 'NTFS: a Mac can read this drive but not save cases to it. exFAT works on Windows, Mac and Linux.'}
        '^(apfs|hfs\+?|hfs)$' {return 'Mac format: Windows cannot read this drive. exFAT works on Windows, Mac and Linux.'}
        '^(ext[234]|btrfs|xfs)$' {return 'Linux format: Windows and Mac cannot read this drive. exFAT works on all three.'}
        default {return ($Fs+': not checked with traceCORE. exFAT works on Windows, Mac and Linux.')}
    }
}
function Get-TcDrvTargets {
    # every removable disk with what traceCORE may do with it: Copy (per mounted partition) and Prepare (whole disk)
    param($Disks)
    $data=Get-TcDrvDataRoot;$run=Get-TcDrvMountOf $Disks $data
    $out=@()
    foreach($d in @($Disks)){
        if([bool]$d.System -or -not [bool]$d.Removable){continue}
        $why='';if($null -ne $run -and $run.Disk.Id -eq $d.Id){$why='traceCORE is running from it'}elseif([bool]$d.ReadOnly){$why='read-only (write blocker?): treated as evidence'}
        $infos=@{};$hasTc=$false;$os='';$cases=0
        foreach($p in @($d.Partitions)){if([string]$p.Mount){$i=Get-TcDrvPartInfo ([string]$p.Mount);$infos[[string]$p.Mount]=$i;if($i.TraceCore){$hasTc=$true};if($i.Os){$os=$i.Os};$cases+=$i.Cases}}
        if(-not $why -and $os){$why=('holds '+$os+': looks like a computer''s disk or evidence')}
        $copy=@()
        foreach($p in @($d.Partitions)){
            if(-not [string]$p.Mount){continue};$i=$infos[[string]$p.Mount]
            $pw=$why;if(-not $pw -and [bool]$p.ReadOnly){$pw='mounted read-only'};if(-not $pw -and $i.OldLayout){$pw='has traceCORE from before 7.2: use Prepare a new drive or update it with that version''s tools first'}
            $copy+=[pscustomobject]@{Mount=[string]$p.Mount;Label=[string]$p.Label;FileSystem=[string]$p.FileSystem;FreeBytes=[double]$p.FreeBytes;SizeBytes=[double]$p.SizeBytes;Info=$i;NotOffered=$pw;FsNote=(Get-TcDrvFsNote ([string]$p.FileSystem))}
        }
        $pwhy=$why;if(-not $pwhy -and $hasTc){$pwhy=('has traceCORE'+$(if($cases){' and '+$cases+' case'+$(if($cases -ne 1){'s'}else{''})}else{''})+': use Copy traceCORE to a drive instead')}
        $out+=[pscustomobject]@{Disk=$d;Copy=$copy;PrepareNotOffered=$pwhy;Confirm=(Get-TcDrvConfirmText $d)}
    }
    return $out
}

# ---------------------------------------------------------------- the plan
function Compare-TcDrvVersion {param([string]$A,[string]$B) try{return ([version]($A -replace '[^0-9.].*$','')).CompareTo([version]($B -replace '[^0-9.].*$',''))}catch{return [string]::Compare($A,$B)}}
function Get-TcDrvPlan {
    param($Source,[string]$Mount,[string[]]$Platforms,$Target)
    $problems=@();$warn=@()
    $avail=@($Source.Platforms | ForEach-Object {$_.Id});$sel=@($Platforms | Where-Object {$avail -contains $_});if($avail -contains 'windows-x64' -and $sel -notcontains 'windows-x64'){$sel+='windows-x64'}
    if(-not $sel.Count){$problems+='Choose at least one platform.'}
    $items=@($Source.Items | Where-Object {Test-TcDrvWanted $_.Rel $sel});$need=[long]0;foreach($i in $items){$need+=$i.Size}
    $i=Get-TcDrvPartInfo $Mount;$free=[double](Get-TcDrvP $Target 'FreeBytes' 0)
    $action=$(if(-not $i.TraceCore){'new'}else{$c=Compare-TcDrvVersion $Source.Version $i.Version;if($c -gt 0){'update'}elseif($c -eq 0){'repair'}else{'older'}})
    if($action -eq 'older'){$problems+=('This drive has a newer traceCORE ('+$i.Version+'). To go back, use Earlier versions on that drive.')}
    if($i.TraceCore -and $i.Edition -and $Source.Edition -and $i.Edition -ne $Source.Edition){$problems+=('This drive has the '+$i.Edition+' edition and the copy is '+$Source.Edition+'. Editions are never mixed on one drive.')}
    if(-not [string](Get-TcDrvP $Target 'Mount' '')){$problems+='The drive is not mounted.'}
    $nb=[string](Get-TcDrvP $Target 'NotOffered' '');if($nb){$problems+=('Not offered: '+$nb+'.')}
    $margin=[long]64MB;$needed=$need+$margin
    # a staging copy left by an interrupted run counts towards what is already there
    if($free -lt $needed -and -not $i.Pending){$problems+=('Not enough space: '+(Format-TcDrvSize $needed)+' needed, '+(Format-TcDrvSize $free)+' free.')}
    $fn=[string](Get-TcDrvP $Target 'FsNote' '');if($fn){$warn+=$fn}
    if($i.Pending -eq 'switch'){$warn+='A copy to this drive was interrupted while switching over; this copy finishes it first.'}elseif($i.Pending -eq 'copy'){$warn+='A copy to this drive was interrupted; files already copied and checked are reused.'}
    $kept=@();if($i.Cases){$kept+=('Cases ('+$i.Cases+')')};foreach($n in @('Reports','case')){if(Test-Path -LiteralPath (Join-Path $Mount $n)){$kept+=$(if($n -eq 'case'){'case'+[IO.Path]::DirectorySeparatorChar+' files'}else{$n})}}
    $app=Join-Path $Mount 'traceCORE';foreach($n in @('settings.json','config')){if(Test-Path -LiteralPath (Join-Path $app $n)){$kept+=$(if($n -eq 'config'){'saved keys and sign-ins (encrypted)'}else{$n})}}
    return [pscustomobject]@{Ok=(-not $problems.Count);Problems=$problems;Warnings=$warn;Action=$action;From=$i.Version;To=$Source.Version;Edition=$Source.Edition;Platforms=$sel;Files=$items.Count;NeededBytes=$needed;FreeBytes=$free;Kept=$kept;KeepVersion=$(if($action -eq 'update'){$i.Version}else{''});Mount=$Mount}
}

# ---------------------------------------------------------------- the copy (runs in the worker)
function Get-TcDrvSnapshot {
    # names, sizes and times of what must not change; SHA-256 of the drive's own settings and keys
    param([string]$Mount)
    $h=@{}
    foreach($n in @('Cases','Reports','case')){$p=Join-Path $Mount $n;if(Test-Path -LiteralPath $p){foreach($f in @(Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue)){$r=$f.FullName.Substring($Mount.TrimEnd('\','/').Length).TrimStart('\','/').Replace('\','/');if($r.StartsWith('Reports/_drive/')){continue};$h[$r]=([string]$f.Length+'|'+$f.LastWriteTimeUtc.Ticks)}}}
    $app=Join-Path $Mount 'traceCORE'
    if(Test-Path -LiteralPath $app){foreach($f in @(Get-ChildItem -LiteralPath $app -Recurse -File -Force -ErrorAction SilentlyContinue)){$ar=$f.FullName.Substring($app.Length).TrimStart('\','/').Replace('\','/');if($ar -eq 'settings.json' -or $ar.StartsWith('config/')){$h['traceCORE/'+$ar]=('sha256:'+(Get-TcDrvSha $f.FullName))}}}
    return $h
}
function Compare-TcDrvSnapshot {
    param([hashtable]$Before,[hashtable]$After)
    $d=@();foreach($k in $Before.Keys){if(-not $After.ContainsKey($k)){$d+=('missing: '+$k)}elseif($After[$k] -ne $Before[$k]){$d+=('changed: '+$k)}};foreach($k in $After.Keys){if(-not $Before.ContainsKey($k)){$d+=('added: '+$k)}}
    return $d
}
function Copy-TcDrvStream {
    # copies with SHA-256 on the way through and a flush to the device; returns the hash
    param($In,[string]$To,[scriptblock]$Tick)
    $dir=Split-Path $To -Parent;if(-not (Test-Path -LiteralPath $dir)){[void](New-Item -ItemType Directory -Force -Path $dir)}
    $sha=[Security.Cryptography.SHA256]::Create();$out=New-Object IO.FileStream($To,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::None,1048576)
    try{$buf=New-Object byte[] 1048576;while(($n=$In.Read($buf,0,$buf.Length)) -gt 0){[void]$sha.TransformBlock($buf,0,$n,$null,0);$out.Write($buf,0,$n);if($Tick){& $Tick $n}};[void]$sha.TransformFinalBlock($buf,0,0);$out.Flush($true)}finally{$out.Dispose()}
    return ([BitConverter]::ToString($sha.Hash)).Replace('-','').ToLowerInvariant()
}
function Invoke-TcDrvMoves {
    # carries out (or finishes) the moves listed in a journal; each move is skipped when it already happened
    param([string]$Journal)
    $j=Read-TcDrvJson $Journal;if($null -eq $j){return 0}
    $done=0
    foreach($m in @($j.Moves)){
        $from=[string]$m.From;$to=[string]$m.To
        if(Test-Path -LiteralPath $from){
            if(Test-Path -LiteralPath $to){if([bool](Get-TcDrvP $m 'Replace' $false)){Remove-Item -LiteralPath $to -Recurse -Force}else{throw ('Cannot move '+$from+': '+$to+' is already there.')}}
            $pd=Split-Path $to -Parent;if(-not (Test-Path -LiteralPath $pd)){[void](New-Item -ItemType Directory -Force -Path $pd)}
            Move-Item -LiteralPath $from -Destination $to
        }
        $done++
    }
    return $done
}
function Remove-TcDrvEmptyDirs {param([string]$Dir) if(-not (Test-Path -LiteralPath $Dir)){return};foreach($d in @(Get-ChildItem -LiteralPath $Dir -Recurse -Directory -Force -ErrorAction SilentlyContinue | Sort-Object {$_.FullName.Length} -Descending)){if(-not @(Get-ChildItem -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue).Count){Remove-Item -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue}}}
function Get-TcDrvProgramFiles {
    # the program files at a drive (or a kept version folder): what the drive's own manifest lists, plus launchers and unlisted program folders
    param([string]$Root)
    $app=Join-Path $Root 'traceCORE';$out=New-Object 'System.Collections.Generic.List[string]'
    foreach($n in $script:TcDrvRootItems){$p=Join-TcDrvPath $Root $n.TrimEnd('/');if($n.EndsWith('/')){if(Test-Path -LiteralPath $p -PathType Container){$out.Add($n.TrimEnd('/'))}}elseif(Test-Path -LiteralPath $p -PathType Leaf){$out.Add($n)}}
    if(-not (Test-Path -LiteralPath $app)){return $out.ToArray()}
    $map=@{};$pk=Read-TcDrvJson (Join-Path $app 'PACKAGE-SHA256.json');if($null -ne $pk){foreach($p in $pk.PSObject.Properties){$map[$p.Name.Replace('\','/')]=1}}
    foreach($f in @(Get-ChildItem -LiteralPath $app -Recurse -File -Force -ErrorAction SilentlyContinue)){
        $ar=$f.FullName.Substring($app.Length).TrimStart('\','/').Replace('\','/')
        if(Test-TcDrvKeep $ar){continue}
        if($map.ContainsKey($ar) -or $ar -eq 'PACKAGE-SHA256.json' -or (Test-TcDrvStartsWith $ar $script:TcDrvNoManifest) -or $ar -eq 'tools/Windows-Forensic-Tools-Bundle.zip'){$out.Add('traceCORE/'+$ar)}
    }
    return $out.ToArray()
}
function Invoke-TcDrvCopy {
    # $Req: Source (drive|zip), SourcePath, Mount, Platforms, Identity (disk id/serial/size as planned); $Job: folder for progress/stop
    param($Req,[string]$Job)
    $prog=Join-Path $Job 'progress.json';$stop=Join-Path $Job 'stop'
    $steps=New-Object 'System.Collections.Generic.List[object]'
    $say={param([string]$Step,[double]$Pct,[string]$Text) Write-TcDrvJson ([pscustomobject]@{Step=$Step;Pct=[math]::Round($Pct,1);Text=$Text;Steps=$steps.ToArray();Done=$false;At=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()}) $prog}
    $chk={if(Test-Path -LiteralPath $stop){throw 'Stopped. The drive still starts the version it had; the next copy reuses what was already copied and checked.'}}
    $mount=[string]$Req.Mount;$sw=[Diagnostics.Stopwatch]::StartNew()
    & $say 'source' 0 'Checking what is being copied'
    $src=$(if([string]$Req.Source -eq 'zip'){Get-TcDrvSourceFromZip ([string]$Req.SourcePath)}else{Get-TcDrvSourceFromDrive ([string]$Req.SourcePath)})
    $disks=@(Get-TcDrvDisks);$t=@(Get-TcDrvTargets $disks | ForEach-Object {$tg=$_;$_.Copy | Where-Object {$_.Mount -eq $mount} | ForEach-Object {[pscustomobject]@{T=$tg;C=$_}}})
    if(-not $t.Count){throw 'The drive is no longer there.'}
    $id=$Req.Identity;$dk=$t[0].T.Disk
    if([string]$dk.Id -ne [string]$id.Id -or [string]$dk.Serial -ne [string]$id.Serial -or [double]$dk.SizeBytes -ne [double]$id.SizeBytes){throw 'The drive at '+$mount+' is not the one that was chosen (its identity changed). Nothing was written.'}
    $plan=Get-TcDrvPlan $src $mount @($Req.Platforms) $t[0].C
    $nm=$(if($mount -match '^[A-Za-z]:\\?$'){$mount.Substring(0,2)}elseif([string]$t[0].C.Label){[string]$t[0].C.Label}else{Split-Path $mount -Leaf})
    if(-not $plan.Ok){throw ($plan.Problems -join ' ')}
    $steps.Add([pscustomobject]@{Name='Checked what''s being copied';Detail=$(if($src.Kind -eq 'zip'){'release ZIP, manifest signature valid ('+$src.KeyId+') '+[char]0x00B7+' '+$plan.Files+' files'}else{'this drive, '+$src.Version+' '+$src.Edition+' '+[char]0x00B7+' '+$plan.Files+' files'})})
    $before=Get-TcDrvSnapshot $mount
    $app=Join-Path $mount 'traceCORE';$stg=Join-Path (Join-Path $app '.staging') 'new';$jr=Join-Path (Join-Path $app '.staging') 'switch.json'
    # an earlier switch that was cut off: finish it first
    if(Test-Path -LiteralPath $jr){& $say 'switch' 2 'Finishing an earlier interrupted switch';[void](Invoke-TcDrvMoves $jr);Remove-Item -LiteralPath $jr -Force;Remove-TcDrvEmptyDirs (Join-Path $app '.staging')}
    $items=@($src.Items | Where-Object {Test-TcDrvWanted $_.Rel $plan.Platforms});$total=[long]0;foreach($i in $items){$total+=$i.Size};$script:__tcDone=[long]0;$script:__tcLast=[DateTime]::UtcNow
    $tick={param($n) $script:__tcDone+=$n;if(([DateTime]::UtcNow-$script:__tcLast).TotalMilliseconds -gt 700){$script:__tcLast=[DateTime]::UtcNow;& $say 'copy' (5+80*$script:__tcDone/[math]::Max([long]1,[long]$total)) ('Copying '+(Format-TcDrvSize $script:__tcDone)+' of '+(Format-TcDrvSize $total))}}
    $za=$null;if($src.Kind -eq 'zip'){Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem -ErrorAction SilentlyContinue;$za=[IO.Compression.ZipFile]::OpenRead($src.Path)}
    $hashes=@{};$updated=0;$bad=@();$reused=0
    try{
        foreach($i in $items){
            & $chk;$to=Join-TcDrvPath $stg $i.Rel
            if(Test-Path -LiteralPath $to){$fi=Get-Item -LiteralPath $to -Force;if($fi.Length -eq $i.Size -and $i.Expect -and (Get-TcDrvSha $to) -eq $i.Expect){$hashes[$i.Rel]=$i.Expect;$script:__tcDone+=$i.Size;$reused++;continue}}
            $in=$(if($za){$za.GetEntry($i.Entry).Open()}else{[IO.File]::OpenRead($i.Path)})
            try{$h=Copy-TcDrvStream $in $to $tick}finally{$in.Dispose()}
            if($i.Expect -and $h -ne $i.Expect){if(Test-TcDrvStartsWith ($i.Rel -replace '^traceCORE/','') $script:TcDrvUpdatable){$updated++}else{$bad+=$i.Rel}}
            $hashes[$i.Rel]=$h
        }
    }finally{if($za){$za.Dispose()}}
    if($bad.Count){throw ('Not copied: '+$bad.Count+' program file(s) differ from the release manifest ('+(($bad | Select-Object -First 4) -join ', ')+'). Copy from a release ZIP instead.')}
    $steps.Add([pscustomobject]@{Name='Copied to a holding folder on '+$nm;Detail=('traceCORE'+[IO.Path]::DirectorySeparatorChar+'.staging '+[char]0x00B7+' '+(Format-TcDrvSize $total)+$(if($reused){' '+[char]0x00B7+' '+$reused+' already there from the interrupted copy'}else{''}))})
    & $say 'verify' 86 'Reading every file back from the drive'
    $n=0;foreach($i in $items){& $chk;$to=Join-TcDrvPath $stg $i.Rel;if(-not (Test-Path -LiteralPath $to) -or (Get-TcDrvSha $to) -ne $hashes[$i.Rel]){throw ('Read back from the drive did not match: '+$i.Rel+'. The drive may be failing; nothing was switched.')};$n++;if($n % 200 -eq 0){& $say 'verify' (86+8*$n/[math]::Max(1,$items.Count)) ('Checked '+$n+' of '+$items.Count)}}
    $steps.Add([pscustomobject]@{Name=('Read every file back from '+$nm+' and compared SHA-256');Detail=($items.Count.ToString('N0')+' of '+$items.Count.ToString('N0')+' match '+[char]0x00B7+' flushed to the drive'+$(if($updated){' '+[char]0x00B7+' '+$updated+' definition file(s) newer than the release, copied as they are'}else{''}))})
    & $chk
    # switch: old program -> versions\<old>, new program in place. Program files the old drive had that the new one also brings are kept with the old version.
    & $say 'switch' 95 'Switching over'
    $moves=New-Object 'System.Collections.Generic.List[object]'
    $old=$plan.KeepVersion;$vdir=$(if($old){Join-Path (Join-Path $app 'versions') $old}else{''})
    if($old -and (Test-Path -LiteralPath $vdir)){$vdir=$vdir+'-'+(Get-Date).ToString('yyyyMMdd-HHmmss')}
    $newSet=@{};foreach($i in $items){$newSet[$i.Rel]=1}
    if($vdir){foreach($r in @(Get-TcDrvProgramFiles $mount)){$moves.Add([pscustomobject]@{From=(Join-TcDrvPath $mount $r);To=(Join-TcDrvPath $vdir $r)})}}
    # state files at paths the new program brings (e.g. a definitions file downloaded later) go with the old version too
    $fromSet=@{};foreach($m in $moves){$fromSet[$m.From]=1}
    foreach($i in $items){$p=Join-TcDrvPath $mount $i.Rel;if((Test-Path -LiteralPath $p -PathType Leaf) -and -not $fromSet.ContainsKey($p)){if($vdir){$moves.Add([pscustomobject]@{From=$p;To=(Join-TcDrvPath $vdir $i.Rel)})}else{$moves.Add([pscustomobject]@{From=$p;To=(Join-TcDrvPath (Join-Path (Join-Path $app '.staging') 'replaced') $i.Rel)})}}}
    foreach($f in @(Get-ChildItem -LiteralPath $stg -Recurse -File -Force)){$r=$f.FullName.Substring($stg.Length).TrimStart('\','/');$moves.Add([pscustomobject]@{From=$f.FullName;To=(Join-Path $mount $r)})}
    Write-TcDrvJson ([pscustomobject]@{Kind='traceCORE switch';From=$old;To=$src.Version;Started=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Moves=$moves.ToArray()}) $jr
    [void](Invoke-TcDrvMoves $jr)
    if($vdir){Write-TcDrvJson ([pscustomobject]@{Version=$old;Edition=$src.Edition;Kept=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');By='Copy traceCORE to a drive'}) (Join-Path $vdir 'version.json')}
    # merge linked tools lists (the drive's own links stay)
    $tl=Join-Path (Join-Path $app 'addons') 'tools.local.json';if(-not (Test-Path -LiteralPath $tl)){Write-TcDrvJson ([pscustomobject]@{about='Programs linked on this drive (Settings > Components).';files=@()}) $tl}
    Remove-Item -LiteralPath $jr -Force;Remove-Item -LiteralPath (Join-Path $app '.staging') -Recurse -Force -ErrorAction SilentlyContinue
    $miss=@($items | Where-Object {-not (Test-Path -LiteralPath (Join-TcDrvPath $mount $_.Rel))} | ForEach-Object {$_.Rel});if($miss.Count){throw ('After switching, missing: '+(($miss | Select-Object -First 4) -join ', '))}
    $steps.Add([pscustomobject]@{Name=('Switched '+$nm+' to '+$src.Version);Detail=$(if($vdir){$old+' moved to traceCORE'+[IO.Path]::DirectorySeparatorChar+'versions'+[IO.Path]::DirectorySeparatorChar+(Split-Path $vdir -Leaf)}else{'new traceCORE drive'})})
    $after=Get-TcDrvSnapshot $mount;$diff=@(Compare-TcDrvSnapshot $before $after)
    $cnt={param($pfx) @($before.Keys | Where-Object {$_.StartsWith($pfx)}).Count}
    $steps.Add([pscustomobject]@{Name='Checked what must not change';Detail=$(if($diff.Count){'CHANGED: '+(($diff | Select-Object -First 3) -join '; ')}else{'Cases '+(& $cnt 'Cases/')+' files '+[char]0x00B7+' Reports '+(& $cnt 'Reports/')+' '+[char]0x00B7+$(if(& $cnt 'case/'){' case'+[IO.Path]::DirectorySeparatorChar+' '+(& $cnt 'case/')+' '+[char]0x00B7}else{''})+' settings and keys: unchanged (names, sizes and times before and after; settings and keys by SHA-256)'});Bad=[bool]$diff.Count})
    $res=[pscustomobject]@{Ok=(-not $diff.Count);Mount=$mount;Name=$nm;Version=$src.Version;Edition=$src.Edition;From=$old;Files=$items.Count;Bytes=$total;Seconds=[int]$sw.Elapsed.TotalSeconds;Source=$src.Kind;Changed=$diff;When=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Computer=$env:COMPUTERNAME}
    $log=Join-TcDrvPath $mount 'Reports/_drive/copy-log.json';$all=@();$prev=Read-TcDrvJson $log;if($null -ne $prev){$all=@($prev)};$all+=$res;Write-TcDrvJson $all $log
    Write-TcDrvJson ([pscustomobject]@{Step='done';Pct=100;Text='Done';Steps=$steps.ToArray();Done=$true;Result=$res}) $prog
    return $res
}

# ---------------------------------------------------------------- earlier versions on this drive (going back)
function Get-TcDrvVersions {
    param([string]$Root)
    $app=Join-Path $Root 'traceCORE';$vd=Join-Path $app 'versions';$cur=Get-TcDrvEdition $app
    $out=@([pscustomobject]@{Version=$cur.Version;Current=$true;Kept='';Ok=$true;Check='Running now';Folder=''})
    if(Test-Path -LiteralPath $vd){
        foreach($d in @(Get-ChildItem -LiteralPath $vd -Directory -Force | Sort-Object Name -Descending)){
            $vj=Read-TcDrvJson (Join-Path $d.FullName 'version.json');$ver=[string](Get-TcDrvP $vj 'Version' (Get-TcDrvEdition (Join-Path $d.FullName 'traceCORE')).Version)
            $pk=Read-TcDrvJson (Join-Path $d.FullName 'traceCORE\PACKAGE-SHA256.json');$ok=$true;$chk=''
            if($null -eq $pk){$ok=$false;$chk='No manifest: cannot be checked, not offered'}else{
                $bad=0;$n=0;foreach($p in $pk.PSObject.Properties){$ar=$p.Name.Replace('\','/');if((Test-TcDrvKeep $ar) -or (Test-TcDrvStartsWith $ar $script:TcDrvUpdatable)){continue};$f=Join-TcDrvPath (Join-Path $d.FullName 'traceCORE') $ar;$n++;if(-not (Test-Path -LiteralPath $f) -or (Get-TcDrvSha $f) -ne ([string]$p.Value).ToLowerInvariant()){$bad++}}
                if($bad){$ok=$false;$chk=([string]$bad+' file'+$(if($bad -ne 1){'s'}else{''})+' changed since it was kept: not offered')}else{$chk=($n.ToString('N0')+' files match its manifest')}
            }
            $out+=[pscustomobject]@{Version=$ver;Current=$false;Kept=[string](Get-TcDrvP $vj 'Kept' $d.LastWriteTime.ToString('yyyy-MM-dd'));Ok=$ok;Check=$chk;Folder=$d.Name}
        }
    }
    return $out
}
function New-TcDrvRollbackMoves {
    # current program -> versions\<current>, versions\<folder> -> in place
    param([string]$Root,[string]$Folder)
    $app=Join-Path $Root 'traceCORE';$src=Join-Path (Join-Path $app 'versions') $Folder;$cur=(Get-TcDrvEdition $app).Version
    $keep=Join-Path (Join-Path $app 'versions') $cur;if(Test-Path -LiteralPath $keep){$keep=$keep+'-'+(Get-Date).ToString('yyyyMMdd-HHmmss')}
    $moves=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in @(Get-TcDrvProgramFiles $Root)){$moves.Add([pscustomobject]@{From=(Join-TcDrvPath $Root $r);To=(Join-TcDrvPath $keep $r)})}
    foreach($r in @(Get-TcDrvProgramFiles $src)){$moves.Add([pscustomobject]@{From=(Join-TcDrvPath $src $r);To=(Join-TcDrvPath $Root $r)})}
    return [pscustomobject]@{Moves=$moves.ToArray();Keep=$keep;From=$cur;Source=$src}
}
function ConvertTo-TcDrvShQuoted {param([string]$S) return ("'"+$S.Replace("'","'\''")+"'")}
function New-TcDrvSwitchScript {
    # a script that waits for traceCORE to close, carries out the moves, logs and reopens traceCORE; runs outside the drive's program files
    param($Plan,[string]$Root,[int]$WaitPid,[string]$Os,[string]$Log,[string]$Journal)
    if($Os -eq 'windows'){
        $q={param($s) "'"+$s.Replace("'","''")+"'"}
        $L=New-Object 'System.Collections.Generic.List[string]'
        $L.Add('$ErrorActionPreference=''Stop''');$L.Add('if(-not (Test-Path -LiteralPath '+(& $q $Journal)+')){exit 0}');$L.Add('$w='+$WaitPid+';while($w -gt 0 -and (Get-Process -Id $w -ErrorAction SilentlyContinue)){Start-Sleep -Seconds 1};Start-Sleep -Seconds 2')
        $L.Add('if(-not (Test-Path -LiteralPath '+(& $q $Journal)+')){exit 0}');$L.Add('$ok=$true;$err=''''')
        $L.Add('foreach($m in @(')
        foreach($m in $Plan.Moves){$L.Add('@('+(& $q $m.From)+','+(& $q $m.To)+'),')}
        $L.Add('$null)){if(-not $m){continue};$f=$m[0];$t=$m[1];if(Test-Path -LiteralPath $f){$d=Split-Path $t -Parent;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)};$n=0;while($true){try{Move-Item -LiteralPath $f -Destination $t;break}catch{$n++;if($n -ge 30){$ok=$false;$err=$_.Exception.Message;break};Start-Sleep -Seconds 2}}};if(-not $ok){break}}')
        $L.Add('if($ok){Remove-Item -LiteralPath '+(& $q $Journal)+' -Force -ErrorAction SilentlyContinue}')
        $L.Add('$d=Split-Path '+(& $q $Log)+' -Parent;[void](New-Item -ItemType Directory -Force -Path $d);Add-Content -LiteralPath '+(& $q $Log)+' -Value ((New-Object PSObject -Property @{When=(Get-Date).ToString(''yyyy-MM-dd HH:mm:ss'');From='+(& $q $Plan.From)+';Ok=$ok;Error=$err}) | ConvertTo-Json -Compress)')
        $L.Add('$x=Join-Path '+(& $q $Root)+' ''traceCORE.exe'';if($ok -and (Test-Path -LiteralPath $x)){Start-Process -FilePath $x}')
        return ($L.ToArray() -join "`r`n")
    }
    $L=New-Object 'System.Collections.Generic.List[string]'
    $L.Add('#!/bin/sh');$L.Add('[ -f '+(ConvertTo-TcDrvShQuoted $Journal)+' ] || exit 0');$L.Add('while [ '+$WaitPid+' -gt 0 ] && kill -0 '+$WaitPid+' 2>/dev/null; do sleep 1; done; sleep 2');$L.Add('[ -f '+(ConvertTo-TcDrvShQuoted $Journal)+' ] || exit 0');$L.Add('ok=1')
    foreach($m in $Plan.Moves){$f=ConvertTo-TcDrvShQuoted $m.From;$t=ConvertTo-TcDrvShQuoted $m.To;$L.Add('if [ $ok = 1 ] && [ -e '+$f+' ]; then mkdir -p "$(dirname '+$t+')" && mv '+$f+' '+$t+' || ok=0; fi')}
    $L.Add('[ $ok = 1 ] && rm -f '+(ConvertTo-TcDrvShQuoted $Journal))
    $L.Add('mkdir -p "$(dirname '+(ConvertTo-TcDrvShQuoted $Log)+')"; printf ''{"When":"%s","From":"'+$Plan.From+'","Ok":%s}\n'' "$(date ''+%Y-%m-%d %H:%M:%S'')" "$([ $ok = 1 ] && echo true || echo false)" >> '+(ConvertTo-TcDrvShQuoted $Log))
    if($Os -eq 'macos'){$L.Add('[ $ok = 1 ] && open '+(ConvertTo-TcDrvShQuoted (Join-Path $Root 'Start traceCORE.app'))+' 2>/dev/null')}
    else{$L.Add('[ $ok = 1 ] && [ -f '+(ConvertTo-TcDrvShQuoted (Join-Path $Root 'Start-traceCORE-linux.sh'))+' ] && (bash '+(ConvertTo-TcDrvShQuoted (Join-Path $Root 'Start-traceCORE-linux.sh'))+' >/dev/null 2>&1 &)')}
    $L.Add('exit 0')
    return (($L.ToArray() -join "`n")+"`n")
}
function Get-TcDrvHostPid {
    # the window process: traceCORE closes it, then the switch can run
    if($env:TC_HOST_PID){return [int]$env:TC_HOST_PID}
    try{if((Get-TcDrvOs) -eq 'windows'){$p=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID);if($env:RAR_HOST_EXE){return [int]$p.ParentProcessId};return $PID};return [int]((& ps -o ppid= -p $PID) -join '').Trim()}catch{return 0}
}

# ---------------------------------------------------------------- prepare a new drive (experimental)
function Get-TcDrvFormatCommand {
    # what erases and sets up the disk on each system; checks the disk's identity again first
    param($Disk,[string]$Os,[string]$Label='TRACECORE')
    $mbr=([double]$Disk.SizeBytes -lt 2e12)
    switch($Os){
        'windows' {
            $n=[int]$Disk.Id
            return [pscustomobject]@{Kind='powershell-admin';Text=@(
                ('$d=Get-Disk -Number '+$n+';if($d.SerialNumber.Trim() -ne '''+([string]$Disk.Serial).Replace("'","''")+''' -or [double]$d.Size -ne '+[double]$Disk.SizeBytes+' -or $d.BusType -notin @(''USB'',''SD'',''MMC'') -or $d.IsSystem -or $d.IsBoot){throw ''The disk changed; nothing was erased.''}'),
                ('Clear-Disk -Number '+$n+' -RemoveData -RemoveOEM -Confirm:$false'),
                ('Initialize-Disk -Number '+$n+' -PartitionStyle '+$(if($mbr){'MBR'}else{'GPT'})),
                ('$p=New-Partition -DiskNumber '+$n+' -UseMaximumSize -AssignDriveLetter'),
                ('[void](Format-Volume -Partition $p -FileSystem exFAT -NewFileSystemLabel '''+$Label+''' -Confirm:$false)'),
                ('(Get-Partition -DiskNumber '+$n+' -PartitionNumber $p.PartitionNumber).DriveLetter')) -join "`r`n"}
        }
        'macos' {return [pscustomobject]@{Kind='diskutil';Args=@('eraseDisk','ExFAT',$Label,$(if($mbr){'MBR'}else{'GPT'}),[string]$Disk.Id)}}
        default {
            $dev=[string]$Disk.Id;$q=ConvertTo-TcDrvShQuoted $dev;$part=$(if($dev -match '[0-9]$'){$dev+'p1'}else{$dev+'1'})
            $t=@('set -e',
                'command -v sfdisk >/dev/null || command -v parted >/dev/null || { echo "sfdisk or parted is needed (util-linux or parted package). Nothing was erased." >&2; exit 4; }',
                'command -v mkfs.exfat >/dev/null || { echo "mkfs.exfat is needed (exfatprogs package). Nothing was erased." >&2; exit 4; }',
                ('[ "$(lsblk -dn -b -o SIZE '+$q+' | tr -d '' '')" = "'+[string][long]$Disk.SizeBytes+'" ] || { echo "The disk changed; nothing was erased." >&2; exit 3; }'),
                ('[ "$(lsblk -dn -o SERIAL '+$q+' | tr -d '' '')" = "'+(([string]$Disk.Serial) -replace '[^A-Za-z0-9._-]','')+'" ] || { echo "The disk changed; nothing was erased." >&2; exit 3; }'),
                ('for p in $(lsblk -ln -o PATH,MOUNTPOINT '+$q+' | awk ''$2!="" {print $1}''); do umount "$p"; done'),
                ('wipefs -a '+$q),
                ('if command -v sfdisk >/dev/null; then echo ''type=7'' | sfdisk --quiet --label '+$(if($mbr){'dos'}else{'gpt'})+' '+$q+'; else parted -s '+$q+' mklabel '+$(if($mbr){'msdos'}else{'gpt'})+' mkpart primary 1MiB 100%; fi'),
                ('partprobe '+$q+' 2>/dev/null || true; udevadm settle 2>/dev/null || sleep 2'),
                ('i=0; while [ ! -b '+(ConvertTo-TcDrvShQuoted $part)+' ] && [ $i -lt 20 ]; do partx -u '+$q+' 2>/dev/null || true; sleep 0.5; i=$((i+1)); done'),
                ('if [ ! -b '+(ConvertTo-TcDrvShQuoted $part)+' ] && [ -r /sys/class/block/'+(Split-Path $part -Leaf)+'/dev ]; then mknod '+(ConvertTo-TcDrvShQuoted $part)+' b $(tr '':'' '' '' < /sys/class/block/'+(Split-Path $part -Leaf)+'/dev); fi'),
                ('[ -b '+(ConvertTo-TcDrvShQuoted $part)+' ] || { echo "The new partition did not appear. Unplug the drive and plug it in again, then try again." >&2; exit 5; }'),
                ('mkfs.exfat -L '+$Label+' '+(ConvertTo-TcDrvShQuoted $part)))
            return [pscustomobject]@{Kind='sh-root';Text=($t -join "`n");Partition=$part}
        }
    }
}
function Invoke-TcDrvFormat {
    # erases the disk and returns where the new exFAT volume is mounted
    param($Disk,[string]$Os)
    if($env:TC_DRIVE_TEST -eq '1' -and $env:TC_DRIVE_FAKE_FORMAT){
        # tests: the fixture's folder stands in for the disk; emptied as a format would
        $m=$env:TC_DRIVE_FAKE_FORMAT;foreach($c in @(Get-ChildItem -LiteralPath $m -Force)){Remove-Item -LiteralPath $c.FullName -Recurse -Force};return $m
    }
    $c=Get-TcDrvFormatCommand $Disk $Os
    switch($Os){
        'windows' {
            $tmp=Join-Path ([IO.Path]::GetTempPath()) ('tc-prepare-'+[guid]::NewGuid().ToString('N'));[void](New-Item -ItemType Directory -Path $tmp)
            $ps1=Join-Path $tmp 'prepare.ps1';$out=Join-Path $tmp 'letter.txt'
            [IO.File]::WriteAllText($ps1,('$ErrorActionPreference=''Stop'';try{'+$c.Text+' | Set-Content -LiteralPath '''+$out+'''}catch{''ERROR: ''+$_.Exception.Message | Set-Content -LiteralPath '''+$out+'''}'),(New-Object Text.UTF8Encoding $false))
            try{$p=Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+$ps1+'"')) -Verb RunAs -WindowStyle Hidden -Wait -PassThru}catch{throw 'Administrator approval was not given. Nothing was erased.'}
            $r=$(if(Test-Path -LiteralPath $out){([IO.File]::ReadAllText($out)).Trim()}else{''});Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
            if(-not $r -or $r.StartsWith('ERROR: ')){throw ('Preparing the drive failed: '+$(if($r){$r.Substring(7)}else{'no result'}))}
            return ($r.Substring(0,1)+':\')
        }
        'macos' {
            $o=(& diskutil @($c.Args) 2>&1) -join "`n";if($LASTEXITCODE -ne 0){throw ('diskutil could not erase the drive: '+$o)}
            $l=(& diskutil list -plist $Disk.Id 2>$null) -join "`n";$pl=ConvertFrom-TcPlist ([xml]$l)
            foreach($d in @($pl['AllDisksAndPartitions'])){foreach($p in @($d['Partitions'])){if($p -and $p.ContainsKey('MountPoint')){return [string]$p['MountPoint']}}}
            throw 'The drive was erased but macOS did not mount it. Unplug it and plug it in again, then use Copy traceCORE to a drive.'
        }
        default {
            if(-not (Get-Command mkfs.exfat -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath '/usr/sbin/mkfs.exfat') -and -not (Test-Path -LiteralPath '/sbin/mkfs.exfat')){throw 'mkfs.exfat is not installed. Install exfatprogs (for example: sudo apt install exfatprogs), then try again. Nothing was erased.'}
            $tmp=Join-Path ([IO.Path]::GetTempPath()) ('tc-prepare-'+[guid]::NewGuid().ToString('N')+'.sh');[IO.File]::WriteAllText($tmp,$c.Text+"`n",(New-Object Text.UTF8Encoding $false))
            try{
                $isRoot=(((& id -u) -join '').Trim() -eq '0')
                $o=$(if($isRoot){(& sh $tmp 2>&1) -join "`n"}else{(& pkexec sh $tmp 2>&1) -join "`n"});$rc=$LASTEXITCODE
            }finally{Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
            if($rc -eq 126 -or $rc -eq 127){throw 'Permission was not given. Nothing was erased.'};if($rc -ne 0){throw ('Preparing the drive failed: '+$o)}
            if(Get-Command udisksctl -ErrorAction SilentlyContinue){$m=(& udisksctl mount -b $c.Partition 2>&1) -join ' ';if($m -match ' at (\S.*?)\.?$'){return $Matches[1].Trim()}}
            $mp=((& lsblk -ln -o MOUNTPOINT $c.Partition 2>$null) -join '').Trim();if($mp){return $mp}
            throw ('The drive was erased ('+$c.Partition+') but is not mounted. Mount it, then use Copy traceCORE to a drive.')
        }
    }
}

# ---------------------------------------------------------------- window commands
function Get-TcDrvJobRoot {return (Join-TcDrvPath (Get-TcDrvDataRoot) 'Reports/_drive/jobs')}
function Get-TcDrvSourceSetting {param([string]$Kind) if($Kind -eq 'zip'){$z=Read-TcDrvJson (Join-TcDrvPath (Get-TcDrvDataRoot) 'Reports/_drive/zip-source.json');if($null -eq $z){throw 'Choose the release ZIP first.'};return [string]$z.Path};return (Get-TcDrvDataRoot)}
function ConvertTo-TcDrvTargetView {
    param($T,$Plan)
    $d=$T.Disk
    return [pscustomobject]@{Id=[string]$d.Id;Model=$(if($d.Model){[string]$d.Model}else{'USB drive'});Serial=[string]$d.Serial;SizeBytes=[double]$d.SizeBytes;Size=(Get-TcDrvSizeLabel ([double]$d.SizeBytes));Bus=[string]$d.Bus;Confirm=$T.Confirm;PrepareNotOffered=[string]$T.PrepareNotOffered
        Parts=@($d.Partitions | ForEach-Object {[pscustomobject]@{Mount=[string]$_.Mount;Label=[string]$_.Label;FileSystem=[string]$_.FileSystem;Size=(Format-TcDrvSize ([double]$_.SizeBytes))}})
        Copy=@($T.Copy | ForEach-Object {[pscustomobject]@{Mount=$_.Mount;Label=$_.Label;FileSystem=$_.FileSystem;Free=(Format-TcDrvSize $_.FreeBytes);FreeBytes=$_.FreeBytes;NotOffered=$_.NotOffered;FsNote=$_.FsNote;TraceCore=$_.Info.TraceCore;Version=$_.Info.Version;Edition=$_.Info.Edition;Cases=$_.Info.Cases;Pending=$_.Info.Pending}})}
}
function Get-UiDriveSetup {
    $root=Get-TcDrvDataRoot;$ed=Get-TcDrvEdition (Get-TcDrvProgramRoot)
    $disks=@(Get-TcDrvDisks);$run=Get-TcDrvMountOf $disks $root;$targets=@(Get-TcDrvTargets $disks)
    $plats=@();try{$plats=@((Get-TcDrvSourceFromDrive $root).Platforms)}catch{}
    $zip=Read-TcDrvJson (Join-TcDrvPath $root 'Reports/_drive/zip-source.json')
    $pend=Read-TcDrvJson (Join-TcDrvPath $root 'Reports/_drive/rollback-pending.json')
    $jobs=@();$jr=Get-TcDrvJobRoot;if(Test-Path -LiteralPath $jr){foreach($j in @(Get-ChildItem -LiteralPath $jr -Directory | Sort-Object Name -Descending | Select-Object -First 1)){$p=Read-TcDrvJson (Join-Path $j.FullName 'progress.json');if($null -ne $p -and -not [bool](Get-TcDrvP $p 'Done' $false)){$jobs+=$j.Name}}}
    return [pscustomobject]@{Os=(Get-TcDrvOs);Version=$ed.Version;Edition=$ed.Edition;Running=$(if($run){[string]$run.Part.Mount}else{$root});RunningLabel=$(if($run){[string]$run.Part.Label}else{''})
        Platforms=$plats;Zip=$zip;Targets=@($targets | ForEach-Object {ConvertTo-TcDrvTargetView $_ $null});Versions=@(Get-TcDrvVersions $root);Pending=$pend;RunningJob=$(if($jobs.Count){$jobs[0]}else{''})
        Hidden='Never offered: this computer''s system disk and internal disks, the drive traceCORE is running from, read-only drives and drives holding an operating system (evidence).'}
}
function Invoke-UiDriveZip {
    param($A)
    $src=Get-TcDrvSourceFromZip ([string]$A.Path)
    $o=[pscustomobject]@{Path=$src.Path;Sha256=$src.Sha256;Version=$src.Version;Edition=$src.Edition;KeyId=$src.KeyId;Platforms=$src.Platforms;Files=$src.Items.Count;Checked=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}
    $cur=Get-TcDrvEdition (Get-TcDrvProgramRoot);if($cur.Edition -and $src.Edition -and $cur.Edition -ne $src.Edition){throw ('This ZIP is the '+$src.Edition+' edition; this drive is '+$cur.Edition+'. Use a '+$cur.Edition+' release.')}
    Write-TcDrvJson $o (Join-TcDrvPath (Get-TcDrvDataRoot) 'Reports/_drive/zip-source.json');return $o
}
function Get-TcDrvTargetFor {
    param([string]$Mount)
    $t=@(Get-TcDrvTargets @(Get-TcDrvDisks) | ForEach-Object {$tg=$_;$_.Copy | Where-Object {$_.Mount -eq $Mount} | ForEach-Object {[pscustomobject]@{T=$tg;C=$_}}})
    if(-not $t.Count){throw ('The drive at '+$Mount+' is not offered here. Plug it in again, or choose another.')};return $t[0]
}
function Invoke-UiDrivePlan {
    param($A)
    $kind=[string](Get-TcDrvP $A 'Source' 'drive');$src=$(if($kind -eq 'zip'){Get-TcDrvSourceFromZip (Get-TcDrvSourceSetting 'zip') -NoHash}else{Get-TcDrvSourceFromDrive (Get-TcDrvDataRoot)})
    $t=Get-TcDrvTargetFor ([string]$A.Mount);$p=Get-TcDrvPlan $src ([string]$A.Mount) @($A.Platforms) $t.C
    $p | Add-Member -NotePropertyName Identity -NotePropertyValue ([pscustomobject]@{Id=[string]$t.T.Disk.Id;Serial=[string]$t.T.Disk.Serial;SizeBytes=[double]$t.T.Disk.SizeBytes;Model=[string]$t.T.Disk.Model;Label=[string]$t.C.Label}) -Force
    $p | Add-Member -NotePropertyName Needed -NotePropertyValue (Format-TcDrvSize $p.NeededBytes) -Force;$p | Add-Member -NotePropertyName Free -NotePropertyValue (Format-TcDrvSize $p.FreeBytes) -Force
    return $p
}
function Start-TcDrvJob {
    param($Req)
    $jr=Get-TcDrvJobRoot;$id=(Get-Date).ToString('yyyyMMdd-HHmmss')+'-'+(Get-Random -Maximum 9999);$dir=Join-Path $jr $id;[void](New-Item -ItemType Directory -Force -Path $dir)
    Write-TcDrvJson $Req (Join-Path $dir 'request.json');Write-TcDrvJson ([pscustomobject]@{Step='start';Pct=0;Text='Starting';Steps=@();Done=$false}) (Join-Path $dir 'progress.json')
    $proc=Start-UiWorker 'Drive-Copy.ps1' @('-Job',$dir);Write-TcDrvJson ([pscustomobject]@{Pid=$proc.Id}) (Join-Path $dir 'worker.json')
    return [pscustomobject]@{Job=$id}
}
function Invoke-UiDriveCopyStart {
    param($A)
    $p=Invoke-UiDrivePlan $A;if(-not $p.Ok){throw ($p.Problems -join ' ')}
    $kind=[string](Get-TcDrvP $A 'Source' 'drive')
    return (Start-TcDrvJob ([pscustomobject]@{Kind='copy';Source=$kind;SourcePath=(Get-TcDrvSourceSetting $kind);Mount=[string]$A.Mount;Platforms=@($p.Platforms);Identity=$p.Identity}))
}
function Get-UiDriveJob {
    param($A)
    $dir=Join-Path (Get-TcDrvJobRoot) ([string]$A.Job);if(-not (Test-Path -LiteralPath $dir)){throw 'No such copy.'}
    $p=Read-TcDrvJson (Join-Path $dir 'progress.json');$w=Read-TcDrvJson (Join-Path $dir 'worker.json')
    if($null -ne $p -and -not [bool](Get-TcDrvP $p 'Done' $false) -and $null -ne $w){$alive=$false;try{$alive=[bool](Get-Process -Id ([int]$w.Pid) -ErrorAction Stop)}catch{};if(-not $alive){$p=Read-TcDrvJson (Join-Path $dir 'progress.json');if(-not [bool](Get-TcDrvP $p 'Done' $false)){$p | Add-Member -NotePropertyName Done -NotePropertyValue $true -Force;$p | Add-Member -NotePropertyName Error -NotePropertyValue 'The copy stopped unexpectedly. The drive still starts the version it had; copy again to finish.' -Force}}}
    return $p
}
function Invoke-UiDriveJobStop {param($A) $dir=Join-Path (Get-TcDrvJobRoot) ([string]$A.Job);[IO.File]::WriteAllText((Join-Path $dir 'stop'),'stop');return [pscustomobject]@{Ok=$true}}
function Invoke-UiDriveRollback {
    param($A)
    $root=Get-TcDrvDataRoot;$v=@(Get-TcDrvVersions $root | Where-Object {-not $_.Current -and $_.Folder -eq [string]$A.Folder})
    if(-not $v.Count){throw 'That version is not on this drive.'};if(-not $v[0].Ok){throw ('That version cannot be used: '+$v[0].Check)}
    $plan=New-TcDrvRollbackMoves $root $v[0].Folder;$os=Get-TcDrvOs
    $jr=Join-TcDrvPath $root 'traceCORE/.staging/switch.json';Write-TcDrvJson ([pscustomobject]@{Kind='traceCORE switch';From=$plan.From;To=$v[0].Version;Moves=$plan.Moves}) $jr
    $log=Join-TcDrvPath $root 'Reports/_drive/rollback-log.jsonl'
    $txt=New-TcDrvSwitchScript $plan $root (Get-TcDrvHostPid) $os $log $jr
    $tmp=Join-Path ([IO.Path]::GetTempPath()) ('tc-switch-'+[guid]::NewGuid().ToString('N')+$(if($os -eq 'windows'){'.ps1'}else{'.sh'}))
    [IO.File]::WriteAllText($tmp,$txt,(New-Object Text.UTF8Encoding $false))
    $info=New-Object Diagnostics.ProcessStartInfo;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
    if($os -eq 'windows'){$info.FileName=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe';$info.Arguments='-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "'+$tmp+'"'}else{$info.FileName='/bin/sh';$info.Arguments='"'+$tmp+'"'}
    $pr=$null;if($env:TC_DRIVE_TEST -ne '1'){$pr=[Diagnostics.Process]::Start($info)}
    $o=[pscustomobject]@{To=$v[0].Version;From=$plan.From;Script=$tmp;Pid=$(if($pr){$pr.Id}else{0});Since=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}
    Write-TcDrvJson $o (Join-TcDrvPath $root 'Reports/_drive/rollback-pending.json')
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Drive' ('Going back to '+$v[0].Version+' when traceCORE closes') @{From=$plan.From}}
    return [pscustomobject]@{Ok=$true;To=$v[0].Version;Message=('Close traceCORE to finish. It switches to '+$v[0].Version+' as soon as it closes, then opens again. Cases, reports and settings stay as they are.')}
}
function Invoke-UiDriveRollbackCancel {
    $root=Get-TcDrvDataRoot;$pf=Join-TcDrvPath $root 'Reports/_drive/rollback-pending.json';$p=Read-TcDrvJson $pf
    if($null -ne $p -and [int](Get-TcDrvP $p 'Pid' 0)){try{Stop-Process -Id ([int]$p.Pid) -Force -ErrorAction Stop}catch{}}
    foreach($f in @($pf,(Join-TcDrvPath $root 'traceCORE/.staging/switch.json'))){if(Test-Path -LiteralPath $f){Remove-Item -LiteralPath $f -Force}}
    if($null -ne $p -and (Test-Path -LiteralPath ([string]$p.Script))){Remove-Item -LiteralPath ([string]$p.Script) -Force -ErrorAction SilentlyContinue}
    return [pscustomobject]@{Ok=$true}
}
function Invoke-UiDriveTidy {
    param($A)
    $root=Get-TcDrvDataRoot;$vd=Join-TcDrvPath $root 'traceCORE/versions';$n=0;$b=[double]0
    foreach($f in @($A.Folders)){$f=[string]$f;if(-not $f -or $f.Contains('/') -or $f.Contains('\') -or $f -match '^\.'){continue};$p=Join-Path $vd $f;if(Test-Path -LiteralPath $p -PathType Container){foreach($x in @(Get-ChildItem -LiteralPath $p -Recurse -File -Force)){$b+=$x.Length};Remove-Item -LiteralPath $p -Recurse -Force;$n++}}
    return [pscustomobject]@{Removed=$n;Freed=(Format-TcDrvSize $b);Versions=@(Get-TcDrvVersions $root)}
}
function Invoke-UiDrivePrepareStart {
    param($A)
    if([string](Get-TcDrvP $A 'Source' 'drive') -eq 'zip'){$src=Get-TcDrvSourceSetting 'zip'}
    $t=@(Get-TcDrvTargets @(Get-TcDrvDisks) | Where-Object {[string]$_.Disk.Id -eq [string]$A.Disk})
    if(-not $t.Count){throw 'That drive is no longer there.'};if($t[0].PrepareNotOffered){throw ('Not offered: '+$t[0].PrepareNotOffered+'.')}
    if(([string]$A.Confirm).Trim().ToUpperInvariant() -ne $t[0].Confirm.ToUpperInvariant()){throw ('Type '+$t[0].Confirm+' to confirm.')}
    $kind=[string](Get-TcDrvP $A 'Source' 'drive')
    return (Start-TcDrvJob ([pscustomobject]@{Kind='prepare';Source=$kind;SourcePath=(Get-TcDrvSourceSetting $kind);Disk=$t[0].Disk;Platforms=@($A.Platforms)}))
}
function Invoke-UiDriveEject {
    param($A)
    $m=[string]$A.Mount;$os=Get-TcDrvOs
    switch($os){
        'windows' {$sh=New-Object -ComObject Shell.Application;$sh.Namespace(17).ParseName($m.TrimEnd('\')).InvokeVerb('Eject')}
        'macos' {$o=(& diskutil eject $m 2>&1) -join ' ';if($LASTEXITCODE -ne 0){throw ('Could not eject: '+$o)}}
        default {$dev=((& findmnt -n -o SOURCE --target $m 2>$null) -join '').Trim();if(-not $dev){throw 'Could not find the drive.'};$o=(& udisksctl unmount -b $dev 2>&1) -join ' ';if($LASTEXITCODE -ne 0){throw ('Could not eject: '+$o)};$disk=((& lsblk -no PKNAME $dev 2>$null) -join '').Trim();if($disk){& udisksctl power-off -b ('/dev/'+$disk) 2>$null | Out-Null}}
    }
    return [pscustomobject]@{Ok=$true;Message=($m+' can be unplugged.')}
}
