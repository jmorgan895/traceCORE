$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase H1b: Copy traceCORE to a drive, Earlier versions, Prepare a new drive. Folders stand in for drives (a test
# disk list replaces the system's); the disk listing parsers are checked on recorded lsblk, diskutil and Get-Disk output.
# Real copies, read-back checks, switch journals, the going-back script (run with sh) and the worker are exercised.
# Formatting is checked by building each system's command (the Linux one through sh -n); nothing is erased.
# Not a test on real USB drives, Windows or a Mac.
# Args: app folder, fixtures\northwind folder.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '../fixtures/northwind')).Path})
$df=Join-Path $fx 'drive'
if(-not $env:TC_PYTHON){$env:TC_PYTHON=$(if($IsWindows){'python'}else{'/usr/bin/python3'})}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$work=Join-Path ([IO.Path]::GetTempPath()) ('tcdrv-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
$S=[IO.Path]::DirectorySeparatorChar
$rel=Join-Path $work 'release';[void](New-Item -ItemType Directory -Path $rel)
$zipFx=Join-Path $rel 'traceCORE-7.5.0-test.zip';[IO.File]::WriteAllBytes($zipFx,[Convert]::FromBase64String(([IO.File]::ReadAllText((Join-Path $df 'traceCORE-7.5.0-test.zip.b64')) -replace '\s','')))
foreach($n in @('update.json','update.json.sig')){Copy-Item (Join-Path $df $n) $rel}
try{
. (Join-Path $app 'V75-Platform.ps1')
. (Join-Path $app 'V72-Mail.ps1')
. (Join-Path $app 'V75-Drive.ps1')
function global:Get-TcPython {$env:TC_PYTHON}
function W([string]$Root,[string]$Rel,[string]$Text){$p=Join-TcDrvPath $Root $Rel;$d=Split-Path $p -Parent;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)};[IO.File]::WriteAllText($p,$Text)}
function RT([string]$Root,[string]$Rel){return [IO.File]::ReadAllText((Join-TcDrvPath $Root $Rel))}
function Expand-Fixture([string]$Zip,[string]$To){Add-Type -AssemblyName System.IO.Compression.FileSystem;$z=[IO.Compression.ZipFile]::OpenRead($Zip);try{foreach($e in $z.Entries){$r=$e.FullName.Substring($e.FullName.IndexOf('/')+1);if(-not $r -or $r.EndsWith('/')){continue};$p=Join-TcDrvPath $To $r;[void](New-Item -ItemType Directory -Force -Path (Split-Path $p -Parent));$s=$e.Open();$o=[IO.File]::Create($p);try{$s.CopyTo($o)}finally{$o.Dispose();$s.Dispose()}}}finally{$z.Dispose()}}
function New-OldDrive([string]$Root,[string]$Ver='7.4.2',[string]$Ed='Internal'){
    W $Root 'traceCORE.exe' ('old program '+$Ver);W $Root 'Start traceCORE.cmd' '@echo old';W $Root 'READ-ME.txt' ('traceCORE '+$Ver)
    W $Root 'traceCORE/edition.json' ('{"Edition":"'+$Ed+'","Version":"'+$Ver+'"}');W $Root 'traceCORE/UI-Bridge.ps1' '# old bridge';W $Root 'traceCORE/V74-Old.ps1' '# gone in 7.5';W $Root 'traceCORE/bin/helper.dll' 'old helper'
    W $Root 'traceCORE/definitions/mailintel/intel.json' '{"Version":"2026.10.01"}'
    $pk=[ordered]@{};foreach($r in @('edition.json','UI-Bridge.ps1','V74-Old.ps1','bin/helper.dll','definitions/mailintel/intel.json')){$pk[$r]=Get-TcDrvSha (Join-TcDrvPath $Root ('traceCORE/'+$r))}
    W $Root 'traceCORE/PACKAGE-SHA256.json' (ConvertTo-Json $pk)
    W $Root 'traceCORE/settings.json' '{"LogDays":30,"Technician":"Example Tech"}';W $Root 'traceCORE/config/online-keys.dat' 'ENCRYPTED-PLACEHOLDER-0123456789'
    W $Root 'traceCORE/addons/tools.local.json' '{"about":"x","files":[{"path":"Tools/example.exe"}]}';W $Root 'traceCORE/definitions/packs/loldrivers.json' '{"Version":"downloaded-later"}'
    W $Root 'Cases/M1/C1/case.json' '{"Id":"C1"}';W $Root 'Cases/M1/case.json' '{"Id":"M1"}';W $Root 'Reports/run1/report.txt' 'report';W $Root 'case/statements.csv' 'Date,Amount'
}
# ---------------------------------------------------------------- the drives
$src=Join-Path $work 'src';Expand-Fixture $zipFx $src
$dst=Join-Path $work 'dst';New-OldDrive $dst
$ev=Join-Path $work 'ev';W $ev 'Windows/System32/config/SOFTWARE' 'hive'
$fat=Join-Path $work 'fat';[void](New-Item -ItemType Directory -Path $fat)
$pub=Join-Path $work 'pub';New-OldDrive $pub '7.4.2' 'Public'
$newer=Join-Path $work 'newer';New-OldDrive $newer '7.6.0'
$blank=Join-Path $work 'blank';[void](New-Item -ItemType Directory -Path $blank)
$blank2=Join-Path $work 'blank2';[void](New-Item -ItemType Directory -Path $blank2)
$prep=Join-Path $work 'prep';W $prep 'old-photos/a.jpg' 'junk'
$disk={param($id,$mount,$fs,$serial,$size,$free,[bool]$rem=$true,[bool]$sys=$false) [pscustomobject]@{Id=$id;Model='Example '+$id;Serial=$serial;SizeBytes=[double]$size;Bus='USB';Removable=$rem;System=$sys;ReadOnly=$false;Partitions=@([pscustomobject]@{Device=$id+'1';Mount=$mount;Label='TRACECORE';FileSystem=$fs;SizeBytes=[double]$size;FreeBytes=[double]$free;ReadOnly=$false})}}
$disks=@((& $disk 'sys' (Join-Path $work 'sysroot') 'ext4' 'SYS1' 512e9 300e9 $false $true),(& $disk 'src' $src 'exfat' 'SRC0001' 256e9 100e9),(& $disk 'dst' $dst 'exfat' 'EXAMPLE0004F2A' 256060514304 212e9),
    (& $disk 'ev' $ev 'ntfs' 'EV1' 1e12 5e11),(& $disk 'fat' $fat 'vfat' 'FAT1' 64e9 58e9),(& $disk 'pub' $pub 'exfat' 'PUB1' 128e9 100e9),(& $disk 'newer' $newer 'exfat' 'NEW1' 128e9 100e9),
    (& $disk 'blank' $blank 'exfat' 'BLANK1' 128e9 100e9),(& $disk 'blank2' $blank2 'exfat' 'BLANK2' 128e9 100e9),(& $disk 'tiny' (Join-Path $work 'tiny') 'exfat' 'TINY1' 1e9 1000),(& $disk 'prep' $prep 'vfat' 'EXAMPLE7781' 64023257088 41e9))
[void](New-Item -ItemType Directory -Path (Join-Path $work 'tiny'))
$fixture=Join-Path $work 'disks.json';[IO.File]::WriteAllText($fixture,(ConvertTo-Json ([pscustomobject]@{Disks=$disks}) -Depth 6))
$env:TC_DRIVE_TEST='1';$env:TC_DRIVE_FIXTURE=$fixture;$env:RAR_DATA=$src;$env:RAR_ROOT=Join-Path $src 'traceCORE'
W $src 'traceCORE/settings.json' '{"LogDays":60,"Technician":"Source Tech"}';W $src 'traceCORE/config/online-keys.dat' 'SOURCE-KEYS-NEVER-COPIED'

# ---------------------------------------------------------------- disk listings on each system
$l=@(ConvertFrom-TcLsblk ([IO.File]::ReadAllText((Join-Path $df 'lsblk.json'))))
$nv=@($l | Where-Object {$_.Id -eq '/dev/nvme0n1'});$sa=@($l | Where-Object {$_.Id -eq '/dev/sda'});$sb=@($l | Where-Object {$_.Id -eq '/dev/sdb'})
Check ($l.Count -eq 3 -and $nv[0].System -and -not $nv[0].Removable) 'Linux: loop devices left out; the disk holding / is the system disk'
Check ($sa[0].Removable -and $sa[0].Bus -eq 'USB' -and $sa[0].Serial -eq 'EXAMPLE0004F2A' -and $sa[0].Partitions[0].Mount -eq '/media/tech/TRACECORE' -and $sa[0].Partitions[0].FileSystem -eq 'exfat' -and $sa[0].Partitions[0].FreeBytes -eq 212e9) 'Linux: USB disk with its exFAT partition, mount and free space'
Check ($sb[0].Removable -and -not $sb[0].ReadOnly -and $sb[0].SizeBytes -eq 64023257088 -and $sb[0].Partitions[0].FileSystem -eq 'vfat') 'Linux: older lsblk (numbers and flags as text) read the same'
Check (@(ConvertFrom-TcLsblk ([IO.File]::ReadAllText((Join-Path $df 'lsblk.json'))) -AllowLoop).Count -eq 4) 'Linux: loop devices only when asked (tests)'
$m=@(ConvertFrom-TcDiskutil ([IO.File]::ReadAllText((Join-Path $df 'diskutil-list.plist'))) @{disk4=[IO.File]::ReadAllText((Join-Path $df 'diskutil-info-disk4.plist'));disk4s1=[IO.File]::ReadAllText((Join-Path $df 'diskutil-info-disk4s1.plist'))} ([IO.File]::ReadAllText((Join-Path $df 'sp-usb.json'))))
Check ($m.Count -eq 1 -and $m[0].Id -eq '/dev/disk4' -and $m[0].Removable -and -not $m[0].System -and $m[0].Serial -eq 'EXAMPLE0004F2A' -and $m[0].Model -eq 'SanDisk Extreme') 'macOS: external disk from diskutil, serial from system_profiler'
Check ($m[0].Partitions[0].Mount -eq '/Volumes/TRACECORE' -and $m[0].Partitions[0].FileSystem -eq 'exfat' -and $m[0].Partitions[0].FreeBytes -eq 212e9) 'macOS: partition file system and free space from diskutil info'
$wj=Get-TcDrvJsonText ([IO.File]::ReadAllText((Join-Path $df 'win-disks.json')));$w=@(ConvertFrom-TcWinDisks @($wj.Disks) @($wj.Partitions) @($wj.Volumes))
Check ($w[0].System -and -not $w[0].Removable -and $w[1].Removable -and $w[1].Serial -eq 'EXAMPLE0004F2A' -and $w[1].Partitions[0].Mount -eq 'F:\' -and $w[1].Partitions[0].FileSystem -eq 'exFAT') 'Windows: system disk, USB disk with F:\ exFAT (serial trimmed)'
Check ($w[1].Partitions.Count -eq 2 -and -not $w[1].Partitions[1].Mount -and $w[2].ReadOnly) 'Windows: a partition without a letter has no mount; a write-blocked disk is read-only'
Check ((Get-TcDrvSizeLabel 256060514304) -eq '256 GB' -and (Get-TcDrvSizeLabel 64023257088) -eq '64 GB' -and (Get-TcDrvSizeLabel 2000398934016) -eq '2 TB') 'sizes as the box says them'
Check ((Get-TcDrvConfirmText $sb[0]) -eq '64 GB 7781') 'the erase confirmation is the size and the end of the serial'

# ---------------------------------------------------------------- what is offered
$setup=Get-UiDriveSetup
$t={param($id) @($setup.Targets | Where-Object {$_.Id -eq $id})[0]}
Check (-not @($setup.Targets | Where-Object {$_.Id -eq 'sys'}).Count) 'the system disk is never listed'
Check ((& $t 'src').Copy[0].NotOffered -like '*running*' -and (& $t 'src').PrepareNotOffered -like '*running*') 'the drive traceCORE runs from: not offered'
Check ((& $t 'ev').Copy[0].NotOffered -like '*holds Windows*' -and (& $t 'ev').PrepareNotOffered -like '*holds Windows*') 'a disk with Windows on it (evidence): not offered'
Check ((& $t 'fat').Copy[0].FsNote -like 'FAT32 cannot hold files over 4 GB*' -and -not (& $t 'fat').Copy[0].NotOffered) 'FAT32: offered with the 4 GB warning'
$d0=& $t 'dst'
Check (-not $d0.Copy[0].NotOffered -and $d0.Copy[0].TraceCore -and $d0.Copy[0].Version -eq '7.4.2' -and $d0.Copy[0].Cases -eq 1 -and $d0.PrepareNotOffered -like 'has traceCORE and 1 case*') 'a 7.4.2 drive: offered for copying, not for erasing'
Check (-not (& $t 'prep').PrepareNotOffered -and (& $t 'prep').Confirm -eq '64 GB 7781') 'a plain USB drive: offered for erasing'
Check ($setup.Version -eq '7.5.0' -and @($setup.Platforms).Count -eq 4 -and @($setup.Versions).Count -eq 1) 'this drive: 7.5.0 with four platforms, no earlier versions yet'

# ---------------------------------------------------------------- the source
$s1=Get-TcDrvSourceFromDrive $src;$rels=@($s1.Items | ForEach-Object {$_.Rel})
Check (-not ($rels -contains 'traceCORE/settings.json') -and -not ($rels -contains 'traceCORE/config/online-keys.dat') -and -not ($rels -contains 'traceCORE/addons/tools.local.json')) 'this drive''s settings, keys and linked tools are never part of a copy'
Check (($rels -contains 'Start traceCORE.app/Contents/MacOS/Start traceCORE') -and ($rels -contains 'traceCORE/tools/Forensic-Bundle/tool.txt') -and ($rels -contains 'traceCORE/versions/components.json')) 'launchers, the toolkit and the pinned components list are'
$zip=$zipFx
# the drive trusts the throwaway test key (it is this fake drive's update key)
$zr=Invoke-UiDriveZip ([pscustomobject]@{Path=$zip})
Check ($zr.Version -eq '7.5.0' -and $zr.Edition -eq 'Internal' -and $zr.KeyId -eq 'test-drive' -and @($zr.Platforms).Count -eq 4) 'a release ZIP with its signed manifest is accepted'
$z2=Join-Path $work 'z2';[void](New-Item -ItemType Directory -Path $z2);Copy-Item $zip $z2
$e='';try{[void](Get-TcDrvSourceFromZip (Join-Path $z2 'traceCORE-7.5.0-test.zip'))}catch{$e=$_.Exception.Message};Check ($e -like 'Put update.json and update.json.sig*') 'a ZIP without the signed manifest is refused'
Copy-Item (Join-Path $df 'update.json') $z2;Copy-Item (Join-Path $df 'update.json.sig') $z2;$zb=[IO.File]::ReadAllBytes((Join-Path $z2 'traceCORE-7.5.0-test.zip'));[IO.File]::WriteAllBytes((Join-Path $z2 'traceCORE-7.5.0-test.zip'),[byte[]]($zb+[byte]0))
$e='';try{[void](Get-TcDrvSourceFromZip (Join-Path $z2 'traceCORE-7.5.0-test.zip'))}catch{$e=$_.Exception.Message};Check ($e -like 'This ZIP is not the one the signed release manifest lists*') 'a changed ZIP is refused'
Copy-Item $zip $z2 -Force;W $z2 'update.json' ((RT $z2 'update.json').Replace('7.5.0','7.5.9'))
$e='';try{[void](Get-TcDrvSourceFromZip (Join-Path $z2 'traceCORE-7.5.0-test.zip'))}catch{$e=$_.Exception.Message};Check ($e -like 'The release manifest is not trusted*') 'a changed manifest is refused'
Check (-not (Test-TcDrvZipName '../x') -and -not (Test-TcDrvZipName 'a/../../x') -and -not (Test-TcDrvZipName 'C:/x') -and -not (Test-TcDrvZipName '/etc/x') -and -not (Test-TcDrvZipName 'a\b') -and (Test-TcDrvZipName 'traceCORE/a b.txt')) 'unsafe names in a ZIP are refused'

# ---------------------------------------------------------------- plans
$all=@('windows-x64','macos-arm64','macos-x64','linux-x64')
$p=Invoke-UiDrivePlan ([pscustomobject]@{Source='drive';Mount=$dst;Platforms=$all})
Check ($p.Ok -and $p.Action -eq 'update' -and $p.From -eq '7.4.2' -and $p.To -eq '7.5.0' -and $p.KeepVersion -eq '7.4.2' -and $p.Identity.Serial -eq 'EXAMPLE0004F2A') 'plan: update 7.4.2 to 7.5.0, the old one kept'
Check ((@($p.Kept) -join '|') -like '*Cases (1)*Reports*settings.json*saved keys*') 'plan: names what is left as it is'
$e='';try{[void](Invoke-UiDrivePlan ([pscustomobject]@{Source='drive';Mount=$src;Platforms=$all}))}catch{$e=$_.Exception.Message};$p2=Get-TcDrvPlan $s1 $src $all (& $t 'src').Copy[0]
Check (-not $p2.Ok -and ($p2.Problems -join ' ') -like '*running*') 'plan: the running drive is refused'
$p3=Invoke-UiDrivePlan ([pscustomobject]@{Source='drive';Mount=$pub;Platforms=$all});Check (-not $p3.Ok -and ($p3.Problems -join ' ') -like '*Editions are never mixed*') 'plan: a Public drive never gets the Internal edition'
$p4=Invoke-UiDrivePlan ([pscustomobject]@{Source='drive';Mount=$newer;Platforms=$all});Check (-not $p4.Ok -and ($p4.Problems -join ' ') -like '*newer traceCORE (7.6.0)*') 'plan: a newer drive is not downgraded'
$p5=Invoke-UiDrivePlan ([pscustomobject]@{Source='drive';Mount=(Join-Path $work 'tiny');Platforms=$all});Check (-not $p5.Ok -and ($p5.Problems -join ' ') -like 'Not enough space*') 'plan: not enough space is refused before writing'
$p6=Invoke-UiDrivePlan ([pscustomobject]@{Source='drive';Mount=$dst;Platforms=@('linux-x64')});Check (($p6.Platforms -join ',') -eq 'linux-x64,windows-x64' -and $p6.Files -lt $p.Files) 'plan: Windows always goes along; unchosen platforms are left out'

# ---------------------------------------------------------------- copying
$job=Join-Path $work 'job1';[void](New-Item -ItemType Directory -Path $job);W $job 'stop' 'stop'
$req=[pscustomobject]@{Source='drive';SourcePath=$src;Mount=$dst;Platforms=$all;Identity=$p.Identity}
$before=Get-TcDrvSnapshot $dst
$e='';try{[void](Invoke-TcDrvCopy $req $job)}catch{$e=$_.Exception.Message}
Check ($e -like 'Stopped.*' -and (Get-TcDrvEdition (Join-Path $dst 'traceCORE')).Version -eq '7.4.2' -and -not @(Compare-TcDrvSnapshot $before (Get-TcDrvSnapshot $dst)).Count) 'stopped: the drive is unchanged and still 7.4.2'
Remove-Item (Join-Path $job 'stop')
$bad=[pscustomobject]@{Source='drive';SourcePath=$src;Mount=$dst;Platforms=$all;Identity=[pscustomobject]@{Id='dst';Serial='OTHER';SizeBytes=$p.Identity.SizeBytes}}
$e='';try{[void](Invoke-TcDrvCopy $bad $job)}catch{$e=$_.Exception.Message};Check ($e -like '*identity changed*') 'a different drive at the same place: nothing written'
# an interrupted copy left some files in the holding folder
foreach($r in @('traceCORE/UI-Bridge.ps1','traceCORE/V75-New.ps1')){$q=Join-TcDrvPath (Join-Path $dst 'traceCORE/.staging/new') $r;[void](New-Item -ItemType Directory -Force -Path (Split-Path $q -Parent));Copy-Item (Join-TcDrvPath $src $r) $q}
$pi=Invoke-UiDrivePlan ([pscustomobject]@{Source='drive';Mount=$dst;Platforms=$all});Check (($pi.Warnings -join ' ') -like '*interrupted; files already copied*') 'plan: an interrupted copy is noticed'
$r1=Invoke-TcDrvCopy $req $job;$pg=Read-TcDrvJson (Join-Path $job 'progress.json')
Check ($r1.Ok -and $r1.Version -eq '7.5.0' -and $r1.From -eq '7.4.2' -and (Get-TcDrvEdition (Join-Path $dst 'traceCORE')).Version -eq '7.5.0') 'copied: the drive is now 7.5.0'
Check ([bool]$pg.Done -and @($pg.Steps).Count -eq 5 -and (@($pg.Steps)[1].Detail -like '*2 already there from the interrupted copy*')) 'five steps reported; files from the interrupted copy reused'
Check ((Test-Path (Join-TcDrvPath $dst 'traceCORE/V75-New.ps1')) -and -not (Test-Path (Join-TcDrvPath $dst 'traceCORE/V74-Old.ps1')) -and (RT $dst 'traceCORE/versions/7.4.2/traceCORE/V74-Old.ps1') -eq '# gone in 7.5') 'new files in place; files 7.5.0 dropped are kept with 7.4.2'
Check ((RT $dst 'traceCORE/versions/7.4.2/traceCORE.exe') -eq 'old program 7.4.2' -and (Read-TcDrvJson (Join-TcDrvPath $dst 'traceCORE/versions/7.4.2/version.json')).Version -eq '7.4.2') '7.4.2 kept whole in traceCORE\versions\7.4.2'
Check ((RT $dst 'traceCORE/settings.json') -like '*Example Tech*' -and (RT $dst 'traceCORE/config/online-keys.dat') -eq 'ENCRYPTED-PLACEHOLDER-0123456789' -and (RT $dst 'traceCORE/addons/tools.local.json') -like '*example.exe*') 'the drive''s settings, saved keys and linked tools stay; the source''s never arrive'
Check ((RT $dst 'Cases/M1/C1/case.json') -eq '{"Id":"C1"}' -and (RT $dst 'Reports/run1/report.txt') -eq 'report' -and (RT $dst 'case/statements.csv') -eq 'Date,Amount' -and -not @($r1.Changed).Count) 'Cases, Reports and case\ unchanged (checked before and after)'
Check ((RT $dst 'traceCORE/definitions/packs/loldrivers.json') -like '*shipped-7.5.0*' -and (RT $dst 'traceCORE/versions/7.4.2/traceCORE/definitions/packs/loldrivers.json') -like '*downloaded-later*') 'a definitions file the new release also brings: the drive''s copy kept with 7.4.2'
$pk=Read-TcDrvJson (Join-TcDrvPath $dst 'traceCORE/PACKAGE-SHA256.json');$mm=0;foreach($q in $pk.PSObject.Properties){if($q.Name -in @('settings.json','addons/tools.local.json')){continue};if((Get-TcDrvSha (Join-TcDrvPath $dst ('traceCORE/'+$q.Name))) -ne $q.Value){$mm++}}
Check ($mm -eq 0 -and (Get-TcDrvSha (Join-TcDrvPath $dst 'traceCORE/platform/linux-x64/traceCORE')) -eq (Get-TcDrvSha (Join-TcDrvPath $src 'traceCORE/platform/linux-x64/traceCORE'))) 'every program file on the drive matches the release manifests'
Check (-not (Test-Path (Join-TcDrvPath $dst 'traceCORE/.staging')) -and @(Read-TcDrvJson (Join-TcDrvPath $dst 'Reports/_drive/copy-log.json')).Count -eq 1) 'holding folder gone; the copy logged in Reports\_drive on that drive'
# copying the same version again: a repair, nothing kept twice
$r2=Invoke-TcDrvCopy $req $job;Check ($r2.Ok -and -not $r2.From -and @(Get-ChildItem (Join-TcDrvPath $dst 'traceCORE/versions') -Directory).Count -eq 1) 'same version again: repaired in place, no second kept copy'
# a program file on the source that no longer matches its manifest
$c2=Join-Path $work 'c2';New-OldDrive $c2;$cd=[pscustomobject]@{Id='c2';Model='x';Serial='C2';SizeBytes=128e9;Bus='USB';Removable=$true;System=$false;ReadOnly=$false;Partitions=@([pscustomobject]@{Device='c2';Mount=$c2;Label='T';FileSystem='exfat';SizeBytes=128e9;FreeBytes=100e9;ReadOnly=$false})}
$disks+=$cd;[IO.File]::WriteAllText($fixture,(ConvertTo-Json ([pscustomobject]@{Disks=$disks}) -Depth 6))
$orig=RT $src 'traceCORE/UI-Bridge.ps1';W $src 'traceCORE/UI-Bridge.ps1' '# changed after the build'
$e='';try{[void](Invoke-TcDrvCopy ([pscustomobject]@{Source='drive';SourcePath=$src;Mount=$c2;Platforms=$all;Identity=[pscustomobject]@{Id='c2';Serial='C2';SizeBytes=128e9}}) $job)}catch{$e=$_.Exception.Message}
Check ($e -like 'Not copied: 1 program file(s) differ from the release manifest (traceCORE/UI-Bridge.ps1)*' -and (Get-TcDrvEdition (Join-Path $c2 'traceCORE')).Version -eq '7.4.2') 'a changed program file on the source: refused, the other drive keeps 7.4.2'
W $src 'traceCORE/UI-Bridge.ps1' $orig;W $src 'traceCORE/definitions/mailintel/intel.json' '{"Version":"2026.11.30"}'
$r3=Invoke-TcDrvCopy ([pscustomobject]@{Source='drive';SourcePath=$src;Mount=$c2;Platforms=$all;Identity=[pscustomobject]@{Id='c2';Serial='C2';SizeBytes=128e9}}) $job;$pg=Read-TcDrvJson (Join-Path $job 'progress.json')
Check ($r3.Ok -and (RT $c2 'traceCORE/definitions/mailintel/intel.json') -like '*2026.11.30*' -and (@($pg.Steps)[2].Detail -like '*1 definition file(s) newer than the release*')) 'definitions updated on this drive since the build: copied, and said so'
# a switch cut off half way
$c3=Join-Path $work 'c3';New-OldDrive $c3;$cd3=$cd | Select-Object *;$cd3.Id='c3';$cd3.Serial='C3';$cd3.Partitions=@([pscustomobject]@{Device='c3';Mount=$c3;Label='T';FileSystem='exfat';SizeBytes=128e9;FreeBytes=100e9;ReadOnly=$false})
$disks+=$cd3;[IO.File]::WriteAllText($fixture,(ConvertTo-Json ([pscustomobject]@{Disks=$disks}) -Depth 6))
W $c3 'traceCORE/.staging/new/traceCORE/V75-New.ps1' '# file new in 7.5.0'
$jm=@([pscustomobject]@{From=(Join-TcDrvPath $c3 'traceCORE/V74-Old.ps1');To=(Join-TcDrvPath $c3 'traceCORE/versions/7.4.2/traceCORE/V74-Old.ps1')},[pscustomobject]@{From=(Join-TcDrvPath $c3 'traceCORE/.staging/new/traceCORE/V75-New.ps1');To=(Join-TcDrvPath $c3 'traceCORE/V75-New.ps1')})
Write-TcDrvJson ([pscustomobject]@{Kind='traceCORE switch';From='7.4.2';To='7.5.0';Moves=$jm}) (Join-TcDrvPath $c3 'traceCORE/.staging/switch.json');[void](Invoke-TcDrvMoves (Join-TcDrvPath $c3 'traceCORE/.staging/switch.json'))
Remove-Item (Join-TcDrvPath $c3 'traceCORE/V75-New.ps1');W $c3 'traceCORE/.staging/new/traceCORE/V75-New.ps1' '# file new in 7.5.0'   # first move done, second not
$p7=Invoke-UiDrivePlan ([pscustomobject]@{Source='drive';Mount=$c3;Platforms=$all});Check (($p7.Warnings -join ' ') -like '*interrupted while switching*') 'plan: a switch that was cut off is noticed'
$r4=Invoke-TcDrvCopy ([pscustomobject]@{Source='drive';SourcePath=$src;Mount=$c3;Platforms=$all;Identity=[pscustomobject]@{Id='c3';Serial='C3';SizeBytes=128e9}}) $job
Check ($r4.Ok -and (Get-TcDrvEdition (Join-Path $c3 'traceCORE')).Version -eq '7.5.0' -and (Test-Path (Join-TcDrvPath $c3 'traceCORE/V75-New.ps1')) -and (RT $c3 'Cases/M1/C1/case.json') -eq '{"Id":"C1"}') 'the cut-off switch is finished, then the copy completes'
# from the signed ZIP to an empty drive
$r5=Invoke-TcDrvCopy ([pscustomobject]@{Source='zip';SourcePath=$zip;Mount=$blank;Platforms=@('windows-x64','linux-x64');Identity=[pscustomobject]@{Id='blank';Serial='BLANK1';SizeBytes=128e9}}) $job
Check ($r5.Ok -and $r5.Source -eq 'zip' -and -not $r5.From -and (Get-TcDrvEdition (Join-Path $blank 'traceCORE')).Version -eq '7.5.0' -and (Test-Path (Join-TcDrvPath $blank 'Start-traceCORE-linux.sh')) -and -not (Test-Path (Join-TcDrvPath $blank 'Start traceCORE.app')) -and -not (Test-Path (Join-TcDrvPath $blank 'traceCORE/platform/macos-arm64'))) 'from the release ZIP to an empty drive: Windows and Linux only, as chosen'
Check (-not (Test-Path (Join-TcDrvPath $blank 'traceCORE/settings.json')) -and (Test-Path (Join-TcDrvPath $blank 'traceCORE/addons/tools.local.json')) -and -not (Test-Path (Join-TcDrvPath $blank 'traceCORE/config'))) 'a new drive starts with default settings, an empty linked-tools list and no keys'

# ---------------------------------------------------------------- earlier versions (on the updated drive)
$env:RAR_DATA=$dst;$env:RAR_ROOT=Join-Path $dst 'traceCORE'
$v=@(Get-TcDrvVersions $dst);Check ($v.Count -eq 2 -and $v[0].Current -and $v[0].Version -eq '7.5.0' -and $v[1].Version -eq '7.4.2' -and $v[1].Ok -and $v[1].Check -like '* files match its manifest') 'earlier versions: 7.4.2 kept and checked against its manifest'
W $dst 'traceCORE/versions/7.4.2/traceCORE/UI-Bridge.ps1' '# tampered';$v=@(Get-TcDrvVersions $dst);Check (-not $v[1].Ok -and $v[1].Check -like '1 file changed*') 'a kept version with a changed file is not offered'
$e='';try{[void](Invoke-UiDriveRollback ([pscustomobject]@{Folder='7.4.2'}))}catch{$e=$_.Exception.Message};Check ($e -like 'That version cannot be used*') 'going back to a damaged version is refused'
W $dst 'traceCORE/versions/7.4.2/traceCORE/UI-Bridge.ps1' '# old bridge'
$env:TC_HOST_PID='0';$rb=Invoke-UiDriveRollback ([pscustomobject]@{Folder='7.4.2'});$pend=Read-TcDrvJson (Join-TcDrvPath $dst 'Reports/_drive/rollback-pending.json')
Check ($rb.Ok -and $rb.Message -like 'Close traceCORE to finish*' -and (Test-Path -LiteralPath ([string]$pend.Script)) -and (Test-Path (Join-TcDrvPath $dst 'traceCORE/.staging/switch.json'))) 'going back: waits for traceCORE to close (script and journal ready)'
$snap=Get-TcDrvSnapshot $dst
if(-not $IsWindows){& sh ([string]$pend.Script);Check ((Get-TcDrvEdition (Join-Path $dst 'traceCORE')).Version -eq '7.4.2' -and (Test-Path (Join-TcDrvPath $dst 'traceCORE/versions/7.5.0/traceCORE/V75-New.ps1')) -and (RT $dst 'traceCORE.exe') -eq 'old program 7.4.2' -and -not (Test-Path (Join-TcDrvPath $dst 'traceCORE/.staging/switch.json'))) 'the going-back script (sh): 7.4.2 in place, 7.5.0 kept'
    Check (-not @(Compare-TcDrvSnapshot $snap (Get-TcDrvSnapshot $dst)).Count -and ((Get-Content -Raw (Join-TcDrvPath $dst 'Reports/_drive/rollback-log.jsonl')) -like '*"Ok":true*')) 'going back left cases, reports, settings and keys alone; logged'}
$plan=New-TcDrvRollbackMoves $dst '7.5.0';$ws=New-TcDrvSwitchScript $plan $dst 1234 'windows' (Join-Path $work 'l.jsonl') (Join-Path $work 'j.json');$errs=$null;[void][Management.Automation.Language.Parser]::ParseInput($ws,[ref]$null,[ref]$errs)
Check (-not @($errs).Count -and $ws -like '*Get-Process -Id $w*' -and $ws -like "*traceCORE.exe*") 'the Windows going-back script parses (waits for the window, reopens traceCORE.exe)'
$us=New-TcDrvSwitchScript $plan $dst 1234 'macos' (Join-Path $work 'l.jsonl') (Join-Path $work 'j.json');$f=Join-Path $work 'mac.sh';[IO.File]::WriteAllText($f,$us);& sh -n $f;Check ($LASTEXITCODE -eq 0 -and $us -like '*kill -0 1234*' -and $us -like "*open '*Start traceCORE.app'*") 'the Mac going-back script is valid sh and reopens Start traceCORE.app'
Write-TcDrvJson ([pscustomobject]@{To='x';Script=(Join-Path $work 'none.sh');Pid=0}) (Join-TcDrvPath $dst 'Reports/_drive/rollback-pending.json');W $dst 'traceCORE/.staging/switch.json' '{}'
[void](Invoke-UiDriveRollbackCancel);Check (-not (Test-Path (Join-TcDrvPath $dst 'Reports/_drive/rollback-pending.json')) -and -not (Test-Path (Join-TcDrvPath $dst 'traceCORE/.staging/switch.json'))) 'cancelling going back removes the pending switch'
$td=Invoke-UiDriveTidy ([pscustomobject]@{Folders=@('../Cases','7.5.0')});Check ($td.Removed -eq 1 -and (Test-Path (Join-TcDrvPath $dst 'Cases/M1/C1/case.json')) -and -not (Test-Path (Join-TcDrvPath $dst 'traceCORE/versions/7.5.0'))) 'tidy up removes only kept versions (a path outside is ignored)'

# ---------------------------------------------------------------- prepare a new drive
$env:RAR_DATA=$src;$env:RAR_ROOT=Join-Path $src 'traceCORE'
$e='';try{[void](Invoke-UiDrivePrepareStart ([pscustomobject]@{Disk='prep';Confirm='64 GB 77';Platforms=$all}))}catch{$e=$_.Exception.Message};Check ($e -eq 'Type 64 GB 7781 to confirm.') 'erasing needs the size and serial end typed exactly'
$e='';try{[void](Invoke-UiDrivePrepareStart ([pscustomobject]@{Disk='dst';Confirm='256 GB 4F2A';Platforms=$all}))}catch{$e=$_.Exception.Message};Check ($e -like 'Not offered: has traceCORE*') 'a drive with traceCORE and cases is never erased'
$e='';try{[void](Invoke-UiDrivePrepareStart ([pscustomobject]@{Disk='sys';Confirm='x';Platforms=$all}))}catch{$e=$_.Exception.Message};Check ($e -like '*no longer there*') 'the system disk cannot be chosen at all'
$pwsh=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
function global:Start-UiWorker {param([string]$Script,[string[]]$Arguments=@()) $i=New-Object Diagnostics.ProcessStartInfo;$i.FileName=$pwsh;$i.Arguments='-NoProfile -NonInteractive -File "'+(Join-Path $app $Script)+'" '+(($Arguments | ForEach-Object {'"'+$_+'"'}) -join ' ');$i.UseShellExecute=$false;$i.RedirectStandardOutput=$true;return [Diagnostics.Process]::Start($i)}
$env:TC_DRIVE_FAKE_FORMAT=$prep
$pj=Invoke-UiDrivePrepareStart ([pscustomobject]@{Disk='prep';Confirm=' 64 gb 7781 ';Platforms=$all})
$deadline=(Get-Date).AddSeconds(90);do{Start-Sleep -Milliseconds 400;$st=Get-UiDriveJob ([pscustomobject]@{Job=$pj.Job})}while(-not [bool](Get-TcDrvP $st 'Done' $false) -and (Get-Date) -lt $deadline)
Check ([bool]$st.Done -and -not [string](Get-TcDrvP $st 'Error' '') -and (Get-TcDrvEdition (Join-Path $prep 'traceCORE')).Version -eq '7.5.0' -and -not (Test-Path (Join-Path $prep 'old-photos')) -and (Test-Path (Join-TcDrvPath $prep 'Reports/_drive/prepare-log.json'))) ('prepare (worker): erased, traceCORE 7.5.0 copied, logged on the new drive'+$(if([string](Get-TcDrvP $st 'Error' '')){' -- '+$st.Error}else{''}))
Remove-Item Env:TC_DRIVE_FAKE_FORMAT
$cj=Invoke-UiDriveCopyStart ([pscustomobject]@{Source='drive';Mount=$blank2;Platforms=@('windows-x64','macos-arm64')})
$deadline=(Get-Date).AddSeconds(90);do{Start-Sleep -Milliseconds 400;$st=Get-UiDriveJob ([pscustomobject]@{Job=$cj.Job})}while(-not [bool](Get-TcDrvP $st 'Done' $false) -and (Get-Date) -lt $deadline)
Check ([bool]$st.Done -and [bool]$st.Result.Ok -and (Test-Path (Join-TcDrvPath $blank2 'Start traceCORE.app')) -and -not (Test-Path (Join-TcDrvPath $blank2 'traceCORE/platform/macos-x64'))) 'copy through the window commands (worker): done, Apple silicon only as chosen'
$out=(& $pwsh -NoProfile -NonInteractive -File (Join-Path $app 'Drive-Copy.ps1') -To $c2 2>&1) -join "`n"
Check ($LASTEXITCODE -eq 0 -and $out -like '*Done: *has traceCORE 7.5.0*') 'command line: Drive-Copy.ps1 -To <drive>'
$out=(& $pwsh -NoProfile -NonInteractive -File (Join-Path $app 'Drive-Copy.ps1') -To $pub 2>&1) -join "`n"
Check ($LASTEXITCODE -eq 1 -and $out -like '*not copied: *Editions are never mixed*') 'command line: refusals are printed and nothing is written'
$fc=Get-TcDrvFormatCommand $w[1] 'windows';Check ($fc.Text -like '*Get-Disk -Number 2*EXAMPLE0004F2A*' -and $fc.Text -like '*Clear-Disk -Number 2 -RemoveData*' -and $fc.Text -like '*-PartitionStyle MBR*' -and $fc.Text -like "*-FileSystem exFAT -NewFileSystemLabel 'TRACECORE'*") 'Windows erase: identity checked again, MBR, exFAT TRACECORE'
$errs=$null;[void][Management.Automation.Language.Parser]::ParseInput($fc.Text,[ref]$null,[ref]$errs);Check (-not @($errs).Count) 'Windows erase script parses'
$fm=Get-TcDrvFormatCommand $m[0] 'macos';Check ((($fm.Args) -join ' ') -eq 'eraseDisk ExFAT TRACECORE MBR /dev/disk4') 'Mac erase: diskutil eraseDisk ExFAT TRACECORE MBR /dev/disk4'
$fl=Get-TcDrvFormatCommand $sb[0] 'linux';$f=Join-Path $work 'fmt.sh';[IO.File]::WriteAllText($f,$fl.Text);& sh -n $f
Check ($LASTEXITCODE -eq 0 -and $fl.Partition -eq '/dev/sdb1' -and $fl.Text -like '*"64023257088"*' -and $fl.Text -like '*"EXAMPLE7781"*' -and $fl.Text -like '*wipefs -a*' -and $fl.Text -like '*mkfs.exfat -L TRACECORE*') 'Linux erase: valid sh, size and serial checked again, exFAT TRACECORE on /dev/sdb1'
Check ((Get-TcDrvFormatCommand $nv[0] 'linux').Partition -eq '/dev/nvme0n1p1') 'Linux erase: partition names for disks ending in a digit'
}finally{
    foreach($n in @('TC_DRIVE_TEST','TC_DRIVE_FIXTURE','TC_DRIVE_FAKE_FORMAT','TC_HOST_PID','RAR_DATA','RAR_ROOT')){Remove-Item -LiteralPath ('Env:'+$n) -ErrorAction SilentlyContinue}
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
