$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# 7.5 Phase H1: the universal drive. build.py --universal with made-up runtimes (no downloads: pinned file:// stand-ins
# with their SHA-256), the layout, manifests and ZIPs it writes, what it refuses, and the macOS/Linux launcher
# (launch.sh) on the result: verify, added or changed files, no-exec drives, staging and its clean-up, root, no
# desktop, no WebKit, the window's environment, headless collect and package checks.
# Not a test of real hardware or real runtimes: see docs/7.5/LAB-RESULTS.md. Args: app folder, fixtures\northwind.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$repo=Split-Path $app -Parent
$unix=((Get-Variable -Name IsLinux -ErrorAction SilentlyContinue) -and $IsLinux) -or ((Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue) -and $IsMacOS)
$py=$(if($env:TC_PYTHON){$env:TC_PYTHON}elseif(Get-Command python3 -ErrorAction SilentlyContinue){(Get-Command python3).Source}else{'python'})
if(-not (Test-Path -LiteralPath (Join-Path $repo 'build/universal.py')) -or -not (Test-Path -LiteralPath (Join-Path $repo 'src/host-native/launcher/launch.sh'))){
    "skip: build/universal.py and src/host-native are not next to this app folder";"0 failure(s)";exit 0
}
$work=Join-Path ([IO.Path]::GetTempPath()) ('tcuni-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
# Match launch.sh's physical path resolution (macOS /var aliases /private/var).
$work=(& $py -c 'import os,sys;print(os.path.realpath(sys.argv[1]))' $work).Trim()
function Run([string]$exe,[string[]]$a,[hashtable]$envs=@{},[string]$stdin=''){
    $psi=New-Object Diagnostics.ProcessStartInfo $exe
    foreach($x in $a){$psi.ArgumentList.Add($x)}
    $psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.RedirectStandardInput=$true;$psi.UseShellExecute=$false
    foreach($k in $envs.Keys){ if($null -eq $envs[$k]){[void]$psi.Environment.Remove($k)}else{$psi.Environment[$k]=[string]$envs[$k]} }
    $p=[Diagnostics.Process]::Start($psi);$p.StandardInput.Write($stdin);$p.StandardInput.Close()
    $o=$p.StandardOutput.ReadToEndAsync();$e=$p.StandardError.ReadToEndAsync();$p.WaitForExit()
    return [pscustomobject]@{Code=$p.ExitCode;Out=$o.Result;Err=$e.Result;All=($o.Result+$e.Result)}
}
try{
# made-up runtimes: PowerShell and Python per platform, each with a link (exFAT has none), a cache and pruned parts
$mk=Join-Path $work 'mk.py'
[IO.File]::WriteAllText($mk,@'
import hashlib, io, json, os, sys, tarfile
out = sys.argv[1]; real_py = sys.argv[2]
def add(t, name, data, mode=0o644, link=None):
    i = tarfile.TarInfo(name)
    if link: i.type = tarfile.SYMTYPE; i.linkname = link; t.addfile(i); return
    b = data.encode(); i.size = len(b); i.mode = mode; t.addfile(i, io.BytesIO(b))
def tgz(path, entries):
    with tarfile.open(path, 'w:gz') as t:
        for e in entries: add(t, *e)
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()
pins = {'about': 'test', 'components': {'pwsh': {}, 'python': {}}}
for p in ('macos-arm64', 'macos-x64', 'linux-x64'):
    a = os.path.join(out, 'pwsh-%s.tar.gz' % p)
    h = tgz(a, [('en-US/x.txt', 'help'), ('pwsh', '#!/bin/sh\necho 7.6.9\n', 0o755), ('Modules/m.psd1', '@{}'), ('pwsh-link', None, 0, 'pwsh')])
    pins['components']['pwsh'][p] = {'name': 'PowerShell test', 'version': '7.6.9', 'licence': 'MIT', 'url': 'file://' + a, 'sha256': h, 'member_root': ''}
    a = os.path.join(out, 'python-%s.tar.gz' % p)
    h = tgz(a, [('python/bin/python3.13', '#!/bin/sh\nexec %s "$@"\n' % real_py, 0o755), ('python/bin/python3', None, 0, 'python3.13'),
                ('python/bin/pip3', '#!/bin/sh\n', 0o755), ('python/lib/python3.13/os.py', '# os'), ('python/lib/python3.13/__pycache__/os.cpython-313.pyc', 'pyc'),
                ('python/lib/python3.13/tkinter/__init__.py', '#'), ('python/lib/python3.13/site-packages/pip/__init__.py', '#'),
                ('python/share/terminfo/2/2621A', 'a'), ('python/share/terminfo/2/2621a', 'b'),
                ('python/include/python3.13/Python.h', '#'), ('python/lib/python3.13/LICENSE.txt', 'PSF')])
    pins['components']['python'][p] = {'name': 'Python test', 'version': '3.13.18', 'licence': 'PSF-2.0', 'url': 'file://' + a, 'sha256': h, 'member_root': 'python'}
json.dump(pins, open(os.path.join(out, 'pins.json'), 'w'), indent=1)
bad = json.loads(json.dumps(pins)); bad['components']['pwsh']['linux-x64']['sha256'] = '0' * 64
json.dump(bad, open(os.path.join(out, 'pins-badhash.json'), 'w'))
for kind, entries in (('evil', [('../evil.txt', 'x')]), ('clash', [('pwsh', '#!/bin/sh\n', 0o755), ('Notes.txt', 'a'), ('notes.txt', 'b')]), ('dirclash', [('Lib/a.txt', 'a'), ('lib/b.txt', 'b')]), ('unicodeclash', [('caf\u00e9.txt', 'a'), ('cafe\u0301.txt', 'b')])):
    a = os.path.join(out, 'pwsh-%s.tar.gz' % kind); h = tgz(a, entries)
    b = json.loads(json.dumps(pins)); b['components']['pwsh']['linux-x64'].update(url='file://' + a, sha256=h)
    json.dump(b, open(os.path.join(out, 'pins-%s.json' % kind), 'w'))
for kind, entries in (('pythonclash', [('python/lib/Notes.txt', 'a'), ('python/lib/notes.txt', 'b')]),
                      ('pythonevil', [('python/share/../evil.txt', 'x')])):
    a = os.path.join(out, '%s.tar.gz' % kind); h = tgz(a, entries)
    b = json.loads(json.dumps(pins)); b['components']['python']['linux-x64'].update(url='file://' + a, sha256=h)
    json.dump(b, open(os.path.join(out, 'pins-%s.json' % kind), 'w'))
# the window: on Linux a stand-in that writes the environment it was given next to the drive; on macOS a bundle folder
host = os.path.join(out, 'host')
for rid in ('linux-x64', 'osx-arm64', 'osx-x64'):
    os.makedirs(os.path.join(host, rid), exist_ok=True)
    f = os.path.join(host, rid, 'traceCORE')
    open(f, 'w').write('#!/bin/sh\nenv | grep -E "^(TC_|DOTNET_BUNDLE|POWERSHELL_)" > "$TC_APP/../hostenv.txt"\necho "args:$*" >> "$TC_APP/../hostenv.txt"\n')
    os.chmod(f, 0o755)
    if rid.startswith('osx'): open(os.path.join(host, rid, 'libcoreclr.dylib'), 'w').write('lib')
tc = os.path.join(out, 'tccollect'); open(tc, 'w').write('#!/bin/sh\necho "tccollect $*"\n'); os.chmod(tc, 0o755)
ml = os.path.join(out, 'mac-launcher'); open(ml, 'w').write('stand-in'); os.chmod(ml, 0o755)
'@)
$fx=Join-Path $work 'fx';[void](New-Item -ItemType Directory -Path $fx)
$r=Run $py @($mk,$fx,$py);Check ($r.Code -eq 0) ('made-up runtimes and window written'+$(if($r.Code){': '+$r.Err}else{''}))
$build=Join-Path $repo 'build/build.py'
$common=@('--universal','--no-exe','--no-age','--host-out',(Join-Path $fx 'host'),'--tccollect-linux-x64',(Join-Path $fx 'tccollect'),'--mac-launcher',(Join-Path $fx 'mac-launcher'))

# what the builder refuses
foreach($t in @(@('badhash','does not match its pinned SHA-256'),@('evil','unsafe path'),@('clash','clash on exFAT'),@('dirclash','clash on exFAT'),@('unicodeclash','clash on exFAT'),@('pythonclash','clash on exFAT'),@('pythonevil','unsafe path'))){
    $r=Run $py (@($build)+$common+@('--pins',(Join-Path $fx ('pins-'+$t[0]+'.json')),'--dist',(Join-Path $work ('d-'+$t[0])),'--no-zip'))
    Check ($r.Code -ne 0 -and $r.All -match [regex]::Escape($t[1])) ('the build stops on '+$t[0]+' ('+$t[1]+')')
}

# the build
$dout=Join-Path $work 'dist'
$r=Run $py (@($build)+$common+@('--pins',(Join-Path $fx 'pins.json'),'--dist',$dout))
Check ($r.Code -eq 0) ('build.py --universal with the made-up runtimes'+$(if($r.Code){': '+$r.All}else{''}))
$drive=@(Get-ChildItem -LiteralPath $dout -Directory)[0].FullName
$pl=Join-Path $drive 'traceCORE/platform'
Check (@('macos-arm64','macos-x64','linux-x64','windows-x64' | Where-Object {-not (Test-Path -LiteralPath (Join-Path $pl $_))}).Count -eq 1 -and -not (Test-Path (Join-Path $pl 'windows-x64'))) 'one folder per platform (no Windows manifest without traceCORE.exe)'
Check ((Test-Path -LiteralPath (Join-Path $pl 'linux-x64/traceCORE')) -and (Test-Path -LiteralPath (Join-Path $pl 'macos-arm64/traceCORE.app/Contents/MacOS/traceCORE')) -and (Test-Path -LiteralPath (Join-Path $pl 'macos-x64/traceCORE.app/Contents/Info.plist'))) 'the window: a program on Linux, traceCORE.app on each Mac'
Check ((Test-Path -LiteralPath (Join-Path $pl 'linux-x64/pwsh/pwsh')) -and (Test-Path -LiteralPath (Join-Path $pl 'macos-arm64/python/bin/python3')) -and (Test-Path -LiteralPath (Join-Path $pl 'linux-x64/tccollect')) -and -not (Test-Path -LiteralPath (Join-Path $pl 'macos-arm64/tccollect'))) 'PowerShell and Python per platform; tccollect only where one was given'
Check ((Test-Path -LiteralPath (Join-Path $drive 'Start-traceCORE-linux.sh')) -and (Test-Path -LiteralPath (Join-Path $pl 'launch.sh')) -and (Test-Path -LiteralPath (Join-Path $drive 'Start traceCORE.app/Contents/MacOS/Start traceCORE')) -and ([IO.File]::ReadAllText((Join-Path $drive 'Start traceCORE.app/Contents/Info.plist')) -match 'com\.elementalenterprise\.tracecore\.start')) 'the Linux and macOS launchers are at the drive root'
$links=@(Get-ChildItem -LiteralPath $pl -Recurse -Force | Where-Object {$_.LinkType})
Check ($links.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $pl 'linux-x64/pwsh/pwsh-link'))) 'no links on the drive: each is a copy of what it pointed to'
$pyd=Join-Path $pl 'linux-x64/python'
Check (@(Get-ChildItem -LiteralPath (Join-Path $pyd 'bin') -Name) -join ',' -eq 'python3') 'Python keeps only bin/python3 (no pip, idle or other names)'
Check (-not (Test-Path (Join-Path $pyd 'share')) -and -not (Test-Path (Join-Path $pyd 'include')) -and -not (Test-Path (Join-Path $pyd 'lib/python3.13/tkinter')) -and -not (Test-Path (Join-Path $pyd 'lib/python3.13/site-packages/pip')) -and @(Get-ChildItem -LiteralPath $pyd -Recurse -Directory -Filter '__pycache__').Count -eq 0 -and (Test-Path (Join-Path $pyd 'lib/python3.13/LICENSE.txt'))) 'no compiled caches, pip, Tk, headers or terminfo; the licence stays'
$m=Get-Content -Raw -LiteralPath (Join-Path $pl 'linux-x64/MANIFEST.json') | ConvertFrom-Json
$names=@($m.Files.PSObject.Properties.Name)
$bad=@($names | Where-Object {(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $pl ('linux-x64/'+$_))).Hash.ToLower() -ne $m.Files.$_.sha256})
Check ($m.Platform -eq 'linux-x64' -and $names.Count -gt 5 -and $bad.Count -eq 0) ('MANIFEST.json lists every file with its SHA-256 ('+$names.Count+')')
Check (@($m.Components | ForEach-Object {$_.Id}) -join ',' -eq 'host-native,pwsh,python,tccollect' -and @($m.Components | Where-Object {$_.Id -eq 'pwsh'})[0].Sha256 -match '^[0-9a-f]{64}$') 'its components: the window, PowerShell and Python with their pinned download hashes, tccollect'
$sums=[IO.File]::ReadAllLines((Join-Path $pl 'linux-x64/SHA256SUMS'));$ex=[IO.File]::ReadAllLines((Join-Path $pl 'linux-x64/EXECUTABLES'))
Check ($sums.Count -eq $names.Count -and $sums[0] -match '^[0-9a-f]{64}  \./' -and ($ex -contains 'pwsh/pwsh') -and ($ex -contains 'python/bin/python3') -and ($ex -contains 'traceCORE') -and ($ex -contains 'tccollect') -and -not ($ex -contains 'Modules/m.psd1')) 'SHA256SUMS for sha256sum/shasum, and the list of programs (exFAT keeps no permission bits)'
$mm=Get-Content -Raw -LiteralPath (Join-Path $pl 'macos-arm64/MANIFEST.json') | ConvertFrom-Json
Check (@($mm.Notes) -join ' ' -match 'tccollect not included') 'a platform without tccollect says so in its manifest'
Check ((@($m.Notes) -join ' ' -match 'age not included') -and -not (Test-Path (Join-Path $pl 'linux-x64/age'))) 'built with --no-age: no age, and the manifest says case encryption will show it as missing'
$pk=Get-Content -Raw -LiteralPath (Join-Path $drive 'traceCORE/PACKAGE-SHA256.json') | ConvertFrom-Json
Check (@($pk.PSObject.Properties.Name | Where-Object {$_ -like 'platform/*'}).Count -eq 0 -and @($pk.PSObject.Properties.Name) -contains 'versions/components.json') 'traceCORE.exe''s file list leaves the platform folders to their own manifests'
$vc=Get-Content -Raw -LiteralPath (Join-Path $drive 'traceCORE/versions/components.json') | ConvertFrom-Json
Check ($vc.Platforms.'linux-x64'.ManifestSha256 -eq (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $pl 'linux-x64/MANIFEST.json')).Hash.ToLower() -and $vc.Pins.python.'macos-x64'.version -eq '3.13.18') 'versions/components.json pins each component and each platform manifest''s SHA-256'

# the ZIPs: universal, and one per platform without the others' programs
Add-Type -AssemblyName System.IO.Compression.FileSystem
function ZipNames([string]$z){$zf=[IO.Compression.ZipFile]::OpenRead($z);try{@($zf.Entries | ForEach-Object {$_.FullName})}finally{$zf.Dispose()}}
$zs=@(Get-ChildItem -LiteralPath $dout -Filter *.zip | ForEach-Object {$_.Name -replace '^traceCORE-[^-]+-',''})
Check (($zs | Sort-Object) -join ',' -eq 'linux-x64.zip,macos.zip,universal.zip,windows.zip') ('four ZIPs: '+($zs -join ', '))
$zu=@(ZipNames (@(Get-ChildItem -LiteralPath $dout -Filter '*-universal.zip')[0].FullName));$zl=@(ZipNames (@(Get-ChildItem -LiteralPath $dout -Filter '*-linux-x64.zip')[0].FullName))
$zm=@(ZipNames (@(Get-ChildItem -LiteralPath $dout -Filter '*-macos.zip')[0].FullName));$zw=@(ZipNames (@(Get-ChildItem -LiteralPath $dout -Filter '*-windows.zip')[0].FullName))
Check (@($zu | Where-Object {$_ -match '/traceCORE/platform/(linux-x64|macos-arm64|macos-x64)/'}).Count -gt 10 -and @($zu | Where-Object {$_ -match '/Start traceCORE\.app/'}).Count -ge 2) 'the universal ZIP holds every platform and both launchers'
Check (@($zl | Where-Object {$_ -match '/platform/macos-|/Start traceCORE\.app/'}).Count -eq 0 -and @($zl | Where-Object {$_ -match '/platform/linux-x64/pwsh/pwsh$'}).Count -eq 1 -and @($zl | Where-Object {$_ -match '/Start-traceCORE-linux\.sh$'}).Count -eq 1) 'the Linux ZIP has no Mac parts'
Check (@($zm | Where-Object {$_ -match '/platform/linux-|Start-traceCORE-linux\.sh'}).Count -eq 0 -and @($zm | Where-Object {$_ -match '/platform/macos-x64/'}).Count -gt 3 -and @($zm | Where-Object {$_ -match '/platform/launch\.sh$'}).Count -eq 1) 'the macOS ZIP has both Macs and no Linux parts'
Check (@($zw | Where-Object {$_ -match '/platform/|Start traceCORE\.app|Start-traceCORE-linux'}).Count -eq 0 -and @($zw | Where-Object {$_ -match '/traceCORE/UI-Bridge\.ps1$'}).Count -eq 1) 'the Windows ZIP has no Mac or Linux programs'
$modes=& $py -c "import zipfile,sys;z=zipfile.ZipFile(sys.argv[1]);print(' '.join('%s=%o'%(i.filename.split('/platform/')[-1],(i.external_attr>>16)&0o777) for i in z.infolist() if i.filename.endswith(('linux-x64/pwsh/pwsh','linux-x64/pwsh/Modules/m.psd1','Start-traceCORE-linux.sh'))))" (@(Get-ChildItem -LiteralPath $dout -Filter '*-linux-x64.zip')[0].FullName)
Check ($modes -match 'linux-x64/pwsh/pwsh=755' -and $modes -match 'm\.psd1=644' -and $modes -match 'Start-traceCORE-linux\.sh=755') ('programs keep their exec mode in the ZIP ('+$modes+')')

# a universal Mach-O made from two thin ones
$fat=& $py -c @"
import sys,struct;sys.path.insert(0,sys.argv[1]);import universal as u
open(sys.argv[2]+'/a','wb').write(struct.pack('<Iii',0xfeedfacf,0x100000c,0)+b'A'*100);open(sys.argv[2]+'/b','wb').write(struct.pack('<Iii',0xfeedfacf,0x1000007,3)+b'B'*50)
u.fat_macho([sys.argv[2]+'/a',sys.argv[2]+'/b'],sys.argv[2]+'/f');d=open(sys.argv[2]+'/f','rb').read()
m,n=struct.unpack('>II',d[:8]);r=[struct.unpack('>iiIII',d[8+20*i:28+20*i]) for i in range(n)]
print(hex(m),n,all(x[2]%16384==0 for x in r),d[r[0][2]:r[0][2]+4]==struct.pack('<I',0xfeedfacf),r[0][0]==0x100000c,r[1][0]==0x1000007,r[1][1]==3)
"@ (Join-Path $repo 'build') $work
Check ($fat -eq '0xcafebabe 2 True True True True True') ('the macOS launcher''s two slices join into one universal file ('+$fat+')')
$lc=[IO.File]::ReadAllText((Join-Path $repo 'src/host-native/launcher/macos-launch.c'))
Check ($lc -match 'hw\.optional\.arm64' -and $lc -match '"/usr/bin/open", "-n", "-a"' -and $lc -match 'never turns off Gatekeeper' -and $lc -notmatch 'system\(' -and $lc -match '_NSGetExecutablePath') 'Start traceCORE.app finds the drive from itself, opens this Mac''s app with open(1), no shell, Gatekeeper left alone'

# the engine and the window look in the platform folder first
$hs=[IO.File]::ReadAllText((Join-Path $repo 'src/host-native/Program.cs'))
Check ($hs -match 'internal static string\? PlatformDir' -and $hs -match 'Path\.Combine\(plat, "pwsh", "pwsh"\)' -and $hs -match 'TC_PLATFORM_DIR') 'the window uses the drive''s own PowerShell from its platform folder'
Check ($hs -match 'XDG_CACHE_HOME", Path\.Combine\(home' -and $hs -match 'POWERSHELL_TELEMETRY_OPTOUT", "1"' -and $hs -match 'PYTHONDONTWRITEBYTECODE", "1"' -and $hs -match '== "home"\) continue') 'caches stay on the drive (Reports/_temp/home), no telemetry, no Python caches'
$ms=[IO.File]::ReadAllText((Join-Path $app 'V72-Mail.ps1'))
Check ($ms -match "Join-Path \`$plat 'python/bin/python3'" -and $ms -match 'TC_PLATFORM_DIR') 'Email check and the other Python parts use the platform folder''s Python first'
$tdir=Join-Path $work 'tp';[void](New-Item -ItemType Directory -Path $tdir);Set-Content -LiteralPath (Join-Path $tdir 'tccollect') -Value 'x'
$saved=$env:TC_PLATFORM_DIR;$env:TC_PLATFORM_DIR=$tdir
try{$cx=& pwsh -NoProfile -Command ". '$(Join-Path $app 'V75-Collect.ps1')'; Get-TcCollectorExe"}finally{$env:TC_PLATFORM_DIR=$saved}
Check ([string]$cx -eq (Join-Path $tdir 'tccollect')) 'Collect from this computer finds tccollect in the (staged) platform folder'

if($unix){
    $L=Join-Path $drive 'Start-traceCORE-linux.sh'
    $xdg=Join-Path $work 'xdg';$stg=Join-Path $xdg 'traceCORE-staging'
    # Exercise the Linux x64 launcher path on either Unix test host. Only this
    # fixture's child processes see the stand-in; production host detection stays real.
    $fakeBin=Join-Path $work 'launcher-bin';[void](New-Item -ItemType Directory -Path $fakeBin)
    $unameText=@('#!/bin/sh','case "$1" in -s) echo Linux;; -m) echo x86_64;; *) exit 1;; esac') -join "`n"
    [IO.File]::WriteAllText((Join-Path $fakeBin 'uname'), ($unameText+"`n"),(New-Object Text.UTF8Encoding $false))
    & chmod +x (Join-Path $fakeBin 'uname')
    $base=@{PATH=($fakeBin+':'+$env:PATH);XDG_DATA_HOME=$xdg;TC_TEST_UID='1000';DISPLAY=':99';WAYLAND_DISPLAY=$null;TC_TEST_WEBKIT='yes';TC_TEST_NOEXEC=$null}
    function E([hashtable]$over){$h=@{};foreach($k in $base.Keys){$h[$k]=$base[$k]};foreach($k in $over.Keys){$h[$k]=$over[$k]};$h}
    $hostenv=Join-Path $drive 'hostenv.txt'
    $r=Run 'bash' @($L,'--verify') (E @{})
    Check ($r.Code -eq 0 -and $r.Err -match 'matches the manifest .* nothing was added') '--verify: every program file matches'
    $r=Run 'bash' @($L,'--help') (E @{})
    Check ($r.Code -eq 0 -and $r.Err -match '--verify-package FILE' -and $r.Err -match '--clean-staging') '--help lists what it can do without a window'
    $r=Run 'bash' @($L) (E @{})
    $he=$(if(Test-Path -LiteralPath $hostenv){[IO.File]::ReadAllText($hostenv)}else{''})
    Check ($r.Code -eq 0 -and $he -match ('TC_APP='+[regex]::Escape((Join-Path $drive 'traceCORE'))) -and $he -match ('TC_PLATFORM_DIR='+[regex]::Escape((Join-Path $pl 'linux-x64'))) -and $he -match ('DOTNET_BUNDLE_EXTRACT_BASE_DIR='+[regex]::Escape((Join-Path $drive 'Reports/_temp/dotnet'))) -and $he -match 'POWERSHELL_TELEMETRY_OPTOUT=1') 'the window opens with the drive''s app and platform folders, and .NET unpacks onto the drive, not the home folder'
    # A checksum for a similarly named executable must not authorize the window.
    $sumPath=Join-Path $pl 'linux-x64/SHA256SUMS';$sumText=[IO.File]::ReadAllText($sumPath)
    $shadow=Join-Path $pl 'linux-x64/traceCORE-shadow'
    try{
        Copy-Item -LiteralPath (Join-Path $pl 'linux-x64/traceCORE') -Destination $shadow
        [IO.File]::WriteAllText($sumPath,($sumText.Replace("  ./traceCORE`n","  ./traceCORE-shadow`n")))
        $r=Run 'bash' @($L) (E @{})
        Check ($r.Code -eq 1 -and $r.Err -match 'traceCORE is not in SHA256SUMS') 'a similarly named file cannot stand in for the window checksum'
    }finally{[IO.File]::WriteAllText($sumPath,$sumText);Remove-Item -LiteralPath $shadow -Force}
    $r=Run 'bash' @($L) (E @{TC_TEST_UID='0'})
    Check ($r.Code -eq 5 -and $r.Err -match 'do not open the traceCORE window as root') 'the window never opens as root'
    $r=Run 'bash' @($L) (E @{DISPLAY=$null})
    Check ($r.Code -eq 8 -and $r.Err -match 'no desktop session' -and $r.Err -match 'collect') 'no desktop: it says what works without one'
    $r=Run 'bash' @($L) (E @{TC_TEST_WEBKIT='no'})
    Check ($r.Code -eq 7 -and $r.Err -match 'sudo apt install libwebkit2gtk-4\.1-0' -and $r.Err -match 'dnf install webkit2gtk4\.1') 'no WebKitGTK: the install command per distribution, nothing installed'
    $r=Run 'bash' @($L,'collect','plan','--profile','triage') (E @{})
    Check ($r.Code -eq 0 -and $r.Out -match ('tccollect plan --defs '+[regex]::Escape((Join-Path $drive 'traceCORE/artifacts/artifacts-pack.json'))+' --profile triage')) 'collect runs tccollect with the drive''s definitions, no window needed'
    $pkd=Join-Path $work 'pkgs';[void](& $py (Join-Path $repo 'fixtures/northwind/exchange/make_packages.py') $app $pkd 2>&1)
    $r=Run 'bash' @($L,'--verify-package',(Join-Path $pkd 'linux-pkg.zip')) (E @{})
    Check ($r.Code -eq 0 -and $r.Out -match 'VERIFIED') '--verify-package checks an exchange package with the drive''s Python, no window'
    # changed or added files
    $f=Join-Path $pl 'linux-x64/pwsh/Modules/m.psd1';$orig=[IO.File]::ReadAllText($f);[IO.File]::WriteAllText($f,'@{changed=1}')
    $r=Run 'bash' @($L,'--verify') (E @{});[IO.File]::WriteAllText($f,$orig)
    Check ($r.Code -eq 1 -and $r.Err -match 'differ from the manifest') '--verify: a changed file is found'
    $x=Join-Path $pl 'linux-x64/python/lib/python3.13/__pycache__';[void](New-Item -ItemType Directory -Path $x);Set-Content -LiteralPath (Join-Path $x 'os.cpython-313.pyc') -Value 'x'
    $r=Run 'bash' @($L,'--verify') (E @{});Remove-Item -LiteralPath $x -Recurse -Force
    Check ($r.Code -eq 1 -and $r.Err -match 'os\.cpython-313\.pyc' -and $r.Err -match 'not in the manifest') '--verify: an added file (a compiled cache) is found'
    Set-Content -LiteralPath (Join-Path $pl 'linux-x64/traceCORE') -Value '#!/bin/sh' -NoNewline:$false
    $r=Run 'bash' @($L) (E @{});
    Check ($r.Code -eq 1 -and $r.Err -match 'program differs from the drive''s manifest') 'the window does not start when its program was changed'
    Copy-Item -LiteralPath (Join-Path $fx 'host/linux-x64/traceCORE') -Destination (Join-Path $pl 'linux-x64/traceCORE') -Force
    # a drive that cannot run programs
    $r=Run 'bash' @($L) (E @{TC_TEST_NOEXEC='1'})
    Check ($r.Code -eq 6 -and $r.Err -match 'programs cannot run from this drive' -and $r.Err -match 'bash ".*Start-traceCORE-linux\.sh" --stage' -and -not (Test-Path -LiteralPath $stg)) 'noexec, nobody to ask: it explains, says how to allow staging, and copies nothing'
    $r=Run 'bash' @($L) (E @{TC_TEST_NOEXEC='1';TC_TEST_UID='0'})
    Check ($r.Code -eq 6 -and -not (Test-Path -LiteralPath $stg)) 'nothing is copied without the examiner asking'
    Remove-Item -LiteralPath $hostenv -ErrorAction SilentlyContinue
    $r=Run 'bash' @($L,'--stage') (E @{TC_TEST_NOEXEC='1'})
    $sd=@(Get-ChildItem -LiteralPath $stg -Directory -ErrorAction SilentlyContinue)
    $he=$(if(Test-Path -LiteralPath $hostenv){[IO.File]::ReadAllText($hostenv)}else{''})
    Check ($r.Code -eq 0 -and $sd.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $sd[0].FullName '.tracecore-staging')) -and $r.Err -match 'Staged and checked') '--stage copies this computer''s programs, checks every file and marks the copy'
    Check ($he -match ('TC_PLATFORM_DIR='+[regex]::Escape($sd[0].FullName)) -and $he -match ('TC_APP='+[regex]::Escape((Join-Path $drive 'traceCORE'))) -and $he -match ('DOTNET_BUNDLE_EXTRACT_BASE_DIR='+[regex]::Escape((Join-Path $sd[0].FullName '.net-extract')))) 'the staged window runs from the copy, with cases and reports still on the drive'
    $mf=[IO.File]::ReadAllText((Join-Path $sd[0].FullName '.tracecore-staging'))
    Check ($mf -match '^traceCORE staging copy' -and $mf -match 'platform=linux-x64' -and $mf -match ('from='+[regex]::Escape((Join-Path $pl 'linux-x64')))) 'the marker says what the copy is and where it came from'
    Remove-Item -LiteralPath $hostenv -ErrorAction SilentlyContinue
    $r=Run 'bash' @($L) (E @{TC_TEST_NOEXEC='1'})
    $he=$(if(Test-Path -LiteralPath $hostenv){[IO.File]::ReadAllText($hostenv)}else{''})
    Check ($r.Code -eq 0 -and $he -match ('TC_PLATFORM_DIR='+[regex]::Escape($sd[0].FullName))) 'next time, a staged copy that still matches is used without asking again'
    Add-Content -LiteralPath (Join-Path $sd[0].FullName 'pwsh/Modules/m.psd1') -Value 'tampered'
    $r=Run 'bash' @($L) (E @{TC_TEST_NOEXEC='1'})
    Check ($r.Code -eq 6) 'a staged copy that no longer matches is not used'
    $decoy=Join-Path $stg 'not-ours';[void](New-Item -ItemType Directory -Path $decoy);Set-Content -LiteralPath (Join-Path $decoy 'keep.txt') -Value 'x'
    $r=Run 'bash' @($L,'--clean-staging') (E @{})
    Check ($r.Code -eq 0 -and -not (Test-Path -LiteralPath $sd[0].FullName) -and (Test-Path -LiteralPath (Join-Path $decoy 'keep.txt')) -and $r.Err -match '1 staged copy removed') '--clean-staging removes only the copies it made'
    $ls=[IO.File]::ReadAllText((Join-Path $pl 'launch.sh'))
    Check ($ls -notmatch 'spctl --master-disable|xattr -d|xattr -c|chmod \+x "\$plat' -and $ls -match 'never worked around') 'the launcher never turns off Gatekeeper, strips quarantine or changes the drive''s files'
}else{"skip the launcher on this system (bash and a Unix system needed)"}
}finally{Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
"$fail failure(s)";if($fail){exit 1}
