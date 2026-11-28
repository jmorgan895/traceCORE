#requires -Version 5.1
<#
traceCORE - release build (run on YOUR Windows PC, not on a computer being examined).

Makes a signed release ZIP from this folder:
  1. copies the tool to a staging folder (Reports and Cases are never included);
  2. compiles traceCORE.exe (the signed launcher) with the C# compiler built into Windows;
  3. signs the launcher and every script and module this tool owns with Authenticode (SHA-256, RFC 3161 timestamp).
     Third-party programs keep their makers' own signatures and are not re-signed;
  4. checks every signature, writes SIGNED.json, and rebuilds PACKAGE-SHA256.json and addons\tools.manifest.json
     (signing changes the files, so the fingerprints must be taken afterwards);
  5. zips the result and writes a build log next to it.

Signing modes
  -Mode ArtifactSigning   Azure Artifact Signing (Elemental Enterprise's verified identity). Needs SignTool
                          10.0.22621.755+, the Microsoft.ArtifactSigning.Client dlib, .NET 8 runtime, a signed-in
                          Azure account with the "Artifact Signing Certificate Profile Signer" role, and metadata.json.
                          One-time setup:  winget install -e --id Microsoft.Azure.ArtifactSigningClientTools
  -Mode Certificate       An OV code-signing certificate on a hardware token or in your certificate store (-Thumbprint).
  -Mode TestCertificate   Makes a self-signed certificate for trying the whole flow on your own PC. NOT for anyone
                          else: other computers will show the files as signed by an untrusted publisher.
  -Mode None              Builds the launcher and package without signing.

Editions
  -Edition Public     (default) for anyone: no Sysinternals (Microsoft does not allow them to be shipped); people link
                      them in Settings > Components.
  -Edition Internal   Elemental Enterprise's own copy: everything, including the Sysinternals programs, already linked.
                      Microsoft's terms allow any number of copies on your own devices but not passing them on, so
                      this edition is marked NOT FOR DISTRIBUTION and must stay inside Elemental Enterprise.
                      -SysinternalsFrom <folder or SysinternalsSuite.zip>; default: addons\Tools\Sysinternals in the source.

Examples
  .\build\Build-Release.ps1 -Mode TestCertificate -Edition Internal
  .\build\Build-Release.ps1 -Mode ArtifactSigning -MetadataJson C:\signing\metadata.json
  .\build\Build-Release.ps1 -Mode Certificate -Thumbprint 0123ABCD...
#>
[CmdletBinding()]
param(
    [ValidateSet('ArtifactSigning','Certificate','TestCertificate','None')][string]$Mode='TestCertificate',
    [string]$Source='',
    [string]$OutDir='',
    [string]$Version='7.2',
    [string]$MetadataJson='',
    [string]$DlibPath='',
    [string]$SignToolPath='',
    [string]$Thumbprint='',
    [string]$TimestampUrl='http://timestamp.acs.microsoft.com',
    [string]$Publisher='Elemental Enterprise',
    [ValidateSet('Public','Internal')][string]$Edition='Public',
    [string]$SysinternalsFrom=''
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
if(-not $Source){$Source=Split-Path -Parent (Split-Path -Parent $PSCommandPath)}
if(-not $OutDir){$OutDir=Join-Path (Split-Path -Parent $Source) 'release'}
$stamp=(Get-Date).ToString('yyyyMMdd-HHmmss')
[void](New-Item -ItemType Directory -Force -Path $OutDir)
$log=Join-Path $OutDir ('build-'+$stamp+'.log')
function Say([string]$T,[string]$Level='INFO'){$line=(Get-Date).ToString('HH:mm:ss')+'  '+$Level.PadRight(5)+'  '+$T;Write-Host $line -ForegroundColor $(switch($Level){'ERROR'{'Red'}'WARN'{'Yellow'}'OK'{'Green'}default{'Gray'}});Add-Content -LiteralPath $log -Value $line -Encoding UTF8}
trap {Say ('Build stopped: '+$_.Exception.Message+' ('+[IO.Path]::GetFileName([string]$_.InvocationInfo.ScriptName)+':'+$_.InvocationInfo.ScriptLineNumber+')') 'ERROR';break}

Say ('traceCORE '+$Version+' release build, '+$Edition+' edition, mode '+$Mode)
Say ('Source: '+$Source)
foreach($must in 'Start-Menu.ps1','V72-Diag.ps1','build\Launcher.cs','build\traceCORE.manifest','build\traceCORE.ico'){if(-not (Test-Path -LiteralPath (Join-Path $Source $must))){throw ('Missing '+$must+' in the source folder.')}}

# ---------- 1. staging ----------
$name='traceCORE-'+$Version
$stage=Join-Path $OutDir ('stage-'+$stamp);$pkg=Join-Path $stage $name
Say ('Copying to '+$pkg)
[void](New-Item -ItemType Directory -Force -Path $pkg)
$skipTop=@('Reports','Cases','release')
foreach($item in @(Get-ChildItem -LiteralPath $Source -Force)){
    if($skipTop -contains $item.Name){continue}
    Copy-Item -LiteralPath $item.FullName -Destination $pkg -Recurse -Force
}
# Things that belong to this PC, not to the release: settings, programs you linked (Microsoft does not allow
# Sysinternals to be shipped), and their records.
$siTemp=''
if($Edition -eq 'Internal'){
    # Keep a copy of the Sysinternals programs before the staging clean-up below.
    $from=if($SysinternalsFrom){$SysinternalsFrom}else{Join-Path $Source 'addons\Tools\Sysinternals'}
    if(-not (Test-Path -LiteralPath $from)){throw ('Internal edition: Sysinternals not found at '+$from+'. Link them in Settings > Components on this PC first, or pass -SysinternalsFrom.')}
    $siTemp=Join-Path $OutDir ('si-'+$stamp);[void](New-Item -ItemType Directory -Force -Path $siTemp)
    if((Get-Item -LiteralPath $from).PSIsContainer){Copy-Item -Path (Join-Path $from '*.exe') -Destination $siTemp}
    else{Add-Type -AssemblyName System.IO.Compression.FileSystem;[IO.Compression.ZipFile]::ExtractToDirectory($from,$siTemp)}
}
# 7.2: copyleft programs (Velociraptor AGPL, libpff LGPL, bulk_extractor GPL) are get-and-link too. The internal edition keeps the copies
# linked on this PC; the public edition never contains them.
$clTemp='';$clEntries=@()
if($Edition -eq 'Internal'){
    $clTemp=Join-Path $OutDir ('cl-'+$stamp);[void](New-Item -ItemType Directory -Force -Path $clTemp)
    foreach($d in 'Velociraptor','libpff','bulk_extractor'){$src=Join-Path $Source ('addons\Tools\'+$d);if(Test-Path -LiteralPath $src){Copy-Item -LiteralPath $src -Destination (Join-Path $clTemp $d) -Recurse -Force}}
    $lj=Join-Path $Source 'addons\tools.local.json';if(Test-Path -LiteralPath $lj){try{$clEntries=@(@((Get-Content -LiteralPath $lj -Raw | ConvertFrom-Json).files) | Where-Object {$_.component -in 'velociraptor','libpff','bulk_extractor'})}catch{}}
}
foreach($x in 'settings.json','addons\tools.local.json','addons\Tools\Sysinternals','addons\Tools\Velociraptor','addons\Tools\libpff','addons\Tools\bulk_extractor','tools\Forensic-Bundle\tools\bulk_extractor','tools\Forensic-Bundle\sources\bulk-extractor-source.tar.gz','tools\Forensic-Bundle\licenses\bulk_extractor','tools\Forensic-Bundle\tools\velociraptor','tools\Forensic-Bundle\tools\pypff','tools\Forensic-Bundle\sources\velociraptor-source.zip','addons\TcNtfs.dll','edition.json'){$p=Join-Path $pkg $x;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Recurse -Force;Say ('Left out of the release: '+$x)}}
Get-ChildItem -LiteralPath $pkg -Recurse -File -Force | ForEach-Object {try{Remove-Item -LiteralPath ($_.FullName+':Zone.Identifier') -ErrorAction SilentlyContinue}catch{}}

if($Edition -eq 'Internal'){
    $cat=Get-Content -LiteralPath (Join-Path $pkg 'addons\components.json') -Raw | ConvertFrom-Json
    $si=@(@($cat.components) | Where-Object {$_.id -eq 'sysinternals'})[0]
    $dest=Join-Path $pkg 'addons\Tools\Sysinternals';[void](New-Item -ItemType Directory -Force -Path $dest)
    $entries=New-Object 'System.Collections.Generic.List[object]';$missing=@()
    foreach($f in @($si.files)){
        $names=@([string]$f.name)+@($(if($f.PSObject.Properties['alt']){$f.alt}else{@()}))
        foreach($n in $names){
            $src=@(Get-ChildItem -LiteralPath $siTemp -Recurse -File -Filter $n -ErrorAction SilentlyContinue)
            if(-not $src.Count){if($n -eq $f.name){$missing+=$n};continue}
            $g=Get-AuthenticodeSignature -LiteralPath $src[0].FullName
            if($g.Status -ne 'Valid' -or $g.SignerCertificate.Subject -notmatch 'Microsoft Corporation'){throw ($n+' does not carry a valid Microsoft signature; not included.')}
            $t=Join-Path $dest $n;Copy-Item -LiteralPath $src[0].FullName -Destination $t -Force
            $entries.Add([pscustomobject]@{path=('Tools\Sysinternals\'+$n);component='sysinternals';sha256=(Get-FileHash -LiteralPath $t -Algorithm SHA256).Hash;version=(Get-Item -LiteralPath $t).VersionInfo.FileVersion;signer=$g.SignerCertificate.Subject;source='Internal edition build '+$stamp;linkedBy=$(try{[Security.Principal.WindowsIdentity]::GetCurrent().Name}catch{$env:USERNAME});linked=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');termsAccepted=[string]$si.terms})
        }
    }
    if($missing.Count){Say ('Internal edition: not found and left out: '+($missing -join ', ')) 'WARN'}
    # copyleft programs linked on this PC (fingerprints re-checked against what was linked)
    foreach($d in 'Velociraptor','libpff','bulk_extractor'){
        $src=Join-Path $clTemp $d;if(-not (Test-Path -LiteralPath $src)){Say ('Internal edition: '+$d+' is not linked on this PC; left out (link it in Settings > Components and build again).') 'WARN';continue}
        $dest2=Join-Path $pkg ('addons\Tools\'+$d);Copy-Item -LiteralPath $src -Destination $dest2 -Recurse -Force
        foreach($e in @($clEntries | Where-Object {$_.path -like ('Tools\'+$d+'\*')})){
            $t=Join-Path $pkg ('addons\'+[string]$e.path)
            if((Test-Path -LiteralPath $t) -and (Get-FileHash -LiteralPath $t -Algorithm SHA256).Hash -eq [string]$e.sha256){$entries.Add($e)}else{Say ('Internal edition: '+[string]$e.path+' changed since it was linked; left out.') 'WARN';Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue}
        }
    }
    if($clTemp){Remove-Item -LiteralPath $clTemp -Recurse -Force -ErrorAction SilentlyContinue}
    [IO.File]::WriteAllText((Join-Path $pkg 'addons\tools.local.json'),([pscustomobject]@{about='Internal edition: Sysinternals, Velociraptor, libpff and bulk_extractor included for Elemental Enterprise''s own use (their licences: own devices only / not for distribution without source).';files=$entries.ToArray()} | ConvertTo-Json -Depth 5),(New-Object Text.UTF8Encoding $false))
    $ed=[pscustomobject]@{Edition='Internal';Organization=$Publisher;NotForDistribution=$true;Notice=('Internal edition for '+$Publisher+'. Includes Microsoft Sysinternals programs under Microsoft''s licence, which allows copies on your own devices only. Do not give this copy to anyone outside '+$Publisher+'.');Built=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}
    [IO.File]::WriteAllText((Join-Path $pkg 'edition.json'),($ed | ConvertTo-Json),(New-Object Text.UTF8Encoding $false))
    Remove-Item -LiteralPath $siTemp -Recurse -Force
    Say ('Internal edition: '+$entries.Count+' Sysinternals programs included and linked; marked NOT FOR DISTRIBUTION.') 'OK'
}else{
    [IO.File]::WriteAllText((Join-Path $pkg 'edition.json'),([pscustomobject]@{Edition='Public';Organization=$Publisher;NotForDistribution=$false;Notice='';Built=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')} | ConvertTo-Json),(New-Object Text.UTF8Encoding $false))
}

# ---------- 2. launcher ----------
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if(-not (Test-Path -LiteralPath $csc)){$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'}
if(-not (Test-Path -LiteralPath $csc)){throw 'The C# compiler that ships with .NET Framework 4.x was not found.'}
$exe=Join-Path $pkg 'traceCORE.exe'
$b=Join-Path $pkg 'build'
$cargs=@('/nologo','/target:winexe','/platform:anycpu','/optimize+','/langversion:5',('/out:'+$exe),('/win32icon:'+(Join-Path $b 'traceCORE.ico')),('/win32manifest:'+(Join-Path $b 'traceCORE.manifest')),'/r:System.Windows.Forms.dll',(Join-Path $b 'Launcher.cs'))
$o=& $csc @cargs 2>&1;if($LASTEXITCODE -ne 0){Say (($o | Out-String).Trim()) 'ERROR';throw 'The launcher did not compile.'}
$vi=(Get-Item -LiteralPath $exe).VersionInfo
Say ('Launcher built: '+$vi.FileDescription+' '+$vi.FileVersion+', '+$vi.CompanyName) 'OK'
# 7.2: the NTFS reader as a signed library (the scripts compile addons\TcNtfs.cs themselves when it is missing).
$ntfsDll=Join-Path $pkg 'addons\TcNtfs.dll'
$o=& $csc @('/nologo','/target:library','/platform:anycpu','/optimize+','/langversion:5',('/out:'+$ntfsDll),(Join-Path $pkg 'addons\TcNtfs.cs')) 2>&1
if($LASTEXITCODE -ne 0){Say (($o | Out-String).Trim()) 'ERROR';throw 'The NTFS reader (addons\TcNtfs.cs) did not compile.'}
Say 'NTFS reader built: addons\TcNtfs.dll' 'OK'
# 7.4: the timeline helpers (Amcache reader, timeline index) the same way.
$tlDll=Join-Path $pkg 'addons\TcTimeline.dll'
$o=& $csc @('/nologo','/target:library','/platform:anycpu','/optimize+','/langversion:5',('/out:'+$tlDll),(Join-Path $pkg 'addons\TcTimeline.cs')) 2>&1
if($LASTEXITCODE -ne 0){Say (($o | Out-String).Trim()) 'ERROR';throw 'The timeline helpers (addons\TcTimeline.cs) did not compile.'}
Say 'Timeline helpers built: addons\TcTimeline.dll' 'OK'

# ---------- 3. what to sign: this tool's own code only ----------
$own=New-Object 'System.Collections.Generic.List[string]'
$own.Add($exe);$own.Add($ntfsDll);$own.Add($tlDll)
foreach($f in @(Get-ChildItem -LiteralPath $pkg -File -Include '*.ps1','*.psm1','*.psd1' -Recurse | Where-Object {
        $rel=$_.FullName.Substring($pkg.Length+1)
        $rel -notmatch '^(tools|rules)\\' -and $rel -notmatch '^addons\\Tools\\'})){$own.Add($f.FullName)}
Say ([string]$own.Count+' files to sign (launcher, scripts, modules). Third-party programs keep their own signatures.')

function Find-SignTool {
    if($SignToolPath -and (Test-Path -LiteralPath $SignToolPath)){return $SignToolPath}
    $c=@(Get-ChildItem -Path (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\*\x64\signtool.exe') -ErrorAction SilentlyContinue | Sort-Object {[version]($_.Directory.Parent.Name)} -Descending)
    if($c.Count){return $c[0].FullName}
    $c=@(Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA 'Microsoft\MicrosoftArtifactSigningClientTools\*\signtool.exe'),(Join-Path ${env:ProgramFiles} 'Microsoft Artifact Signing Client Tools\*signtool.exe') -ErrorAction SilentlyContinue)
    if($c.Count){return $c[0].FullName}
    throw 'SignTool was not found. Install the Windows SDK signing tools or the Artifact Signing Client Tools (winget install -e --id Microsoft.Azure.ArtifactSigningClientTools), or pass -SignToolPath.'
}
function Invoke-SignTool([string[]]$ArgList,[string[]]$Files){
    $st=Find-SignTool
    for($i=0;$i -lt $Files.Count;$i+=40){
        $chunk=@($Files[$i..([Math]::Min($i+39,$Files.Count-1))])
        $o=& $st @ArgList @chunk 2>&1;$code=$LASTEXITCODE
        foreach($l in @($o | ForEach-Object {[string]$_} | Where-Object {$_ -match '(?i)error|warning|Successfully signed|Number of files'})){Say ('signtool: '+$l.Trim())}
        if($code -ne 0){throw ('SignTool failed (exit '+$code+'). See the lines above; a 403 usually means the endpoint region in metadata.json does not match the account.')}
    }
}

# ---------- 4. sign ----------
$cert=$null
switch($Mode){
    'ArtifactSigning' {
        if(-not $MetadataJson -or -not (Test-Path -LiteralPath $MetadataJson)){throw 'Pass -MetadataJson (Endpoint, CodeSigningAccountName, CertificateProfileName).'}
        if(-not $DlibPath){$c=@(Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA 'Microsoft\MicrosoftArtifactSigningClientTools'),(Join-Path ${env:ProgramFiles} 'Microsoft Artifact Signing Client Tools'),(Join-Path ${env:ProgramFiles(x86)} 'Microsoft Artifact Signing Client Tools') -Recurse -Filter 'Azure.CodeSigning.Dlib.dll' -ErrorAction SilentlyContinue | Where-Object {$_.DirectoryName -match 'x64'});if($c.Count){$DlibPath=$c[0].FullName}}
        if(-not $DlibPath -or -not (Test-Path -LiteralPath $DlibPath)){throw 'Azure.CodeSigning.Dlib.dll was not found; pass -DlibPath.'}
        Say ('Signing with Artifact Signing ('+$DlibPath+')')
        Invoke-SignTool @('sign','/v','/fd','SHA256','/tr',$TimestampUrl,'/td','SHA256','/dlib',$DlibPath,'/dmdf',$MetadataJson) $own.ToArray()
    }
    'Certificate' {
        if(-not $Thumbprint){throw 'Pass -Thumbprint of the code-signing certificate.'}
        Say ('Signing with certificate '+$Thumbprint)
        Invoke-SignTool @('sign','/v','/fd','SHA256','/tr',$TimestampUrl,'/td','SHA256','/sha1',$Thumbprint) $own.ToArray()
    }
    'TestCertificate' {
        $cert=@(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object {$_.Subject -eq ('CN='+$Publisher+' (TEST ONLY)') -and $_.NotAfter -gt (Get-Date)})[0]
        if(-not $cert){$cert=New-SelfSignedCertificate -Type CodeSigningCert -Subject ('CN='+$Publisher+' (TEST ONLY)') -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(1);Say ('Made test certificate '+$cert.Thumbprint+' (CurrentUser\My). To make this PC trust it for testing, import it into CurrentUser\Root and CurrentUser\TrustedPublisher.') 'WARN'}
        Say 'Signing with the TEST certificate (for your own PC only)' 'WARN'
        $ts=if($PSBoundParameters.ContainsKey('TimestampUrl')){$TimestampUrl}else{'http://timestamp.digicert.com'}
        foreach($f in $own){$r=Set-AuthenticodeSignature -LiteralPath $f -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $ts -ErrorAction Stop;if($r.Status -notin 'Valid','UnknownError'){throw ('Signing failed for '+$f+': '+$r.StatusMessage)}}
    }
    'None' {Say 'Not signing (-Mode None).' 'WARN'}
}

# ---------- 5. check every signature ----------
$files=New-Object 'System.Collections.Generic.List[string]';$sub='';$thumb='';$bad=0
if($Mode -ne 'None'){
    foreach($f in $own){
        $g=Get-AuthenticodeSignature -LiteralPath $f;$rel=$f.Substring($pkg.Length+1)
        $okStatus=if($Mode -eq 'TestCertificate'){$g.Status -in 'Valid','UnknownError'}else{$g.Status -eq 'Valid'}
        if(-not $okStatus -or -not $g.SignerCertificate){Say ('Signature check failed: '+$rel+' - '+$g.Status+' '+$g.StatusMessage) 'ERROR';$bad++;continue}
        if(-not $g.TimeStamperCertificate){Say ('No timestamp on '+$rel+' (the signature will stop verifying when the certificate expires)') 'WARN'}
        $sub=$g.SignerCertificate.Subject;$thumb=$g.SignerCertificate.Thumbprint;$files.Add($rel)
    }
    if($bad){throw ([string]$bad+' files failed the signature check.')}
    Say ([string]$files.Count+' signatures verified. Signer: '+$sub) 'OK'
    $pubName=if($sub -match 'CN=([^,]+)'){$Matches[1]}else{$Publisher}
    $sj=[pscustomobject]@{Product='traceCORE';Version=$Version;Publisher=$pubName;Subject=$sub;Thumbprint=$thumb;Mode=$Mode;Signed=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Files=$files.ToArray()}
    [IO.File]::WriteAllText((Join-Path $pkg 'SIGNED.json'),($sj | ConvertTo-Json -Depth 4),(New-Object Text.UTF8Encoding $false))
}

# ---------- 6. fingerprints after signing ----------
$man=Join-Path $pkg 'addons\tools.manifest.json'
if(Test-Path -LiteralPath $man){
    $m=Get-Content -LiteralPath $man -Raw | ConvertFrom-Json
    foreach($e in @($m.files)){$p=Join-Path (Join-Path $pkg 'addons') ([string]$e.path);if(Test-Path -LiteralPath $p){$e.sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash;$e.bytes=(Get-Item -LiteralPath $p).Length}}
    $m.generatedUtc=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ssZ')
    [IO.File]::WriteAllText($man,($m | ConvertTo-Json -Depth 6),(New-Object Text.UTF8Encoding $false))
}
$pk=[ordered]@{}
foreach($f in @(Get-ChildItem -LiteralPath $pkg -Recurse -File -Force | Sort-Object FullName)){
    $rel=$f.FullName.Substring($pkg.Length+1).Replace('\','/')
    if($rel -eq 'PACKAGE-SHA256.json' -or $rel -like 'Reports/*' -or $rel -like 'tools/Forensic-Bundle*' -or $rel -like '*Windows-Forensic-Tools-Bundle.zip'){continue}
    $pk[$rel]=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
}
$sorted=[ordered]@{};foreach($k in @($pk.Keys | Sort-Object {$_} -CaseSensitive)){$sorted[$k]=$pk[$k]}
[IO.File]::WriteAllText((Join-Path $pkg 'PACKAGE-SHA256.json'),($sorted | ConvertTo-Json),(New-Object Text.UTF8Encoding $false))
Say ('Fingerprints rebuilt for '+$sorted.Count+' files.') 'OK'

# ---------- 7. zip ----------
$zip=Join-Path $OutDir ($name+$(if($Edition -eq 'Internal'){'-INTERNAL'}else{''})+$(if($Mode -eq 'None'){'-unsigned'}elseif($Mode -eq 'TestCertificate'){'-TEST-signed'}else{''})+'-'+$stamp+'.zip')
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($stage,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
Say ('Release: '+$zip+' ('+[Math]::Round((Get-Item -LiteralPath $zip).Length/1MB,1)+' MB), SHA-256 '+(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash) 'OK'
Remove-Item -LiteralPath $stage -Recurse -Force
Say ('Build log: '+$log)
