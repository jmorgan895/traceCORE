# traceCORE 7.2 - third-party components: what is included, what Windows provides, and what you get from the maker
# and link here (like HandBrake once asked people to fetch a codec themselves).
#   addons\components.json     the catalog (shipped, fingerprinted)
#   addons\tools.local.json    programs you linked on this drive: path, SHA-256 at the time you linked it, signer,
#                              where it came from, who linked it and when, and that you accepted the maker's terms.
#                              The tool checks read it next to tools.manifest.json, and still require a valid signature
#                              from the expected maker every time a linked program is used.
# Nothing here downloads anything unless you press "Download from <maker>" and accept the maker's terms first.

function Get-TcRoot {if($env:RAR_ROOT -and (Test-Path -LiteralPath $env:RAR_ROOT)){$env:RAR_ROOT.TrimEnd('\','/')}else{Split-Path -Parent $PSCommandPath}}
function Get-TcCatalog {Get-Content -LiteralPath (Join-Path (Get-TcRoot) 'addons\components.json') -Raw | ConvertFrom-Json}
function Get-TcLocal {
    $p=Join-Path (Get-TcRoot) 'addons\tools.local.json'
    if(Test-Path -LiteralPath $p){try{$o=Get-Content -LiteralPath $p -Raw | ConvertFrom-Json;if(-not $o.PSObject.Properties['files']){$o | Add-Member files @()};return $o}catch{}}
    [pscustomobject]@{about='Programs linked on this drive by the person using it (Settings > Components). Not part of the release.';files=@()}
}
function Save-TcLocal {param($Local) [IO.File]::WriteAllText((Join-Path (Get-TcRoot) 'addons\tools.local.json'),($Local | ConvertTo-Json -Depth 5),(New-Object Text.UTF8Encoding $false))}
function Test-TcSigner {
    # True when the file carries a valid Authenticode signature whose subject names the expected maker.
    param([string]$Path,[string]$Signer)
    try{$g=Get-AuthenticodeSignature -LiteralPath $Path;return ($g.Status -eq 'Valid' -and $g.SignerCertificate -and $g.SignerCertificate.Subject -match [regex]::Escape($Signer))}catch{return $false}
}
function Test-TcComponentFile {
    # A linked file is accepted when it matches the fingerprint the catalog gives for it (unsigned files such as
    # libpff's Python module), otherwise when it carries a valid signature from the maker.
    param([string]$Path,$Component,$FileEntry)
    if($FileEntry -and $FileEntry.PSObject.Properties['sha256'] -and [string]$FileEntry.sha256){return ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq ([string]$FileEntry.sha256).ToUpperInvariant())}
    if([string]$Component.signer){return (Test-TcSigner $Path ([string]$Component.signer))}
    return $false
}
function Get-TcFileVersion {param([string]$Path) try{(Get-Item -LiteralPath $Path).VersionInfo.FileVersion}catch{''}}

function Get-TcComponentStatus {
    # One row per component: Ready / Not linked / Partly linked / Missing / Changed / Not found, with a plain detail line.
    $root=Get-TcRoot;$cat=Get-TcCatalog;$loc=Get-TcLocal;$out=New-Object 'System.Collections.Generic.List[object]'
    foreach($c in @($cat.components)){
        $status='';$detail=''
        switch([string]$c.policy){
            'GetAndLink' {
                $dir=Join-Path (Join-Path $root 'addons') ([string]$c.folder);$have=0;$bad=@();$n=@($c.files).Count
                foreach($f in @($c.files)){
                    $p=Join-Path $dir $f.name
                    if(-not (Test-Path -LiteralPath $p)){continue}
                    $rel=([string]$c.folder)+'\'+$f.name
                    $e=@(@($loc.files) | Where-Object {$_.path -eq $rel})
                    if(-not $e.Count){$bad+=($f.name+' is not linked (use Link files)');continue}
                    if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne [string]$e[0].sha256){$bad+=($f.name+' changed since it was linked');continue}
                    $have++
                }
                $status=if($bad.Count){'Changed'}elseif($have -eq $n){'Ready'}elseif($have){'Partly linked'}else{'Not linked'}
                $edf=Join-Path $root 'edition.json';$internal=$false;try{if(Test-Path -LiteralPath $edf){$internal=((Get-Content -LiteralPath $edf -Raw | ConvertFrom-Json).Edition -eq 'Internal')}}catch{}
                $detail=if($bad.Count){$bad -join '; '}elseif($internal -and $have){'Included in this internal edition ('+[string]$have+' of '+$n+'); not for distribution'}elseif($have){[string]$have+' of '+$n+' programs linked'}else{'Get it from '+$c.maker+', then link it here. The checks that need it are skipped until then.'}
            }
            'Included' {
                $p=if($c.PSObject.Properties['notice'] -and $c.notice){Join-Path $root ([string]$c.notice)}else{''}
                $status=if(-not $p -or (Test-Path -LiteralPath $p)){'Included'}else{'Missing'}
                $detail=if($status -eq 'Included'){'Ships with traceCORE under '+$c.licence}else{'Its files are missing from this drive; extract the release again.'}
            }
            'Windows' {
                $found=switch([string]$c.detect){
                    'powershell' {[string]$PSVersionTable.PSVersion}
                    'edge' {$e=@(${env:ProgramFiles(x86)},$env:ProgramFiles | Where-Object {$_} | ForEach-Object {Join-Path $_ 'Microsoft\Edge\Application\msedge.exe'} | Where-Object {Test-Path -LiteralPath $_});if($e.Count){Get-TcFileVersion $e[0]}else{''}}
                    'winget' {$w=Get-Command winget.exe -ErrorAction SilentlyContinue;if($w){'present'}else{''}}
                    default {''}
                }
                $status=if($found){'On this PC'}else{'Not found'};$detail=if($found){'Version '+$found}else{'Not on this computer; '+$c.purpose}
            }
            'BuildTools' {
                $found=switch([string]$c.detect){
                    'adk' {$k='HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots';$r=try{(Get-ItemProperty $k -ErrorAction Stop).KitsRoot10}catch{''};if($r -and (Test-Path -LiteralPath (Join-Path $r 'Assessment and Deployment Kit\Windows Preinstallation Environment'))){'ADK and WinPE add-on'}elseif($r){'ADK without the WinPE add-on'}else{''}}
                    'signtool' {$s=@(if(${env:ProgramFiles(x86)}){Get-ChildItem -Path (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\*\x64\signtool.exe') -ErrorAction SilentlyContinue});if($s.Count){'SignTool present'}else{''}}
                    default {''}
                }
                $status=if($found){'On this PC'}else{'Not on this PC'};$detail=if($found){$found}else{'Only needed on the PC where you build. '+$c.purpose}
            }
        }
        $out.Add([pscustomobject]@{Id=[string]$c.id;Name=[string]$c.name;Maker=[string]$c.maker;Policy=[string]$c.policy;Status=$status;Detail=$detail;Licence=[string]$c.licence;Page=[string]$c.page;UsedBy=(@($c.usedBy) -join ', ');Purpose=[string]$c.purpose;Item=$c})
    }
    $out.ToArray()
}

function Add-TcComponentFiles {
    # Links a Get-and-link component from files you downloaded: any mix of the programs themselves, a folder
    # holding them, or the maker's ZIP. Each program must carry a valid signature from the maker; only the programs
    # the catalog names are copied, into addons\<folder>. Returns what was linked and what was refused.
    param([Parameter(Mandatory=$true)][string]$Id,[Parameter(Mandatory=$true)][string[]]$Paths,[string]$Source='Chosen by the user',[switch]$TermsAccepted)
    if(-not $TermsAccepted){throw 'Accept the maker''s licence terms first.'}
    $root=Get-TcRoot;$c=@(@((Get-TcCatalog).components) | Where-Object {$_.id -eq $Id});if(-not $c.Count){throw ('Unknown component '+$Id)};$c=$c[0]
    if($c.policy -ne 'GetAndLink'){throw ($c.name+' is not a linked component.')}
    $dest=Join-Path (Join-Path $root 'addons') ([string]$c.folder);[void](New-Item -ItemType Directory -Force -Path $dest)
    $work=Join-Path ([IO.Path]::GetTempPath()) ('tc-link-'+[guid]::NewGuid().ToString('N'));[void](New-Item -ItemType Directory -Force -Path $work)
    $want=@{};$entryFor=@{}
    foreach($f in @($c.files)){
        $want[([string]$f.name).ToLowerInvariant()]=[string]$f.name;$entryFor[[string]$f.name]=$f
        # alt = another file of the same tool kept under its own name (32-bit Sysinternals); aliases = the maker's
        # download name for this file, saved under the catalog name (velociraptor-v0.77.3-windows-amd64.exe -> velociraptor.exe).
        foreach($a in @($(if($f.PSObject.Properties['alt']){$f.alt}else{@()}))){if($c.id -eq 'velociraptor'){$want[([string]$a).ToLowerInvariant()]=[string]$f.name}else{$want[([string]$a).ToLowerInvariant()]=[string]$a;$entryFor[[string]$a]=$f}}
    }
    $cands=New-Object 'System.Collections.Generic.List[string]'
    try{
        foreach($p in $Paths){
            if(Test-Path -LiteralPath $p -PathType Container){foreach($x in @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue)){$cands.Add($x.FullName)}}
            elseif([IO.Path]::GetExtension($p) -ieq '.gz'){
                $t=Join-Path $work ([IO.Path]::GetFileNameWithoutExtension($p))
                $in=[IO.File]::OpenRead($p);try{$gz=New-Object IO.Compression.GZipStream($in,[IO.Compression.CompressionMode]::Decompress);$o=[IO.File]::Create($t);try{$gz.CopyTo($o)}finally{$o.Dispose();$gz.Dispose()}}finally{$in.Dispose()}
                $cands.Add($t)
            }
            elseif([IO.Path]::GetExtension($p) -ieq '.zip' -or [IO.Path]::GetExtension($p) -ieq '.whl'){
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                $z=[IO.Compression.ZipFile]::OpenRead($p)
                try{foreach($en in $z.Entries){$nm=$en.Name.ToLowerInvariant();if($want.ContainsKey($nm)){$t=Join-Path $work $en.Name;[IO.Compression.ZipFileExtensions]::ExtractToFile($en,$t,$true);$cands.Add($t)}}}finally{$z.Dispose()}
            }
            elseif(Test-Path -LiteralPath $p -PathType Leaf){$cands.Add($p)}
        }
        $loc=Get-TcLocal;$files=New-Object 'System.Collections.Generic.List[object]';foreach($e in @($loc.files)){$files.Add($e)}
        $linked=New-Object 'System.Collections.Generic.List[string]';$refused=New-Object 'System.Collections.Generic.List[string]'
        foreach($f in $cands){
            $nm=[IO.Path]::GetFileName($f).ToLowerInvariant();if(-not $want.ContainsKey($nm)){continue}
            if(-not (Test-TcComponentFile $f $c $entryFor[$want[$nm]])){$refused.Add([IO.Path]::GetFileName($f)+$(if($entryFor[$want[$nm]] -and $entryFor[$want[$nm]].PSObject.Properties['sha256']){' (fingerprint does not match the maker''s release)'}else{' (no valid '+$c.signer+' signature)'}));if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Warn' 'Blocked' ('Refused to link '+$f+': not signed by '+$c.signer)};continue}
            try{Remove-Item -LiteralPath ($f+':Zone.Identifier') -ErrorAction SilentlyContinue}catch{}
            $t=Join-Path $dest $want[$nm];if([IO.Path]::GetFullPath($f) -ne [IO.Path]::GetFullPath($t)){Copy-Item -LiteralPath $f -Destination $t -Force}
            try{Remove-Item -LiteralPath ($t+':Zone.Identifier') -ErrorAction SilentlyContinue}catch{}
            $rel=([string]$c.folder)+'\'+$want[$nm]
            $g=$null;try{$g=Get-AuthenticodeSignature -LiteralPath $t -ErrorAction Stop}catch{}
            $entry=[pscustomobject]@{path=$rel;component=$c.id;sha256=(Get-FileHash -LiteralPath $t -Algorithm SHA256).Hash;version=(Get-TcFileVersion $t);signer=$(if($g -and $g.SignerCertificate){[string]$g.SignerCertificate.Subject}else{'(unsigned; fingerprint matched the maker''s release)'});source=$Source;linkedBy=$(try{[Security.Principal.WindowsIdentity]::GetCurrent().Name}catch{$env:USERNAME});linked=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');termsAccepted=[string]$c.terms}
            $files=New-Object 'System.Collections.Generic.List[object]' -ArgumentList (,[object[]]@($files.ToArray() | Where-Object {$_.path -ne $rel}));$files.Add($entry);$linked.Add($want[$nm])
        }
        $loc.files=$files.ToArray();Save-TcLocal $loc
        if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' 'Components' ('Linked '+$c.name+': '+($linked -join ', ')+$(if($refused.Count){'; refused '+($refused -join ', ')}else{''}))}
        return [pscustomobject]@{Linked=@($linked.ToArray() | Select-Object -Unique);Refused=$refused.ToArray();Missing=@(@($c.files) | Where-Object {-not (Test-Path -LiteralPath (Join-Path $dest $_.name))} | ForEach-Object {$_.name})}
    } finally {Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
}
function Invoke-TcComponentDownload {
    # Downloads the programs straight from the maker's own address (only when the person asks and has accepted the
    # maker's terms), then links them as above. Needs internet; on a PC without it, use Link files instead.
    param([Parameter(Mandatory=$true)][string]$Id,[switch]$TermsAccepted)
    if(-not $TermsAccepted){throw 'Accept the maker''s licence terms first.'}
    $c=@(@((Get-TcCatalog).components) | Where-Object {$_.id -eq $Id})[0]
    $work=Join-Path ([IO.Path]::GetTempPath()) ('tc-dl-'+[guid]::NewGuid().ToString('N'));[void](New-Item -ItemType Directory -Force -Path $work)
    try{
        [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $got=New-Object 'System.Collections.Generic.List[string]';$fail=New-Object 'System.Collections.Generic.List[string]'
        foreach($f in @($c.files)){
            $t=Join-Path $work $f.name
            $u=[string]$f.url;$leaf=[IO.Path]::GetFileName(([Uri]$u).AbsolutePath);if($leaf -match '\.(gz|zip|whl)$'){$t=Join-Path $work $leaf}
            try{$sw=[Diagnostics.Stopwatch]::StartNew();Invoke-WebRequest -Uri $u -OutFile $t -UseBasicParsing -TimeoutSec 300
                if($f.PSObject.Properties['downloadSha256'] -and [string]$f.downloadSha256 -and (Get-FileHash -LiteralPath $t -Algorithm SHA256).Hash -ne ([string]$f.downloadSha256).ToUpperInvariant()){Remove-Item -LiteralPath $t -Force;throw ('the download does not match the fingerprint the maker published')}
                $got.Add($t);if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' 'Download' ($f.url+' ('+[Math]::Round($sw.Elapsed.TotalSeconds,1)+' s)')}}
            catch{$fail.Add($f.name+': '+$_.Exception.Message);if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarError $_ ('Download '+$f.url) $true}}
        }
        if(-not $got.Count){throw ('Nothing could be downloaded. '+($fail -join '; ')+' Use "Link files" with a copy you downloaded on another computer.')}
        $r=Add-TcComponentFiles -Id $Id -Paths $got.ToArray() -Source ('Downloaded from '+([Uri][string]$c.files[0].url).Host) -TermsAccepted
        $r | Add-Member -NotePropertyName DownloadFailed -NotePropertyValue $fail.ToArray()
        return $r
    } finally {Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
}
function Remove-TcComponent {
    param([Parameter(Mandatory=$true)][string]$Id)
    $root=Get-TcRoot;$c=@(@((Get-TcCatalog).components) | Where-Object {$_.id -eq $Id})[0]
    $loc=Get-TcLocal;$keep=@(@($loc.files) | Where-Object {$_.component -ne $Id});$gone=@(@($loc.files) | Where-Object {$_.component -eq $Id})
    foreach($e in $gone){$p=Join-Path (Join-Path $root 'addons') ([string]$e.path);if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force}}
    $loc.files=$keep;Save-TcLocal $loc
    if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' 'Components' ('Unlinked '+$c.name+' ('+$gone.Count+' files removed)')}
}
function Test-TcLinkedTool {
    # Used by the checks before they run a program: true when it is in the shipped manifest with a matching hash, or
    # linked here with a matching hash; either way the signature must be valid and from the expected maker.
    param([Parameter(Mandatory=$true)][string]$RelPath,[string]$Signer='Microsoft')
    $root=Get-TcRoot;$p=Join-Path (Join-Path $root 'addons') $RelPath
    if(-not (Test-Path -LiteralPath $p)){return [pscustomobject]@{Ok=$false;Path=$p;Why='not on this drive (Settings > Components)'}}
    $h=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
    $okHash=$false;$why=''
    try{$m=Get-Content -LiteralPath (Join-Path $root 'addons\tools.manifest.json') -Raw | ConvertFrom-Json;if(@(@($m.files) | Where-Object {$_.path -eq $RelPath -and ([string]$_.sha256).ToUpperInvariant() -eq $h}).Count){$okHash=$true}}catch{}
    if(-not $okHash){$l=@(@((Get-TcLocal).files) | Where-Object {$_.path -eq $RelPath});if($l.Count -and [string]$l[0].sha256 -eq $h){$okHash=$true}elseif($l.Count){$why='changed since it was linked'}else{$why='not linked in Settings'}}
    if(-not $okHash){return [pscustomobject]@{Ok=$false;Path=$p;Why=$why}}
    if(-not (Test-TcSigner $p $Signer)){return [pscustomobject]@{Ok=$false;Path=$p;Why='signature is not valid'}}
    [pscustomobject]@{Ok=$true;Path=$p;Why=''}
}

# ---------- general settings (settings.json beside traceCORE.exe; travels with the drive) ----------
$script:TcSettingDefaults=[ordered]@{Organization='';Examiner='';CaseTimeZone='';HealthDays=30;LogDays=60;OpenReportWhenDone=$true;AllowDownloads=$true}
function Get-TcSettings {
    $o=[ordered]@{};foreach($k in $script:TcSettingDefaults.Keys){$o[$k]=$script:TcSettingDefaults[$k]}
    $p=Join-Path (Get-TcRoot) 'settings.json'
    if(Test-Path -LiteralPath $p){try{$s=Get-Content -LiteralPath $p -Raw | ConvertFrom-Json;foreach($k in @($o.Keys)){if($s.PSObject.Properties[$k]){$o[$k]=$s.$k}}}catch{}}
    [pscustomobject]$o
}
function Save-TcSettings {param($Settings) [IO.File]::WriteAllText((Join-Path (Get-TcRoot) 'settings.json'),($Settings | ConvertTo-Json),(New-Object Text.UTF8Encoding $false));if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' 'Settings' 'Settings saved'}}

function Write-TcThirdPartyNotices {
    # THIRD-PARTY-NOTICES.txt: every component, its maker, licence, and where its licence text is on the drive.
    param([string]$Path=(Join-Path (Get-TcRoot) 'THIRD-PARTY-NOTICES.txt'))
    $cat=Get-TcCatalog;$sb=New-Object Text.StringBuilder
    [void]$sb.AppendLine('traceCORE - third-party notices');[void]$sb.AppendLine('================================');[void]$sb.AppendLine('')
    foreach($grp in @(@('Included','Shipped with traceCORE under their own licences'),@('GetAndLink','Not shipped: download from the maker and link in Settings > Components'),@('Windows','Provided by Windows'),@('BuildTools','Only on the PC where you build a bootable USB or a signed release'))){
        [void]$sb.AppendLine($grp[1]);[void]$sb.AppendLine(('-'*$grp[1].Length))
        foreach($c in @(@($cat.components) | Where-Object {$_.policy -eq $grp[0]})){
            [void]$sb.AppendLine('* '+$c.name+' - '+$c.maker);[void]$sb.AppendLine('  Licence: '+$c.licence)
            if($c.PSObject.Properties['notice'] -and $c.notice){[void]$sb.AppendLine('  Licence text: '+$c.notice)}
            if($c.PSObject.Properties['why'] -and $c.why){[void]$sb.AppendLine('  '+$c.why)}
            if($c.page){[void]$sb.AppendLine('  '+$c.page)}
            [void]$sb.AppendLine('')
        }
    }
    [IO.File]::WriteAllText($Path,$sb.ToString(),(New-Object Text.UTF8Encoding $false))
}
