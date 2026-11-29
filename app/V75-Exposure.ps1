# traceCORE 7.5 Phase G1: exposure and vulnerability lookups, case-scoped (engine: exposure/tcexpose.py).
# - Public catalogues (HIBP breaches, CISA KEV, FIRST EPSS) are downloaded to the drive only when the examiner asks,
#   and checked offline after that. Nothing about a case is sent to download them.
# - A lookup that sends case data (an email address or a domain) needs the case's exposure policy to allow it,
#   is shown before it is sent (Get-TcExposurePreview), uses the examiner's own key from the encrypted key store,
#   and is saved in the case read-only with its source, scope, time and a SHA-256 of the raw answer.
# - Keys are passed to Python on standard input and never written to a log, a result or the custody log.
Set-StrictMode -Version 2.0

$script:TcExpoHere=$PSScriptRoot
$script:TcExpoLookups=@('hibp-account','hibp-domain')
$script:TcExpoCatalogs=@('hibp-catalog','kev','epss')

function Get-TcExpoDataRoot {
    if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){return $env:RAR_DATA.TrimEnd('\','/')}
    return (Split-Path $script:TcExpoHere -Parent)
}
function Get-TcExposureCatalogDir {return (Join-Path (Join-Path (Get-TcExpoDataRoot) 'Reports') '_exposure-catalogs')}
function Invoke-TcExposeTool {
    # Runs tcexpose.py with fixed arguments; standard input carries the key (or nothing). Returns the parsed last line.
    param([string[]]$Arguments,[string]$StdIn='',[int]$TimeoutSec=300)
    $py=$null;try{$py=Get-TcPython}catch{};if(-not $py){throw 'Python is not available on this drive, so lookups cannot run.'}
    $toolPath=Join-Path (Join-Path $script:TcExpoHere 'exposure') 'tcexpose.py'
    $info=New-Object System.Diagnostics.ProcessStartInfo;$info.FileName=$py
    $info.Arguments=((@('-B','-s','-I',$toolPath)+$Arguments | ForEach-Object {'"'+([string]$_).Replace('"','\"')+'"'}) -join ' ')   # PowerShell 5.1 has no ArgumentList
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$info.RedirectStandardInput=$true
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8;$info.StandardErrorEncoding=[Text.Encoding]::UTF8
    $info.EnvironmentVariables['PYTHONIOENCODING']='utf-8'
    $p=[System.Diagnostics.Process]::Start($info)
    try{
        $eTask=$p.StandardError.ReadToEndAsync();$oTask=$p.StandardOutput.ReadToEndAsync()
        if($StdIn){$p.StandardInput.WriteLine($StdIn)};$p.StandardInput.Close();$StdIn=$null
        if(-not $p.WaitForExit($TimeoutSec*1000)){try{$p.Kill()}catch{};throw 'The lookup took too long and was stopped.'}
        $out=$oTask.Result
    }finally{$p.Dispose()}
    $last=@($out -split "`r?`n" | Where-Object {$_.Trim()} | Select-Object -Last 1)
    if(-not $last.Count){throw 'The lookup tool gave no answer.'}
    # The raw line is kept: results are saved as Python wrote them (PowerShell 7 would turn ISO dates into local dates).
    try{$o=($last[0] | ConvertFrom-Json)}catch{throw 'The lookup tool gave an answer traceCORE could not read.'}
    $o | Add-Member -NotePropertyName RawJson -NotePropertyValue ([string]$last[0]) -Force
    return $o
}
function Get-TcExposureProviders {return @((Invoke-TcExposeTool @('providers')).Providers)}
function Get-TcExposureCatalogs {return (Invoke-TcExposeTool @('catalog-status','--dir',(Get-TcExposureCatalogDir))).Catalogs}
function Update-TcExposureCatalog {
    # Downloads one public catalogue to the drive. Sends nothing about any case.
    param([string]$Provider)
    if($script:TcExpoCatalogs -notcontains $Provider){throw 'Not a catalogue.'}
    $r=Invoke-TcExposeTool @('catalog-update','--provider',$Provider,'--dir',(Get-TcExposureCatalogDir))
    if(-not $r.Ok){throw ([string]$r.Message)}
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Exposure' ('Catalogue downloaded: '+$Provider) @{Entries=$r.Catalog.Entries;Sha256=$r.Catalog.Sha256}}
    return $r.Catalog
}

# ---------------------------------------------------------------- case policy (offline unless the case allows lookups)
function Get-TcExposureDir {param([string]$CaseDir) return (Join-Path $CaseDir 'exposure')}
function Get-TcExposurePolicy {
    param([string]$CaseDir)
    $p=Join-Path (Get-TcExposureDir $CaseDir) 'policy.json'
    if(Test-Path -LiteralPath $p){try{return ([IO.File]::ReadAllText($p) | ConvertFrom-Json)}catch{}}
    return [pscustomobject]@{AllowOnline=$false;Providers=@();By='';WhenUtc='';Reason='';Note='Offline: no lookup sends anything until this case allows it.'}
}
function Set-TcExposurePolicy {
    # Allows (or stops) lookups that send case data, for this case only. Recorded in the case custody log.
    param([string]$CaseDir,[bool]$AllowOnline,[string[]]$Providers=@(),[string]$Reason='',[string]$By='')
    foreach($x in @($Providers)){if($script:TcExpoLookups -notcontains $x){throw ('Not a lookup provider: '+$x)}}
    if($AllowOnline -and -not $Reason.Trim()){throw 'Say why lookups are allowed for this case (for example: the client asked to check its staff addresses).'}
    $d=Get-TcExposureDir $CaseDir;[void](New-Item -ItemType Directory -Force -Path $d)
    if(-not $By){$By=[string]$env:USERNAME}
    $o=[pscustomobject]@{AllowOnline=$AllowOnline;Providers=@($Providers);By=$By;WhenUtc=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')+' UTC';Reason=$Reason.Trim()}
    $p=Join-Path $d 'policy.json';if(Test-Path -LiteralPath $p){(Get-Item -LiteralPath $p).IsReadOnly=$false}
    [IO.File]::WriteAllText($p,(ConvertTo-Json -InputObject $o -Depth 4),(New-Object Text.UTF8Encoding $false))
    [void](Add-TcCustody $CaseDir $(if($AllowOnline){'Exposure lookups allowed'}else{'Exposure lookups stopped'}) $(if($AllowOnline){'providers: '+((@($Providers)) -join ', ')}else{'offline only'}) $Reason.Trim())
    return $o
}
function Get-TcExposurePreview {
    # Exactly what a lookup sends and where, shown before the first one.
    param([string]$Provider,[string]$Value)
    $pr=@(Get-TcExposureProviders | Where-Object {[string]$_.Id -eq $Provider})
    if(-not $pr.Count -or $script:TcExpoLookups -notcontains $Provider){throw 'Not a lookup provider.'}
    $v=$Value.Trim();if($Provider -eq 'hibp-domain'){$v=$v.ToLowerInvariant().TrimEnd('.')}
    return [pscustomobject]@{Provider=$Provider;Name=[string]$pr[0].Name;Sends=$v;What=[string]$pr[0].Sends;To=[string]$pr[0].To;Key='your Have I Been Pwned key, in the request header (never stored with the result)'
        Kept='the breaches returned (names, site, dates, kinds of data), the time, and a fingerprint of the answer, in this case only';NotSent='no passwords, files, names or other case data';Terms=[string]$pr[0].Terms}
}

# ---------------------------------------------------------------- results in the case (read-only, with custody)
function Save-TcExposureResult {
    param([string]$CaseDir,[string]$Kind,[string]$Value,$Result)
    $d=Join-Path (Get-TcExposureDir $CaseDir) 'results';[void](New-Item -ItemType Directory -Force -Path $d)
    $h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($Value.ToLowerInvariant()))).Replace('-','').Substring(0,10).ToLowerInvariant()
    $name=(Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')+'_'+$Kind+'_'+$h+'.json';$p=Join-Path $d $name;$i=2
    while(Test-Path -LiteralPath $p){$p=Join-Path $d ($name -replace '\.json$',('-'+$i+'.json'));$i++}
    $text=[string]$Result.RawJson
    [IO.File]::WriteAllText($p,$text,(New-Object Text.UTF8Encoding $false));(Get-Item -LiteralPath $p).IsReadOnly=$true
    $sha=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
    return [pscustomobject]@{Path=$p;Sha256=$sha}
}
function Invoke-TcExposureLookup {
    # One authorised lookup. Refused unless the case allows this provider. The key comes from the key store.
    param([string]$CaseDir,[string]$Provider,[string]$Value,[string]$Passphrase)
    if($script:TcExpoLookups -notcontains $Provider){throw 'Not a lookup provider.'}
    $pol=Get-TcExposurePolicy $CaseDir
    if(-not $pol.AllowOnline -or @($pol.Providers) -notcontains $Provider){throw 'This case does not allow online lookups with this provider. Allow it in the case first (it is recorded in the custody log).'}
    $keys=@{};if($Passphrase){$keys=Read-TcKeys -Passphrase $Passphrase}
    $key=$(if($keys.ContainsKey('hibp')){[string]$keys['hibp']}else{''});$keys=$null
    $ctx=ConvertTo-Json -Compress -InputObject ([pscustomobject]@{Policy=[pscustomobject]@{AllowedBy=[string]$pol.By;AllowedUtc=[string]$pol.WhenUtc;Reason=[string]$pol.Reason};Examiner=[string]$env:USERNAME})
    $r=Invoke-TcExposeTool @('lookup','--provider',$Provider,'--value',$Value,'--context',$ctx) $key 120
    $key=$null
    $v=$Value.Trim()
    if(-not $r.Ok){
        [void](Add-TcCustody $CaseDir 'Exposure lookup failed' ($Provider+' for '+$v) ([string]$r.Kind+': '+[string]$r.Message))
        if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Exposure' ('Lookup failed: '+$Provider) @{Kind=[string]$r.Kind;Status=[int]$r.Status}}
        return [pscustomobject]@{Ok=$false;Kind=[string]$r.Kind;Message=[string]$r.Message}
    }
    $s=Save-TcExposureResult $CaseDir $Provider $v $r
    $n=@($r.Breaches).Count;if($Provider -eq 'hibp-domain' -and $r.PSObject.Properties['Aliases']){$n=@($r.Aliases.PSObject.Properties).Count}
    [void](Add-TcCustody $CaseDir 'Exposure lookup' ($Provider+' for '+$v+' -> '+$(if($r.Found){[string]$n+$(if($Provider -eq 'hibp-domain'){' address(es)'}else{' breach(es)'})}else{'no public record'})+'; result '+(Split-Path $s.Path -Leaf)+' SHA-256 '+$s.Sha256) ('answer SHA-256 '+[string]$r.ResponseSha256))
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Exposure' ('Lookup saved: '+$Provider) @{Found=[bool]$r.Found}}
    return [pscustomobject]@{Ok=$true;Result=$r;File=$s.Path;Sha256=$s.Sha256}
}
function Invoke-TcExposureDomainCheck {
    # OFFLINE: the HIBP catalogue on the drive. Saved in the case like a lookup; nothing leaves the drive.
    param([string]$CaseDir,[string]$Domain)
    $r=Invoke-TcExposeTool @('domain','--dir',(Get-TcExposureCatalogDir),'--domain',$Domain)
    if(-not $r.Ok){throw ([string]$r.Message)}
    $s=Save-TcExposureResult $CaseDir 'catalog-domain' $Domain $r
    [void](Add-TcCustody $CaseDir 'Exposure check (offline)' ('breach catalogue for '+[string]$r.Query.Domain+' -> '+@($r.Breaches).Count+' breach(es) of that site; catalogue SHA-256 '+[string]$r.Catalog.Sha256) '')
    return [pscustomobject]@{Ok=$true;Result=$r;File=$s.Path}
}
function Invoke-TcExposureCves {
    # OFFLINE: CISA KEV and FIRST EPSS on the drive for CVE IDs. Saved in the case.
    param([string]$CaseDir,[string[]]$Cves)
    $a=@('cves','--dir',(Get-TcExposureCatalogDir));foreach($c in @($Cves)){$a+=@('--cve',$c)}
    $r=Invoke-TcExposeTool $a
    if(-not $r.Ok){throw ([string]$r.Message)}
    $s=Save-TcExposureResult $CaseDir 'cves' ((@($Cves)) -join ',') $r
    [void](Add-TcCustody $CaseDir 'Vulnerability check (offline)' (((@($r.Items) | ForEach-Object {[string]$_.Cve+$(if($_.InKev){' KEV'}else{''})}) -join ', ')) '')
    return [pscustomobject]@{Ok=$true;Result=$r;File=$s.Path}
}
function Get-TcExposureResults {
    param([string]$CaseDir)
    $d=Join-Path (Get-TcExposureDir $CaseDir) 'results'
    return @(Get-ChildItem -LiteralPath $d -File -Filter '*.json' -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {
        $j=$null;try{$j=[IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json}catch{}
        [pscustomobject]@{File=$_.FullName;Name=$_.Name;Provider=$(if($j -and $j.PSObject.Properties['Provider']){[string]$j.Provider}else{'cves'});Found=$(if($j -and $j.PSObject.Properties['Found']){[bool]$j.Found}else{$null});Result=$j}
    })
}
