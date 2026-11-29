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
    try{$o=ConvertFrom-TcExpoJson ([string]$last[0])}catch{throw 'The lookup tool gave an answer traceCORE could not read.'}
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

# ---------------------------------------------------------------- the Exposure screen (7.5 G2)
function ConvertFrom-TcExpoJson {
    # Results are read with ISO dates kept as text (PowerShell 7 would turn them into local dates).
    param([string]$Text)
    if($PSVersionTable.PSVersion.Major -gt 7 -or ($PSVersionTable.PSVersion.Major -eq 7 -and $PSVersionTable.PSVersion.Minor -ge 5)){return (Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $Text -DateKind String)}
    return (Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $Text)
}
function Get-TcExpoCase {param($A) $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);return $c}
function ConvertTo-TcExpoView {
    # One saved result as the screen shows it: a title, rows and the notes that say what it means.
    param([IO.FileInfo]$File)
    $j=ConvertFrom-TcExpoJson ([IO.File]::ReadAllText($File.FullName))
    $kind=$(if($File.Name -match '_catalog-domain_'){'domain'}elseif($File.Name -match '_cves_'){'cves'}elseif($File.Name -match '_hibp-domain_'){'hibp-domain'}else{'hibp-account'})
    $rows=@();$title='';$note=[string](Get-TcCaseProp $j 'Meaning' '')
    $br={param($b) [pscustomobject]@{Title=[string]$b.Title;Domain=[string](Get-TcCaseProp $b 'Domain' '');Breached=[string](Get-TcCaseProp $b 'BreachDate' '');Added=[string](Get-TcCaseProp $b 'AddedDate' '');Data=((@(Get-TcCaseProp $b 'DataClasses' @())) -join ', ');Verified=[bool](Get-TcCaseProp $b 'IsVerified' $false);Fabricated=[bool](Get-TcCaseProp $b 'IsFabricated' $false);Spam=[bool](Get-TcCaseProp $b 'IsSpamList' $false)}}
    switch($kind){
        'domain'{$rows=@(@($j.Breaches) | ForEach-Object {& $br $_});$n=$rows.Count;$title=$(if($n){[string]$n+' breach'+$(if($n -ne 1){'es'}else{''})+' of a site at '+[string]$j.Query.Domain}else{'No breached site at '+[string]$j.Query.Domain+' in the catalogue'});$note=$note+' Catalogue downloaded '+([string]$j.Catalog.DownloadedUtc).Substring(0,[Math]::Min(10,([string]$j.Catalog.DownloadedUtc).Length))+' ('+[string]$j.Catalog.Entries+' breaches).'}
        'cves'{$rows=@(@($j.Items) | ForEach-Object {[pscustomobject]@{Cve=[string]$_.Cve;InKev=[bool]$_.InKev;KevAdded=$(if($_.Kev){[string]$_.Kev.dateAdded}else{''});KevWhat=$(if($_.Kev){([string]$_.Kev.vendorProject+' '+[string]$_.Kev.product).Trim()+$(if([string]$_.Kev.knownRansomwareCampaignUse -eq 'Known'){(' '+[char]0x00B7+' ransomware use known')}else{''})}else{''});Epss=$(if($_.Epss){[double]$_.Epss.Score}else{-1});Pct=$(if($_.Epss){[double]$_.Epss.Percentile}else{-1})}});$title='Vulnerabilities: '+(($rows | ForEach-Object {$_.Cve}) -join ', ')
               $k=$j.Catalogs;$d10={param($x) $x=[string]$x;if($x -match '^\d{4}-\d\d-\d\d'){$x.Substring(0,10)}else{$x}};$note=$note+' KEV downloaded '+(& $d10 (Get-TcCaseProp $k.kev 'DownloadedUtc' 'not on the drive'))+'; EPSS scores of '+(& $d10 (Get-TcCaseProp $k.epss 'ScoreDate' (Get-TcCaseProp $k.epss 'Missing' 'not on the drive')))+' (FIRST).'}
        'hibp-account'{$rows=@(@($j.Breaches) | ForEach-Object {& $br $_});$n=$rows.Count;$title=[string]$j.Query.Value+' '+[char]0x00B7+' '+$(if($j.Found){'in '+$n+' public breach'+$(if($n -ne 1){'es'}else{''})}else{'no public record'})}
        'hibp-domain'{$al=@();if($j.PSObject.Properties['Aliases'] -and $j.Aliases){$al=@($j.Aliases.PSObject.Properties)};$rows=@($al | ForEach-Object {[pscustomobject]@{Alias=[string]$_.Name+'@'+[string]$j.Query.Value;Breaches=((@($_.Value)) -join ', ')}});$title=[string]$j.Query.Value+' '+[char]0x00B7+' '+$(if($al.Count){[string]$al.Count+' address'+$(if($al.Count -ne 1){'es'}else{''})+' in public breaches'}else{'no public record'})}
    }
    return [pscustomobject]@{File=$File.FullName;Name=$File.Name;Kind=$kind;Title=$title;When=[string](Get-TcCaseProp $j 'LookupUtc' '');Found=[bool](Get-TcCaseProp $j 'Found' ($rows.Count -gt 0));Rows=$rows;Note=$note.Trim()
        Fingerprint=[string](Get-TcCaseProp $j 'ResponseSha256' '');Attribution=[string](Get-TcCaseProp $j 'Attribution' '')}
}
function Get-UiExposure {
    param($A)
    $c=Get-TcExpoCase $A
    $pol=Get-TcExposurePolicy ([string]$c.Path)
    $cat=$null;try{$cat=Get-TcExposureCatalogs}catch{}
    $cats=@(foreach($p in $script:TcExpoCatalogs){$m=$(if($cat){Get-TcCaseProp $cat $p $null}else{$null})
        [pscustomobject]@{Id=$p;Name=@{'hibp-catalog'='Have I Been Pwned breaches';'kev'='CISA Known Exploited Vulnerabilities';'epss'='FIRST EPSS'}[$p];Present=[bool](Get-TcCaseProp $m 'Present' $false);Intact=[bool](Get-TcCaseProp $m 'Intact' $false)
            Entries=[int](Get-TcCaseProp $m 'Entries' 0);Downloaded=[string](Get-TcCaseProp $m 'DownloadedUtc' '');ScoreDate=[string](Get-TcCaseProp $m 'ScoreDate' '')}})
    $d=Join-Path (Get-TcExposureDir ([string]$c.Path)) 'results'
    $res=@(Get-ChildItem -LiteralPath $d -File -Filter '*.json' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {try{ConvertTo-TcExpoView $_}catch{}})
    $keyed=$false;try{$ks=Get-UiKeysStatus;$keyed=[bool]$ks.Exists -and [bool](Get-TcCaseProp $ks.Last4 'hibp' '')}catch{}
    $dom='';$mb=[string](Get-TcCaseProp $c 'Mailbox' '');if($mb -match '@(.+)$'){$dom=$Matches[1].ToLowerInvariant()}
    return [pscustomobject]@{Matter=[string]$A.Matter;Case=[string]$A.Case;CaseName=[string](Get-TcCaseProp $c 'Name' $A.Case);Policy=$pol;Catalogs=$cats;Results=$res;HibpKey=$keyed;Mailbox=$mb;Domain=$dom}
}
function Invoke-UiExpCatalog {param($A) [void](Update-TcExposureCatalog ([string]$A.Provider));return (Get-UiExposure $A)}
function Invoke-UiExpDomain {param($A) $c=Get-TcExpoCase $A;[void](Invoke-TcExposureDomainCheck ([string]$c.Path) ([string]$A.Domain));return (Get-UiExposure $A)}
function Invoke-UiExpCves {
    param($A)
    $c=Get-TcExpoCase $A
    $ids=@(([string]$A.Text) -split '[\s,;]+' | Where-Object {$_})
    if(-not $ids.Count){throw 'Type one or more CVE IDs (CVE-2024-12345).'}
    if($ids.Count -gt 200){throw 'At most 200 CVE IDs at a time.'}
    [void](Invoke-TcExposureCves ([string]$c.Path) $ids);return (Get-UiExposure $A)
}
function Invoke-UiExpPolicy {
    param($A)
    $c=Get-TcExpoCase $A
    [void](Set-TcExposurePolicy ([string]$c.Path) ([bool]$A.Allow) @(Get-TcCaseProp $A 'Providers' @() | ForEach-Object {[string]$_}) ([string](Get-TcCaseProp $A 'Reason' '')) (Get-TcCustodyWho))
    return (Get-UiExposure $A)
}
function Get-UiExpPreview {param($A) return (Get-TcExposurePreview ([string]$A.Provider) ([string]$A.Value))}
function Invoke-UiExpLookup {
    param($A)
    $c=Get-TcExpoCase $A
    $r=Invoke-TcExposureLookup ([string]$c.Path) ([string]$A.Provider) ([string]$A.Value) ([string](Get-TcCaseProp $A 'Passphrase' ''))
    $v=Get-UiExposure $A
    $v | Add-Member -NotePropertyName Last -NotePropertyValue ([pscustomobject]@{Ok=[bool]$r.Ok;Kind=[string](Get-TcCaseProp $r 'Kind' '');Message=[string](Get-TcCaseProp $r 'Message' '');Value=([string]$A.Value).Trim();File=[string](Get-TcCaseProp $r 'File' '')}) -Force
    return $v
}
function Invoke-UiExpFinding {
    # A hypothesis from one saved result, citing the result file and its fingerprint. Breach data is context:
    # the alternative explanation is written in, and the examiner decides what it supports.
    param($A)
    $c=Get-TcExpoCase $A
    $dir=(Resolve-Path -LiteralPath (Join-Path (Get-TcExposureDir ([string]$c.Path)) 'results')).ProviderPath
    $f=(Resolve-Path -LiteralPath ([string]$A.File)).ProviderPath
    if(-not $f.StartsWith($dir+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'Only results in this case can be used.'}
    $v=ConvertTo-TcExpoView (Get-Item -LiteralPath $f)
    $sha=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()
    $src=$(if($v.Kind -like 'hibp*'){'Have I Been Pwned'}elseif($v.Kind -eq 'cves'){'CISA KEV and FIRST EPSS'}else{'the Have I Been Pwned breach catalogue'})
    $statement=$v.Title+' ('+$src+', '+$v.When+').'
    $why='Exposure result '+$v.Name+' (SHA-256 '+$sha.Substring(0,16)+'), saved in this case.'
    $alt=$(if($v.Kind -eq 'cves'){'Known exploitation elsewhere and a predicted score do not show these systems were exploited.'}else{'Public breach data shows a site was breached; it does not show this account was used by anyone else, or when.'})
    return (Invoke-UiFindingSave ([pscustomobject]@{Matter=[string]$A.Matter;Case=[string]$A.Case;Statement=$statement;Status='Hypothesis';Why=$why;Alt=$alt;For=@();Against=@()}))
}
