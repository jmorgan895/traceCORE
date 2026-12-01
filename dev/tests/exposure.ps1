$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase G1: exposure and vulnerability lookups against a FAKE provider server on 127.0.0.1 (no live queries):
# provider registry, public catalogues (HIBP breaches, CISA KEV, FIRST EPSS) and offline checks, case policy and
# custody, the preview of what is sent, the key store, every error a provider can give (401, 403, 404, 429 with
# Retry-After, 5xx, not JSON, bad request, cancel) and that no key reaches a file or a log.
# Args: app folder, fixtures\northwind folder. Needs Python 3.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '../../fixtures/northwind')).Path})
if(-not $env:TC_PYTHON){$env:TC_PYTHON=$(if($IsWindows){'python'}else{'/usr/bin/python3'})}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$work=Join-Path ([IO.Path]::GetTempPath()) ('tcexp-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
$env:RAR_DATA=Join-Path $work 'drive';[void](New-Item -ItemType Directory -Path $env:RAR_DATA);$env:RAR_ROOT=$app
$KEY='0a1b2c3d4e5f60718293a4b5c6d7e8f9';$PASS='correct horse battery staple'
$srv=$null
try{
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
$script:LogLines=New-Object 'System.Collections.Generic.List[string]'
function Write-RarLog {param($Level,$Area,$Text,$Data) $script:LogLines.Add(($Level+' '+$Area+' '+$Text+' '+(ConvertTo-Json -InputObject $Data -Compress -Depth 4)))}
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V72-Mail.ps1')
. (Join-Path $app 'V75-Exposure.ps1')
. (Join-Path $app 'V74-Findings.ps1')
function Get-TcPython {$env:TC_PYTHON}
function Get-TcKeyPath {return (Join-Path $env:RAR_DATA 'online-keys.dat')}

# the fake providers
$portFile=Join-Path $work 'port';$reqLog=Join-Path $work 'requests.jsonl'
$psi=New-Object Diagnostics.ProcessStartInfo $env:TC_PYTHON
$psi.Arguments=('-I "'+(Join-Path $fx 'exposure/mock_providers.py')+'" "'+$portFile+'" "'+$reqLog+'"');$psi.UseShellExecute=$false
$srv=[Diagnostics.Process]::Start($psi)
for($i=0;$i -lt 50 -and -not (Test-Path -LiteralPath $portFile);$i++){Start-Sleep -Milliseconds 100}
$port=[IO.File]::ReadAllText($portFile).Trim()
$env:TC_EXPOSE_TEST='1';$env:TC_EXPOSE_BASE_HIBP="http://127.0.0.1:$port/api/v3";$env:TC_EXPOSE_BASE_KEV="http://127.0.0.1:$port/kev.json";$env:TC_EXPOSE_BASE_EPSS="http://127.0.0.1:$port/epss.csv.gz"
$env:NO_PROXY='127.0.0.1,localhost';$env:no_proxy='127.0.0.1,localhost'
function Reqs {if(-not (Test-Path -LiteralPath $reqLog)){return @()};return @([IO.File]::ReadAllLines($reqLog) | ForEach-Object {$_ | ConvertFrom-Json})}

# registry
$pr=@(Get-TcExposureProviders);$ids=@($pr | ForEach-Object {[string]$_.Id})
Check (@(@('hibp-catalog','hibp-account','hibp-domain','mozilla-monitor','kev','epss','virustotal','rdap') | Where-Object {$ids -notcontains $_}).Count -eq 0) 'the registry lists HIBP, Mozilla Monitor (link only), KEV, EPSS and the existing VirusTotal and RDAP lookups'
Check (@($pr | Where-Object {-not $_.Sends -or -not $_.To -or -not $_.Terms}).Count -eq 0 -and ($pr | Where-Object {$_.Id -eq 'mozilla-monitor'}).Online -eq 'link only') 'each provider says what leaves the drive, where to and on what terms'
Check (@($pr | Where-Object {$_.Id -like 'hibp*' -and $_.Terms -notmatch 'CC BY 4.0'}).Count -eq 0) 'HIBP data carries its CC BY 4.0 attribution'
Check (@($pr | Where-Object {[string]$_.Id -match 'stealer|paste|password'}).Count -eq 0) 'no stealer logs, pastes or password checks'

# catalogues
$c=Get-TcExposureCatalogs;Check (-not $c.'hibp-catalog'.Present -and -not $c.kev.Present) 'no catalogue before the examiner downloads one'
foreach($x in 'hibp-catalog','kev','epss'){$m=Update-TcExposureCatalog $x}
$c=Get-TcExposureCatalogs
Check ($c.'hibp-catalog'.Intact -and [int]$c.'hibp-catalog'.Entries -eq 3 -and $c.kev.Intact -and [string]$c.kev.CatalogVersion -eq '2099.01.01' -and $c.epss.Intact -and [IO.File]::ReadAllText((Join-Path (Get-TcExposureCatalogDir) 'epss-scores.csv.gz.meta.json')) -match '"ScoreDate": "2099-01-02T') 'the three public catalogues are on the drive with their date, size and fingerprint'
$cat=[IO.File]::ReadAllText((Join-Path (Get-TcExposureCatalogDir) 'hibp-breaches.json'))
Check ($cat -notmatch 'Description' -and $cat -notmatch 'LogoPath') 'only the fields traceCORE uses are kept from the catalogue'
Check (@(Reqs | Where-Object {$_.Path -in '/api/v3/breaches','/kev.json','/epss.csv.gz' -and $_.Key}).Count -eq 0) 'downloading a catalogue sends no key and nothing about a case'
$env:TC_EXPOSE_BASE_KEV="http://127.0.0.1:$port/kev-bad.json"
$bad='';try{[void](Update-TcExposureCatalog 'kev')}catch{$bad=$_.Exception.Message}
Check ($bad -like '*no valid CVE*' -and (Get-TcExposureCatalogs).kev.Intact -and [int](Get-TcExposureCatalogs).kev.Entries -eq 2) 'a malformed catalogue is refused and the one on the drive is kept'
$env:TC_EXPOSE_BASE_KEV="http://127.0.0.1:$port/kev.json"

# the case
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-02';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Staff mailboxes'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='SAM-MAILBOX';Kind='Mailbox';Mailbox='sam@northwind.example';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$cd=(Get-TcOpenCase).CaseObj.Path
$cus={[IO.File]::ReadAllText((Join-Path $cd 'custody.jsonl'))}

# offline checks (no network)
$before=@(Reqs).Count
$d=Invoke-TcExposureDomainCheck $cd 'northwind.example'
Check ($d.Ok -and @($d.Result.Breaches).Count -eq 1 -and [string]$d.Result.Breaches[0].Domain -eq 'forum.northwind.example' -and [string]$d.Result.Meaning -match 'do not show that any person') 'offline: breaches of the case domain''s sites, saying it is not proof anyone was affected'
$v=Invoke-TcExposureCves $cd @('CVE-2099-0001','cve-2099-0003','CVE-2099-0001')
$i1=@($v.Result.Items | Where-Object {$_.Cve -eq 'CVE-2099-0001'})[0];$i3=@($v.Result.Items | Where-Object {$_.Cve -eq 'CVE-2099-0003'})[0]
Check (@($v.Result.Items).Count -eq 2 -and $i1.InKev -and [string]$i1.Kev.dateAdded -eq '2099-01-01' -and [double]$i1.Epss.Score -gt 0.9 -and -not $i3.InKev -and [double]$i3.Epss.Percentile -eq 0.1) 'offline: KEV listing with its date added, and the EPSS score and percentile, kept apart'
Check ([string]$v.Result.Meaning -match 'Neither shows this case' -and @(Reqs).Count -eq $before) 'neither check sends anything, and the result says KEV and EPSS are not proof of compromise here'
$bad='';try{[void](Invoke-TcExposureCves $cd @('CVE-2099-1;rm'))}catch{$bad=$_.Exception.Message};Check ($bad -like 'Not a CVE ID*') 'only CVE IDs are accepted'

# policy: offline until the case allows lookups
$bad='';try{[void](Invoke-TcExposureLookup $cd 'hibp-account' 'found@northwind.example' $PASS)}catch{$bad=$_.Exception.Message}
Check ($bad -like 'This case does not allow online lookups*' -and @(Reqs | Where-Object {$_.Path -like '/api/v3/breachedaccount/*'}).Count -eq 0) 'a case that has not allowed lookups sends nothing'
$bad='';try{[void](Set-TcExposurePolicy $cd $true @('hibp-account') '')}catch{$bad=$_.Exception.Message};Check ($bad -like 'Say why*') 'allowing lookups needs a reason'
$bad='';try{[void](Set-TcExposurePolicy $cd $true @('stealer-logs') 'x')}catch{$bad=$_.Exception.Message};Check ($bad -like 'Not a lookup provider*') 'only listed lookup providers can be allowed'
[void](Set-TcExposurePolicy $cd $true @('hibp-account') 'Client asked us to check the finance team addresses' 'tech1')
Check ((& $cus) -match 'Exposure lookups allowed' -and (& $cus) -match 'finance team') 'allowing lookups is recorded in the case custody log with the reason'
$pv=Get-TcExposurePreview 'hibp-account' ' found@northwind.example '
Check ($pv.Sends -eq 'found@northwind.example' -and $pv.To -like 'haveibeenpwned.com*' -and $pv.NotSent -match 'no passwords' -and $pv.Key -match 'never stored') 'the preview shows exactly what is sent, where, and what is not'

# key store
$bad='';try{[void](Invoke-UiKeysSave ([pscustomobject]@{Id='hibp';Key='not-a-key';Passphrase=$PASS}))}catch{$bad=$_.Exception.Message};Check ($bad -like 'A Have I Been Pwned key is 32*') 'a malformed HIBP key is refused before anything is sent'
$bad='';try{[void](Invoke-UiKeysSave ([pscustomobject]@{Id='hibp';Key='ffffffffffffffffffffffffffffffff';Passphrase=$PASS}))}catch{$bad=$_.Exception.Message};Check ($bad -like 'The key was not accepted*refused*') 'a key the provider refuses is not saved'
$ks=Invoke-UiKeysSave ([pscustomobject]@{Id='hibp';Key=$KEY;Passphrase=$PASS})
Check ([string]$ks.Usage -like 'Key works: Pwned 1*' -and [string]$ks.Status.Last4.hibp -eq 'e8f9') 'a working key is saved in the encrypted key store (only its last 4 shown)'
$bad='';try{[void](Invoke-UiKeysSave ([pscustomobject]@{Id='shodan';Key=$KEY;Passphrase=$PASS}))}catch{$bad=$_.Exception.Message};Check ($bad -eq 'Unknown service.') 'the existing services are unchanged and unknown ones refused'

# lookups
$r=Invoke-TcExposureLookup $cd 'hibp-account' 'found@northwind.example' $PASS
$res=[IO.File]::ReadAllText($r.File)
Check ($r.Ok -and $r.Result.Found -and @($r.Result.Breaches).Count -eq 2 -and [string]$r.Result.ResponseSha256 -match '^[0-9a-f]{64}$' -and (Get-Item -LiteralPath $r.File).IsReadOnly) 'a lookup is saved in the case read-only with the answer''s fingerprint'
$b0=@($r.Result.Breaches)[0]
Check ($res -match '"BreachDate": "2025-03-14"' -and $res -match '"AddedDate": "2025-06-01T10:00:00Z"' -and [string]$r.Result.LookupUtc -like '20*UTC' -and $res -notmatch 'Description' -and [string]$r.Result.Meaning -match 'not something the person did') 'breach date, date added and lookup time are kept apart; the breach date is not called something the person did'
Check ([string]$r.Result.Attribution -match 'haveibeenpwned.com' -and [string]$r.Result.Policy.Reason -match 'finance team' -and [string]$r.Result.Query.Scope -eq 'one email address') 'the result names its source, the policy it ran under and the scope'
Check ((& $cus) -match 'Exposure lookup' -and (& $cus) -match '2 breach') 'the custody log records the lookup, its result file and fingerprints'
$n=Invoke-TcExposureLookup $cd 'hibp-account' 'none@northwind.example' $PASS
Check ($n.Ok -and -not $n.Result.Found -and [string]$n.Result.Meaning -match 'does not show the address was never exposed' -and (& $cus) -match 'no public record') '404 is "no public record", never "not exposed"'
$t0=Get-Date;$s=Invoke-TcExposureLookup $cd 'hibp-account' 'slow@northwind.example' $PASS
Check ($s.Ok -and $s.Result.Found -and @(Reqs | Where-Object {$_.Path -like '*/slow@*'}).Count -eq 2 -and ((Get-Date)-$t0).TotalSeconds -ge 1) '429 with Retry-After is waited out once, then answered'
$t0=Get-Date;$w=Invoke-TcExposureLookup $cd 'hibp-account' 'wait@northwind.example' $PASS
Check (-not $w.Ok -and $w.Kind -eq 'quota' -and ((Get-Date)-$t0).TotalSeconds -lt 10) 'a long Retry-After is reported (try later), not waited for an hour'
$e5=Invoke-TcExposureLookup $cd 'hibp-account' 'busy@northwind.example' $PASS
Check (-not $e5.Ok -and $e5.Kind -eq 'unavailable' -and @(Reqs | Where-Object {$_.Path -like '*/busy@*'}).Count -eq 3) 'a server error is retried a bounded number of times, then reported'
$g=Invoke-TcExposureLookup $cd 'hibp-account' 'garbled@northwind.example' $PASS;Check (-not $g.Ok -and $g.Kind -eq 'malformed') 'an answer that is not JSON is reported as unreadable'
$q=Invoke-TcExposureLookup $cd 'hibp-account' 'bad@northwind.example' $PASS;Check (-not $q.Ok -and $q.Kind -eq 'bad-request') '400 is reported as a value the provider did not accept'
Check ((& $cus) -match 'Exposure lookup failed') 'failed lookups are in the custody log too'
$bad='';try{[void](Invoke-TcExposureLookup $cd 'hibp-account' 'found@northwind.example' 'wrong passphrase here')}catch{$bad=$_.Exception.Message};Check ($bad -eq 'Wrong passphrase.') 'a wrong passphrase sends nothing'
$nk=Invoke-TcExposureLookup $cd 'hibp-account' 'found@northwind.example' '';Check (-not $nk.Ok -and $nk.Kind -eq 'no-key') 'without a key: "needs your key", nothing sent with a blank key'
$bad='';try{[void](Invoke-TcExposureLookup $cd 'hibp-domain' 'northwind.example' $PASS)}catch{$bad=$_.Exception.Message};Check ($bad -like 'This case does not allow*') 'a provider the case did not allow is refused'
[void](Set-TcExposurePolicy $cd $true @('hibp-account','hibp-domain') 'Client verified northwind.example with HIBP' 'tech1')
$dm=Invoke-TcExposureLookup $cd 'hibp-domain' 'Northwind.Example.' $PASS
Check ($dm.Ok -and @($dm.Result.Aliases.PSObject.Properties).Count -eq 2 -and [string]$dm.Result.Query.Value -eq 'northwind.example') 'a verified domain search returns the addresses and their breaches'
$du=Invoke-TcExposureLookup $cd 'hibp-domain' 'other.example' $PASS;Check (-not $du.Ok -and $du.Kind -eq 'denied' -and $du.Message -match 'not verified') 'an unverified domain is refused (403) and says why'
$cf=Join-Path $work 'cancel';[IO.File]::WriteAllText($cf,'x')
$cx=Invoke-TcExposeTool @('lookup','--provider','hibp-account','--value','found@northwind.example','--cancel-file',$cf) $KEY;Check (-not $cx.Ok -and $cx.Kind -eq 'cancelled') 'a lookup can be cancelled before it is sent'
$bad=Invoke-TcExposeTool @('lookup','--provider','hibp-account','--value','not an email') $KEY;Check (-not $bad.Ok -and $bad.Kind -eq 'bad-request' -and @(Reqs | Where-Object {$_.Path -like '*not an email*'}).Count -eq 0) 'values are checked before anything is sent'
[void](Set-TcExposurePolicy $cd $false @() '' 'tech1')
$bad='';try{[void](Invoke-TcExposureLookup $cd 'hibp-account' 'found@northwind.example' $PASS)}catch{$bad=$_.Exception.Message};Check ($bad -like 'This case does not allow*' -and (& $cus) -match 'Exposure lookups stopped') 'lookups can be stopped again for the case (recorded)'

# the Exposure screen (G2)
$A=[pscustomobject]@{Matter=$ms;Case='SAM-MAILBOX'}
$u=Get-UiExposure $A
$acct=@($u.Results | Where-Object {$_.Kind -eq 'hibp-account' -and $_.Title -like 'found@*'})[0]
Check ($u.CaseName -eq 'SAM-MAILBOX' -and $u.Domain -eq 'northwind.example' -and $u.Mailbox -eq 'sam@northwind.example' -and $u.HibpKey -and -not $u.Policy.AllowOnline) 'the screen gets the case, its mailbox domain, whether a key is saved and the policy'
Check (@($u.Catalogs).Count -eq 3 -and @($u.Catalogs | Where-Object {-not $_.Present}).Count -eq 0 -and [string](@($u.Catalogs | Where-Object {$_.Id -eq 'epss'})[0].ScoreDate) -like '2099-01-02T*') 'catalogue dates reach the screen as written (not turned into local dates)'
Check ($acct -and [string]$acct.Rows[0].Breached -eq '2025-03-14' -and [string]$acct.Rows[0].Added -eq '2025-06-01T10:00:00Z' -and $acct.Title -like ('found@northwind.example '+[char]0xB7+' in 2 public breaches') -and $acct.Fingerprint -match '^[0-9a-f]{64}$') 'a saved lookup is shown with both dates as text, its title and fingerprint'
$u=Invoke-UiExpCves ([pscustomobject]@{Matter=$ms;Case='SAM-MAILBOX';Text="CVE-2099-0002; cve-2099-0001`nCVE-2099-0003"})
$cv=@($u.Results | Where-Object {$_.Kind -eq 'cves'})[0]
Check (@($cv.Rows).Count -eq 3 -and @($cv.Rows | Where-Object {$_.InKev}).Count -eq 2 -and $cv.Note -match 'KEV downloaded 20' -and $cv.Note -match 'EPSS scores of 2099-01-02') 'CVE IDs typed with commas, semicolons or lines are checked, with the catalogue dates'
$bad='';try{[void](Invoke-UiExpCves ([pscustomobject]@{Matter=$ms;Case='SAM-MAILBOX';Text='  '}))}catch{$bad=$_.Exception.Message};Check ($bad -like 'Type one or more*') 'an empty CVE box is refused'
$u=Invoke-UiExpPolicy ([pscustomobject]@{Matter=$ms;Case='SAM-MAILBOX';Allow=$true;Providers=@('hibp-account');Reason='Screen test'})
$u=Invoke-UiExpLookup ([pscustomobject]@{Matter=$ms;Case='SAM-MAILBOX';Provider='hibp-account';Value='busy@northwind.example';Passphrase=$PASS})
Check ($u.Policy.AllowOnline -and -not $u.Last.Ok -and $u.Last.Kind -eq 'unavailable' -and $u.Last.Value -eq 'busy@northwind.example') 'the screen gets a failed lookup back with its kind, without an error box'
$fr=Invoke-UiExpFinding ([pscustomobject]@{Matter=$ms;Case='SAM-MAILBOX';File=$acct.File})
$fj=@(Get-ChildItem -LiteralPath (Join-Path $cd 'findings') -Filter 'F-*.json')[0];$ft=[IO.File]::ReadAllText($fj.FullName)
Check ($ft -match '"Status":\s*"Hypothesis"' -and $ft -match [regex]::Escape((Split-Path $acct.File -Leaf)) -and $ft -match 'does not show this account was used' -and (& $cus) -match 'Finding written') 'Add as a finding writes a hypothesis citing the result file, with the alternative explanation'
$bad='';try{[void](Invoke-UiExpFinding ([pscustomobject]@{Matter=$ms;Case='SAM-MAILBOX';File=(Join-Path $cd 'custody.jsonl')}))}catch{$bad=$_.Exception.Message};Check ($bad -eq 'Only results in this case can be used.') 'only this case''s exposure results can become findings'
[void](Invoke-UiExpPolicy ([pscustomobject]@{Matter=$ms;Case='SAM-MAILBOX';Allow=$false;Providers=@();Reason=''}))
$bs=[IO.File]::ReadAllText((Join-Path $app 'UI-Bridge.ps1'))
Check ($bs -match 'expLookup=\{param\(\$a\) Invoke-UiExpLookup \$a\}' -and $bs -match 'expPreview=' -and $bs -match 'expFinding=' -and $bs -match "V75-Exposure\.ps1") 'the bridge lists the exposure commands'
$ui=Join-Path $app 'ui';if(Test-Path -LiteralPath $ui){$aj=[IO.File]::ReadAllText((Join-Path $ui 'app.js'));$pj=[IO.File]::ReadAllText((Join-Path $ui 'proto.js'));$ix=[IO.File]::ReadAllText((Join-Path $ui 'index.html'))
  Check ($aj -match "call\('expPreview'" -and $aj -match "call\('expGet'" -and $aj -match "'hibp'\]\.forEach" -and $pj -match 'cmExposure' -and $pj -match "\['hibp', 'Have I Been Pwned'" -and $ix -match 'BEFORE IT IS SENT' -and $ix -notmatch '<table[^>]*>\s*<tr><th[^>]*>SITE') 'the Exposure screen, its preview and the HIBP key row are in the window'}

# what the providers saw, and where the key went
$api=@(Reqs | Where-Object {$_.Path -like '/api/v3/*'})
Check (@($api | Where-Object {-not $_.UA -or $_.UA -notlike 'traceCORE-exposure/*'}).Count -eq 0) 'every request names traceCORE in its user agent'
Check (@($api | Where-Object {$_.Path -notmatch '^/api/v3/(breaches|breachedaccount/[^/]+|breacheddomain/[^/]+|subscription/status)$'}).Count -eq 0) 'only the documented HIBP endpoints were called'
$leak=@(Get-ChildItem -LiteralPath $work -Recurse -File -Force | Where-Object {$_.Name -ne 'requests.jsonl'} | Where-Object {[IO.File]::ReadAllText($_.FullName) -match $KEY})
Check ($leak.Count -eq 0 -and (($script:LogLines -join "`n") -notmatch $KEY) -and (($script:LogLines -join "`n") -notmatch 'found@')) 'the key is in no file, result, custody entry or log line (and logs carry no addresses)'
$rs=@(Get-TcExposureResults $cd);Check ($rs.Count -ge 6 -and @($rs | Where-Object {$_.Provider -eq 'hibp-account'}).Count -ge 3) 'the case lists its exposure results'
}finally{
    if($srv){try{$srv.Kill()}catch{}}
    foreach($k in 'TC_EXPOSE_TEST','TC_EXPOSE_BASE_HIBP','TC_EXPOSE_BASE_KEV','TC_EXPOSE_BASE_EPSS'){Remove-Item "env:$k" -ErrorAction SilentlyContinue}
    Get-ChildItem -LiteralPath $work -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {try{$_.IsReadOnly=$false}catch{}}
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
