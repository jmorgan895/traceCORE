$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() } }
# 7.5 Phase H3a: investigation profiles. The profile map is data in the definitions pack (checked, hashed with it);
# a case records its profile, questions and target (custody log; a change needs a reason); the plan shows per question
# which sources answer it and whether the case has them (packages, incident trace runs with or without admin rights,
# matter inputs, Microsoft 365 in another case of the matter); the collection profile follows the case.
# Synthetic temporary drive. Args: app folder, fixtures\northwind folder (unused).
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
if(-not $env:TC_PYTHON -and (Test-Path -LiteralPath '/usr/bin/python3')){$env:TC_PYTHON='/usr/bin/python3'}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Throws([scriptblock]$b,[string]$like){ try{& $b;return $false}catch{return ($_.Exception.Message -like $like)} }
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcinv-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$cfg=Join-Path $app 'config';$keep=@{};foreach($n in @('open-case.json','case-crypt.json','case-keys.dat')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){$keep[$n]=[IO.File]::ReadAllBytes($p);Remove-Item -LiteralPath $p}}
try{
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V72-Case.ps1')
. (Join-Path $app 'V72-Mail.ps1')
. (Join-Path $app 'V74-Custody.ps1')
. (Join-Path $app 'V75-CaseStore.ps1')
. (Join-Path $app 'V75-Definitions.ps1')
. (Join-Path $app 'V75-Investigate.ps1')
function Q($Plan,[string]$Id){return @($Plan.Questions | Where-Object {$_.Id -eq $Id})[0]}
function Src($Q,[string]$Id){return @($Q.Sources | Where-Object {$_.Id -eq $Id})[0]}

# ---------------------------------------------------------------- the profile map in the pack
$pack=Join-Path $app 'artifacts/artifacts-pack.json';$pj=[IO.File]::ReadAllText($pack) | ConvertFrom-Json
$pr=Get-TcArtifactProfiles
Check ($null -ne $pr -and @($pr.Profiles).Count -eq 12 -and @($pr.Questions).Count -ge 10 -and @($pr.Inputs).Count -ge 8) 'the definitions pack carries the investigation profiles (12), questions and inputs'
$ids=@($pr.Profiles | ForEach-Object {[string]$_.id});Check (@('triage','bec','wire-fraud','insider','ip-loss','ransomware','account-takeover','remote-access','document-manipulation','evidence-destruction','misconduct','insurance' | Where-Object {$ids -notcontains $_}).Count -eq 0) 'every profile the specification names is there'
$ins=@($pr.Profiles | Where-Object {$_.id -eq 'insurance'})[0];Check ((@($ins.tags) -join ',') -eq 'triage,wire-fraud,ransomware') 'insurance uses the incident chronology set (triage, wire fraud, ransomware)'
$py=$env:TC_PYTHON;if(-not $py){$py=(Get-Command python3 -ErrorAction SilentlyContinue).Source}
if($py){
    $v=& $py -B -s -I (Join-Path $app 'artifacts/tcdefs.py') verify $pack 2>&1 | Select-Object -Last 1 | ConvertFrom-Json
    Check ($v.Ok -and $v.Version -eq [string]$pj.Version) 'the pack (definitions and profiles) passes its check'
    $tmp=Join-Path $env:RAR_DATA 'p.json';[IO.File]::WriteAllText($tmp,([IO.File]::ReadAllText($pack)).Replace('"id": "wire-fraud", "name": "Wire fraud"','"id": "wire-fraud", "name": "Wire fraudX"').Replace('"name": "Wire fraud",','"name": "Wire fraudX",'))
    $v2=& $py -B -s -I (Join-Path $app 'artifacts/tcdefs.py') verify $tmp 2>&1 | Select-Object -Last 1 | ConvertFrom-Json
    Check (-not $v2.Ok) 'changing a profile after the pack was built breaks its content hash'
}else{'skip pack check: no Python'}

# ---------------------------------------------------------------- a case with a profile
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters';Profile=[pscustomobject]@{MailDomains='northwind-shelters.example'}}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time'}))
$ms=(Get-TcMatterDirs)[0].Name
Check (Throws {Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='X';Kind='Computer';Open=$false;Investigation=[pscustomobject]@{Profile='nope'}})} 'Choose a profile.*') 'an unknown profile is refused'
Check (Throws {Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='X';Kind='Computer';Open=$false;Investigation=[pscustomobject]@{Profile='bec';From='3 Nov'}})} '*YYYY-MM-DD*') 'dates must be YYYY-MM-DD'
Check (-not @(Get-ChildItem -LiteralPath (Join-Path (Join-Path $env:RAR_DATA $ms) 'cases') -Directory -ErrorAction SilentlyContinue).Count) '...and nothing is created when it is refused'
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='AP-LAPTOP-02';Kind='Computer';Computer='AP-LAPTOP-02';Open=$false;Investigation=[pscustomobject]@{Profile='wire-fraud';Target='windows'}}))
$c=Get-TcCaseObj $ms 'AP-LAPTOP-02';$inv=$c.Investigation
Check ($inv.Profile -eq 'wire-fraud' -and $inv.Target -eq 'windows' -and $inv.From -eq '2026-11-01' -and $inv.To -eq '2026-11-05' -and @($inv.Questions) -notcontains 'exposure' -and @($inv.Questions).Count -eq 8 -and -not $inv.Sensitive.Browser) 'the case keeps its profile: default questions (exposure off), target, the matter''s dates, no sensitive sources'
Check (@((Read-TcCustody $c.Path).Entries | Where-Object {$_.Action -eq 'Investigation set'}).Count -eq 1) 'setting it is in the custody log'
Check (Throws {Invoke-UiCaseSetProfile ([pscustomobject]@{Matter=$ms;Case='AP-LAPTOP-02';Investigation=[pscustomobject]@{Profile='bec'}})} '*Say why*') 'changing it needs a reason'

# ---------------------------------------------------------------- the plan
$p=Get-UiCasePlan ([pscustomobject]@{Matter=$ms;Case='AP-LAPTOP-02'})
Check ($p.Set -and $p.ProfileName -eq 'Wire fraud' -and $p.Counts.Questions -eq 8 -and $p.Counts.Has -eq 0) 'the plan lists the case''s questions; nothing answered yet'
$rc=Q $p 'remote-control';$art=@($rc.Sources | Where-Object {$_.Kind -eq 'artifact'})
$exp=$(if((Get-TcInvOs) -eq 'windows'){'CAN COLLECT HERE|NEEDS ADMIN'}else{'OTHER COMPUTER'})
Check ($art.Count -gt 0 -and -not @($art | Where-Object {$_.State -notmatch "^($exp)$"}).Count -and $rc.Status -eq 'NOT YET') ('remote control: traceCORE''s own Windows sources, to collect ('+$exp+')')
Check (-not @($p.Questions | ForEach-Object {$_.Sources} | Where-Object {$_.Kind -eq 'artifact' -and $_.Id -notlike 'TC-WIN-*'}).Count) 'only sources for the case''s target platform'
Check ((Q $p 'cloud-sign-ins').Proposed -ge 0 -and @((Q $p 'payment-trail').Sources | Where-Object {$_.Id -eq 'payments' -and $_.State -eq 'NOT ADDED'}).Count -eq 1) 'inputs that are not there yet say NOT ADDED (payments)'
$m365=Src (Q $p 'forwarding-changes') 'm365';Check ($m365.State -eq 'M365 CASE' -and $m365.How -like '*Microsoft 365 case*') 'Microsoft 365 sources point to a Microsoft 365 case'

# an incident trace without administrator rights, then with
$run=Join-Path $c.Path 'runs/20261103-0900/Remote-Access-Review';[void](New-Item -ItemType Directory -Force -Path $run)
[IO.File]::WriteAllText((Join-Path $run 'metadata.json'),'{"Administrator":false,"Computer":"AP-LAPTOP-02"}')
$p=Get-UiCasePlan ([pscustomobject]@{Matter=$ms;Case='AP-LAPTOP-02'});$art=@($p.Questions | ForEach-Object {$_.Sources} | Where-Object {$_.Kind -eq 'artifact'})
$userIn=@($art | Where-Object {$_.Privilege -eq 'user' -and $_.State -eq 'IN CASE'}).Count;$admNot=@($art | Where-Object {$_.Privilege -eq 'admin' -and $_.State -ne 'IN CASE' -and $_.Note -like '*without administrator*'}).Count
Check ($admNot -gt 0 -and -not @($art | Where-Object {$_.Privilege -eq 'admin' -and $_.State -eq 'IN CASE'}).Count) 'a trace without admin rights does not count for sources that need them (and says why)'
"   all questions: $($art.Count) sources, $userIn user-level in case, $admNot need admin"
[IO.File]::WriteAllText((Join-Path $run 'metadata.json'),'{"Administrator":true,"Computer":"AP-LAPTOP-02"}')
$p=Get-UiCasePlan ([pscustomobject]@{Matter=$ms;Case='AP-LAPTOP-02'});$rc=Q $p 'remote-control'
$allA=@($p.Questions | ForEach-Object {$_.Sources} | Where-Object {$_.Kind -eq 'artifact'})
Check (-not @($allA | Where-Object {$_.Note -like '*without administrator*'}).Count -and @($allA | Where-Object {$_.State -eq 'IN CASE'}).Count -gt $userIn -and $rc.Status -in @('HAS RECORDS','PARTLY')) 'with admin rights the trace covers the sources that need them too'
"   with admin: $(@($allA | Where-Object {$_.State -eq 'IN CASE'}).Count) of $($allA.Count) in case; others: $((@($allA | Where-Object {$_.State -ne 'IN CASE'} | ForEach-Object {$_.State}) | Sort-Object -Unique) -join ', ')"

Check ($rc.Sources[0].State -eq 'IN CASE') 'sources the case has come first'

# matter inputs and Microsoft 365 in another case of the matter
$csv=Join-Path $env:RAR_DATA 'bank-login.csv';[IO.File]::WriteAllText($csv,"Date,Time,User,IP`n11/03/2026,9:53 AM,APCLERK,192.0.2.15`n")
[void](Invoke-UiCaseImport ([pscustomobject]@{Matter=$ms;Path=$csv;Type='SignIn';Description='Bank online-banking login log'}))
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='Northwind Shelters - Microsoft 365';Kind='M365';Open=$false;Investigation=[pscustomobject]@{Profile='bec'}}))
$mc=Get-TcCaseObj $ms 'Northwind-Shelters-Microsoft-365';Check ($mc.Investigation.Target -eq 'm365') 'a Microsoft 365 case gets the Microsoft 365 target by default'
[void](New-Item -ItemType Directory -Force -Path (Join-Path $mc.Path 'm365/20261103-1000'))
$p=Get-UiCasePlan ([pscustomobject]@{Matter=$ms;Case='AP-LAPTOP-02'})
$si=Q $p 'cloud-sign-ins'
Check ((Src $si 'signin-log').State -eq 'IN MATTER' -and (Src $si 'm365').State -eq 'IN MATTER' -and (Src $si 'm365').Note -like '*Microsoft 365*') 'the bank log (matter input) and the other case''s Microsoft 365 collection count as IN MATTER'
$p2=Get-UiCasePlan ([pscustomobject]@{Matter=$ms;Case='Northwind-Shelters-Microsoft-365'})
Check (-not @($p2.Questions | ForEach-Object {$_.Sources} | Where-Object {$_.Kind -eq 'artifact'}).Count -and (Src (Q $p2 'forwarding-changes') 'm365').State -eq 'IN CASE') 'the Microsoft 365 case: no computer sources; its own collection is IN CASE'

# a package (macOS) says per definition what was collected
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='CFO-MACBOOK';Kind='Computer';Open=$false;Investigation=[pscustomobject]@{Profile='wire-fraud';Target='macos'}}))
$kc=Get-TcCaseObj $ms 'CFO-MACBOOK';$p3=Get-UiCasePlan ([pscustomobject]@{Matter=$ms;Case='CFO-MACBOOK'})
$macs=@($p3.Questions | ForEach-Object {$_.Sources} | Where-Object {$_.Kind -eq 'artifact'});$one=$macs[0];$two=@($macs | Where-Object {$_.Id -ne $one.Id})[0]
$pd=Join-Path $kc.Path 'runs/20261104-mac';[void](New-Item -ItemType Directory -Force -Path $pd)
[IO.File]::WriteAllText((Join-Path $pd 'manifest.json'),(ConvertTo-Json -Depth 5 ([pscustomobject]@{Source=[pscustomobject]@{Os='macos';Device='CFO-MACBOOK'};Acquisition=[pscustomobject]@{Examiner='tech'};Files=@();Coverage=@([pscustomobject]@{Definition=$one.Id;Status='collected'},[pscustomobject]@{Definition=$two.Id;Status='denied';Why='Full Disk Access not granted'})})))
$p3=Get-UiCasePlan ([pscustomobject]@{Matter=$ms;Case='CFO-MACBOOK'});$all=@($p3.Questions | ForEach-Object {$_.Sources})
Check (@($all | Where-Object {$_.Id -eq $one.Id -and $_.State -eq 'IN CASE'}).Count -gt 0 -and @($all | Where-Object {$_.Id -eq $two.Id -and $_.State -ne 'IN CASE' -and $_.Note -like '*denied*Full Disk Access*'}).Count -gt 0) 'a package''s manifest: collected sources are IN CASE, a denied one says why'
$opt=@($all | Where-Object {$_.State -eq 'OPT-IN'})
Check ($opt.Count -eq 0 -or -not @($opt | Where-Object {$_.Note -notlike '*sensitive*' -and $_.Note -notlike 'package*'}).Count) 'sensitive sources stay OPT-IN unless the case allows them'

# changing the profile, with a reason; the collection profile follows the case
$t=Invoke-UiCaseSetProfile ([pscustomobject]@{Matter=$ms;Case='AP-LAPTOP-02';Reason='Client confirmed the laptop was accessed remotely';Investigation=[pscustomobject]@{Profile='remote-access';Target='windows';Sensitive=[pscustomobject]@{Browser=$true}}})
$c=Get-TcCaseObj $ms 'AP-LAPTOP-02';$e=@((Read-TcCustody $c.Path).Entries | Where-Object {$_.Action -eq 'Investigation changed'})
Check ($c.Investigation.Profile -eq 'remote-access' -and [bool]$c.Investigation.Sensitive.Browser -and $e.Count -eq 1 -and [string]$e[0].Item -like 'was: Wire fraud*now: Remote access*browser history*' -and [string]$e[0].Reason -like 'Client confirmed*') 'a change keeps what it was and why in the custody log'
$k=@(@($t.Matters)[0].Cases | Where-Object {$_.Id -eq 'AP-LAPTOP-02'})[0];Check ($k.Investigation.ProfileName -eq 'Remote access') 'the case list carries the profile'
Check ((Test-UiCommandWritable 'caseSetProfile' ([pscustomobject]@{Matter=$ms;Case='AP-LAPTOP-02'})) -eq '') 'changing the profile is a write: it goes through the case''s write gate'
$nc=Get-UiCasePlan ([pscustomobject]@{Matter=$ms;Case='CFO-MACBOOK'});Check ($nc.Collect -eq 'wire-fraud') 'the collection profile comes from the case''s profile'
$ch=Get-UiInvChoices;Check (@($ch.Profiles).Count -eq 12 -and $ch.Targets.Contains('records')) 'the new-case dialog gets profiles, questions and targets from the pack'
}finally{
    foreach($n in @('open-case.json','case-crypt.json','case-keys.dat')){$p0=Join-Path $cfg $n;if(Test-Path -LiteralPath $p0){Remove-Item -LiteralPath $p0 -Force};if($keep.ContainsKey($n)){[IO.File]::WriteAllBytes($p0,$keep[$n])}}
    Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
