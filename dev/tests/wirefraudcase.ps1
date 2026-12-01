$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() } }
# 7.5 Phase H3b-2: the synthetic cross-platform Northwind wire-fraud case, end to end through the same code the window
# uses. One matter, four cases: a Windows laptop (incident trace run), a Mac and a Linux file server (packages made by
# tccollect from made-up roots, imported with the verifier), the Microsoft 365 tenant (collected from a mock Graph
# service, scenario "bec"), and matter inputs: the original payment-instruction email, the invoice, the W-9, the bank
# export, the QuickBooks audit log, the bank's sign-in log and the AP clerk's statement.
# It checks that the matter timeline reconstructs one chronology across the platforms in UTC, that the leads link the
# attacker's IP (tenant and bank), the wire reference (bank and QuickBooks) and the invoice (email and document), that a
# contradiction (the statement against the bank log) is kept and goes into a finding as a record against it, and that
# the gaps are said (questions without sources, sources not added).
# Args: app folder, fixtures\northwind folder. The Mac and Linux part needs Swift (as maccollect.ps1); without it that
# part is skipped and said so.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '../../fixtures/northwind')).Path})
$repo=Split-Path (Split-Path $fx -Parent) -Parent
if(-not $env:TC_PYTHON){$env:TC_PYTHON=$(if($IsWindows){'python'}else{'/usr/bin/python3'})}
$py=$env:TC_PYTHON
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcwire-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$cfg=Join-Path $app 'config';$keep=@{};foreach($n in @('open-case.json','case-crypt.json','case-keys.dat','case-check.json')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){$keep[$n]=[IO.File]::ReadAllBytes($p);Remove-Item -LiteralPath $p}}
$srv=$null;$keepIt=$null
try{
$env:RAR_ROOT=$app
. (Join-Path $app 'UI-Bridge.ps1')
$cfgp=Get-TcItConfigPath;$keepIt=$null;if(Test-Path -LiteralPath $cfgp){$keepIt=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
function T([string]$Case){return ((Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$Case})).Json | ConvertFrom-Json)}

# ---------------------------------------------------------------- the matter and its cases
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters';Profile=[pscustomobject]@{MailDomains='northwind.example';Banks='First Example Bank'}}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers, file server and Microsoft 365'}))
$ms=(Get-TcMatterDirs)[0].Name;$m=Get-TcMatter $ms
$wf=[pscustomobject]@{Profile='wire-fraud'}
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='AP-LAPTOP-02';Kind='Computer';Computer='AP-LAPTOP-02';Custodian='AP clerk';Owner='The client company';ConsentBasis='Custodian consented in writing';Investigation=$wf}))
$win=(Get-TcOpenCase).Case;$wd=(Get-TcOpenCase).CaseObj.Path
Copy-Item -LiteralPath (Join-Path $fx 'trace-run') -Destination (Join-Path $wd 'runs\20261125-1349_AP-LAPTOP-02') -Recurse
$hv=Join-Path $wd 'runs\20261125-1349_AP-LAPTOP-02\forensic-v5\raw-ntfs\Amcache.hve';if(-not (Test-Path -LiteralPath $hv)){& $py (Join-Path $fx 'make_amcache.py') $hv | Out-Null}
$bw=T $win;Check (@($bw.Runs).Count -eq 1 -and [int]$bw.Indexed -gt 0) ('Windows: the incident trace run of AP-LAPTOP-02 is read into the matter timeline ('+$bw.Indexed+' records)')

# Microsoft 365 from the mock Graph service
[void](Invoke-UiCaseClose)
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='Northwind Shelters - Microsoft 365';Kind='M365';Computer='northwind.example';Custodian='IT Admin';Owner='The client company';ConsentBasis="Company-owned, covered by the client's IT policy";Investigation=$wf}))
$mc=(Get-TcOpenCase).Case;$A=[pscustomobject]@{Matter=$ms;Case=$mc}
$port=19000+(Get-Random -Maximum 2000)
$psi=New-Object Diagnostics.ProcessStartInfo;$psi.FileName=$py;$psi.Arguments=('-B "'+(Join-Path $fx 'm365/mock_graph.py')+'" '+$port+' bec');$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$srv=[Diagnostics.Process]::Start($psi)
Start-Sleep -Milliseconds 1500
$root=Join-Path $env:RAR_DATA 'root';[void](New-Item -ItemType Directory -Force -Path (Join-Path $root 'addons'));$env:RAR_ROOT=$root
[IO.File]::WriteAllText((Join-Path $root 'addons/update-sources.json'),(ConvertTo-Json ([pscustomobject]@{M365ClientId='traceCORE-test-client';M365Login=('http://127.0.0.1:'+$port);M365Graph=('http://127.0.0.1:'+$port+'/v1.0')})))
[void](Invoke-UiM365Start $A);[void](Invoke-UiM365Poll $A);[void](Invoke-UiM365Poll $A)
[void](Invoke-UiM365Collect ([pscustomobject]@{Matter=$ms;Case=$mc;Items=@('signins','dir','ual','methods','apps');From='2026-10-19';To='2026-11-28';UalPoll='1'}))
$t0=Get-Date;do{Start-Sleep -Milliseconds 400;$s=(Get-UiM365Status $A).Json | ConvertFrom-Json;$r=@($s.Runs)[0]}while(@('running','starting') -contains [string]$r.State -and ((Get-Date)-$t0).TotalSeconds -lt 90)
$env:RAR_ROOT=$app
Check ([string]$r.State -eq 'done') 'Microsoft 365: the tenant is collected (sign-ins, audit log, directory, methods, apps)'
$bm=T $mc;Check (@($bm.M365).Count -ge 1) 'Microsoft 365: the collection is read into the matter timeline'

# the Mac and the Linux server: packages made by tccollect, imported with the verifier
$src=@((Join-Path $repo 'src/collectors/tccollect'),(Join-Path $repo 'collectors/tccollect'),(Join-Path (Split-Path $app -Parent) 'src/collectors/tccollect')) | Where-Object {Test-Path -LiteralPath (Join-Path $_ 'Package.swift')} | Select-Object -First 1
$swift=$env:TC_SWIFT;if(-not $swift){$c=Get-Command swift -ErrorAction SilentlyContinue;if($c){$swift=$c.Source}};if(-not $swift){$swift=@(Get-ChildItem -Path '/opt' -Filter 'swift*' -Directory -ErrorAction SilentlyContinue | ForEach-Object {Join-Path $_.FullName 'usr/bin/swift'} | Where-Object {Test-Path -LiteralPath $_} | Select-Object -First 1)}
$unix=$false
if($swift -and $src){
    $work=Join-Path $env:RAR_DATA 'collect';[void](New-Item -ItemType Directory -Path $work)
    $scratch=$(if($env:TC_SWIFT_CACHE){$env:TC_SWIFT_CACHE}else{Join-Path $work 'build'})
    $null=& $swift build -c release --package-path $src --scratch-path $scratch 2>&1
    $tc=Join-Path $scratch 'release/tccollect';$pack=Join-Path $app 'artifacts/artifacts-pack.json'
    if($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $tc)){
        $unix=$true
        $env:TCCOLLECT_TEST='1'
        foreach($os in @('macos','linux')){
            $w=Join-Path $work $os;[void](New-Item -ItemType Directory -Path $w)
            & $py (Join-Path $fx ($os+'/make_'+$(if($os -eq 'macos'){'macroot'}else{'linuxroot'})+'.py')) $w | Out-Null
            $env:TCCOLLECT_FAKE_BIN=(Join-Path $w 'bin')
            $pk=Join-Path $w 'pkg'
            $null=& $tc collect --platform $os --defs $pack --root (Join-Path $w 'root') --out $pk --examiner 'tech1 (made up)' --case ($ms+'/'+$os) --authority 'Signed engagement letter (made up)' 2>$null
            $name=$(if($os -eq 'macos'){'CFO-MACBOOK'}else{'FILESERVER-01'})
            [void](Invoke-UiCaseClose)
            [void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name=$name;Kind='Computer';Computer=$name;Custodian='IT';Owner='The client company';ConsentBasis="Company-owned, covered by the client's IT policy";Investigation=[pscustomobject]@{Profile='wire-fraud';Target=$os}}))
            $oc=Get-TcOpenCase;$im=Import-TcPackage $oc.CaseObj.Path $pk
            $b=T $oc.Case
            Check ($im.Imported -and @($b.Runs).Count -eq 1 -and @(@($b.Runs)[0].Parts | Where-Object {[string]$_.Records -match '^\d+$' -and [int]$_.Records -gt 0}).Count -gt 0) ($(if($os -eq 'macos'){'macOS'}else{'Linux'})+': the package is verified, imported and read into the matter timeline ('+$name+')')
        }
        Remove-Item Env:TCCOLLECT_TEST,Env:TCCOLLECT_FAKE_BIN -ErrorAction SilentlyContinue
    }
}
if(-not $unix){'SKIP the Mac and Linux packages: Swift or the collector source is not available here (not a pass for them)'}

# ---------------------------------------------------------------- matter inputs
$in=Join-Path $env:RAR_DATA 'inputs';& $py -I -B (Join-Path $fx 'fraud/make_fraud.py') $in | Out-Null
[IO.File]::WriteAllText((Join-Path $in 'bank-login.csv'),"Date,Time,User,IP Address,Activity`r`n11/03/2026,04:20 AM,APCLERK,203.0.113.117,Online banking login`r`n11/03/2026,04:24 AM,APCLERK,203.0.113.117,Payee bank details changed`r`n11/03/2026,09:38 AM,APCLERK,198.51.100.20,Online banking login`r`n")
[IO.File]::WriteAllText((Join-Path $in 'statement-ap.csv'),"Date,Time,Person,Statement,Approximate`r`n11/03/2026,08:00 AM,AP clerk,I did not use the bank site before I got to the office that morning,yes`r`n")
function Add([string]$File,[string]$Type,[string]$By=''){$r=(Invoke-UiMatterInput ([pscustomobject]@{Matter=$ms;Path=(Join-Path $in $File);Type=$Type;ProvidedBy=$By})).Json | ConvertFrom-Json;return $r.Input}
$e1=Add 'payment-instruction.eml' 'EmailOriginal' 'AP mailbox, saved by IT'
Check ([string]$e1.Code -eq 'M01' -and [int]$e1.Records -eq 4 -and [string]$e1.Found -match 'Message-ID <7f3a91c2@mail.vend0r-supply.example>' -and [string]$e1.Found -match 'reply to accounts@vend0r-supply.example') 'Add a matter input: the email original is read at once and the window is told what was found'
$d1=Add 'Invoice-4471.docx' 'DocVersion'
Check ([string]$d1.Found -match 'Word by Dana Vendor, last saved by billing-desk') 'Add a matter input: a document version says who made and last saved it'
$p1=Add 'bank-transactions.csv' 'Payment' 'Bank portal export';$p2=Add 'qbo-audit-log.csv' 'Payment' "Client's controller, by email"
Check ([string]$p1.Found -match '20261103-0091' -and [string]$p2.Found -match 'QuickBooks Online audit log') 'Add a matter input: payments list their references'
foreach($x in @(@('bank-login.csv','SignIn'),@('statement-ap.csv','Statement'))){[void](Invoke-UiCaseImport ([pscustomobject]@{Matter=$ms;Path=(Join-Path $in $x[0]);Type=$x[1];Zone='Case'}))}
foreach($s in @(Get-TcSources $m.Path | Where-Object {$_.Type -in @('SignIn','Statement')})){[void](Import-RcSource $m ([string]$s.Code))}
[void](Update-RcRecords $m);[void](Update-TcTimelineIndex $m)
$recs=@(Import-Csv -LiteralPath (Join-Path $m.Path 'records.csv'))

# ---------------------------------------------------------------- one chronology across the platforms
# the packages name the device the collector ran on (in a test, the machine running it), so they are counted as the rest
$byCase=@{};foreach($c in @('AP-LAPTOP-02','NORTHWIND.EXAMPLE')){$byCase[$c]=@($recs | Where-Object {[string]$_.Computer -eq $c}).Count}
$pk=@($recs | Where-Object {[string]$_.Computer -and @('AP-LAPTOP-02','NORTHWIND.EXAMPLE') -notcontains [string]$_.Computer});$byCase['vm']=$pk.Count
$pkgKinds=@($pk | ForEach-Object {[string]$_.Kind} | Sort-Object -Unique)
Check ($byCase['AP-LAPTOP-02'] -gt 0 -and $byCase['NORTHWIND.EXAMPLE'] -gt 0 -and (-not $unix -or ($byCase['vm'] -gt 0 -and $pkgKinds -contains 'Program installed' -and $pkgKinds -contains 'Sign-in'))) ('the matter timeline holds records from every platform: Windows '+$byCase['AP-LAPTOP-02']+', Microsoft 365 '+$byCase['NORTHWIND.EXAMPLE']+$(if($unix){', Mac and Linux '+$byCase['vm']}else{''})+', matter inputs '+@($recs | Where-Object {-not [string]$_.Computer}).Count)
function At([scriptblock]$f){$x=@($recs | Where-Object $f | Sort-Object Utc);if($x.Count){return $x[0]};return $null}
$su=At {$_.Address -eq '203.0.113.117' -and [string]$_.Kind -match 'sign' -and $_.SourceCode -notlike 'B*'}
$bk=At {$_.Address -eq '203.0.113.117' -and $_.SourceCode -like 'B*'}
$em=At {$_.SourceCode -eq 'M01' -and $_.Action -like 'Email sent*'}
$qv=At {$_.Action -eq 'Edited Vendor'}
$wr=At {$_.Action -eq 'Added Bill Payment (Wire)'}
Check ($null -ne $su -and $null -ne $bk -and $null -ne $em -and $null -ne $qv -and $null -ne $wr) 'the key events are all in the matter timeline (tenant sign-in, bank login, email, vendor change, wire)'
if($null -ne $su -and $null -ne $bk -and $null -ne $em -and $null -ne $wr){
    Check ([string]$em.Utc -lt [string]$qv.Utc -and [string]$su.Utc -lt [string]$bk.Utc -and [string]$bk.Utc -lt [string]$wr.Utc) ('in UTC the chronology reads: email '+$em.Utc+', vendor edited '+$qv.Utc+', attacker tenant sign-in '+$su.Utc+', bank login from the same IP '+$bk.Utc+', wire entered '+$wr.Utc)
    Check ([string]$em.Start -eq '2026-11-02 17:47:05' -and [string]$em.Utc -eq '2026-11-02 22:47:05') 'times from different zones land in the matter zone (Eastern) and in UTC: the email sent at 22:47 UTC is 17:47 Eastern'
}

# ---------------------------------------------------------------- leads
$L=@(Get-TcLeads $m)
$ipL=@($L | Where-Object {$_.Type -eq 'ip' -and $_.Value -eq '203.0.113.117'})[0]
Check ($null -ne $ipL -and @($ipL.SourceList | Where-Object {$_.Code -like 'B*'}).Count -eq 1 -and $ipL.Sources -ge 2) 'lead: the attacker''s IP 203.0.113.117 links the tenant''s sign-ins and audit log to the bank''s sign-in log'
$refL=@($L | Where-Object {$_.Type -eq 'ref' -and $_.Value -eq '20261103-0091'})[0];Check ($null -ne $refL -and $refL.Sources -eq 2) 'lead: the wire reference links the bank export and the QuickBooks audit log'
$shaL=@($L | Where-Object {$_.Type -eq 'sha'})[0];Check ($null -ne $shaL -and (@($shaL.SourceList | ForEach-Object {$_.Code}) -join ',') -match 'M01' -and (@($shaL.SourceList | ForEach-Object {$_.Code}) -join ',') -match 'V01') 'lead: the invoice attached to the email is the document version on file (same SHA-256)'
$one=Get-TcLead $m $ipL.Id
Check ((@($one.Limits) -join ' ') -match 'many people' -and @($one.List | Where-Object {$_.Code -like 'B*'}).Count -eq 2) 'the IP lead lists the bank''s two logins from it, with the limits of IP evidence'

# ---------------------------------------------------------------- a contradiction, kept, and a finding with it
$stmt=@($recs | Where-Object {$_.Side -eq 'Statement'})[0];$bkRec=@($one.List | Where-Object {$_.Code -like 'B*'})[0]
Check ($null -ne $stmt -and [string]$stmt.Kind -eq 'Statement') 'the AP clerk''s statement is a statement, kept apart from the records'
$mk=(Invoke-UiLeadMark ([pscustomobject]@{Matter=$ms;Lead=$ipL.Id;Record=$bkRec.Id;By=[string]$stmt.RecordId;Note='says she did not use the bank site before reaching the office'})).Json | ConvertFrom-Json
Check (@($mk.List | Where-Object {$_.Id -eq $bkRec.Id -and $_.Marked}).Count -eq 1 -and @($mk.List | Where-Object {$_.Id -eq [string]$stmt.RecordId}).Count -eq 1) 'the statement is marked as contradicting the 04:20 bank login and shows in the lead'
[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$mc}))
$fr=(Invoke-UiLeadFinding ([pscustomobject]@{Matter=$ms;Case=$mc;Lead=$ipL.Id})).Json | ConvertFrom-Json;$fd=@($fr.Findings)[-1]
Check ($fd.Status -eq 'Hypothesis' -and @($fd.Against) -contains ('timeline:'+[string]$stmt.RecordId) -and @($fd.For).Count -ge 2) 'a finding from the lead keeps the contradiction: the statement is a record against it'

# ---------------------------------------------------------------- the gaps are said
$plan=Get-UiCasePlan ([pscustomobject]@{Matter=$ms;Case=$mc})
$srcs=@($plan.Questions | ForEach-Object {@($_.Sources)})
$phone=@($srcs | Where-Object {$_.Id -eq 'phone'})[0];$pay=@($srcs | Where-Object {$_.Id -eq 'payments'})[0];$orig=@($srcs | Where-Object {$_.Id -eq 'email-originals'})[0]
Check ($null -ne $phone -and [string]$phone.State -eq 'NOT ADDED' -and [string]$pay.State -eq 'IN MATTER' -and [string]$orig.State -eq 'IN MATTER') 'gaps: the plan says phone records were not added, while payments and email originals are in the matter'
$notyet=@($plan.Questions | Where-Object {[string]$_.Status -ne 'HAS RECORDS'});$has=@($plan.Questions | Where-Object {[string]$_.Status -eq 'HAS RECORDS'})
Check ($notyet.Count -ge 1 -and $has.Count -ge 1 -and @($plan.Questions | Where-Object {$_.Id -eq 'cloud-sign-ins'})[0].Status -eq 'HAS RECORDS') ('gaps: '+$has.Count+' questions have records, '+$notyet.Count+' are partly or not yet answerable ('+(@($notyet | ForEach-Object {[string]$_.Id}) -join ', ')+')')
}finally{
    if($null -ne $srv){try{$srv.Kill()}catch{}}
    $env:RAR_ROOT=$app
    if(Get-Command Get-TcItConfigPath -ErrorAction SilentlyContinue){$cp=Get-TcItConfigPath;if($null -ne $keepIt){[IO.File]::WriteAllText($cp,$keepIt)}}
    foreach($n in @('open-case.json','case-crypt.json','case-keys.dat','case-check.json')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};if($keep.ContainsKey($n)){[IO.File]::WriteAllBytes($p,$keep[$n])}}
    Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
