$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() } }
# 7.5 Phase H4a: report packs. A synthetic Northwind wire-fraud matter (Windows trace run, Microsoft 365 from the mock
# Graph service, the matter inputs) is reported for each audience. Checks: each pack verifies with the standalone
# verify-report.py and with tcx.py, its manifest SHA-256 is anchored in the case's custody log, versions are numbered
# and never overwritten, redactions remove the values (and record kinds and counts only), unredacted packs carry the
# exhibits, a changed or extra file is caught, a re-made manifest is not anchored, and Save a copy writes a verified
# folder and ZIP.
# Args: app folder, fixtures\northwind folder.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '../../fixtures/northwind')).Path})
if(-not $env:TC_PYTHON){$env:TC_PYTHON=$(if($IsWindows){'python'}else{'/usr/bin/python3'})}
$py=$env:TC_PYTHON
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcrpt-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$cfg=Join-Path $app 'config';$keep=@{};foreach($n in @('open-case.json','case-crypt.json','case-keys.dat','case-check.json')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){$keep[$n]=[IO.File]::ReadAllBytes($p);Remove-Item -LiteralPath $p}}
$srv=$null;$keepIt=$null
function Grep([string]$Dir,[string]$Text){foreach($f in @(Get-ChildItem -LiteralPath $Dir -Recurse -File | Where-Object {$_.Name -ne 'verify-report.py'})){if([IO.File]::ReadAllText($f.FullName).Contains($Text)){return $f.Name}};return ''}
function VerifyPy([string]$Path,[string]$With=''){$o=& $py -I -B (Join-Path $(if($With){$With}else{$Path}) 'verify-report.py') $Path --json;return (($o | Select-Object -Last 1) | ConvertFrom-Json)}
try{
$env:RAR_ROOT=$app
. (Join-Path $app 'UI-Bridge.ps1')
$cfgp=Get-TcItConfigPath;if(Test-Path -LiteralPath $cfgp){$keepIt=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}

# ---------------------------------------------------------------- the matter (as wirefraudcase.ps1, without the packages)
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters';Profile=[pscustomobject]@{MailDomains='northwind.example';Banks='First Example Bank';HomeIPs='198.51.100.20'}}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers and the Microsoft 365 tenant'}))
$ms=(Get-TcMatterDirs)[0].Name;$m=Get-TcMatter $ms
$wf=[pscustomobject]@{Profile='wire-fraud'}
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='AP-LAPTOP-02';Kind='Computer';Computer='AP-LAPTOP-02';Custodian='AP clerk';Owner='The client company';ConsentBasis='Custodian consented in writing';Investigation=$wf}))
$win=(Get-TcOpenCase).Case;$wd=(Get-TcOpenCase).CaseObj.Path
Copy-Item -LiteralPath (Join-Path $fx 'trace-run') -Destination (Join-Path $wd 'runs\20261125-1349_AP-LAPTOP-02') -Recurse
$hv=Join-Path $wd 'runs\20261125-1349_AP-LAPTOP-02\forensic-v5\raw-ntfs\Amcache.hve';if(-not (Test-Path -LiteralPath $hv)){& $py (Join-Path $fx 'make_amcache.py') $hv | Out-Null}
[void](Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$ms;Case=$win}))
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
[void](Invoke-UiTimelineBuild $A)
$in=Join-Path $env:RAR_DATA 'inputs';& $py -I -B (Join-Path $fx 'fraud/make_fraud.py') $in | Out-Null
[IO.File]::WriteAllText((Join-Path $in 'bank-login.csv'),"Date,Time,User,IP Address,Activity`r`n11/03/2026,04:20 AM,APCLERK,203.0.113.117,Online banking login`r`n11/03/2026,04:24 AM,APCLERK,203.0.113.117,Payee bank details changed`r`n11/03/2026,09:38 AM,APCLERK,198.51.100.20,Online banking login`r`n")
[IO.File]::WriteAllText((Join-Path $in 'statement-ap.csv'),"Date,Time,Person,Statement,Approximate`r`n11/03/2026,08:00 AM,AP clerk,I did not use the bank site before I got to the office that morning,yes`r`n")
function Add([string]$File,[string]$Type,[string]$By=''){[void](Invoke-UiMatterInput ([pscustomobject]@{Matter=$ms;Path=(Join-Path $in $File);Type=$Type;ProvidedBy=$By}))}
Add 'payment-instruction.eml' 'EmailOriginal' 'AP mailbox, saved by IT';Add 'Invoice-4471.docx' 'DocVersion';Add 'bank-transactions.csv' 'Payment' 'Bank portal export';Add 'qbo-audit-log.csv' 'Payment' "Client's controller, by email"
foreach($x in @(@('bank-login.csv','SignIn'),@('statement-ap.csv','Statement'))){[void](Invoke-UiCaseImport ([pscustomobject]@{Matter=$ms;Path=(Join-Path $in $x[0]);Type=$x[1];Zone='Case'}))}
foreach($s in @(Get-TcSources $m.Path | Where-Object {$_.Type -in @('SignIn','Statement')})){[void](Import-RcSource $m ([string]$s.Code))}
[void](Update-RcRecords $m);[void](Update-TcTimelineIndex $m)
$recs=@(Import-Csv -LiteralPath (Join-Path $m.Path 'records.csv'))
$L=@(Get-TcLeads $m);$ipL=@($L | Where-Object {$_.Type -eq 'ip' -and $_.Value -eq '203.0.113.117'})[0];$one=Get-TcLead $m $ipL.Id
$stmt=@($recs | Where-Object {$_.Side -eq 'Statement'})[0];$bkRec=@($one.List | Where-Object {$_.Code -like 'B*'})[0]
[void](Invoke-UiLeadMark ([pscustomobject]@{Matter=$ms;Lead=$ipL.Id;Record=$bkRec.Id;By=[string]$stmt.RecordId;Note='says she did not use the bank site before reaching the office'}))
[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$mc}))
[void](Invoke-UiLeadFinding ([pscustomobject]@{Matter=$ms;Case=$mc;Lead=$ipL.Id}))
$hm=@($recs | Where-Object {$_.Address -eq '198.51.100.20'})[0]
[void](Invoke-UiTimelineMark ([pscustomobject]@{Matter=$ms;Case=$mc;RecordId=[string]$hm.RecordId;Pinned=$true;Note='clerk at the office, 198.51.100.20'}))
$c=Get-TcCaseObj $ms $mc
$pl0=(Get-UiReportPlan ([pscustomobject]@{Matter=$ms;Case=$mc;Type='insurance'})).Json | ConvertFrom-Json
Check ((@($pl0.Warnings) -join ' ') -match 'No payments are chosen as losses') 'before any payment is chosen, the insurance plan says to pin the payments that are losses (traceCORE does not pick them)'
foreach($w in @($recs | Where-Object {[string]$_.Kind -eq 'Payment' -and ([string]$_.Detail -match 'Ref 20261103-0091')})){[void](Invoke-UiTimelineMark ([pscustomobject]@{Matter=$ms;Case=$mc;RecordId=[string]$w.RecordId;Pinned=$true}))}

# ---------------------------------------------------------------- the plan the window shows
$pl=(Get-UiReportPlan ([pscustomobject]@{Matter=$ms;Case=$mc;Type='insurance'})).Json | ConvertFrom-Json
$on=@($pl.Sections | Where-Object {$_.On} | ForEach-Object {$_.Id});$ron=@($pl.Redactions | Where-Object {$_.On} | ForEach-Object {$_.Id})
Check ($pl.TypeName -eq 'Insurance claim' -and $on[0] -eq 'summary' -and $on[1] -eq 'losses' -and $on -notcontains 'timeline' -and ($ron -join ',') -eq 'homeips,people,exposure,accountnums' -and [int]$pl.NextVersion -eq 1 -and @($pl.Types).Count -eq 5) 'the plan for an insurance claim: losses after the summary, no full timeline, four redactions on by default, version 1 next'
Check ((@($pl.Warnings) -join ' ') -match 'hypothesis' -and (@($pl.Sections | Where-Object {$_.Id -eq 'losses'})[0].What) -match '\$') ('the plan warns of what is not proven and prices the losses: '+(@($pl.Sections | Where-Object {$_.Id -eq 'losses'})[0].What))

# ---------------------------------------------------------------- examiner (full): unredacted, with exhibits and the timeline
$ex=(Invoke-UiReportMake ([pscustomobject]@{Matter=$ms;Case=$mc;Type='examiner';Summary='Payment instructions were changed by someone signed in from 203.0.113.117.'})).Json | ConvertFrom-Json
$exd=[string]$ex.Folder
Check ($ex.Version -eq 1 -and $ex.Name -like 'v1_examiner_*' -and (Test-Path -LiteralPath (Join-Path $exd 'report.pdf')) -and (Test-Path -LiteralPath (Join-Path $exd 'timeline.csv')) -and @(Get-ChildItem -LiteralPath (Join-Path $exd 'exhibits') -File).Count -ge 4) ('examiner pack v1: report.pdf, timeline.csv and '+@(Get-ChildItem -LiteralPath (Join-Path $exd 'exhibits') -File).Count+' exhibits')
$pdf=[IO.File]::ReadAllBytes((Join-Path $exd 'report.pdf'));Check ([Text.Encoding]::ASCII.GetString($pdf,0,5) -eq '%PDF-' -and $pdf.Length -gt 3000) ('the PDF is written ('+$pdf.Length+' bytes)')
$v=VerifyPy $exd
Check ($v.Ok -and $v.Checked -eq $v.Files -and $v.Files -ge 10 -and $v.ManifestSha256 -eq $ex.ManifestSha256 -and $v.CustodyEntries -ge 1) ('verify-report.py inside the pack: VERIFIED, '+$v.Checked+' files, custody chain of '+$v.CustodyEntries+' entries intact')
$t=Test-TcReport $c $exd
Check ($t.Ok -and $t.Kind -eq 'report pack' -and $t.Anchored) 'tcx.py verify knows report packs, and the manifest SHA-256 is in the case''s custody log ("Report made")'
$ch=@(Import-Csv -LiteralPath (Join-Path $exd 'chronology.csv'))
Check (@($ch | Where-Object {$_.ContradictedBy}).Count -eq 1 -and @($ch | Where-Object {$_.Kind -like 'Statement*'}).Count -ge 1 -and @($ch | Where-Object {$_.Why -eq 'pinned'}).Count -eq 3 -and @($ch | Where-Object {$_.What -like 'ACH DEBIT PAYROLL*'}).Count -eq 0) ('the chronology: '+$ch.Count+' chosen records (pinned, from the finding, the marked statement); payroll in the bank export is not in it; the contradiction is carried')
Check ((Grep $exd '198.51.100.20') -ne '') 'the examiner pack is not redacted (the clerk''s office IP is in it)'

Check ($t.OriginalSourcesOk -and $t.OriginalSourcesChecked -ge 4 -and $t.ExhibitsChecked -ge 4) ('fresh exhibits match both the source index and original import fingerprints: '+$t.OriginalSourcesOk+', '+$t.OriginalSourcesChecked+', '+$t.ExhibitsChecked)
# Rewrite the manifest after changing an exhibit: the independent source fingerprint must still fail.
$et=Join-Path $env:RAR_DATA 'exhibit-tamper';Copy-Item -LiteralPath $exd -Destination $et -Recurse
$ef=@(Get-ChildItem -LiteralPath (Join-Path $et 'exhibits') -File)[0];Add-Content -LiteralPath $ef.FullName -Value 'changed exhibit'
$em=Get-Content -LiteralPath (Join-Path $et 'manifest.json') -Raw | ConvertFrom-Json
foreach($f in @($em.Files)){$fp=Join-Path $et $f.Path;$f.Bytes=(Get-Item -LiteralPath $fp).Length;$f.Sha256=(Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()}
[IO.File]::WriteAllText((Join-Path $et 'manifest.json'),(ConvertTo-Json -Depth 5 $em),(New-Object Text.UTF8Encoding $false))
$eh=(Get-FileHash -LiteralPath (Join-Path $et 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $et 'SHA256SUMS.txt'),((@($em.Files | ForEach-Object {$_.Sha256+'  '+$_.Path})+@($eh+'  manifest.json')) -join "`n")+"`n")
$ev=Test-TcReport $c $et
Check (-not $ev.Ok -and @($ev.Problems | ForEach-Object {$_.Code}) -contains 'exhibit-changed') 'changed exhibit is rejected even after the manifest and SHA256SUMS are re-made'
$ep=VerifyPy $et
Check (-not $ep.Ok -and @($ep.Problems | ForEach-Object {$_.Code}) -contains 'exhibit-changed') 'standalone verifier also rejects the re-manifested exhibit'

# Changing the source index too must still disagree with the original import record in the matter.
$ei=@(Import-Csv -LiteralPath (Join-Path $et 'sources.csv'))
$exhibitId=($ef.Name -split '_')[0]
foreach($row in $ei){if($row.Exhibit -eq $exhibitId){$row.SHA256=(Get-FileHash -LiteralPath $ef.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}}
$ei | Export-Csv -LiteralPath (Join-Path $et 'sources.csv') -NoTypeInformation
foreach($f in @($em.Files)){$fp=Join-Path $et $f.Path;$f.Bytes=(Get-Item -LiteralPath $fp).Length;$f.Sha256=(Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()}
[IO.File]::WriteAllText((Join-Path $et 'manifest.json'),(ConvertTo-Json -Depth 5 $em),(New-Object Text.UTF8Encoding $false))
$eh=(Get-FileHash -LiteralPath (Join-Path $et 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $et 'SHA256SUMS.txt'),((@($em.Files | ForEach-Object {$_.Sha256+'  '+$_.Path})+@($eh+'  manifest.json')) -join "`n")+"`n")
$orig=Test-TcReport $c $et
Check (-not $orig.Ok -and -not $orig.OriginalSourcesOk -and @($orig.Problems | ForEach-Object {$_.Code}) -contains 'exhibit-original') 'rewriting both the exhibit index and manifest cannot replace the original import fingerprint'

# ---------------------------------------------------------------- insurance: redacted, no exhibits, losses
$ins=(Invoke-UiReportMake ([pscustomobject]@{Matter=$ms;Case=$mc;Type='insurance'})).Json | ConvertFrom-Json;$insd=[string]$ins.Folder
$rj=[IO.File]::ReadAllText((Join-Path $insd 'redactions.json')) | ConvertFrom-Json;$hc=@($rj.Applied | Where-Object {$_.Kind -eq 'homeips'})[0]
Check ($ins.Version -eq 2 -and -not (Test-Path -LiteralPath (Join-Path $insd 'exhibits')) -and -not (Test-Path -LiteralPath (Join-Path $insd 'timeline.csv'))) 'insurance pack v2: redacted, so no exhibits and no full timeline'
Check ((Grep $insd '198.51.100.20') -eq '' -and [int]$hc.Count -ge 1 -and ([IO.File]::ReadAllText((Join-Path $insd 'redactions.json'))) -notmatch '198\.51') ('the home IP is removed from every file ('+$hc.Count+' places); redactions.json records the kind and count, not the value')
$lo=@(Import-Csv -LiteralPath (Join-Path $insd 'losses.csv'))
$lp=[IO.File]::ReadAllText((Join-Path $insd 'report.pdf'))
Check ($lo.Count -eq 2 -and @($lo | Where-Object {$_.Reference -eq '20261103-0091' -and $_.Amount -eq '$48,730.00'}).Count -eq 2 -and $lp.Contains('$48,730.00')) 'losses: the wire in the bank export and in QuickBooks, one reference, counted once ($48,730.00)'
$vi=VerifyPy $insd;Check ($vi.Ok -and @($vi.Redactions).Count -eq 4) 'the insurance pack verifies and lists its four redactions'

# ---------------------------------------------------------------- criminal: custody log and source index first
$cr=(Invoke-UiReportMake ([pscustomobject]@{Matter=$ms;Case=$mc;Type='criminal'})).Json | ConvertFrom-Json;$crd=[string]$cr.Folder
$sx=@(Import-Csv -LiteralPath (Join-Path $crd 'sources.csv'));$man=[IO.File]::ReadAllText((Join-Path $crd 'manifest.json')) | ConvertFrom-Json
Check ($cr.Version -eq 3 -and (Test-Path -LiteralPath (Join-Path $crd 'custody.jsonl')) -and @($sx | Where-Object {$_.SHA256 -match '^[0-9a-f]{64}$'}).Count -ge 4 -and @($man.Sections)[1] -eq 'sources' -and @($man.Sections)[2] -eq 'custody' -and -not $man.Signed -and $man.Admissibility -eq 'Not claimed.') 'criminal referral v3: source index with SHA-256 and the custody log, in that order; not signed, admissibility not claimed'

# ---------------------------------------------------------------- never overwritten, all listed and verified
$ls=((Get-UiCaseReports ([pscustomobject]@{Matter=$ms;Case=$mc})).Json | ConvertFrom-Json).Reports
Check (@($ls).Count -eq 3 -and @($ls | Where-Object {$_.Verified}).Count -eq 3 -and @($ls)[0].Version -eq 3) 'the reports list: three versions, newest first, each verified and anchored'
$cu=Read-TcCustody $c.Path;Check ($cu.Ok -and @($cu.Entries | Where-Object {$_.Action -eq 'Report made'}).Count -eq 3) 'the case''s custody log has a "Report made" entry for each, and its chain checks out'

# ---------------------------------------------------------------- tampering is caught
$tw=Join-Path $env:RAR_DATA 'tamper';Copy-Item -LiteralPath $insd -Destination $tw -Recurse
Add-Content -LiteralPath (Join-Path $tw 'losses.csv') -Value '"2026-11-04","Refund","$1.00","","",""'
[IO.File]::WriteAllText((Join-Path $tw 'note.txt'),'added later')
$vt=VerifyPy $tw;$codes=@($vt.Problems | ForEach-Object {$_.Code})
Check (-not $vt.Ok -and $codes -contains 'changed' -and $codes -contains 'extra') 'a changed file and an added file are caught'
# a manifest re-made to match the change verifies on its own, but is not the one in the custody log
$mm=[IO.File]::ReadAllText((Join-Path $tw 'manifest.json')) | ConvertFrom-Json;Remove-Item -LiteralPath (Join-Path $tw 'note.txt')
foreach($f in @($mm.Files)){$fp=Join-Path $tw $f.Path;$f.Bytes=(Get-Item -LiteralPath $fp).Length;$f.Sha256=(Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()}
[IO.File]::WriteAllText((Join-Path $tw 'manifest.json'),(ConvertTo-Json -Depth 5 $mm),(New-Object Text.UTF8Encoding $false))
$ms2=(Get-FileHash -LiteralPath (Join-Path $tw 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $tw 'SHA256SUMS.txt'),((@($mm.Files | ForEach-Object {$_.Sha256+'  '+$_.Path})+@($ms2+'  manifest.json')) -join "`n")+"`n")
$ta=Test-TcReport $c $tw
Check ($ta.Ok -and -not $ta.Anchored) 'a pack whose manifest was re-made verifies by itself but is not anchored: its SHA-256 is not in the custody log'

# ---------------------------------------------------------------- Save a copy
$out=Join-Path $env:RAR_DATA 'to-send';[void](New-Item -ItemType Directory -Path $out)
$cp=Invoke-UiReportCopy ([pscustomobject]@{Matter=$ms;Case=$mc;Name=$ins.Name;Folder=$out})
$vz=VerifyPy ([string]$cp.Zip) ([string]$cp.Folder)
Check ((Test-Path -LiteralPath $cp.Folder) -and $vz.Ok -and $vz.ManifestSha256 -eq $ins.ManifestSha256 -and @((Read-TcCustody $c.Path).Entries | Where-Object {$_.Action -eq 'Report copied'}).Count -eq 1) 'Save a copy: a folder and a ZIP, both verified (the ZIP with the pack''s own verifier), and logged'
$again=$null;try{[void](Invoke-UiReportCopy ([pscustomobject]@{Matter=$ms;Case=$mc;Name=$ins.Name;Folder=$out}))}catch{$again=$_.Exception.Message}
Check ($again -like 'Already there*') 'a copy is never written over another'
if($env:TC_RPT_KEEP){foreach($k in @($exd,$insd,$crd)){Copy-Item -LiteralPath $k -Destination $env:TC_RPT_KEEP -Recurse}}
Check (@($script:TcStoreWriteCmds) -contains 'reportMake' -and @($script:TcStoreWriteCmds) -contains 'reportCopy') 'making and copying a report are refused on a case opened read-only'
# One supporting and one opposing reference must remain two records, even with no pins or lead marks.
[void](Invoke-UiCaseClose)
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Single-link report fixture';TimeZone='Eastern Standard Time';AuthBy='Sam Example';AuthHow='Signed engagement letter';Scope='Synthetic report regression'}))
$sm='Single-link-report-fixture'
foreach($item in @(@('payment-instruction.eml','EmailOriginal'),@('statement-ap.csv','Statement'))){[void](Invoke-UiMatterInput ([pscustomobject]@{Matter=$sm;Path=(Join-Path $in $item[0]);Type=$item[1];ProvidedBy='Sam Example (synthetic)'}))}
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$sm;Name='Single-link case';Kind='Other';Custodian='Sam Example';Owner='Northwind Shelters';ConsentBasis='Custodian consented in writing'}))
$sc=Get-TcOpenCase;[void](Invoke-UiTimelineBuild ([pscustomobject]@{Matter=$sm;Case=$sc.Case}))
$candidates=@(Get-TcCaseRecordCandidates $sc.CaseObj $sm '' 300)
$oneFor=@($candidates | Where-Object {$_.Source -eq 'payment-instruction.eml'})[0]
$oneAgainst=@($candidates | Where-Object {$_.Source -eq 'statement-ap.csv'})[0]
[void](Invoke-UiFindingSave ([pscustomobject]@{Matter=$sm;Case=$sc.Case;Statement='Synthetic instruction requires review';Status='Hypothesis';For=@([string]$oneFor.Ref);Against=@([string]$oneAgainst.Ref)}))
$singleReport=New-TcReport $sc.CaseObj (Get-TcMatter $sm) ([pscustomobject]@{Type='examiner'})
$singleRows=@(Import-Csv -LiteralPath (Join-Path $singleReport.Folder 'chronology.csv'))
Check ($singleRows.Count -eq 2 -and @($singleRows | Where-Object {$_.Kind -like 'Statement*'}).Count -eq 1 -and @($singleRows | Where-Object {$_.Why -like 'finding *'}).Count -eq 2) 'one supporting and one opposing finding reference both reach the report chronology without pins or lead marks'
[void](Invoke-UiCaseClose)
}finally{
    if($null -ne $srv){try{$srv.Kill()}catch{}}
    $env:RAR_ROOT=$app
    if(Get-Command Get-TcItConfigPath -ErrorAction SilentlyContinue){$cp2=Get-TcItConfigPath;if($null -ne $keepIt){[IO.File]::WriteAllText($cp2,$keepIt)}}
    foreach($n in @('open-case.json','case-crypt.json','case-keys.dat','case-check.json')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};if($keep.ContainsKey($n)){[IO.File]::WriteAllBytes($p,$keep[$n])}}
    Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
