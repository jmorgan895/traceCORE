$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() } }
# 7.5 Phase H3b: fraud inputs (original emails .eml/.msg, document versions, payments and the QuickBooks audit log) as
# matter inputs, and linked leads across sources (IP, account, Message-ID, payment reference, file fingerprint), marks
# for contradicting records, and a finding started from a lead.
# Synthetic files made by fixtures\northwind\fraud\make_fraud.py. Args: app folder, fixtures\northwind folder.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and (Test-Path -LiteralPath '/usr/bin/python3')){$env:TC_PYTHON='/usr/bin/python3'}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Throws([scriptblock]$b,[string]$like){ try{& $b;return $false}catch{return ($_.Exception.Message -like $like)} }
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcfraud-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$cfg=Join-Path $app 'config';$keep=@{};foreach($n in @('open-case.json','case-crypt.json','case-keys.dat')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){$keep[$n]=[IO.File]::ReadAllBytes($p);Remove-Item -LiteralPath $p}}
try{
$env:RAR_ROOT=$app
. (Join-Path $app 'V7-Evidence.ps1')
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V72-Case.ps1')
. (Join-Path $app 'V72-Mail.ps1')
. (Join-Path $app 'V74-Custody.ps1')
. (Join-Path $app 'V74-Findings.ps1')
. (Join-Path $app 'V75-CaseStore.ps1')
. (Join-Path $app 'V75-Leads.ps1')
try{[void](Get-TcInPython)}catch{if($env:CI){throw};"skipped: no Python";"0 failure(s)";return}
$py=Get-TcInPython
$in=Join-Path $env:RAR_DATA 'inputs';& $py -I -B (Join-Path $fx 'fraud/make_fraud.py') $in | Out-Null
Check (@(Get-ChildItem -LiteralPath $in -File).Count -eq 8) 'the synthetic fraud inputs are made (8 files)'

# ---------------------------------------------------------------- the readers
$e=Invoke-TcInputsRead 'EmailOriginal' (Join-Path $in 'payment-instruction.eml')
$f=$e.Facts
Check ($e.Format -eq 'eml' -and $f.MessageId -eq '<7f3a91c2@mail.vend0r-supply.example>' -and $f.ReplyTo -eq 'accounts@vend0r-supply.example' -and $f.Origin -eq '192.0.2.15' -and $f.Spf -eq 'pass' -and $f.Dmarc -eq 'none') 'email: Message-ID, Reply-To, first outside server, sender checks'
$att=@($f.Attachments);$docSha=(Get-FileHash -LiteralPath (Join-Path $in 'Invoice-4471.docx') -Algorithm SHA256).Hash.ToLowerInvariant()
Check ($att.Count -eq 1 -and $att[0].Name -eq 'Invoice-4471.docx' -and $att[0].Sha256 -eq $docSha -and $att[0].Bytes -eq (Get-Item (Join-Path $in 'Invoice-4471.docx')).Length) 'email: the attachment''s name, size and SHA-256 (decoded in memory, the same as the file on its own)'
$sent=@($e.Records | Where-Object {$_.Action -like 'Email sent*'})[0]
Check ($sent.Time -eq '2026-11-02 22:47:05' -and $sent.Account -eq 'billing@vendor-supply.example' -and $sent.Detail -match 'Reply-To accounts@vend0r-supply.example \(differs from From\)') 'email: sent time in UTC from the Date header; a Reply-To that differs from From is said'
Check (@($e.Records | Where-Object {$_.Action -eq 'Email passed a server'}).Count -eq 2 -and -not @(Get-ChildItem -LiteralPath $in -File | Where-Object {$_.Name -notin @('payment-instruction.eml','payment-instruction.msg','forwarded.eml','Invoice-4471.docx','Vendor-W9.pdf','Vendor-terms.doc','bank-transactions.csv','qbo-audit-log.csv')}).Count) 'email: one record per server passed; nothing written beside the file'
$g=Invoke-TcInputsRead 'EmailOriginal' (Join-Path $in 'payment-instruction.msg')
Check ($g.Format -eq 'msg' -and $g.Facts.MessageId -eq $f.MessageId -and @($g.Facts.Attachments)[0].Sha256 -eq $docSha -and @($g.Records).Count -eq @($e.Records).Count) 'Outlook .msg: the same message read from the compound file (headers and attachment)'
$fw=Invoke-TcInputsRead 'EmailOriginal' (Join-Path $in 'forwarded.eml')
Check ((@($fw.Notes) -join ' ') -match 'forward') 'a forward is recognised and the note asks for the original'
Check (Throws {Invoke-TcInputsRead 'EmailOriginal' (Join-Path $in 'bank-transactions.csv')} '*original email*') 'a file that is not an email is refused'
$d=Invoke-TcInputsRead 'DocVersion' (Join-Path $in 'Invoice-4471.docx')
$cr=@($d.Records | Where-Object {$_.Action -like 'Document created*'})[0];$ls=@($d.Records | Where-Object {$_.Action -like 'Document last saved*'})[0]
Check ($d.Facts.Author -eq 'Dana Vendor' -and $d.Facts.LastSavedBy -eq 'billing-desk' -and $d.Facts.Revision -eq '7' -and $cr.Time -eq '2026-10-14 13:05:00' -and $ls.Time -eq '2026-11-02 22:41:00' -and $ls.Account -eq 'billing-desk' -and $d.Sha256 -eq $docSha) 'Word: author, last saved by, revision, created and saved (UTC), fingerprint'
$p=Invoke-TcInputsRead 'DocVersion' (Join-Path $in 'Vendor-W9.pdf')
$pc=@($p.Records | Where-Object {$_.Action -like 'Document created*'})[0];$pm=@($p.Records | Where-Object {$_.Action -like 'Document last saved*'})[0]
Check ($pc.Time -eq '2026-01-15 15:00:00' -and $pm.Time -eq '2026-11-02 22:40:00' -and $p.Facts.Saves -eq 2 -and (@($p.Notes) -join ' ') -match 'saved 2 times' -and $pm.Detail -match 'Acrobat') 'PDF: dates with their offsets, the newest Info after an incremental save, the save count noted'
$o=Invoke-TcInputsRead 'DocVersion' (Join-Path $in 'Vendor-terms.doc')
Check ($o.Facts.Kind -eq 'Word (97-2003)' -and $o.Facts.Author -eq 'Dana Vendor' -and $o.Facts.LastSavedBy -eq 'billing-desk' -and @($o.Records | Where-Object {$_.Time -eq '2026-11-02 22:30:00'}).Count -eq 1) 'older Word file: summary information (author, saved by, dates)'
$b=Invoke-TcInputsRead 'Payment' (Join-Path $in 'bank-transactions.csv')
$w=@($b.Records | Where-Object {$_.Detail -match 'Ref 20261103-0091'})
Check (@($b.Records).Count -eq 3 -and $w.Count -eq 1 -and $w[0].Time -eq '2026-11-03 00:00:00' -and $w[0].Precision -eq 'date only' -and $w[0].Action -match 'OUTGOING WIRE') 'bank export: each row with its reference; a date without a time stays "date only"'
$q=Invoke-TcInputsRead 'Payment' (Join-Path $in 'qbo-audit-log.csv')
$qw=@($q.Records | Where-Object {$_.Action -eq 'Added Bill Payment (Wire)'})[0]
Check ($q.Format -eq 'QuickBooks Online audit log' -and @($q.Records).Count -eq 3 -and $qw.Time -eq '2026-11-03 09:41:02' -and $qw.Account -eq 'AP Clerk' -and $qw.Detail -match 'Ref 20261103-0091' -and @($q.Facts.References) -contains '20261104-0017') 'QuickBooks audit log: title lines skipped, user, event, time as written, references from the history text'
$csvi=Join-Path $env:RAR_DATA 'inj.csv';[IO.File]::WriteAllText($csvi,"Date,Description,Amount,Reference`r`n11/03/2026,=HYPERLINK(""http://x.example""),-1.00,=1+1`r`n")
$ci=Invoke-TcInputsRead 'Payment' $csvi;Check (@($ci.Records).Count -eq 1 -and -not ($ci.Records[0].Detail -match 'Ref =')) 'a formula in a reference cell is not taken as a reference'

# ---------------------------------------------------------------- as matter inputs
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters';Profile=[pscustomobject]@{MailDomains='northwind-shelters.example'}}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers and Microsoft 365'}))
$ms=(Get-TcMatterDirs)[0].Name;$m=Get-TcMatter $ms
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='AP-LAPTOP-02';Kind='Computer';Computer='AP-LAPTOP-02';Custodian='AP clerk';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$k=Get-TcOpenCase
function AddIn([string]$File,[string]$Code,[string]$Type,[string]$Desc,[string]$Zone='Case'){$s=Add-RcSource $m (Join-Path $in $File) $Code $Type $Desc -Zone $Zone;return @(Import-RcSource $m $Code)}
$r1=AddIn 'payment-instruction.eml' 'E1' 'EmailOriginal' 'Payment instruction email (original from AP mailbox)'
$src=@(Get-TcSources $m.Path | Where-Object {$_.Code -eq 'E1'})[0]
Check ($r1.Count -eq 4 -and [string]$src.Zone -eq 'UTC' -and [string]$src.SHA256 -eq (Get-FileHash -LiteralPath (Join-Path $in 'payment-instruction.eml') -Algorithm SHA256).Hash -and (Test-Path (Join-Path $m.Path 'sources/E1.facts.json'))) 'an email original becomes a matter input: copied, hashed, its times in UTC, its facts kept'
Check (Throws {Add-RcSource $m (Join-Path $in 'Vendor-W9.pdf') 'E9' 'EmailOriginal' 'x'} '*.eml or .msg*') 'a PDF or screenshot is refused as an email original'
[void](AddIn 'payment-instruction.msg' 'E2' 'EmailOriginal' 'Same email saved from Outlook')
[void](AddIn 'Invoice-4471.docx' 'D1' 'DocVersion' 'Invoice as received')
[void](AddIn 'Vendor-W9.pdf' 'D2' 'DocVersion' 'W-9 on file')
[void](AddIn 'bank-transactions.csv' 'P1' 'Payment' 'Bank export, operating account')
[void](AddIn 'qbo-audit-log.csv' 'P2' 'Payment' 'QuickBooks Online audit log (controller, by email 2026-11-06)')
$bank=Join-Path $env:RAR_DATA 'bank-login.csv';[IO.File]::WriteAllText($bank,"Date,Time,User,IP Address,Activity`r`n11/03/2026,09:53 AM,APCLERK,192.0.2.15,Online banking login`r`n11/03/2026,10:02 AM,APCLERK,198.51.100.77,Online banking login`r`n")
[void](Add-RcSource $m $bank 'B1' 'SignIn' 'Bank online-banking log' -Zone 'Case');[void](Import-RcSource $m 'B1')
[void](Update-RcRecords $m)
$recs=@(Import-Csv -LiteralPath (Join-Path $m.Path 'records.csv'))
$es=@($recs | Where-Object {$_.SourceCode -eq 'E1' -and $_.Action -like 'Email sent*'})[0]
Check ($es.Start -eq '2026-11-02 17:47:05' -and $es.Utc -eq '2026-11-02 22:47:05' -and $es.Kind -eq 'Email' -and $es.Side -eq 'Outside') 'in the matter timeline the email is shown in the matter''s time zone (Eastern) and kept in UTC'
$qr=@($recs | Where-Object {$_.SourceCode -eq 'P2' -and $_.Action -eq 'Added Bill Payment (Wire)'})[0]
Check ($qr.Start -eq '2026-11-03 09:41:02' -and $qr.Utc -eq '2026-11-03 14:41:02' -and $qr.Kind -eq 'Payment') 'payments keep the time zone the source was given'

# ---------------------------------------------------------------- linked leads
$L=@(Get-TcLeads $m)
function Lead([string]$t,[string]$v){return @($L | Where-Object {$_.Type -eq $t -and $_.Value -eq $v})[0]}
$ip=Lead 'ip' '192.0.2.15';$ref=Lead 'ref' '20261103-0091';$sha=Lead 'sha' $docSha;$mid=Lead 'msgid' '<7f3a91c2@mail.vend0r-supply.example>'
Check ($null -ne $ip -and $ip.Sources -eq 3 -and @($ip.SourceList | ForEach-Object {$_.Code}) -contains 'B1') 'lead: IP 192.0.2.15 in the email (both copies) and the bank login log'
Check ($null -ne $ref -and $ref.Sources -eq 2 -and (@($ref.SourceList | ForEach-Object {$_.Code}) -join ',') -eq 'P1,P2') 'lead: wire reference 20261103-0091 in the bank export and the QuickBooks audit log'
Check ($null -ne $sha -and (@($sha.SourceList | ForEach-Object {$_.Code}) -join ',') -eq 'D1,E1,E2') 'lead: the invoice attached to the email is the same file as the document version (SHA-256)'
Check ($null -ne $mid -and $mid.Sources -eq 2) 'lead: the same Message-ID in the .eml and the .msg'
Check ($null -eq (Lead 'ip' '198.51.100.77') -and $null -eq (Lead 'ref' 'ACH-77120')) 'a value in only one source is not a lead'
Check (-not @($L | Where-Object {$_.Type -eq 'ip' -and $_.Value -match '^(10\.|192\.168\.|127\.)'}).Count) 'private and loopback addresses are never leads'
Check ($L[0].Sources -ge $L[-1].Sources) 'leads are ordered by how many sources share the value'
$one=Get-TcLead $m $ip.Id
Check (@($one.List).Count -ge 4 -and (@($one.Limits) -join ' ') -match 'many people' -and (@($one.Limits) -join ' ') -match 'own clocks') 'a lead lists its records in time order with its limits (NAT, VPN, shared accounts; clocks)'
$ordered=@($one.List | ForEach-Object {$_.Utc});Check ((($ordered | Sort-Object) -join '|') -eq ($ordered -join '|')) 'records in a lead are in UTC order across zones'
$rl=Get-TcLead $m $ref.Id;Check ((@($rl.Limits) -join ' ') -match 'date only|only to the day') 'a lead with date-only records says their order within the day is not known'

# ---------------------------------------------------------------- marks and a finding from a lead
$bl=@($one.List | Where-Object {$_.Code -eq 'B1'})[0];$qbo=@($recs | Where-Object {$_.SourceCode -eq 'P2' -and $_.Action -eq 'Edited Vendor'})[0]
$mk=(Invoke-UiLeadMark ([pscustomobject]@{Matter=$ms;Lead=$ip.Id;Record=$bl.Id;By=$qbo.RecordId;Note='AP clerk says she did not use the bank site that morning'})).Json | ConvertFrom-Json
$mr=@($mk.List | Where-Object {$_.Id -eq $bl.Id})[0]
Check ($mr.Marked -and @($mr.ContradictedBy)[0].Record -eq $qbo.RecordId -and @($mk.List | Where-Object {$_.Id -eq $qbo.RecordId}).Count -eq 1) 'marking a record as contradicted shows the contradicting record in the lead'
Check ((Get-Content -Raw (Join-Path $m.Path 'case-log.csv')) -match 'contradicted by') 'the mark is logged in the matter'
Check (Throws {Invoke-UiLeadMark ([pscustomobject]@{Matter=$ms;Lead=$ip.Id;Record=$bl.Id;By=$bl.Id})} '*itself*') 'a record cannot contradict itself'
$fr=Invoke-UiLeadFinding ([pscustomobject]@{Matter=$ms;Case=[string]$k.Case;Lead=$ip.Id})
$fj=($fr.Json | ConvertFrom-Json);$fd=@($fj.Findings)[-1]
Check ($fd.Status -eq 'Hypothesis' -and @($fd.For).Count -ge 4 -and @($fd.Against) -contains ('timeline:'+$qbo.RecordId) -and $fd.Statement -match '192\.0\.2\.15' -and $fd.Alt -match 'many people') 'a finding from a lead: a hypothesis, the lead''s records for it, the contradicting record against it, its limits as other explanations'
Check (@((Read-TcCustody $k.CaseObj.Path).Entries | Where-Object {[string]$_.Action -eq 'Finding from a linked lead'}).Count -eq 1) 'the custody log records the finding made from a lead'
$mk2=(Invoke-UiLeadMark ([pscustomobject]@{Matter=$ms;Lead=$ip.Id;Record=$bl.Id;By=$qbo.RecordId;Remove=$true})).Json | ConvertFrom-Json
Check (-not @($mk2.List | Where-Object {$_.Marked}).Count) 'a mark can be taken back (logged)'
$ul=(Get-UiLeads ([pscustomobject]@{Matter=$ms})).Json | ConvertFrom-Json
Check ($ul.Built -and @($ul.Leads).Count -eq $L.Count) 'the window command lists the leads'
}finally{
    foreach($n in @('open-case.json','case-crypt.json','case-keys.dat')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};if($keep.ContainsKey($n)){[IO.File]::WriteAllBytes($p,$keep[$n])}}
    Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
