$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# Real case/report engine, synthetic data only; no host or provider collection, compilation or signing.
$app=(Resolve-Path $args[0]).Path
$oldData=$env:RAR_DATA;$oldRoot=$env:RAR_ROOT
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tc-layout-'+[guid]::NewGuid().ToString('N'));$env:RAR_ROOT=$app
[void](New-Item -ItemType Directory $env:RAR_DATA)
$fail=0;function Check([bool]$Ok,[string]$What){if($Ok){"ok   $What"}else{"FAIL $What";$script:fail++}}
$backup=@{};$cfg=Join-Path $app 'config'
foreach($name in @('open-case.json','case-crypt.json','case-keys.dat','case-check.json')){$p=Join-Path $cfg $name;if(Test-Path $p){$backup[$name]=[IO.File]::ReadAllBytes($p);Remove-Item -LiteralPath $p}}
try{
 . (Join-Path $app 'UI-Bridge.ps1')
 function Get-TcCustodyWho {return 'Sam Example (synthetic examiner)'}
 [void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Layout';Profile=[pscustomobject]@{MailDomains='northwind.example';Banks='First Example Bank';HomeIPs='198.51.100.20'}}))
 [void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Layout';Name='Chronology review';PeriodStart='2025-06-01';PeriodEnd='2025-06-05';TimeZone='Eastern Standard Time';AuthBy='Sam Example';AuthHow='Signed engagement letter';Scope='Synthetic records only'}))
 $slug=(Get-TcMatterDirs)[0].Name;$matter=Get-TcMatter $slug
 [void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$slug;Name='Example laptop';Kind='Computer';Computer='EXAMPLE-01';Custodian='Sam Example';Owner='Northwind';ConsentBasis='Custodian consented in writing'}))
 $opened=Get-TcOpenCase;$caseId=$opened.Case;$caseObj=$opened.CaseObj
 $source=Join-Path $env:RAR_DATA 'source.csv';[IO.File]::WriteAllText($source,"Date,Time,User,IP Address,Activity`r`n06/02/2025,10:23:35,Sam Example,198.51.100.20,Recorded sign-in`r`n")
 [void](Invoke-UiCaseImport ([pscustomobject]@{Matter=$slug;Path=$source;Type='SignIn';Zone='Case'}))
 $sources=@(Get-TcSources $matter.Path);$code=[string]$sources[0].Code
 $records=@();$long=('A complete explanation preserved for review. '*20)+'TAIL-MUST-REMAIN-9001'
 for($n=0;$n -lt 12;$n++){
  $r=New-RcRecord;$r.RecordId=('record-{0:00}' -f $n);$r.Side='Computer';$r.Kind='Sign-in';$r.RecordLabel='Synthetic record';$r.Start=('2025-06-{0:00} 10:23:{1:00}' -f (2+[int]($n/8)),$n);$r.Utc=('2025-06-{0:00} 14:23:{1:00}Z' -f (2+[int]($n/8)),$n);$r.Precision='second';$r.Account='Sam Example';$r.Address='198.51.100.20';$r.Action=('Observed event '+$n);$r.Detail=$(if($n -eq 0){$long}else{'Normal record, source-linked.'});$r.SourceCode=$code;$r.SourceRef=('source.csv row '+($n+2));$r.Computer='EXAMPLE-01';$records+=$r
 }
 $stmt=New-RcRecord;$stmt.RecordId='statement-correction';$stmt.Side='Statement';$stmt.Kind='Statement';$stmt.Start='2025-06-02 10:24';$stmt.Precision='minute';$stmt.Person='Sam Example';$stmt.Written='2025-06-10 14:00';$stmt.Approximate='yes';$stmt.Action='Corrected earlier estimate';$stmt.Detail='Later statement about an earlier event; not a machine event.';$stmt.SourceCode=$code;$stmt.SourceRef='synthetic statement row';$records+=$stmt
 # A very long note exercises real continuation rows and repeat headers, without huge fixtures.
 $records[1].Detail=('LONG-ROW-CONTINUATION '*260)+'CONTINUATION-TAIL-9002'
 $records[0].Approximate='no'
 $records | Export-Csv -LiteralPath (Join-Path $matter.Path 'records.csv') -NoTypeInformation -Encoding UTF8
 foreach($r in $records){[void](Invoke-UiTimelineMark ([pscustomobject]@{Matter=$slug;Case=$caseId;RecordId=$r.RecordId;Pinned=$true;Note=$(if($r.RecordId -eq 'statement-correction'){'Preserve original estimate and later correction.'}else{''})}))}
 $pack=(Invoke-UiReportMake ([pscustomobject]@{Matter=$slug;Case=$caseId;Type='examiner';Sections=@('summary','chronology','sources','unknowns')})).Json | ConvertFrom-Json
 $check=Test-TcReport $caseObj $pack.Folder
 Check ($check.Ok -and $check.Anchored -and $check.OriginalSourcesOk) 'real landscape report pack verifies and is anchored to original imports'
 $csv=@(Import-Csv -LiteralPath (Join-Path $pack.Folder 'chronology.csv'))
 Check ($csv.Count -eq $records.Count -and $csv[0].Detail.Contains('TAIL-MUST-REMAIN-9001')) 'chronology CSV retains every selected record and complete explanation'
 $columns=@($csv[0].PSObject.Properties.Name)
 Check (($columns -join ',') -eq 'Time,Utc,Precision,Kind,What,Detail,Source,Computer,Why,ContradictedBy,Note,RecordId') 'existing chronology CSV column interface is unchanged'
 $pdfText=[IO.File]::ReadAllText((Join-Path $pack.Folder 'report.pdf'))
 Check ($pdfText.Contains('/MediaBox [0 0 792 612]')) 'real report pages are landscape letter'
 Check ($pdfText.Contains('TAIL-MUST-REMAIN-9001') -and $pdfText.Contains('CONTINUATION-TAIL-9002')) 'PDF preserves long explanations through row continuation'
 Check ($pdfText.Contains('10:23:00') -and $pdfText.Contains('2025-06-10') -and $pdfText.Contains('approximate')) 'PDF preserves seconds, statement date and approximate precision'
 Check ($pdfText.Contains('source.csv row') -and $pdfText.Contains('record-00')) 'printed source includes locator and full durable record ID'
 Check ($pdfText.IndexOf('Read this report with its evidence limits') -lt $pdfText.IndexOf('(Incident chronology)')) 'source limitations appear before the chronology'
 Check (([regex]::Matches($pdfText,'\(TIME / PRECISION\)')).Count -ge 2) 'column headings repeat on continuation and day pages'
 $zone=Get-RcTz $matter
 Check ((Get-TcRptOrder $records[0] $zone) -lt (Get-TcRptOrder $stmt $zone)) 'UTC event and case-local statement sort by the same time basis'
 $held=New-RcRecord;$held.Start='2025-11-02 01:30';$held.Hold='Ambiguous clock change'
 Check ((Get-TcRptOrder $held $zone) -eq [long]::MaxValue) 'ambiguous or held times are not silently treated as resolved instants'
 Check ((Format-TcRptWhen '2025-06-02 10:24:00' 'minute') -eq '2025-06-02 10:24') 'minute-only precision does not invent seconds'
 Check ((Format-TcRptWhen '2025-06-02 00:00:00' 'date only') -eq '2025-06-02') 'date-only precision does not invent midnight'
 Check ((Format-TcRptWhen '2025-06-02 10:24:35' 'about') -eq '2025-06-02 10:24:35') 'an approximate source with meaningful seconds retains those seconds'
 Check ((Format-TcRptWhen '2025-06-02 10:24:00' 'about') -eq '2025-06-02 10:24') 'an approximate minute with zero seconds does not acquire false precision'
 Check (-not $pdfText.Contains('no \(approximate\)')) 'a negative approximate flag does not label an exact time approximate'
 if($env:TC_LAYOUT_KEEP){[void](New-Item -ItemType Directory -Force $env:TC_LAYOUT_KEEP);Copy-Item -LiteralPath $pack.Folder -Destination (Join-Path $env:TC_LAYOUT_KEEP 'examiner') -Recurse}
 [void](Invoke-UiCaseClose)
}finally{
 foreach($name in @('open-case.json','case-crypt.json','case-keys.dat','case-check.json')){$p=Join-Path $cfg $name;if($backup.ContainsKey($name)){[IO.File]::WriteAllBytes($p,$backup[$name])}elseif(Test-Path $p){Remove-Item -LiteralPath $p}}
 Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue;$env:RAR_DATA=$oldData;$env:RAR_ROOT=$oldRoot
}
"$fail failure(s)";exit $fail
