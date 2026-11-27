$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcfind-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Throws([scriptblock]$b,[string]$like){ try{& $b;return $false}catch{return ($_.Exception.Message -like $like)} }
function J($r){ return ($r.Json | ConvertFrom-Json) }

[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-05-01';PeriodEnd='2026-05-15';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;$cs=$oc.Case
# a matter timeline with two rows, and a trace run with two suggestions (all made up)
$m=Get-TcMatter $ms
$rows=@(
 [pscustomobject]@{RecordId='b02-aaaa000001';Side='Outside';Kind='SignIn';RecordLabel='';Start='2026-05-12 08:04:00';End='';Precision='minute';Account='sam';Address='198.51.100.98';Action='Wire template edited';Detail='';Person='';Written='';Approximate='';Computer='';SourceCode='B02';SourceRef='row 7';Checked='';Hash='h1';Utc='2026-05-12 12:04:00';UtcEnd='';RecordedZone='Eastern';RecordedTime='2026-05-12 08:04:00';Hold=''},
 [pscustomobject]@{RecordId='s01-aaaa000002';Side='Statement';Kind='Statement';RecordLabel='';Start='2026-05-12 08:00:00';End='';Precision='approximate';Account='';Address='';Action='';Detail='I was at my desk all morning';Person='Sam Example';Written='';Approximate='yes';Computer='';SourceCode='S01';SourceRef='row 4';Checked='';Hash='h2';Utc='2026-05-12 12:00:00';UtcEnd='';RecordedZone='Eastern';RecordedTime='2026-05-12 08:00:00';Hold=''})
$rows | Export-Csv -LiteralPath (Join-Path $m.Path 'records.csv') -NoTypeInformation -Encoding UTF8
$run=Join-Path $oc.CaseObj.Path 'runs\20260513-0900_WORKSTATION-01';[void](New-Item -ItemType Directory -Force -Path $run)
'[{"Type":"Access","Title":"Remote operator join recorded","Detail":"ScreenConnect host-role join","Evidence":"Application.evtx #48211","Time":"2026-05-12 08:03:00","Scope":"Selected period","Confidence":"Recorded fact"},{"Type":"Security","Title":"Defender real-time protection turned off","Detail":"5001","Evidence":"Defender Operational #22917","Time":"2026-05-12 07:58:00","Scope":"Selected period","Confidence":"Recorded fact"}]' | Set-Content -LiteralPath (Join-Path $run 'compromise-findings.json') -Encoding UTF8

$f=J (Get-UiFindings ([pscustomobject]@{Matter=$ms;Case=$cs}))
Check (@($f.Findings).Count -eq 2 -and @($f.Findings | Where-Object {$_.Origin -eq 'tool' -and $_.Status -eq 'Hypothesis'}).Count -eq 2) 'two trace suggestions added as hypotheses'
$f=J (Get-UiFindings ([pscustomobject]@{Matter=$ms;Case=$cs}))
Check (@($f.Findings).Count -eq 2) 'suggestions are not added twice'
$recs=@((J (Get-UiFindingRecords ([pscustomobject]@{Matter=$ms;Case=$cs}))).Items)
Check ($recs.Count -eq 4) ("candidates: 2 timeline + 2 trace = "+$recs.Count)
$bank=@($recs | Where-Object {$_.Ref -eq 'timeline:b02-aaaa000001'})[0];$stmt=@($recs | Where-Object {$_.Ref -eq 'timeline:s01-aaaa000002'})[0]
Check ((@((J (Get-UiFindingRecords ([pscustomobject]@{Matter=$ms;Case=$cs;Search='wire template'}))).Items)).Count -eq 1) 'search finds the bank row'
# rules
Check (Throws {Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$cs;Statement='X';Status='Supported';Why='w'})} '*at least one record that supports*') 'supported needs a supporting record'
Check (Throws {Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$cs;Statement='X';Status='Contradicted';Why='w';For=@($bank.Ref)})} '*speaks against*') 'contradicted needs a record against'
Check (Throws {Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$cs;Statement='X';Status='Supported';For=@($bank.Ref)})} '*why*') 'a status other than hypothesis needs a reason'
Check (Throws {Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$cs;Statement='X';For=@($bank.Ref);Against=@($bank.Ref)})} '*both support*') 'one record cannot be on both sides'
Check (Throws {Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$cs;Statement='X';For=@('timeline:nope')})} 'Record not found*') 'unknown record refused'
# new finding, then a new version
$f=J (Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$cs;Statement='The custodian was at the computer when the template was changed.';Status='Hypothesis';For=@($stmt.Ref)}))
$f3=@($f.Findings | Where-Object {$_.Id -eq 'F-3'})[0]
Check ($null -ne $f3 -and @($f3.Records).Count -eq 1 -and $f3.Records[0].Hash.Length -eq 64) 'F-3 written with a record snapshot and hash'
Check (Throws {Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$cs;Id='F-3';Status='Contradicted';Why='w';Against=@($bank.Ref)})} '*what changed*') 'a new version needs a reason'
$f=J (Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$cs;Id='F-3';Status='Contradicted';Why='The bank row shows the change made from another address.';Against=@($bank.Ref);Reason='Bank log linked'}))
$f3=@($f.Findings | Where-Object {$_.Id -eq 'F-3'})[0]
Check ($f3.Status -eq 'Contradicted' -and @($f3.Versions).Count -eq 2 -and $f3.Versions[0].Status -eq 'Hypothesis' -and @($f3.Records).Count -eq 2) 'version 2 kept, version 1 still there'
# review
$f=J (Invoke-UiFindingReview ([pscustomobject]@{Matter=$ms;Case=$cs;Id='F-3';Decision='Agree'}))
$f3=@($f.Findings | Where-Object {$_.Id -eq 'F-3'})[0]
Check ($f3.Review.Self -and $f3.Review.OfVersion -eq 2) 'own review recorded as a self-review of v2'
Check (Throws {Invoke-UiFindingReview ([pscustomobject]@{Matter=$ms;Case=$cs;Id='F-3';Decision='Disagree'})} '*disagree*') 'disagreeing needs a comment'
$f=J (Invoke-UiFindingSave ([pscustomobject]@{Matter=$ms;Case=$cs;Id='F-3';Why='Reworded.';Reason='Wording'}))
Check ($null -eq @($f.Findings | Where-Object {$_.Id -eq 'F-3'})[0].Review) 'a new version clears the review'
# custody
$cu=Read-TcCustody $oc.CaseObj.Path
Check ($cu.Ok -and @($cu.Entries | Where-Object {$_.Action -like 'Finding *'}).Count -eq 4 -and @($cu.Entries | Where-Object {$_.Action -eq 'Findings suggested'}).Count -eq 1) 'custody log: suggested, written, changed twice, reviewed'
if($env:TC_DUMP){[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'f-tree.json'),(ConvertTo-Json -InputObject (Get-UiCasesTree) -Depth 12));[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'f-findings.json'),(Get-UiFindings ([pscustomobject]@{Matter=$ms;Case=$cs})).Json);[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'f-records.json'),(Get-UiFindingRecords ([pscustomobject]@{Matter=$ms;Case=$cs})).Json)}
[void](Invoke-UiCaseClose);Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
if($fail){"findings: $fail failures";exit 1}else{'findings: all passed'}
