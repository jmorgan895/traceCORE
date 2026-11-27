$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder. Windows: uses the drive's Python unless TC_PYTHON is set.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tccustody-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V72-Mail.ps1')
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Throws([scriptblock]$b,[string]$like){ try{& $b;return $false}catch{return ($_.Exception.Message -like $like)} }

[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters';Profile=[pscustomobject]@{MailDomains='northwind-shelters.example'}}))
# matter without authority
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-05-01';PeriodEnd='2026-05-15';TimeZone='Eastern Standard Time'}))
$ms=(Get-TcMatterDirs)[0].Name
# case: personal device + company policy is refused
Check (Throws {Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='LAPTOP-07';Kind='Computer';Computer='LAPTOP-07';Custodian='Pat';Owner='The custodian personally';ConsentBasis="Company-owned, covered by the client's IT policy"})} '*personally owned*') 'personal device needs consent or court order'
Check (-not (Test-Path -LiteralPath (Get-TcCaseDir $ms 'LAPTOP-07'))) 'refused case leaves no folder behind'
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Open=$true}))
$oc=Get-TcOpenCase
Check ((Get-TcCollectBlock $oc.MatterObj $oc.CaseObj) -like '*authorised*') 'locked: matter has no authority'
Check (Throws {Assert-TcCollectAllowed $oc} 'COLLECTION LOCKED:*') 'trace start refused while locked'
Check (Throws {Invoke-UiEmailCheck ([pscustomobject]@{Headers="Received: from a by b; Wed, 4 Nov 2026 10:00:00 +0000`r`nFrom: x@example.com`r`nSubject: t`r`n"})} 'COLLECTION LOCKED:*') 'email check into a locked case refused'
$q=Invoke-UiEmailCheck ([pscustomobject]@{Quick=$true;Headers="Received: from a by b; Wed, 4 Nov 2026 10:00:00 +0000`r`nFrom: x@example.com`r`nSubject: t`r`n"})
Check ($null -ne $q) 'quick check (not in a case) still works'
# authority, then consent
$doc=Join-Path ([IO.Path]::GetTempPath()) 'engagement-letter.pdf';[IO.File]::WriteAllText($doc,'%PDF-1.4 test letter')
[void](Invoke-UiCaseSetAuth ([pscustomobject]@{Matter=$ms;AuthBy='Owner';AuthRole='Owner';AuthHow='Signed engagement letter';AuthDate='2026-05-16';Scope='Office computers, 1-15 May 2026'}))
[void](Invoke-UiCaseAttachAuth ([pscustomobject]@{Matter=$ms;Path=$doc}))
$m=Get-TcMatter $ms
Check ($m.Authority.Doc.SHA256 -eq (Get-FileHash -LiteralPath $doc -Algorithm SHA256).Hash) 'proof copied with matching SHA-256'
Check (Throws {Invoke-UiCaseSetAuth ([pscustomobject]@{Matter=$ms;AuthBy='Owner';AuthHow='Signed engagement letter';Scope='wider'})} '*why*') 'changing authority needs a reason'
$oc=Get-TcOpenCase
Check ((Get-TcCollectBlock $oc.MatterObj $oc.CaseObj) -like '*custodian*') 'still locked: no consent'
[void](Invoke-UiCaseSetConsent ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Custodian='Sam Example';Owner='The client company';ConsentBasis="Company-owned, covered by the client's IT policy";ConsentNote='present'}))
$oc=Get-TcOpenCase
Check ((Get-TcCollectBlock $oc.MatterObj $oc.CaseObj) -eq '') 'unlocked once authority and consent are recorded'
$e=Invoke-UiEmailCheck ([pscustomobject]@{Headers="Received: from a by b; Wed, 4 Nov 2026 10:00:00 +0000`r`nFrom: x@example.com`r`nSubject: t`r`n"})
Check ([string]$e.Folder -like '*WORKSTATION-01*email*') 'email check now saved into the case'
# custody chain
$c=Read-TcCustody $oc.CaseObj.Path
Check ($c.Ok -and $c.Count -ge 5 -and @($c.Entries | Where-Object {$_.Action -eq 'Email check'}).Count -eq 1) ("case chain verified, "+$c.Count+" entries: "+(@($c.Entries | ForEach-Object {$_.Action}) -join ' | '))
$t=Get-UiCasesTree; $k=@(@($t.Matters)[0].Cases)[0]
Check ($k.Custody.Ok -and $k.Block -eq '' -and @($t.Matters)[0].AuthOk) 'tree carries authority, consent, block and custody'
# tamper: change one word in entry 2
$f=Join-Path $oc.CaseObj.Path 'custody.jsonl';$lines=[IO.File]::ReadAllLines($f);$orig=[string[]]$lines.Clone()
$lines[1]=$lines[1] -replace '"Action":"Case opened"','"Action":"Case reopened"';[IO.File]::WriteAllLines($f,$lines)
$c=Read-TcCustody $oc.CaseObj.Path
Check ((-not $c.Ok) -and $c.BrokenAt -eq 2) ("edited entry detected: "+$c.Problem)
# tamper: remove an entry
[IO.File]::WriteAllLines($f,@($orig[0])+@($orig | Select-Object -Skip 2))
$c=Read-TcCustody $oc.CaseObj.Path
Check ((-not $c.Ok) -and $c.BrokenAt -eq 2) ("removed entry detected: "+$c.Problem)
[IO.File]::WriteAllLines($f,$orig)
Check ((Read-TcCustody $oc.CaseObj.Path).Ok) 'restored log verifies again'
[void](Invoke-UiCaseClose)
Check ((@((Read-TcCustody $oc.CaseObj.Path).Entries)[-1]).Action -eq 'Case closed') 'closing the case is logged'
$mc=Read-TcCustody (Get-TcMatter $ms).Path
Check ($mc.Ok -and (@($mc.Entries | Where-Object {$_.Action -eq 'Proof of authority added'}).Count -eq 1)) 'matter chain verified, proof logged'
Remove-Item -LiteralPath $doc -Force
[void](Invoke-UiCaseClose);Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
if($fail){"custody: $fail failures";exit 1}else{'custody: all passed'}
