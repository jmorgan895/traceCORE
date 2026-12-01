$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder with the made-up Northwind trace run. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcm3-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V72-Mail.ps1');. (Join-Path $app 'V72-Updates.ps1');. (Join-Path $app 'V74-Trust.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
try{
$env:RAR_ROOT=$app
$py=$(if($env:TC_PYTHON){$env:TC_PYTHON}else{'python'})
$srv=@{};$base=17000+(Get-Random -Maximum 2000)
foreach($sc in @('bec','nop1','expired')){$port=$base+$srv.Count;$psi=New-Object System.Diagnostics.ProcessStartInfo;$psi.FileName=$py;$psi.Arguments=('-B "'+(Join-Path $fx 'm365\mock_graph.py')+'" '+$port+' '+$sc);$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$srv[$sc]=[pscustomobject]@{Port=$port;P=[System.Diagnostics.Process]::Start($psi)}}
Start-Sleep -Milliseconds 1500
$root=Join-Path $env:RAR_DATA 'root';[void](New-Item -ItemType Directory -Force -Path (Join-Path $root 'addons'));$env:RAR_ROOT=$root
function Use-Mock([string]$sc,[string]$id='traceCORE-test-client'){$p=$srv[$sc].Port;[IO.File]::WriteAllText((Join-Path $root 'addons\update-sources.json'),(ConvertTo-Json ([pscustomobject]@{M365ClientId=$id;M365Login=('http://127.0.0.1:'+$p);M365Graph=('http://127.0.0.1:'+$p+'/v1.0')})))}
function Wait-Run($A){$t0=Get-Date;do{Start-Sleep -Milliseconds 400;$s=(Get-UiM365Status $A).Json | ConvertFrom-Json;$r=@($s.Runs)[0]}while(@('running','starting') -contains [string]$r.State -and ((Get-Date)-$t0).TotalSeconds -lt 90);return $s}
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Office computers and Microsoft 365'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$pc=(Get-TcOpenCase).Case;[void](Invoke-UiCaseClose)
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='Northwind Shelters - Microsoft 365';Kind='M365';Computer='northwind.example';Custodian='IT Admin';Owner='The client company';ConsentBasis="Company-owned, covered by the client's IT policy"}))
$oc=Get-TcOpenCase;$A=[pscustomobject]@{Matter=$ms;Case=$oc.Case}
Check ([string](Get-TcCaseProp $oc.CaseObj 'Kind' '') -eq 'M365') 'a case can be a Microsoft 365 tenant'
$err='';try{[void](Invoke-UiM365Start ([pscustomobject]@{Matter=$ms;Case=$pc}))}catch{$err=$_.Exception.Message};Check ($err -like 'This case is not a Microsoft 365 tenant case*') 'a computer case cannot collect from Microsoft 365'
$err='';try{[void](Invoke-UiM365Start $A)}catch{$err=$_.Exception.Message};Check ($err -like '*not set up in this build yet*docs\M365.md*') 'without the Reader app registered it says how to set it up'
# sign-in with a code, held in memory
Use-Mock 'bec'
$st=Invoke-UiM365Start $A;$p1=Invoke-UiM365Poll $A;$p2=Invoke-UiM365Poll $A
Check ($st.UserCode -eq 'F7K2-9QPL' -and -not $p1.Done -and $p1.Message -eq 'Waiting for the sign-in.' -and $p2.Done -and $p2.User -eq 'it-admin@northwind.example' -and $p2.TenantId -like '1f6c2a3b*') 'sign-in with a code: waits, then signed in as the admin'
$s=(Get-UiM365Status $A).Json | ConvertFrom-Json;Check ($s.SignedIn -and $s.User -eq 'it-admin@northwind.example' -and @($s.Scopes) -contains 'AuditLog.Read.All' -and (Get-UiM365Status $A).Json -notmatch 'ACCESS-1|REFRESH-1') 'status shows who and what was allowed, never the token'
$err='';try{[void](Invoke-UiM365Collect ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Items=@('signins');From='2026-11-05';To='2026-11-01'}))}catch{$err=$_.Exception.Message};Check ($err -like 'Choose a date range*') 'a backwards date range is refused'
# collect everything
$c1=Invoke-UiM365Collect ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Items=@('signins','dir','ual','methods','apps');From='2026-10-19';To='2026-11-28';UalPoll='1'})
$s=Wait-Run $A;$r=@($s.Runs)[0];$I=@{};foreach($x in @($r.Items)){$I[[string]$x.Id]=$x}
Check ($r.State -eq 'done' -and $I.signins.Count -eq 9 -and $I.dir.Count -eq 2 -and $I.ual.Count -eq 3 -and $I.ual.Note -like 'search took*' -and $I.methods.Count -eq 2 -and $I.apps.Count -eq 1) ('collection done: sign-ins over two pages, directory changes, the audit log search, methods, apps ('+$r.State+')')
$rd=Join-Path (Join-Path $oc.CaseObj.Path 'm365') $r.Run;$aq=@(Read-TcAcquisitions $rd)
Check ($aq.Count -eq 1 -and $aq[0].Kind -eq 'Microsoft 365 collection' -and -not [bool]$aq[0].ChangedThePc -and $aq[0].Method -like '*signed in as it-admin@northwind.example*nothing in the tenant was changed' -and $aq[0].Computer -like 'Northwind Shelters (northwind.example*' -and $aq[0].Range -eq '2026-10-19 to 2026-11-28') 'acquisition record: tenant, who signed in, permissions, range, nothing changed'
$okh=@(@($aq[0].Files) | Where-Object {(Get-FileHash -LiteralPath (Join-Path $oc.CaseObj.Path $_.File) -Algorithm SHA256).Hash.ToLowerInvariant() -eq $_.Sha256}).Count
Check (@($aq[0].Files).Count -eq 9 -and $okh -eq 9 -and @($aq[0].Files | Where-Object {$_.File -like '*provenance.json'}).Count -eq 1) ('every file is fingerprinted in the record ('+@($aq[0].Files).Count+')')
[void](Get-UiM365Status $A);$cu=Read-TcCustody $oc.CaseObj.Path
Check (@($cu.Entries | Where-Object {[string]$_.Action -eq 'Acquisition: Microsoft 365 collection'}).Count -eq 1 -and $cu.Ok) 'the collection is in the custody log once; chain intact'
$leak=@(Get-ChildItem -LiteralPath $env:RAR_DATA -Recurse -File | Where-Object {$_.Length -lt 20MB -and ([IO.File]::ReadAllText($_.FullName) -match 'ACCESS-1|REFRESH-1|DEV-CODE-123')})
Check ($leak.Count -eq 0) ('the sign-in is never written to disk'+$(if($leak.Count){': '+($leak | ForEach-Object {$_.Name}) -join ', '}else{''}))
# timeline
$env:RAR_ROOT=$app;[void](Invoke-UiTimelineBuild $A);$recs=@(Import-Csv -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'records.csv') | Where-Object {$_.Computer -eq 'NORTHWIND.EXAMPLE'})
$ng=@($recs | Where-Object {$_.Kind -eq 'Cloud sign-in' -and $_.Address -eq '203.0.113.117'})
Check ($ng.Count -eq 1 -and $ng[0].Start -eq '2026-11-03 04:12:03' -and $ng[0].Account -eq 'sam@northwind.example' -and $ng[0].Action -eq 'Signed in to OfficeHome from Lagos, NG' -and $ng[0].Detail -like '*Risk: high*') 'cloud sign-in from Lagos in the case time zone, with account, address and risk'
Check (@($recs | Where-Object {$_.Kind -eq 'Cloud sign-in failed' -and $_.Detail -like '*Invalid username or password*50126*'}).Count -eq 5) 'failed cloud sign-ins with Microsoft''s reason'
Check (@($recs | Where-Object {$_.Kind -eq 'Mailbox rule changed' -and $_.Detail -like '*ForwardTo: sam.example.ap@outlook-mail.example*MoveToFolder: RSS Feeds*'}).Count -eq 1 -and @($recs | Where-Object {$_.Kind -eq 'Mailbox forwarding set' -and $_.Action -eq 'Forwarding set on sam@northwind.example to sam.example.ap@outlook-mail.example'}).Count -eq 1) 'audit log: forwarding inbox rule and mailbox forwarding'
Check (@($recs | Where-Object {$_.Kind -eq 'App consent' -and $_.Action -eq 'Consent to application: Mail Sync Pro' -and $_.Detail -like '*Mail.ReadWrite Mail.Send*'}).Count -eq 1 -and @($recs | Where-Object {$_.Kind -eq 'Cloud account change' -and $_.Action -like 'User registered security info*'}).Count -eq 1) 'directory changes: app consent and security info registered'
Check (@($recs | Where-Object {$_.Kind -eq 'Sign-in method registered' -and $_.Action -like 'microsoftAuthenticator registered for sam@northwind.example: SM-A155F'}).Count -eq 1 -and @($recs | Where-Object {$_.Action -like '*Pixel 6a*' -or $_.Action -like '*YubiKey*'}).Count -eq 0) 'an authenticator added in the period is a record; older ones are outside the period'
Check (@($recs | Where-Object {$_.Kind -eq 'Mailbox permission added' -and $_.Action -eq 'FullAccess on shared@northwind.example for sam@northwind.example'}).Count -eq 1) 'mailbox permission added'
$pk=Invoke-UiTimelineExport $A;$ac=@(Import-Csv -LiteralPath (Join-Path $pk.Path 'acquisitions.csv'))
Check (@($ac | Where-Object {$_.Kind -eq 'Microsoft 365 collection'}).Count -eq 9) 'evidence pack lists the collection''s files in acquisitions.csv'
# 7.5 G3: provenance of every answer, risky users and detections, Conditional Access, the beta sign-in log
$pv=[IO.File]::ReadAllText((Join-Path $rd 'provenance.json')) | ConvertFrom-Json
$ps=$pv.Items.signins
Check ($ps.Pages -eq 2 -and @($ps.Requests | Where-Object {$_.RequestId -like '00000000-0000-4000-8000-*' -and $_.Sha256 -match '^[0-9a-f]{64}$' -and $_.Status -eq 200}).Count -eq 2 -and [IO.File]::ReadAllText((Join-Path $rd 'provenance.json')) -match '"Start": "2026-10-19T00:00:00Z"' -and $ps.ResponsesSha256 -match '^[0-9a-f]{64}$') 'provenance: each page with Microsoft''s request id, time, status and the SHA-256 of the raw answer, and the range asked'
Check ([IO.File]::ReadAllText((Join-Path $rd 'provenance.json')) -notmatch 'ACCESS-1|Bearer' -and [string]$pv.Items.methods.RangeAsked -eq 'current state (no range)') 'provenance never holds the token; snapshots say they are current state'
$env:RAR_ROOT=$root
$c3=Invoke-UiM365Collect ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Items=@('risk','ca','nisi');From='2026-10-19';To='2026-11-28'})
$s3r=Wait-Run $A;$r3=@($s3r.Runs)[0];$I3=@{};foreach($x in @($r3.Items)){$I3[[string]$x.Id]=$x};$rd3=Join-Path (Join-Path $oc.CaseObj.Path 'm365') $r3.Run
Check ($r3.State -eq 'done' -and $I3.risk.State -eq 'ok' -and $I3.risk.Count -eq 1 -and $I3.ca.Count -eq 1 -and $I3.ca.Note -like '*snapshot*' -and $I3.nisi.Count -eq 2 -and $I3.nisi.Note -like '*Graph beta*') 'risk detections in the range, Conditional Access (marked as a snapshot) and the beta sign-ins are collected'
$rk=[IO.File]::ReadAllText((Join-Path $rd3 'risk.json')) | ConvertFrom-Json
Check (@($rk.RiskyUsers).Count -eq 1 -and @($rk.Detections).Count -eq 1 -and [string]$rk.Detections[0].id -eq 'rd1' -and $rk.RangeFilteredBy -eq 'by Microsoft') 'risk detections are asked for the range (the September one is not read)'
$bf=@((Invoke-RestMethod -Uri ('http://127.0.0.1:'+$srv['bec'].Port+'/beta-filters') -NoProxy) | ForEach-Object {$_})
Check ($bf.Count -eq 3 -and @($bf | Where-Object {$_ -match "createdDateTime ge 2026-10-19T00:00:00Z and createdDateTime le 2026-11-28T23:59:59Z and signInEventTypes/any\(t: t eq '(nonInteractiveUser|servicePrincipal|managedIdentity)'\)"}).Count -eq 3) 'the beta sign-in log is asked for each kind with the date range'
$env:RAR_ROOT=$app;[void](Invoke-UiTimelineBuild $A);$recs=@(Import-Csv -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'records.csv') | Where-Object {$_.Computer -eq 'NORTHWIND.EXAMPLE'});$env:RAR_ROOT=$root
Check (@($recs | Where-Object {$_.Kind -eq 'Cloud risk detection' -and $_.Action -eq 'Risk detected for sam@northwind.example: unfamiliarFeatures from Lagos, NG' -and $_.Address -eq '203.0.113.117'}).Count -eq 1) 'a risk detection is a timeline record with its user, type, place and address'
Check (@($recs | Where-Object {$_.Kind -eq 'Cloud sign-in (non-interactive)' -and $_.Action -eq 'Token used by Mail Sync Pro for sam@northwind.example'}).Count -eq 1 -and @($recs | Where-Object {$_.Kind -eq 'App sign-in' -and $_.Action -eq 'Mail Sync Pro signed in as itself to Microsoft Graph' -and $_.Address -eq '203.0.113.77'}).Count -eq 1) 'non-interactive and app sign-ins are timeline records'
Check (@($recs | Where-Object {$_.Kind -eq 'Conditional Access policy' -and $_.Action -eq 'Policy last changed: Require MFA for all users' -and $_.Start -eq '2026-11-03 04:25:00'}).Count -eq 1) 'a Conditional Access policy changed in the period is on the timeline (as it is now)'
$gpv=[IO.File]::ReadAllText((Join-Path $rd3 'provenance.json')) | ConvertFrom-Json;Check (@($gpv.Items.nisi.Requests | Where-Object {$_.Url -like '*/beta/auditLogs/signIns*'}).Count -eq 3 -and [string]$gpv.GraphBeta -like '*/beta') 'provenance names the beta endpoint for those sign-ins'
if($env:TC_DUMP){[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'm3-status.json'),(Get-UiM365Status $A).Json);[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'm3-tree.json'),(ConvertTo-Json -InputObject (Get-UiCasesTree) -Depth 12))}
# another tenant is stopped
$env:RAR_ROOT=$root
[void](Invoke-UiCaseClose)
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='Contoso - Microsoft 365';Kind='M365';Computer='contoso.example';Custodian='IT';Owner='The client company';ConsentBasis="Company-owned, covered by the client's IT policy"}))
$o2=Get-TcOpenCase;$A2=[pscustomobject]@{Matter=$ms;Case=$o2.Case}
[void](Invoke-UiM365Collect ([pscustomobject]@{Matter=$ms;Case=$o2.Case;Items=@('signins');From='2026-11-01';To='2026-11-05'}))
$s2=Wait-Run $A2;$r2=@($s2.Runs)[0];$d2=Join-Path (Join-Path $o2.CaseObj.Path 'm365') $r2.Run
Check ($r2.State -eq 'stopped' -and $r2.Message -like '*does not own contoso.example*Nothing was collected.' -and -not (Test-Path -LiteralPath (Join-Path $d2 'signins.json')) -and @(Read-TcAcquisitions $d2)[0].Result -eq 'stopped') 'a tenant that does not own the case''s domain is stopped and recorded'
# a tenant without Entra ID P1, and a sign-in that ends half way
[void](Invoke-UiM365SignOut $A2);$s3=(Get-UiM365Status $A2).Json | ConvertFrom-Json
$err='';try{[void](Invoke-UiM365Collect ([pscustomobject]@{Matter=$ms;Case=$o2.Case;Items=@('signins');From='2026-11-01';To='2026-11-05'}))}catch{$err=$_.Exception.Message}
Check (-not $s3.SignedIn -and $err -like 'Sign in*first*') 'signing out forgets the sign-in; collecting then needs a new one'
[void](Invoke-UiCaseClose);[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$oc.Case}))
Use-Mock 'nop1';[void](Invoke-UiM365Start $A);[void](Invoke-UiM365Poll $A);[void](Invoke-UiM365Poll $A)
Start-Sleep -Seconds 1
[void](Invoke-UiM365Collect ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Items=@('signins','dir','risk');From='2026-11-01';To='2026-11-05'}))
$s4=Wait-Run $A;$r4=@($s4.Runs)[0];$I4=@{};foreach($x in @($r4.Items)){$I4[[string]$x.Id]=$x}
Check ($I4.signins.State -eq 'gap' -and $I4.signins.Note -like 'needs Entra ID P1*' -and $I4.dir.State -eq 'ok' -and @(@(Read-TcAcquisitions (Join-Path (Join-Path $oc.CaseObj.Path 'm365') $r4.Run))[0].Notes | Where-Object {$_ -like 'Sign-ins: needs Entra ID P1*'}).Count -eq 1) 'no Entra ID P1: sign-ins recorded as a gap, the rest still collected'
Check ($I4.risk.State -eq 'gap' -and $I4.risk.Note -like '*P1 or P2*') 'no licence for risk data: recorded as a gap that says what is needed'
Use-Mock 'expired';[void](Invoke-UiM365Start $A);[void](Invoke-UiM365Poll $A);[void](Invoke-UiM365Poll $A)
Start-Sleep -Seconds 1
[void](Invoke-UiM365Collect ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Items=@('signins','dir','methods');From='2026-11-01';To='2026-11-05'}))
$s5=Wait-Run $A;$r5=@($s5.Runs)[0];$I5=@{};foreach($x in @($r5.Items)){$I5[[string]$x.Id]=$x}
Check ($I5.signins.State -eq 'ok' -and $I5.dir.State -eq 'gap' -and $I5.dir.Note -like 'the sign-in has ended*' -and $I5.methods.State -eq 'waiting') 'a sign-in that ends half way: the rest is not tried, and it says so'
}finally{
  foreach($v in $srv.Values){try{$v.P.Kill()}catch{}}
  [void](Invoke-UiCaseClose)
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
