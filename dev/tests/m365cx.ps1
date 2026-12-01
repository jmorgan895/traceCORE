$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Compromise check and evidence pack for a Microsoft 365 case, on the mock Microsoft service. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcm3x-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V72-Mail.ps1');. (Join-Path $app 'V72-Updates.ps1');. (Join-Path $app 'V74-Trust.ps1')
$cfgp=Get-TcItConfigPath;$keep=$null;if(Test-Path -LiteralPath $cfgp){$keep=[IO.File]::ReadAllText($cfgp);Remove-Item -LiteralPath $cfgp}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
try{
$env:RAR_ROOT=$app
$py=$(if($env:TC_PYTHON){$env:TC_PYTHON}else{'python'})
$srv=@{};$base=17000+(Get-Random -Maximum 2000)
foreach($sc in @('bec','nop1')){$port=$base+$srv.Count;$psi=New-Object System.Diagnostics.ProcessStartInfo;$psi.FileName=$py;$psi.Arguments=('-B "'+(Join-Path $fx 'm365\mock_graph.py')+'" '+$port+' '+$sc);$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$srv[$sc]=[pscustomobject]@{Port=$port;P=[System.Diagnostics.Process]::Start($psi)}}
Start-Sleep -Milliseconds 1500
$root=Join-Path $env:RAR_DATA 'root';[void](New-Item -ItemType Directory -Force -Path (Join-Path $root 'addons'));$env:RAR_ROOT=$root
function Use-Mock([string]$sc,[string]$id='traceCORE-test-client'){$p=$srv[$sc].Port;[IO.File]::WriteAllText((Join-Path $root 'addons\update-sources.json'),(ConvertTo-Json ([pscustomobject]@{M365ClientId=$id;M365Login=('http://127.0.0.1:'+$p);M365Graph=('http://127.0.0.1:'+$p+'/v1.0')})))}
function Wait-Run($A){$t0=Get-Date;do{Start-Sleep -Milliseconds 400;$s=(Get-UiM365Status $A).Json | ConvertFrom-Json;$r=@($s.Runs)[0]}while(@('running','starting') -contains [string]$r.State -and ((Get-Date)-$t0).TotalSeconds -lt 90);return $s}
function Collect($A,[string]$sc,$items,[string]$f,[string]$t){Use-Mock $sc;[void](Invoke-UiM365Start $A);$pp=Invoke-UiM365Poll $A;if(-not $pp.Done){[void](Invoke-UiM365Poll $A)};[void](Invoke-UiM365Collect ([pscustomobject]@{Matter=$A.Matter;Case=$A.Case;Items=@($items);From=$f;To=$t;UalPoll='1'}));[void](Wait-Run $A);[void](Invoke-UiM365SignOut $A)}
function Cx($A,[switch]$Rebuild){$env:RAR_ROOT=$app;try{return ((Get-UiCompromise ([pscustomobject]@{Matter=$A.Matter;Case=$A.Case;Rebuild=[bool]$Rebuild})).Json | ConvertFrom-Json)}finally{$env:RAR_ROOT=$root}}
function P($x,[string]$id){return @($x.Parts | Where-Object {$_.Id -eq $id})[0]}
function Ev($x,$p){$h=@{};foreach($e in @($x.Evidence)){$h[[string]$e.Id]=$e};return @(@($p.Ev) | ForEach-Object {$h[[string]$_]})}
$all=@('signins','dir','ual','methods','apps')
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time'}))
$ms=@(Get-TcMatterDirs | Where-Object {$_.Name -like '*Wire*'})[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$pc=(Get-TcOpenCase).Case;[void](Invoke-UiCaseClose)
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='Northwind Shelters - Microsoft 365';Kind='M365';Computer='northwind.example';Custodian='IT Admin';Owner='The client company';ConsentBasis="Company-owned, covered by the client's IT policy"}))
$oc=Get-TcOpenCase;$A=[pscustomobject]@{Matter=$ms;Case=$oc.Case}
$x0=Cx $A
Check ($x0.NoRun -and $x0.Headline -eq 'No Microsoft 365 collection in this case yet.' -and @($x0.Todo)[0][0] -eq 'collect' -and $x0.Overall -eq 'unknown') 'before any collection it says so and the first step is to collect'
Collect $A 'bec' $all '2026-10-19' '2026-11-28'
$x=Cx $A -Rebuild;$q1=P $x 'q1';$q2=P $x 'q2';$q3=P $x 'q3'
Check ($q1.Q -eq 'Was this account used by someone else?' -and $q1.V -eq 'confirmed' -and $q1.Answer -like 'Yes. sam@northwind.example was signed into from Lagos, NG (203.0.113.117), a country it had not signed in from before, rated high risk by Microsoft*') ('used by someone else: confirmed, Lagos ('+$q1.V+': '+$q1.Answer+')')
$e1=Ev $x $q1
Check (@($e1).Count -eq 1 -and $e1[0].When -eq '2026-11-03 04:12:03' -and $e1[0].Ref -like 'timeline:*' -and $e1[0].Why -like '*2 earlier sign-ins collected*' -and @($q1.Tech)[0][0] -eq 'T1078.004') 'the Lagos sign-in is the evidence, in Eastern time, linked to its timeline record, against 2 earlier sign-ins'
Check (-not @(@($x.Evidence) | Where-Object {$_.What -like '*Pittsburgh*'}).Count) 'sign-ins from the usual place are not evidence'
$e2=Ev $x $q2;$t2=@(@($q2.Tech) | ForEach-Object {$_[0]})
Check ($q2.V -eq 'likely' -and $q2.Answer -like 'Probably by guessing or reusing the password: 5 failed sign-ins in 14 minutes before it worked*' -and $t2 -contains 'T1110.003' -and $t2 -contains 'T1557' -and $q2.Limit -like 'Microsoft does not record the password tried*') ('how: password guessing likely, fake sign-in page named ('+$q2.Answer+')')
Check (@($e2).Count -eq 1 -and $e2[0].What -eq '5 failed sign-ins, then one that worked') 'the failed sign-ins are the evidence for how'
$e3=Ev $x $q3;$w3=@($e3 | ForEach-Object {$_.What});$t3=@(@($q3.Tech) | ForEach-Object {$_[0]})
Check ($q3.V -eq 'confirmed' -and $q3.Q -eq 'Do they still have access?' -and $q3.Answer -like 'Yes, at collection. Their authenticator SM-A155F is still on sam@northwind.example; Mail Sync Pro can still read and send mail*') ('still have access: confirmed ('+$q3.Answer+')')
Check ($w3 -contains 'Authenticator added: SM-A155F' -and $w3 -contains 'App "Mail Sync Pro" can read and send mail for sam@northwind.example' -and @($w3 | Where-Object {$_ -like 'Inbox rule ".." forwards to sam.example.ap@outlook-mail.example*'}).Count -eq 1 -and $w3 -contains 'Mailbox forwarding of sam@northwind.example to sam.example.ap@outlook-mail.example') ('authenticator, app, forwarding rule and mailbox forwarding found: '+($w3 -join ' | '))
Check (-not @($w3 | Where-Object {$_ -like '*Pixel 6a*' -or $_ -like '*shared@northwind.example*'}).Count) 'the user''s own phone and the permission IT gave before the incident are not evidence'
Check (@($t3 | Where-Object {@('T1098.005','T1528','T1114.003') -contains $_}).Count -eq 3 -and @($e3 | Where-Object {$_.What -like 'Authenticator*'})[0].Detail -like '*8 min after the sign-in from Lagos, NG; still registered when collected') 'techniques and "still registered" with the minutes after the sign-in'
Check ($x.Overall -eq 'confirmed' -and $x.Headline -eq 'Someone else signed into sam@northwind.example from Lagos, set up forwarding of mail, and can still get back in.' -and $x.Basis -like 'Worked out from the Microsoft 365 collection: sign-ins, directory changes, audit log: mailboxes, sign-in methods, app permissions.') ('headline ('+$x.Headline+')')
$td=@(@($x.Todo) | ForEach-Object {$_[0]})
Check (($td -join ',') -eq 'revoke,mfa,app,rules,block,bank,pack,pc' -and @($x.Todo)[0][1] -eq 'Sign sam@northwind.example out everywhere and reset the password' -and @($x.Todo)[1][1] -eq 'Remove the sign-in method they added (SM-A155F)' -and @($x.Todo)[4][1] -like 'Block 203.0.113.117*') ('what to do now, in order: '+($td -join ','))
[void](Invoke-UiCompromiseTodo ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Id='revoke';Title='Sign out';Done=$true}));$x=Cx $A
Check ($x.Done.PSObject.Properties['revoke'] -and (Read-TcCustody $oc.CaseObj.Path).Ok) 'ticking a step is kept and the custody chain holds'
$fa=Invoke-UiCompromiseFindings $A;$fs=@(Read-TcFindings (Get-TcCaseObj $ms $oc.Case))
Check ($fa.Added -eq 3 -and @($fs | Where-Object {@($_.For).Count -ge 1 -and [string]$_.Status -eq 'Hypothesis'}).Count -eq 3 -and (Invoke-UiCompromiseFindings $A).Added -eq 0) 'findings: one hypothesis per question, linked to timeline records, never twice'
# the computer case in the same matter points to it
$pcx=Get-TcCompromiseModel (Get-TcCaseObj $ms $pc) (Get-TcMatter $ms)
Check (@(@($pcx.Todo) | Where-Object {$_[0] -eq 'cloud' -and $_[2] -like '*"Northwind Shelters - Microsoft 365" in this matter*'}).Count -eq 1) 'the computer case points to the Microsoft 365 compromise check'
# evidence pack
$env:RAR_ROOT=$app;$pk=Invoke-UiTimelineExport $A;$env:RAR_ROOT=$root
$mc=@(Import-Csv -LiteralPath (Join-Path $pk.Path 'm365-collections.csv'));$cc=@(Import-Csv -LiteralPath (Join-Path $pk.Path 'compromise-check.csv'))
Check ($mc.Count -eq 5 -and @($mc | Where-Object {$_.Item -eq 'Sign-ins' -and $_.Count -eq '9' -and $_.SignedInAs -eq 'it-admin@northwind.example' -and $_.Acquisition -like 'M365-*'}).Count -eq 1) 'evidence pack: m365-collections.csv lists every item of the collection'
Check (@($cc | Where-Object {$_.Question -eq 'Do they still have access?' -and $_.Confidence -eq 'confirmed'}).Count -ge 4 -and (Test-Path -LiteralPath (Join-Path $pk.Path 'key-records.pdf')) -and -not (Test-Path -LiteralPath (Join-Path $pk.Path 'key-records-PDF-FAILED.txt')) -and ([IO.File]::ReadAllText((Join-Path $pk.Path 'README.txt')) -match 'm365-collections.csv') -and ([IO.File]::ReadAllText((Join-Path $pk.Path 'SHA256SUMS.txt')) -match 'm365-collections.csv')) 'evidence pack: compromise-check.csv, the PDF, README and SHA256SUMS include it'
if($env:TC_DUMP){[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'cx-m365.json'),(Get-UiCompromise $A).Json);[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'm3-tree.json'),(ConvertTo-Json -InputObject (Get-UiCasesTree) -Depth 12))}
# no sign of it: a matter window before the incident, with the same collection
[void](Invoke-UiCaseClose)
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='October check';PeriodStart='2026-10-20';PeriodEnd='2026-10-30';TimeZone='Eastern Standard Time'}))
$ms2=@(Get-TcMatterDirs | Where-Object {$_.Name -like '*October*'})[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms2;Name='Northwind - Microsoft 365';Kind='M365';Computer='northwind.example';Custodian='IT Admin';Owner='The client company';ConsentBasis="Company-owned, covered by the client's IT policy"}))
$A2=[pscustomobject]@{Matter=$ms2;Case=(Get-TcOpenCase).Case};Collect $A2 'bec' $all '2026-10-19' '2026-11-28';$y=Cx $A2 -Rebuild
Check ($y.Overall -eq 'clear' -and (P $y 'q1').V -eq 'clear' -and (P $y 'q3').V -eq 'clear' -and (P $y 'q2').V -eq 'clear' -and -not @($y.Evidence).Count -and @(@($y.Todo) | ForEach-Object {$_[0]}) -contains 'keep') ('a window with only usual sign-ins and no changes is clear ('+$y.Overall+')')
# without Entra ID P1: no sign-ins, so the first question can't be answered
[void](Invoke-UiCaseClose)
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms2;Name='Northwind no P1 - Microsoft 365';Kind='M365';Computer='northwind.example';Custodian='IT Admin';Owner='The client company';ConsentBasis="Company-owned, covered by the client's IT policy"}))
$A3=[pscustomobject]@{Matter=$ms2;Case=(Get-TcOpenCase).Case};Collect $A3 'nop1' $all '2026-10-19' '2026-11-28';$z=Cx $A3 -Rebuild;$z1=P $z 'q1'
Check ($z1.V -eq 'unknown' -and $z1.Answer -like 'Can''t tell: sign-ins were not collected (needs Entra ID P1*' -and $z.Gaps -like '1 gap lower*Sign-ins: needs Entra ID P1*' -and @(@($z.Todo) | ForEach-Object {$_[0]}) -contains 'p1') ('no Entra ID P1: can''t tell, with the reason and a step ('+$z1.Answer+')')
Check ((P $z 'q2').V -eq 'unknown') 'no Entra ID P1: how they got in can''t be told either'
}finally{
  foreach($v in $srv.Values){try{$v.P.Kill()}catch{}}
  try{[void](Invoke-UiCaseClose)}catch{}
  if($null -ne $keep){[IO.File]::WriteAllText($cfgp,$keep)}else{Remove-Item -LiteralPath $cfgp -Force -ErrorAction SilentlyContinue}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
