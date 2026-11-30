$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# 7.5 Phase G4: cloud audit exports through the Import screen - Okta System Log, Google Workspace (Reports API JSON
# and console CSV), Exchange Online message trace and inbox rules - on made-up exports (fixtures\northwind\cloud).
# Tenant binding, times, mapping, the import record and custody, and the timeline. Not validated on real exports.
# Args: app folder, fixtures\northwind folder.
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fx=$(if($args.Count -ge 2){(Resolve-Path $args[1]).Path}else{(Resolve-Path (Join-Path $PSScriptRoot '../../fixtures/northwind')).Path})
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tccl-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA);$env:RAR_ROOT=$app
try{
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
$src=Join-Path $env:RAR_DATA 'exports';Copy-Item -LiteralPath (Join-Path $fx 'cloud') -Destination $src -Recurse
(Get-Item -LiteralPath (Join-Path $src 'inbox-rules.json')).LastWriteTimeUtc=[datetime]::SpecifyKind([datetime]'2026-11-25 20:40:00','Utc')

# formats are recognised by their content
$fm=@{};foreach($f in Get-ChildItem -LiteralPath $src -File){$fm[$f.Name]=(Get-TcImFormat $f.FullName).Format}
Check ($fm['okta-system-log.json'] -eq 'okta-json' -and $fm['google-login-audit.json'] -eq 'google-reports-json' -and $fm['google-admin-audit.csv'] -eq 'google-console-csv' -and $fm['message-trace.csv'] -eq 'exo-trace-csv' -and $fm['inbox-rules.json'] -eq 'exo-rules') 'the five exports are recognised by their content'
Check ((Get-TcImFormat (Join-Path $fx 'imports/hayabusa-timeline.csv')).Format -eq 'hayabusa-csv' -or -not (Test-Path -LiteralPath (Join-Path $fx 'imports/hayabusa-timeline.csv'))) 'existing tool formats are still recognised'
$rc=Join-Path $env:RAR_DATA 'rules.csv';@($([pscustomobject]@{MailboxOwnerId='sam@northwind.example';Name='Csv rule';Enabled='True';ForwardTo='x@outlook-mail.example';MoveToFolder='';DeleteMessage='False'})) | Export-Csv -LiteralPath $rc -NoTypeInformation
Check ((Get-TcImFormat $rc).Format -eq 'exo-rules') 'inbox rules exported with Export-Csv are recognised too'

# rows, times and organisations
$ok=ConvertFrom-TcImFile (Join-Path $src 'okta-system-log.json') 'okta-json'
$a2=@($ok.Rows | Where-Object {$_.Ref -like '*event a2'})[0]
Check ($ok.Total -eq 7 -and $a2.Kind -eq 'Cloud sign-in' -and $a2.Utc -eq [datetime]::SpecifyKind([datetime]'2026-11-03 09:12:03','Utc') -and $a2.Utc.Kind -eq 'Utc' -and $a2.Account -eq 'sam@northwind.example' -and $a2.Address -eq '203.0.113.50' -and @($a2.Org) -contains 'northwind.example' -and $a2.Action -like '*from Lagos, Nigeria') 'Okta: a sign-in in UTC with account, address, place and organisation'
Check (@($ok.Rows | Where-Object {$_.Kind -eq 'Cloud sign-in failed' -and $_.Action -like '*INVALID_CREDENTIALS*'}).Count -eq 1 -and @($ok.Rows | Where-Object {$_.Kind -eq 'Cloud risk detection'}).Count -eq 1 -and @($ok.Rows | Where-Object {$_.Kind -eq 'App sign-in' -and $_.Action -like '*Mail Sync Pro*'}).Count -eq 1 -and @($ok.Rows | Where-Object {$_.Kind -eq 'Cloud account change' -and $_.Action -like '*Okta Verify (SM-A155F)*'}).Count -eq 1) 'Okta: failed sign-in with reason, threat, token grant and a factor added'
$gg=ConvertFrom-TcImFile (Join-Path $src 'google-login-audit.json') 'google-reports-json'
Check ($gg.Total -eq 6 -and @($gg.Rows | Where-Object {$_.Kind -eq 'Cloud sign-in failed' -and $_.Detail -like '*login_failure_invalid_password*'}).Count -eq 1 -and @($gg.Rows | Where-Object {$_.Kind -eq 'Cloud risk detection'}).Count -eq 1 -and @($gg.Rows | Where-Object {$_.Kind -eq 'App consent' -and $_.Detail -like '*https://mail.google.com/*'}).Count -eq 1) 'Google Reports API: failure with its type, suspicious sign-in, an app authorised with its scope'
$gc=ConvertFrom-TcImFile (Join-Path $src 'google-admin-audit.csv') 'google-console-csv'
Check ($gc.Total -eq 3 -and @($gc.Rows).Count -eq 2 -and $gc.Bad -eq 1 -and @($gc.Rows | ForEach-Object {$_.Utc.ToString('HH:mm')}) -join ',' -eq '09:22,09:25') 'Google console CSV: times with an offset and "GMT-5" both become UTC; an unreadable time is counted'
$mt=ConvertFrom-TcImFile (Join-Path $src 'message-trace.csv') 'exo-trace-csv' $null @('northwind.example')
$in=@($mt.Rows | Where-Object {$_.Kind -eq 'Mail received'})[0];$outm=@($mt.Rows | Where-Object {$_.Kind -eq 'Mail sent'})[0]
Check ($in.Utc -eq [datetime]::SpecifyKind([datetime]'2026-11-03 09:35:10','Utc') -and $in.Action -like 'From payments@bank.example to sam@northwind.example*' -and $in.Detail -like '*Message-ID: <m1@bank.example>*' -and $outm.Action -like 'Sent to sam.example.ap@outlook-mail.example*' -and @($outm.Org) -contains 'northwind.example') 'message trace: received and sent mail by the tenant, in UTC, with the Message-ID'
$ex=[datetime]::SpecifyKind([datetime]'2026-11-25 20:40:00','Utc')
$ru=ConvertFrom-TcImFile (Join-Path $src 'inbox-rules.json') 'exo-rules' $ex @('northwind.example')
$r1=@($ru.Rows | Where-Object {$_.Action -like 'Rule ".."*'})[0]
Check (@($ru.Rows).Count -eq 3 -and $r1.Utc -eq $ex -and $r1.Kind -eq 'Mailbox rule (as exported)' -and $r1.Action -like '*forward to sam.example.ap@outlook-mail.example, move to RSS Feeds, mark as read' -and $r1.Detail -like 'FORWARDS OUTSIDE THE ORGANISATION: sam.example.ap@outlook-mail.example*' -and $r1.Detail -like '*not when the rule was made*') 'inbox rules: placed at the export time, saying so, and a rule forwarding outside the tenant is flagged'
Check (@($ru.Rows | Where-Object {$_.Action -like 'Rule "Newsletters"*' -and $_.Detail -notlike '*FORWARDS OUTSIDE*'}).Count -eq 1) 'a rule that only moves mail is not flagged'

# a case for the tenant
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters'}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-30';TimeZone='Eastern Standard Time';AuthBy='Owner';AuthHow='Signed engagement letter';Scope='Tenant'}))
$ms=(Get-TcMatterDirs)[0].Name
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Custodian='Sam Example';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$pc=(Get-TcOpenCase).Case
$s0=(Get-UiImportScan ([pscustomobject]@{Matter=$ms;Case=$pc;Path=$src})).Json | ConvertFrom-Json
$okf=@($s0.Files | Where-Object {$_.Name -eq 'okta-system-log.json'})[0]
Check (@($s0.Tenants).Count -eq 0 -and $okf.Kind -eq 'no' -and $okf.Why -like 'A cloud export: say which organisation*') 'a computer case with no tenant: cloud exports wait for the examiner to say which organisation'
[void](Invoke-UiCaseClose)
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='Northwind Shelters - Microsoft 365';Kind='M365';Computer='northwind.example';Custodian='IT';Owner='The client company';ConsentBasis='Custodian consented in writing'}))
$oc=Get-TcOpenCase;$A=[pscustomobject]@{Matter=$ms;Case=$oc.Case;Path=$src}
$s=(Get-UiImportScan $A).Json | ConvertFrom-Json;$F=@{};foreach($x in @($s.Files)){$F[[string]$x.Name]=$x}
Check (@($s.Tenants) -join ',' -eq 'northwind.example' -and $s.TenantsFrom -eq 'this case' -and $F['okta-system-log.json'].Cloud) 'a Microsoft 365 case gives its domain as the tenant'
Check ($F['okta-system-log.json'].Rows -eq 6 -and $F['okta-system-log.json'].Other -eq 1 -and $F['okta-system-log.json'].Why -like '1 row(s) for other organisations (contoso.example) left out*' -and $F['google-login-audit.json'].Other -eq 2 -and $F['google-login-audit.json'].Why -like '*fabrikam.example*') 'rows for other organisations are left out and counted by name'
Check ($F['contoso-okta.json'].Kind -eq 'no' -and $F['contoso-okta.json'].Why -like 'No row for northwind.example: every row is for contoso.example. Not offered for this case.') 'a file with no row for the tenant is not offered'
Check ($F['inbox-rules.json'].NoTimes -and $F['inbox-rules.json'].Exported -eq '2026-11-25 15:40' -and $F['inbox-rules.json'].Zone -like 'No times*') 'inbox rules offer the file''s own time (case time zone) as the export time'
Check ($F['message-trace.csv'].Rows -eq 2 -and $F['message-trace.csv'].Other -eq 1) 'message trace keeps mail to or from the tenant and leaves out mail between other organisations'
$s2=(Get-UiImportScan ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Path=$src;Tenants='northwind.example, contoso.example'})).Json | ConvertFrom-Json
$F2=@{};foreach($x in @($s2.Files)){$F2[[string]$x.Name]=$x}
Check ($s2.TenantsFrom -eq 'chosen on the Import screen' -and $F2['contoso-okta.json'].Rows -eq 3 -and $F2['okta-system-log.json'].Rows -eq 7) 'the examiner can add a domain of the same organisation, and those rows then count'
$bad='';try{[void](Get-UiImportScan ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Path=$src;Tenants='not a domain!'}))}catch{$bad=$_.Exception.Message};Check ($bad -like 'Not a domain name*') 'a tenant that is not a domain name is refused'

# import
$paths=@('okta-system-log.json','google-login-audit.json','google-admin-audit.csv','message-trace.csv','inbox-rules.json') | ForEach-Object {Join-Path $src $_}
$bad='';try{[void](Invoke-UiImportRun ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Paths=@(Join-Path $src 'contoso-okta.json');RanBy='IT Admin'}))}catch{$bad=$_.Exception.Message};Check ($bad -like 'contoso-okta.json: no row for northwind.example*') 'importing a file for another organisation is refused'
$bad='';try{[void](Invoke-UiImportRun ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Paths=@(Join-Path $src 'inbox-rules.json');RanBy='IT Admin';Exported=([pscustomobject]@{(Join-Path $src 'inbox-rules.json')='last Tuesday'})}))}catch{$bad=$_.Exception.Message};Check ($bad -like '*export time must look like*') 'an export time that is not a date is refused'
$exp=[pscustomobject]@{};$exp | Add-Member -NotePropertyName (Join-Path $src 'inbox-rules.json') -NotePropertyValue '2026-11-25 15:40'
$r=Invoke-UiImportRun ([pscustomobject]@{Matter=$ms;Case=$oc.Case;Paths=$paths;RanBy='IT Admin (exported from the admin consoles)';On='Northwind Shelters tenants';Exported=$exp})
$im=@(Get-TcImports $oc.CaseObj)[0]
Check ($r.Files -eq 5 -and $r.Records -eq 17 -and @($im.Tenants) -join ',' -eq 'northwind.example' -and @($im.Files | Where-Object {$_.Name -eq 'inbox-rules.json'})[0].ExportedUtc -eq '2026-11-25 20:40:00' -and [int](@($im.Files | Where-Object {$_.Name -eq 'okta-system-log.json'})[0].LeftOut) -eq 1) 'the import record keeps the tenant, the export time of the rules and what was left out'
$cu=[IO.File]::ReadAllText((Join-Path $oc.CaseObj.Path 'custody.jsonl'))
Check ($cu -match 'Okta' -and $cu -match 'Google Workspace' -and $cu -match 'output run by IT Admin' -and $cu -match 'tenant northwind.example, 4 row\(s\) for other organisations left out') 'the custody log says which tenant and how many rows were left out'
$rec=@(Import-Csv -LiteralPath (Join-Path (Get-TcMatter $ms).Path 'records.csv'))
Check (@($rec | Where-Object {$_.Kind -eq 'Cloud sign-in' -and $_.Account -eq 'sam@northwind.example' -and $_.Start -eq '2026-11-03 04:12:03'}).Count -eq 1 -and @($rec | Where-Object {$_.Account -like '*contoso*' -or $_.Account -like '*fabrikam*'}).Count -eq 0) 'the timeline has the tenant''s rows in the case time zone and none of the other organisations'''
Check (@($rec | Where-Object {$_.Kind -eq 'Mailbox rule (as exported)' -and $_.Start -eq '2026-11-25 15:40:00'}).Count -eq 3 -and @($rec | Where-Object {$_.Kind -eq 'Mail sent'}).Count -eq 1) 'inbox rules appear at the export time; sent mail is on the timeline'

# wiring
$ui=Join-Path $app 'ui';if(Test-Path -LiteralPath $ui){$aj=[IO.File]::ReadAllText((Join-Path $ui 'app.js'));$ix=[IO.File]::ReadAllText((Join-Path $ui 'index.html'))
  Check ($aj -match 'Tenants: this\.state\.imTenants' -and $aj -match 'Exported: exp' -and $aj -match 'imRescan' -and $ix -match 'imHasCloud' -and $ix -match 'rules have no times') 'the Import screen shows the tenant, lets it be changed and asks when rules were exported'}
}finally{Get-ChildItem -LiteralPath $env:RAR_DATA -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {try{$_.IsReadOnly=$false}catch{}};Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
"$fail failure(s)";if($fail){exit 1}
