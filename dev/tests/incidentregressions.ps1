$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# Synthetic software-only regressions. Never calls a live collector, registry, WMI, device or provider.
$app=(Resolve-Path $args[0]).Path
$tempBase=[IO.Path]::GetTempPath()
# macOS exposes /var through a link; fixtures use its real path so the production no-link guard stays active.
if($tempBase.StartsWith('/var/') -and (Test-Path -LiteralPath ('/private'+$tempBase))){$tempBase='/private'+$tempBase}
$work=Join-Path $tempBase ('tc-incident-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $work)
$fail=0
function Check([bool]$Ok,[string]$What){if($Ok){"ok   $What"}else{"FAIL $What";$script:fail++}}
function Put([string]$Path,[string]$Value='harmless synthetic data'){[void](New-Item -ItemType Directory -Force -Path (Split-Path $Path -Parent));[IO.File]::WriteAllText($Path,$Value);return $Path}
function Load-Function([string]$Path,[string]$Name){
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw $errors[0]}
 $fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name},$true)
 if(-not $fn){throw ('Missing function '+$Name)}
 Set-Item -Path ('Function:script:'+$Name) -Value ([scriptblock]::Create($fn.Body.Extent.Text.Substring(1,$fn.Body.Extent.Text.Length-2)))
}
$oldHost=$env:COMPUTERNAME;$env:COMPUTERNAME='NORTHWIND-TEST'
try{
 . (Join-Path $app 'GUI-Helpers.ps1');. (Join-Path $app 'V72-Pack.ps1');. (Join-Path $app 'V5-Report.ps1');. (Join-Path $app 'V72-Deleted.ps1')
 $large=[long]8000000001
 Check ([Math]::Max([long]1,$large) -eq $large -and [Math]::Max([long]1,[long]0) -eq 1) '64-bit byte and zero-byte arithmetic controls'
 $case=Join-Path $work 'pack';$evidence=Join-Path $case 'IncidentTrace_NORTHWIND';[void](Put (Join-Path $evidence 'Report.pdf') '%PDF-1.4 synthetic');[void](Put (Join-Path $evidence 'data.txt'))
 $request=[pscustomobject]@{CreatePackage=$true;CaseNumber='NORTHWIND';Examiner='Sam Example';Start='2025-06-01';End='2025-06-06'}
 $pdf=New-GuiEvidenceBundle $case (Join-Path $evidence 'Report.pdf') $request
 $custody=[IO.File]::ReadAllText((Join-Path $case 'Chain-of-Custody.txt'))
 Check ((Test-Path -LiteralPath $pdf) -and $custody.Contains('Every file was checked') -and @(Get-ChildItem $case -Filter 'Evidence-*.zip').Count -eq 1) 'real small package keeps a readable report and writes custody after ZIP verification'
 $members=@(Import-Csv -LiteralPath (Join-Path $case 'evidence-SHA256.csv'))
 Check ($members.Count -eq 2 -and @(Get-ChildItem -LiteralPath $case -Filter '*.zip.sha256').Count -eq 1) 'real pack writes per-file manifest and final ZIP hash'
 $overlap=Join-Path $work 'overlap';$oe=Join-Path $overlap 'IncidentTrace_NORTHWIND';$of=Put (Join-Path $oe 'one.txt')
 $packed=Add-TcEvidencePart $overlap $oe 'overlap' @($oe,$of) -KeepLoose
 Check ($packed.Verified -and $packed.Files -eq 1 -and (Test-Path $of)) 'overlapping source paths are deduplicated and KeepLoose preserves the source'
 $outside=Put (Join-Path $work 'outside.txt');$rejected=Add-TcEvidencePart $overlap $oe 'outside' @($outside) -KeepLoose
 Check ($rejected.Error -and -not $rejected.Verified -and (Test-Path $outside)) 'an outside-root source fails without changing source bytes'
 if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT){
  $link=Join-Path $oe 'redirect';[void](New-Item -ItemType SymbolicLink -Path $link -Target $outside)
  $rejected=Add-TcEvidencePart $overlap $oe 'redirect' @($oe) -KeepLoose
  Check ($rejected.Error -and -not $rejected.Verified -and (Test-Path $of)) 'a redirected entry fails before packing and preserves the loose source'
  Remove-Item -LiteralPath $link -Force
 }else{'SKIP redirected-link creation: requires a separately authorized Windows privilege fixture'}
 Check ((Get-GuiRetainedReportPath $case (Join-Path $evidence 'Report.pdf')) -eq $pdf) 'a packed-away original report resolves to the retained copy'
 # A synthetic large manifest exercises the production summary without allocating a huge file.
 function Add-TcEvidencePart {param($CaseFolder,$EvidenceRoot,$Part,$Paths,$Step) return [pscustomobject]@{Files=1;Bytes=[long]8000000001;Zip='';ZipBytes=1;Verified=$true;Error=''}}
 $big=Join-Path $work 'big';$be=Join-Path $big 'IncidentTrace_NORTHWIND';$br=Put (Join-Path $be 'Report.pdf') '%PDF-1.4 synthetic'
 [void](Put (Join-Path $big 'evidence-SHA256.csv') ('"Part","Zip","Path","Bytes","SHA256"'+"`r`n"));Add-Content -LiteralPath (Join-Path $big 'evidence-SHA256.csv') '"collection","Evidence-01.zip","synthetic","8000000001","synthetic"'
 $bp=New-GuiEvidenceBundle $big $br $request
 Check ((Test-Path $bp) -and (Test-Path (Join-Path $big 'Chain-of-Custody.txt'))) 'production bundle summary accepts an over-Int32 synthetic manifest total'
 function Add-TcEvidencePart {param($CaseFolder,$EvidenceRoot,$Part,$Paths,$Step) return [pscustomobject]@{Files=1;Bytes=1;Zip='';ZipBytes=0;Verified=$false;Error='Synthetic ZIP failure'}}
 $bad=Join-Path $work 'failed';$badReport=Put (Join-Path $bad 'IncidentTrace_NORTHWIND/Report.pdf') '%PDF-1.4 synthetic';$err=''
 try{[void](New-GuiEvidenceBundle $bad $badReport $request)}catch{$err=$_.Exception.Message}
 Check ($err -like '*Synthetic ZIP failure*' -and (Test-Path (Join-Path $bad 'Chain-of-Custody.txt')) -and (Get-GuiRetainedReportPath $bad)) 'pack failure is thrown after an honest custody record and retained report'
 Check ((Get-Content -Raw (Join-Path $bad 'Chain-of-Custody.txt')) -like '*completeness has not been established*') 'failed bundle never calls retained evidence complete'
 $noCustody=Join-Path $work 'custody-failed';$ncReport=Put (Join-Path $noCustody 'IncidentTrace_NORTHWIND/Report.pdf') '%PDF synthetic'
 [void](New-Item -ItemType Directory (Join-Path $noCustody 'Chain-of-Custody.txt'))
 $errorText='';try{[void](New-GuiEvidenceBundle $noCustody $ncReport ([pscustomobject]@{CreatePackage=$false}))}catch{$errorText=$_.Exception.Message}
 Check ($errorText -and (Get-GuiRetainedReportPath $noCustody) -and (Test-Path $ncReport)) 'custody write failure cannot return success or remove the readable evidence'
 function Add-TcEvidencePart {param($CaseFolder,$EvidenceRoot,$Part,$Paths,$Step)
  [IO.File]::WriteAllText((Join-Path $CaseFolder 'Evidence-01-fixture.zip'),'changed final ZIP bytes')
  [IO.File]::WriteAllText((Join-Path $CaseFolder 'Evidence-01-fixture.zip.sha256'),(('0'*64)+' *Evidence-01-fixture.zip'))
  [IO.File]::WriteAllText((Join-Path $CaseFolder 'evidence-SHA256.csv'),('"Part","Zip","Path","Bytes","SHA256"'+"`r`n"+'"collection","Evidence-01-fixture.zip","one","1","synthetic"'+"`r`n"))
  return [pscustomobject]@{Files=1;Bytes=1;Zip='Evidence-01-fixture.zip';ZipBytes=22;Verified=$true;Error=''}
 }
 $changed=Join-Path $work 'changed-zip';$changedReport=Put (Join-Path $changed 'IncidentTrace_NORTHWIND/Report.pdf') '%PDF synthetic'
 $errorText='';try{[void](New-GuiEvidenceBundle $changed $changedReport $request)}catch{$errorText=$_.Exception.Message}
 Check ($errorText -like '*ZIP changed after verification*' -and (Get-GuiRetainedReportPath $changed)) 'final ZIP bytes are independently rehashed before a successful custody claim'
 # Worker subprocess with fixture-only dependencies. No host collection is possible in this directory.
 $worker=Join-Path $work 'worker';[void](New-Item -ItemType Directory $worker)
 foreach($name in @('Run-Collection.ps1','GUI-Helpers.ps1')){Copy-Item (Join-Path $app $name) $worker}
 [void](Put (Join-Path $worker 'V72-Diag.ps1') 'function Start-RarLog {param($x)};function Add-RarLogCopy {param($x)};function Enable-TcStayAwake {};function Disable-TcStayAwake {};function Get-TcSleepEvents {param($x) return @()};function Write-RarLog {param($a,$b,$c,$d)}')
 [void](Put (Join-Path $worker 'Case-Progress.ps1') 'function Get-CaseProgressPlan {param($a,$b,$c,$d)};function Initialize-CaseProgress {param($x)};function Set-CaseProgress {param($Step,$Status,$Message)};function Stop-CaseProgress {param($x)}')
 [void](Put (Join-Path $worker 'V72-Exceptions.ps1') 'function Copy-TcExceptionsToCase {param($a,$b)}')
 [void](Put (Join-Path $worker 'V72-Pack.ps1') 'function Get-TcFreeBytes {param($x) return [long]100000000000};function Add-TcEvidencePart {param($CaseFolder,$EvidenceRoot,$Part,$Paths,$Step) return [pscustomobject]@{Files=1;Bytes=1;Zip="";ZipBytes=0;Verified=$false;Error="Synthetic worker bundle failure"}}')
 [void](Put (Join-Path $worker 'Review-RemoteAccess.ps1') 'param($OutputDirectory,$Start,$End,$MaxEventsPerQuery,$MaxReportEvents,$BaselinePath,$SkipEvtx,$CaseRequestPath) $d=Join-Path $OutputDirectory "IncidentTrace_NORTHWIND";[void](New-Item -ItemType Directory -Force $d);$p=Join-Path $d "Report.pdf";[IO.File]::WriteAllText($p,"%PDF-1.4 synthetic");$p')
 foreach($pack in @($false,$true)){
  $run=Join-Path $work ('worker-run-'+$pack);[void](New-Item -ItemType Directory $run)
  $q=[pscustomobject]@{Start='2025-06-01';End='2025-06-06';OutputDirectory=$run;ExportEvtx=$false;MaxEventsPerQuery=10;MaxReportEvents=10;CreatePackage=$pack}
  $qp=Put (Join-Path $run 'request.json') (ConvertTo-Json $q)
  & (Join-Path $PSHOME $(if($PSVersionTable.PSEdition -eq 'Core'){'pwsh'}else{'powershell.exe'})) -NoProfile -File (Join-Path $worker 'Run-Collection.ps1') -RequestPath $qp *> (Join-Path $run 'test-console.txt')
  $exitCode=$LASTEXITCODE;$result=Get-Content -Raw (Join-Path $run 'result.json') | ConvertFrom-Json
  Check ($(if($pack){$exitCode -eq 1 -and $result.Status -eq 'Failed' -and $result.Error -like '*Synthetic worker bundle failure*'}else{$exitCode -eq 0 -and $result.Status -eq 'Complete' -and -not $result.Error})) ('worker exit, status and error agree (pack='+$pack+')')
  Check (Test-Path -LiteralPath $result.ReportPath) ('worker result retains a valid readable report (pack='+$pack+')')
 }
 # Interrupt the owned fixture worker after the collector has retained a report, before finalization.
 [void](Put (Join-Path $worker 'Review-RemoteAccess.ps1') 'param($OutputDirectory,$Start,$End,$MaxEventsPerQuery,$MaxReportEvents,$BaselinePath,$SkipEvtx,$CaseRequestPath) $d=Join-Path $OutputDirectory "IncidentTrace_NORTHWIND";[void](New-Item -ItemType Directory -Force $d);[IO.File]::WriteAllText((Join-Path $d "Report.pdf"),"%PDF-1.4 synthetic");[IO.File]::WriteAllText((Join-Path $OutputDirectory "ready.txt"),"fixture ready");Start-Sleep -Seconds 30')
 $interrupt=Join-Path $work 'interrupted';[void](New-Item -ItemType Directory $interrupt)
 $qp=Put (Join-Path $interrupt 'request.json') (ConvertTo-Json ([pscustomobject]@{Start='2025-06-01';End='2025-06-06';OutputDirectory=$interrupt;ExportEvtx=$false;MaxEventsPerQuery=10;MaxReportEvents=10;CreatePackage=$true}))
 $start=New-Object Diagnostics.ProcessStartInfo
 $start.FileName=Join-Path $PSHOME $(if($PSVersionTable.PSEdition -eq 'Core'){'pwsh'}else{'powershell.exe'})
 $start.Arguments='-NoLogo -NoProfile -File "'+(Join-Path $worker 'Run-Collection.ps1')+'" -RequestPath "'+$qp+'"';$start.UseShellExecute=$false;$start.CreateNoWindow=$true
 $child=[Diagnostics.Process]::Start($start)
 try{
  $deadline=(Get-Date).AddSeconds(15);while(-not (Test-Path (Join-Path $interrupt 'ready.txt')) -and -not $child.HasExited -and (Get-Date) -lt $deadline){Start-Sleep -Milliseconds 50}
  $ready=Test-Path (Join-Path $interrupt 'ready.txt');if(-not $child.HasExited){$child.Kill()};[void]$child.WaitForExit(5000)
  Check ($ready -and (Test-Path (Join-Path $interrupt 'IncidentTrace_NORTHWIND/Report.pdf')) -and -not (Test-Path (Join-Path $interrupt 'result.json'))) 'forced stop before finalization preserves the fixture report and cannot produce a Complete result'
 }finally{if(-not $child.HasExited){$child.Kill()};$child.Dispose()}
 # Exact half-open timeline and input validation, with context still in the source model.
 $local=[datetime]'2025-06-01 12:00:00';$last=$local.AddHours(2)
 $model=[pscustomobject]@{Meta=[pscustomobject]@{StartUtc=$local.ToUniversalTime().ToString('o');EndUtc=$last.ToUniversalTime().ToString('o')};Forensic=[pscustomobject]@{Timeline=@(
  [pscustomobject]@{Time=$local.AddSeconds(-1);Source='TEST';What='before';Detail='';Flag=''},[pscustomobject]@{Time=$local;Source='TEST';What='start';Detail='';Flag=''},[pscustomobject]@{Time=$last.AddSeconds(-1);Source='TEST';What='inside';Detail='';Flag=''},[pscustomobject]@{Time=$last;Source='TEST';What='end';Detail='';Flag=''})}}
 $tl=@(Get-V5CombinedTimeline $model)
 Check ($tl.Count -eq 2 -and $tl[0].What -eq 'start' -and $tl[1].What -eq 'inside' -and $model.Forensic.Timeline.Count -eq 4) 'timeline includes start and excludes exact end without destroying context'
 foreach($window in @([pscustomobject]@{Start='not a date';End='2025-06-01'},[pscustomobject]@{Start='2025-06-02';End='2025-06-01'})){
  $errorText='';try{[void](New-GuiJob $window $work $false 10 10)}catch{$errorText=$_.Exception.Message}
  Check ($errorText -like '*end must be later*') 'existing date input refuses invalid or reversed intervals'
 }
 $dstStart=[datetimeoffset]'2026-11-01T00:00:00-04:00';$dstEnd=[datetimeoffset]'2026-11-02T00:00:00-05:00'
 Check (($dstEnd-$dstStart).TotalHours -eq 25) 'explicit local-midnight offsets retain the 25-hour fall-back incident day'
 $deep='C:\Users\SamExample\'+(('long-folder\')*30)+'history.txt';$root=Join-Path $work 'recovered'
 $dest=Get-TcRecoveryDestination $root $deep
 Check ($dest.Length -lt 235 -and $dest.Contains('_long-paths')) 'deep original recovery path maps to a bounded derived path'
 [void](Put $dest);$second=Get-TcRecoveryDestination $root $deep
 Check ($second -ne $dest -and $second.StartsWith($dest)) 'a second recovered version does not overwrite the first'
 $unsafe='';try{[void](Get-TcRecoveryDestination $root 'C:\Users\..\..\escape')}catch{$unsafe=$_.Exception.Message}
 Check ($unsafe -like 'Unsafe recovery*') 'recovery rejects parent traversal before writing'
 # Browser scope and detector helpers in the real module, with all machine probes replaced by fixture-only mocks.
 $mod=Import-Module (Join-Path $app 'addons/Modules/EvidenceAddons.psm1') -PassThru -Force -DisableNameChecking
 $checks=& $mod {
  param($temp)
  $script:fixture=Join-Path $temp 'profile';$out=Join-Path $temp 'addon-out';[void](New-Item -ItemType Directory $out -Force)
  $script:Ctx=[pscustomobject]@{Config=[pscustomobject]@{ApprovedScreenConnect=[pscustomobject]@{InstanceIds=@('approved-instance');RelayHosts=@('support.northwind.example');PublicKeyThumbprints=@();RelayPorts=@('443')};RecentFileDays=7};OutRoot=$out;Findings=(New-Object 'System.Collections.Generic.List[object]');RunLog=(Join-Path $out 'RunLog.txt');ShadowLink=$null}
  function Get-UserProfiles {return @([pscustomobject]@{Name='SamExample';Path=$script:fixture},[pscustomobject]@{Name='SamExample';Path=$script:fixture})}
  function Get-WmiObject {param($Class,$ErrorAction) return @(
   [pscustomobject]@{Name='ScreenConnect Client (approved-instance)';PathName='C:\Tools\ScreenConnect.ClientService.exe?h=support.northwind.example&p=443';State='Running';StartMode='Auto'},
   [pscustomobject]@{Name='ScreenConnect Client (unapproved-instance)';PathName='C:\Tools\ScreenConnect.ClientService.exe?h=other.northwind.example&p=443';State='Running';StartMode='Auto'})}
  function Get-WinEvent {param($ListLog,$FilterHashtable,$ErrorAction)
   if($ListLog){return [pscustomobject]@{ProviderNames=@('ScreenConnect')}}
   return [pscustomobject]@{TimeCreated=[datetime]'2025-06-02';ProviderName='ScreenConnect';Id=100;Message='Transferred files - synthetic session record'}
  }
  $script:Ctx | Add-Member NoteProperty WinStart ([datetime]'2025-06-01');$script:Ctx | Add-Member NoteProperty WinEnd ([datetime]'2025-06-06')
  $testNames=@('ScreenConnect.Client.exe','ConnectWiseControl.Client.exe','Example.ClientSetup.exe','ScreenConnect notes.txt','SearchProtocolHost.etl')
  $download=Join-Path $script:fixture 'Downloads';[void](New-Item -ItemType Directory $download -Force)
  foreach($name in $testNames){[IO.File]::WriteAllText((Join-Path $download $name),'harmless')}
  [void](New-Item -ItemType Directory (Join-Path $download 'ScreenConnect-folder.exe'))
  Get-ScreenConnectAudit
  $clients=@($script:Ctx.Findings | Where-Object {$_.Title -like 'Per-user*'})
  $r=@([pscustomobject]@{Ok=($clients.Count -eq 3 -and @($clients | Where-Object {$_.Severity -eq 'HIGH'}).Count -eq 0);What='only three qualified regular-file candidates, deduplicated across profiles; filename alone is not a high-confidence finding'})
  $r+=[pscustomobject]@{Ok=(@($script:Ctx.Findings | Where-Object {$_.Title -like 'Unapproved ScreenConnect instance*'}).Count -eq 1);What='service instance allowlist still distinguishes approved and unapproved instances'}
  $r+=[pscustomobject]@{Ok=(@($script:Ctx.Findings | Where-Object {$_.Title -like 'ScreenConnect activity*'}).Count -eq 1);What='independent session activity remains visible even with an approved instance'}
  $names=@('Login Data','Cookies','Network\Cookies','Web Data','Local State','logins.json','key4.db','formhistory.sqlite','sessionstore.jsonlz4')
  foreach($n in $names){foreach($tail in @('','-wal','-shm','-journal')){$r+=[pscustomobject]@{Ok=(Test-AddonSecretStore ('C:\Users\SamExample\'+$n+$tail));What=('secret-store guard excludes '+$n+$tail)}}}
  foreach($n in @('History','History-wal','places.sqlite','Security.evtx','cookie-policy.txt')){$r+=[pscustomobject]@{Ok=(-not(Test-AddonSecretStore $n));What=('ordinary source remains eligible: '+$n)}}
  foreach($n in $names){$p=Join-Path $script:fixture $n;[void](New-Item -ItemType Directory -Force (Split-Path $p -Parent));[IO.File]::WriteAllText($p,'RESTRICTED-SYNTHETIC-CANARY');Copy-Artifact $p 'forbidden'}
  $r+=[pscustomobject]@{Ok=(-not (Test-Path (Join-Path $out 'forbidden')));What='direct copy guard refuses restricted stores before reading or creating output'}
  $history=Join-Path $script:fixture 'AppData/Local/Google/Chrome/User Data/Default/History';[void](New-Item -ItemType Directory -Force (Split-Path $history -Parent));[IO.File]::WriteAllText($history,'ordinary history fixture');$before=(Get-FileHash $history).Hash
  foreach($n in @('Login Data','Cookies','Web Data','Local State')){[IO.File]::WriteAllText((Join-Path (Split-Path $history -Parent) $n),'RESTRICTED-SYNTHETIC-CANARY')}
  Get-BrowserArtifacts
  $saved=@(Get-ChildItem -LiteralPath (Join-Path $out '06_Browsers') -File -Recurse)
  $r+=[pscustomobject]@{Ok=(@($saved | Where-Object {$_.Name -eq 'History'}).Count -eq 1 -and (Get-FileHash $history).Hash -eq $before);What='real browser selection copies ordinary history and preserves the source'}
  $r+=[pscustomobject]@{Ok=(@($saved | Where-Object {Test-AddonSecretStore $_.FullName}).Count -eq 0);What='real browser selection writes no reusable authentication/autofill stores'}
  $csv=Export-Rows @($null) 'empty' 'empty.csv';$r+=[pscustomobject]@{Ok=((Get-Content -Raw $csv).Trim() -eq '"(no rows)"');What='null-only CSV export writes an explicit empty table'}
  return $r
 } $work
 foreach($row in $checks){Check $row.Ok $row.What}
 Remove-Module $mod
 # Rating and summary functions run against in-memory synthetic values only.
 $rsa=Import-Module (Join-Path $app 'addons/Modules/RsaEvidence.psm1') -PassThru -Force -DisableNameChecking
 $rsChecks=& $rsa {
  $r=@();foreach($v in @('NO BANK ACTIVITY ON THIS COMPUTER','NOT THIS COMPUTER - no network','NOT THIS COMPUTER - different network','NO BANK VISIT RETAINED','NO CONNECTION RETAINED','NETWORK CONTEXT DIFFERS')){
   $x=Get-RsDeviceRating ([pscustomobject]@{Verdict=$v;ComputerPower='unknown';ComputerNetwork='no retained network';Reason='Fixture coverage gap'})
   $r+=[pscustomobject]@{Ok=($x[0] -eq 'UNDETERMINED');What=('missing/limited evidence gives undetermined: '+$v)}
  }
  $r+=[pscustomobject]@{Ok=((Get-RsDeviceRating ([pscustomobject]@{Verdict='CONSISTENT WITH THIS COMPUTER';Reason='bank visit';ComputerPower='on';ComputerNetwork='fixture'}))[0] -eq 'POSSIBLE');What='consistent records retain association without identifying the bank device'}
  $r+=[pscustomobject]@{Ok=((Get-RsMax @('UNLIKELY','UNDETERMINED')) -eq 'UNDETERMINED');What='missing coverage cannot become a confident negative in an aggregate'}
  return $r
 }
 foreach($r in $rsChecks){Check $r.Ok $r.What};Remove-Module $rsa
 . (Join-Path $app 'V45-Rsa.ps1')
 $summary=Get-V45BottomLine ([pscustomobject]@{Questions=@([pscustomobject]@{Id='Q2';Rating='POSSIBLE'},[pscustomobject]@{Id='Q3';Rating='LIKELY'},[pscustomobject]@{Id='Q4';Rating='UNLIKELY'})})
 Check ($summary -like '*does not show the code*' -or $summary -like '*does not show the code displayed*') 'summary does not turn app input plus missing remote logs into a person/code accusation'
 Check (-not $summary.Contains('rather than taken by malware')) 'summary preserves alternative explanations'
 . (Join-Path $app 'V5-Forensic.ps1')
 $malformed=Put (Join-Path $work 'malformed.csv') ("Time,Value`r`n2025-06-02,good`r`n`"unclosed field`r`n")
 $parseError='';try{[void](Read-V5Csv $malformed {param($row) return $true})}catch{$parseError=$_.Exception.Message}
 Check ($parseError -like 'CSV parse failed near record*') 'malformed CSV is a diagnostic failure, not silently skipped into an empty/complete result'
 $empty=Join-Path $work 'empty-v5.csv';Save-V5Csv @($null) $empty
 Check ((Get-Content -Raw $empty).Trim() -eq '"(no rows)"') 'null-only forensic CSV is an explicit empty table'
 # Exercise the existing immutable-package preflight block only, without any host probes.
 $preflight=[IO.File]::ReadAllText((Join-Path $app 'Preflight.ps1'))
 $from=$preflight.IndexOf("    `$pkg=Join-Path `$Root 'PACKAGE-SHA256.json'");$to=$preflight.IndexOf('    $scripts=', $from)
 $block=[scriptblock]::Create($preflight.Substring($from,$to-$from))
 $Root=Join-Path $work 'config-fixture';$core=Put (Join-Path $Root 'core.ps1');[void](Put (Join-Path $Root 'settings.json') '{"changed":true}');[void](Put (Join-Path $Root 'addons/tools.local.json') '{"files":[]}')
 $manifest=@{'core.ps1'=(Get-FileHash $core).Hash;'settings.json'=('0'*64);'addons/tools.local.json'=('0'*64)}
 [void](Put (Join-Path $Root 'PACKAGE-SHA256.json') (ConvertTo-Json $manifest))
 $rows=New-Object 'System.Collections.Generic.List[object]';$add={param($Area,$Name,$Status,$Detail,$Affects) $rows.Add([pscustomobject]@{Status=$Status;Detail=$Detail})}
 & $block
 Check ($rows.Count -eq 1 -and $rows[0].Status -eq 'PASS') 'mutable settings and linked-tool registrations do not invalidate core package fingerprints'
 [IO.File]::WriteAllText($core,'changed core bytes');$rows.Clear();& $block
 Check ($rows.Count -eq 1 -and $rows[0].Status -eq 'FAIL') 'changed immutable program bytes still fail preflight'
 . (Join-Path $app 'V72-Components.ps1');$oldRarRoot=$env:RAR_ROOT;$env:RAR_ROOT=$Root
 function Test-TcSigner {param($Path,$Signer) return $true} # fixture-only signature outcome, never a real signature
 $tool=Put (Join-Path $Root 'addons/Tools/Example.exe') 'harmless placeholder';[void](Put (Join-Path $Root 'addons/tools.local.json') (ConvertTo-Json @{files=@(@{path='Tools/Example.exe';sha256=(Get-FileHash $tool).Hash})}))
 $linked=Test-TcLinkedTool 'Tools/Example.exe'
 Check $linked.Ok 'registered tool bytes remain subject to their own fingerprint check (signature outcome mocked)'
 [IO.File]::WriteAllText($tool,'changed bytes');$linked=Test-TcLinkedTool 'Tools/Example.exe'
 Check (-not $linked.Ok -and $linked.Why -like '*changed since*') 'changing a linked tool still fails independently of mutable registration file treatment'
 $env:RAR_ROOT=$oldRarRoot
}finally{
 $env:COMPUTERNAME=$oldHost
 if($env:TC_INCIDENT_KEEP){[void](New-Item -ItemType Directory -Force $env:TC_INCIDENT_KEEP);Copy-Item -LiteralPath $work -Destination $env:TC_INCIDENT_KEEP -Recurse}
 Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";exit $fail
