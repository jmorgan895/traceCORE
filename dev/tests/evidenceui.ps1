$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Evidence timeline in the main window: made-up Northwind files read and built by the real evidence engine.
# Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
$app=(Resolve-Path $app).Path;$fx=(Resolve-Path $fx).Path
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcev-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$env:RAR_ROOT=$app
# the evidence worker converts the files' Eastern times to this computer's zone: make that Eastern, as on the examiner's laptop
$env:TZ='America/New_York'
. (Join-Path $app 'V72-Diag.ps1');. (Join-Path $app 'V74-HealthUi.ps1');. (Join-Path $app 'V74-EvidenceUi.ps1')
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
# the real worker, run with this PowerShell
$script:started=@();$script:procs=New-Object 'System.Collections.Generic.List[object]'
function global:Start-UiWorker {param([string]$Script,[string[]]$Arguments=@()) $script:started+=,@($Script,$Arguments);$psi=New-Object System.Diagnostics.ProcessStartInfo;$psi.FileName=(Get-Process -Id $PID).Path
    $psi.Arguments=('-NoProfile -File "'+(Join-Path $app $Script)+'" '+(($Arguments | ForEach-Object {if($_ -like '-*'){$_}else{'"'+$_+'"'}}) -join ' '));$psi.UseShellExecute=$false;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$pr=[System.Diagnostics.Process]::Start($psi);$script:procs.Add($pr);return $pr}
function Wait-Ev([string]$S){$t0=Get-Date;do{Start-Sleep -Milliseconds 300;$x=Get-UiEvidenceStatus ([pscustomobject]@{Session=$S})}while($x.State -eq 'running' -and ((Get-Date)-$t0).TotalSeconds -lt 120);return $x}
$ev=Join-Path $fx 'evidence';$case=Join-Path $env:RAR_DATA 'case';[void](New-Item -ItemType Directory -Force -Path $case)
[IO.File]::WriteAllText((Join-Path $case 'known-values.csv'),"Value,Type,Label,Trust,Note`r`n# example row`r`n198.51.100.20,IP,Office internet,Ours,`r`n")
[IO.File]::WriteAllText((Join-Path $case 'bank-sessions.csv'),"TimestampLocal,IP,Function,Network,Label,SourceScreenshot`r`n2026-10-01 09:00,198.51.100.20,Login,Office,office,old`r`n")
try{
$s0=Get-UiEvidenceSetup
Check (@($s0.Kinds).Count -eq 6 -and @($s0.Zones) -contains 'Eastern' -and @($s0.Known).Count -eq 1 -and @($s0.Known)[0].Label -eq 'Office internet' -and $null -eq $s0.Last) 'setup: what each file can be, time zones, and the drive''s known list (example rows left out)'
$g=Get-UiEvidenceGuess ([pscustomobject]@{Path=(Join-Path $ev 'phone-calls.csv')});$g2=Get-UiEvidenceGuess ([pscustomobject]@{Path=(Join-Path $ev 'bank-signins.csv')});$g3=Get-UiEvidenceGuess ([pscustomobject]@{Path=(Join-Path $ev 'statement-sam.csv')})
Check ($g.Kind -eq 'Call' -and $g2.Kind -eq 'SignIn' -and $g3.Kind -eq 'Statement' -and $g.Bytes -gt 0) 'each file''s kind is guessed from its name'
$err='';try{[void](Invoke-UiEvidenceRead ([pscustomobject]@{Case='x';Files=@()}))}catch{$err=$_.Exception.Message};Check ($err -eq 'Add at least one file.') 'reading with no files is refused'
$err='';try{[void](Invoke-UiEvidenceRead ([pscustomobject]@{Case='x';Files=@([pscustomobject]@{Path=(Join-Path $ev 'README.txt');Kind='Teapot';Zone='Eastern'})}))}catch{$err=$_.Exception.Message};Check ($err -eq 'Choose what each file is.') 'an unknown kind is refused'
$files=@([pscustomobject]@{Path=(Join-Path $ev 'bank-signins.csv');Kind='SignIn';Zone='Eastern';Engine='Auto'},[pscustomobject]@{Path=(Join-Path $ev 'phone-calls.csv');Kind='Call';Zone='Eastern';Engine='Auto'},[pscustomobject]@{Path=(Join-Path $ev 'statement-sam.csv');Kind='Statement';Zone='Eastern';Engine='Auto';Person='Sam Example'})
$st=Invoke-UiEvidenceRead ([pscustomobject]@{Case='Wire fraud';Examiner='Example Tech';Files=$files});$d=Join-Path $env:RAR_DATA ('Reports\'+$st.Session)
$h0=(Get-FileHash -LiteralPath (Join-Path $ev 'bank-signins.csv') -Algorithm SHA256).Hash
Check ($st.Session -like 'Evidence_Wire_fraud_*' -and (Test-Path -LiteralPath (Join-Path $d 'sources\bank-signins.csv')) -and $script:started[0][0] -eq 'Evidence-Run.ps1' -and ($script:started[0][1] -join ' ') -like '-SessionDir * -Extract') 'reading copies the files into a review folder and runs the evidence worker'
$x=Wait-Ev $st.Session
Check ($x.State -eq 'done' -and $x.Mode -eq 'Extract' -and $x.Text -like 'Read 3 file(s): 7 records*') ('the real engine read the files: '+$x.Text)
$R=(Get-UiEvidenceRecords ([pscustomobject]@{Session=$st.Session})).Json | ConvertFrom-Json;$rows=@($R.Rows)
Check ($rows.Count -eq 7 -and -not $R.Saved -and @($rows | Where-Object {$_.Kind -eq 'SignIn'}).Count -eq 4 -and @($rows | Where-Object {$_.Kind -eq 'Call' -and $_.Number -eq '412-555-0142'}).Count -eq 2 -and @($rows | Where-Object {$_.Kind -eq 'Statement' -and $_.Person -eq 'Sam Example'}).Count -eq 1) 'records to check: 4 sign-ins, 2 calls, 1 statement'
Check (@($R.Sources).Count -eq 3 -and @($R.Sources)[0].Sha256 -eq $h0 -and $R.Case -eq 'Wire fraud' -and @($R.Known).Count -eq 1) 'each file read is listed with its SHA-256, matching the original'
# check and edit
$rows[0].Time='2026-11-02 25:99';$rows[1].Include='no';$new=[pscustomobject]@{Id='';Include='yes';Kind='Event';Time='2026-11-02 10:20';Action='Sam typed the code into the website';SourceFile='(typed by examiner)'}
$sv=Invoke-UiEvidenceSave ([pscustomobject]@{Session=$st.Session;Rows=@($rows+$new)})
Check (-not $sv.Saved -and @($sv.Bad).Count -eq 1 -and @($sv.Bad)[0] -eq $rows[0].Id -and $sv.Message -like 'Time must be a date and time*' -and -not (Test-Path -LiteralPath (Join-Path $d 'reviewed.csv'))) 'a wrong time is refused and nothing is saved'
$rows[0].Time='2026-11-02 10:23:00';$sv=Invoke-UiEvidenceSave ([pscustomobject]@{Session=$st.Session;Rows=@($rows+$new)})
$rv=@(Import-Csv -LiteralPath (Join-Path $d 'reviewed.csv'));$exl=@(Import-Csv -LiteralPath (Join-Path $d 'extracted.csv'))
Check ($sv.Saved -and $rv.Count -eq 8 -and @($rv | Where-Object {$_.Include -eq 'no'}).Count -eq 1 -and @($rv | Where-Object {$_.Id -like 'm*' -and $_.Time -eq '2026-11-02 10:20:00'}).Count -eq 1 -and $exl.Count -eq 7 -and @($exl | Where-Object {$_.Include -eq 'no'}).Count -eq 0) 'checked records saved as reviewed.csv; extracted.csv stays as read'
Check (((Get-UiEvidenceRecords ([pscustomobject]@{Session=$st.Session})).Json | ConvertFrom-Json).Saved) 'the saved copy is what opens next time'
# picture of an OCR line
$pg=Join-Path $d 'pages';[void](New-Item -ItemType Directory -Force -Path $pg);$png=[Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAIAAAADCAYAAAC56t6BAAAAEklEQVR42mP8z8DwnwEIGGEMAEzvA/2l3BjbAAAAAElFTkSuQmCC');[IO.File]::WriteAllBytes((Join-Path $pg 'page1.png'),$png)
$pic=Get-UiEvidencePicture ([pscustomobject]@{Session=$st.Session;Image=(Join-Path $pg 'page1.png')})
Check ($pic.Width -eq 2 -and $pic.Height -eq 3 -and $pic.Data -like 'data:image/png;base64,iVBOR*') 'the picture a record was read from, with its size for outlining the line'
$err='';try{[void](Get-UiEvidencePicture ([pscustomobject]@{Session=$st.Session;Image=(Join-Path $ev 'bank-signins.csv')}))}catch{$err=$_.Exception.Message};Check ($err -eq 'The picture is not in this review folder.') 'only pictures inside the review folder can be shown'
# known numbers and IPs
$un=@((Get-UiEvidenceUnlisted ([pscustomobject]@{Session=$st.Session;Known=$R.Known})).Rows)
Check ($un.Count -eq 2 -and @($un | Where-Object {$_.Value -eq '203.0.113.77' -and $_.Type -eq 'IP'}).Count -eq 1 -and @($un | Where-Object {$_.Value -eq '412-555-0142' -and $_.Type -eq 'Phone' -and $_.Note -like 'first seen 2026-11-02 10:03:00 in phone-calls.csv'}).Count -eq 1) 'values in the records that are not in the known list (the office IP is already known)'
$kn=@($R.Known)+@([pscustomobject]@{Value='203.0.113.77';Type='IP';Label='attacker';Trust='Attacker';Note=''},[pscustomobject]@{Value='412-555-0142';Type='Phone';Label='fake bank caller';Trust='Attacker';Note='Caller ID shown as the bank'})
$ks=Invoke-UiEvidenceKnown ([pscustomobject]@{Session=$st.Session;Rows=$kn})
Check (@(Import-Csv -LiteralPath (Join-Path $d 'known-values.csv')).Count -eq 3 -and @(Import-Csv -LiteralPath (Join-Path $case 'known-values.csv') | Where-Object {$_.Value -notlike '#*'}).Count -eq 1 -and $ks.Message -eq 'Known values saved for this review.') 'known values saved for this review only'
[void](Invoke-UiEvidenceKnown ([pscustomobject]@{Rows=$kn;AsDefault=$true}))
Check (@(Import-Csv -LiteralPath (Join-Path $case 'known-values.csv')).Count -eq 3 -and @(Get-ChildItem -LiteralPath $case -Filter 'known-values.csv.*.bak').Count -eq 1) 'saved as the drive''s default list when asked, the old list kept as .bak'
# build
$err='';try{[void](Invoke-UiEvidenceBuild ([pscustomobject]@{Session=$st.Session;Window=15;Folders=@('..\..\Windows')}))}catch{$err=$_.Exception.Message};Check ($err -like 'Computer records come only from*') 'computer records only from this drive''s Reports'
[void](Invoke-UiEvidenceBuild ([pscustomobject]@{Session=$st.Session;Window=20}));$x=Wait-Ev $st.Session
$sj=[IO.File]::ReadAllText((Join-Path $d 'session.json')) | ConvertFrom-Json
Check ($x.State -eq 'done' -and $x.Mode -eq 'Build' -and $sj.WindowMinutes -eq 20) ('the real engine built the timeline: '+$x.Text)
$T=(Get-UiEvidenceResult ([pscustomobject]@{Session=$st.Session})).Json | ConvertFrom-Json;$tr=@($T.Rows)
Check ($tr.Count -eq 7 -and @($tr | Where-Object {$_.Value -eq '203.0.113.77' -and $_.Label -eq 'attacker'}).Count -ge 1 -and @($tr | Where-Object {$_.Value -eq '412-555-0142' -and $_.Label -eq 'fake bank caller'}).Count -eq 2 -and @($tr | Where-Object {$_.What -like '*typed the code*'}).Count -eq 1 -and -not @($tr | Where-Object {$_.Time -eq '2026-11-02 10:36:00'}).Count) ('combined timeline: checked records only, labelled from the known list ('+$tr.Count+' rows)')
Check ((Test-Path -LiteralPath $T.Pdf) -and (Test-Path -LiteralPath $T.Html) -and (Test-Path -LiteralPath (Join-Path $T.Folder 'SHA256-results.csv')) -and $T.Summary -like '*sign-ins*') 'the PDF, the report and their fingerprints'
# use in the incident trace
$tc=Invoke-UiEvidenceToCase ([pscustomobject]@{Session=$st.Session});$bs=@(Import-Csv -LiteralPath (Join-Path $case 'bank-sessions.csv'))
Check ($tc.Message -like 'Written for the incident trace: bank-sessions.csv (3 sign-ins), statements.csv (1 statements)*' -and $bs.Count -eq 3 -and @(Get-ChildItem -LiteralPath $case -Filter 'bank-sessions.csv.*.bak').Count -eq 1 -and @($bs | Where-Object {$_.IP -eq '203.0.113.77' -and $_.Label -eq 'attacker'}).Count -eq 1) ('use in the incident trace: '+$tc.Message)
Check ((Get-UiEvidenceSetup).Last.Session -eq $st.Session -and (Get-UiEvidenceSetup).Last.Built) 'the review is offered again from the start screen'
if($env:TC_DUMP){[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'ev-records.json'),(Get-UiEvidenceRecords ([pscustomobject]@{Session=$st.Session})).Json);[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'ev-result.json'),(Get-UiEvidenceResult ([pscustomobject]@{Session=$st.Session})).Json)}
}finally{
  foreach($p in $script:procs){try{if(-not $p.HasExited){$p.Kill()}}catch{}}
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
