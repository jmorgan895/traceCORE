$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Case timeline in the main window, on the made-up Northwind evidence and incident trace run, with the real engine
# (sources, labels, draft, review, publish). Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcct-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$env:RAR_ROOT=$app;$env:TZ='America/New_York'
. (Join-Path $app 'V72-Diag.ps1');. (Join-Path $app 'V74-HealthUi.ps1');. (Join-Path $app 'V74-CaseTimelineUi.ps1')
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function M($s){return ((Get-UiCtCase ([pscustomobject]@{Slug=$s})).Json | ConvertFrom-Json)}
$ev=Join-Path $fx 'evidence'
try{
$l0=Get-UiCtList;Check (@($l0.Items).Count -eq 0 -and (@($l0.Zones) -join ',') -like 'Eastern,Central,Mountain,Arizona,Pacific*') 'no case timelines yet; the time zones offered'
# a 7.3 matter in Cases is not a case timeline
$mt=Join-Path $env:RAR_DATA 'Cases\Northwind-Matter';[void](New-Item -ItemType Directory -Force -Path $mt);[IO.File]::WriteAllText((Join-Path $mt 'case.json'),'{"Name":"Northwind matter","Id":"M1"}')
$bad=@(@{Name=''},@{From='2026-11-05';To='2026-11-01'},@{From='nov 1'},@{Zone='Mars'})
$want=@('Give the case a name.','The period must end on or after its start.','Choose both dates of the period.','Unknown time zone: Mars')
$got=@();foreach($b in $bad){$a=[pscustomobject]@{Name='Northwind Wire Transfer';Organization='Northwind Shelters';From='2026-11-01';To='2026-11-05';Zone='Eastern'};foreach($k in $b.Keys){$a | Add-Member -NotePropertyName $k -NotePropertyValue $b[$k] -Force};try{[void](Invoke-UiCtNew $a);$got+='(made)'}catch{$got+=$_.Exception.Message}}
Check (($got -join '|') -eq ($want -join '|')) ('wrong choices are refused with what to fix: '+($got -join ' / '))
$n=Invoke-UiCtNew ([pscustomobject]@{Name='Northwind Wire Transfer';Organization='Northwind Shelters';From='2026-11-01';To='2026-11-05';Zone='Eastern';Accounts='sam.example';Computers='WORKSTATION-01';People='Sam Example'})
$S=$n.Slug;Check ($S -eq 'Northwind-Wire-Transfer') 'a new case timeline is created in Cases'
$err='';try{[void](Invoke-UiCtNew ([pscustomobject]@{Name='Northwind Wire Transfer';From='2026-11-01';To='2026-11-05'}))}catch{$err=$_.Exception.Message};Check ($err -like 'A case called Northwind Wire Transfer already exists*') 'the same name twice is refused'
$li=@((Get-UiCtList).Items);Check ($li.Count -eq 1 -and $li[0].Slug -eq $S -and $li[0].Organization -eq 'Northwind Shelters' -and $li[0].Rows -eq 0) 'the list shows case timelines only (not the 7.3 matter)'
$err='';try{[void](Get-UiCtCase ([pscustomobject]@{Slug='..\Reports'}))}catch{$err=$_.Exception.Message};$err2='';try{[void](Get-UiCtCase ([pscustomobject]@{Slug='Northwind-Matter'}))}catch{$err2=$_.Exception.Message}
Check ($err -eq 'Not a case timeline.' -and $err2 -eq 'Case timeline not found: Northwind-Matter') 'only case timeline folders can be opened'
$m=M $S;Check ($m.Matter -eq 'Northwind Wire Transfer' -and $m.Zone -eq 'Eastern' -and $m.Accounts -eq 'sam.example' -and $m.PeriodStart -eq '2026-11-01' -and -not $m.Drafted) 'the case opens with its settings'
# sources
$sa=@(@{File='';Code='B01'},@{Code=''},@{Type='Photo'},@{Description=''})
$sw=@('Choose the file first.','Give the source a short code, for example B01 or C01.','Choose what the file is.','Say in a few words what the file is (it is printed under Sources).')
$got=@();foreach($b in $sa){$a=[pscustomobject]@{Slug=$S;File=(Join-Path $ev 'bank-signins.csv');Code='B01';Type='SignIn';Description='Bank sign-in log';Zone='Case'};foreach($k in $b.Keys){$a | Add-Member -NotePropertyName $k -NotePropertyValue $b[$k] -Force};try{[void](Invoke-UiCtAddSource $a);$got+='(added)'}catch{$got+=$_.Exception.Message}}
Check (($got -join '|') -eq ($sw -join '|')) 'a source without its file, code, kind or description is refused'
$r1=Invoke-UiCtAddSource ([pscustomobject]@{Slug=$S;File=(Join-Path $ev 'bank-signins.csv');Code='B01';Type='SignIn';Description='Bank sign-in log';Zone='Case'})
$r2=Invoke-UiCtAddSource ([pscustomobject]@{Slug=$S;File=(Join-Path $ev 'phone-calls.csv');Code='C01';Type='Call';Description='Carrier call records';Zone='Not known yet'})
$r3=Invoke-UiCtAddSource ([pscustomobject]@{Slug=$S;File=(Join-Path $ev 'statement-sam.csv');Code='S01';Type='Statement';Description='Sam''s account';Zone='Case';Person='Sam Example'})
Check ($r1.Records -eq 4 -and $r2.Records -eq 2 -and $r3.Records -eq 1 -and $r2.Message -like '*held until its time zone is set*') ('sources read: '+$r1.Message)
$err='';try{[void](Invoke-UiCtAddSource ([pscustomobject]@{Slug=$S;File=(Join-Path $ev 'bank-signins.csv');Code='B01';Type='SignIn';Description='again';Zone='Case'}))}catch{$err=$_.Exception.Message};Check ($err -eq 'Source code B01 is already used in this case.') 'a source code is used once'
$cp=Join-Path $env:RAR_DATA ('Cases\'+$S+'\sources');$h0=(Get-FileHash -LiteralPath (Join-Path $ev 'bank-signins.csv')).Hash;$h1=(Get-FileHash -LiteralPath (Join-Path $cp 'B01_bank-signins.csv')).Hash
Check ($h0 -eq $h1) 'each source is copied into the case unchanged (same SHA-256)'
$m=M $S;$c1=@($m.Sources | Where-Object {$_.Code -eq 'C01'})[0];Check (@($m.Sources).Count -eq 3 -and $c1.Held -and $c1.Zone -eq 'Not known yet' -and @($m.Held) -contains 'C01' -and @($m.Sources)[0].Zone -eq 'Case') 'a source without a time zone is held'
# collected runs
$runs=@((Get-UiCtRuns).Items);Check ($runs.Count -eq 0) 'no incident trace runs in Reports yet'
$rep=Join-Path $env:RAR_DATA 'Reports\Case_NW\IncidentTrace_WORKSTATION-01_20261125_1849';[void](New-Item -ItemType Directory -Force -Path $rep);Copy-Item -Path (Join-Path $fx 'trace-run\*') -Destination $rep -Recurse
$runs=@((Get-UiCtRuns).Items);Check ($runs.Count -eq 1 -and $runs[0].Name -eq 'IncidentTrace_WORKSTATION-01_20261125_1849') 'incident trace runs in Reports are offered'
$err='';try{[void](Invoke-UiCtAddRun ([pscustomobject]@{Slug=$S;Folder=$ev}))}catch{$err=$_.Exception.Message};Check ($err -like 'That folder is not an incident trace run*') 'a folder that is not a run is refused'
$x=Invoke-UiCtAddRun ([pscustomobject]@{Slug=$S;Folder=(Join-Path $env:RAR_DATA 'Reports\Case_NW')})
Check ($x.Computer -eq 'WORKSTATION-01' -and $x.Records -ge 1) ('a run is brought in (the folder above it works too): '+$x.Message)
# labels
$err='';try{[void](Invoke-UiCtLabels ([pscustomobject]@{Slug=$S;Rows=@([pscustomobject]@{Value='203.0.113.77';Trust='Evil'})}))}catch{$err=$_.Exception.Message};Check ($err -like 'Trust must be one of*') 'trust must be one of the five words'
[void](Invoke-UiCtLabels ([pscustomobject]@{Slug=$S;Rows=@([pscustomobject]@{Value='203.0.113.77';Type='IP';Label='Attacker IP';Trust='Attacker';Note=''},[pscustomobject]@{Value='198.51.100.20';Type='IP';Label='Office internet';Trust='Ours';Note=''},[pscustomobject]@{Value='412-555-0142';Type='Phone';Label='Fake bank caller';Trust='Attacker';Note='from C01'})}))
$m=M $S;Check (@($m.Labels).Count -eq 3 -and @($m.Labels | Where-Object {$_.Trust -eq 'Attacker'}).Count -eq 2) 'known numbers and IPs saved with their trust'
# draft
$d=Invoke-UiCtDraft ([pscustomobject]@{Slug=$S});$m=M $S;$rw=@($m.Rows)
Check ($d.Rows -ge 5 -and $m.Drafted -and $d.Message -like '*Held until their time zone is set: C01*') ('the draft is built: '+$d.Message)
$hot=@($rw | Where-Object {$_.Highlight});Check ($hot.Count -ge 2 -and @($hot)[0].Address -like 'Attacker IP*' -and @($rw)[0].Section -like 'Monday, November 2, 2026' -and @($rw)[0].T -eq '#1') 'rows from the attacker address are highlighted, by day'
$z=Invoke-UiCtSourceZone ([pscustomobject]@{Slug=$S;Code='C01';Zone='Eastern'});[void](Invoke-UiCtDraft ([pscustomobject]@{Slug=$S}));$m=M $S
Check (@($m.Held).Count -eq 0 -and $z.Message -like 'C01: times in the file are Eastern*' -and @($m.Rows | Where-Object {$_.Record -match 'Phone'}).Count -ge 1) 'once its zone is set, the held source joins the timeline'
# review
$t=@($m.Rows | Where-Object {$_.Address -like 'Attacker IP*'})[0]
$rr=Get-UiCtRow ([pscustomobject]@{Slug=$S;Id=$t.Id});Check (@($rr.Records).Count -ge 1 -and @($rr.Records)[0].Src -eq 'B01' -and @($rr.Records)[0].T -like '10:3*') 'the records behind a row, with their source'
$sv=Invoke-UiCtRow ([pscustomobject]@{Slug=$S;Id=$t.Id;Edit='Someone else signed in from the attacker address at 10:36 AM.';Out=$false})
$m=M $S;$t2=@($m.Rows | Where-Object {$_.Id -eq $t.Id})[0];Check ($t2.Edit -like 'Someone else*' -and $t2.Status -eq 'reviewed' -and -not $t2.Out) 'saving a row keeps your wording and marks it reviewed'
$o=@($m.Rows | Where-Object {-not $_.Highlight})[0];[void](Invoke-UiCtRow ([pscustomobject]@{Slug=$S;Id=$o.Id;Out=$true}));$m=M $S
Check (@($m.Rows | Where-Object {$_.Id -eq $o.Id})[0].Out -and $m.Summary.Out -eq 1 -and $m.Summary.Edited -eq 1) 'leave out a row'
$log=@(Import-Csv -LiteralPath (Join-Path $env:RAR_DATA ('Cases\'+$S+'\review-log.csv')));Check (@($log | Where-Object {$_.RowId -eq $t.Id -and $_.Field -eq 'EditedShows'}).Count -eq 1 -and @($log | Where-Object {$_.Field -eq 'Decision' -and $_.New -eq 'Out'}).Count -eq 1) 'every change is in the review log'
$err='';try{[void](Invoke-UiCtRow ([pscustomobject]@{Slug=$S;Id='Rnope';Out=$true}))}catch{$err=$_.Exception.Message};Check ($err -eq 'No row Rnope') 'an unknown row is refused'
# settings
$err='';try{[void](Invoke-UiCtSettings ([pscustomobject]@{Slug=$S;Matter='Northwind Wire Transfer';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';MainStart='2026-11-04';MainEnd='2026-11-02';Zone='Eastern'}))}catch{$err=$_.Exception.Message};Check ($err -eq 'The main period ends before it starts.') 'the main period is checked'
[void](Invoke-UiCtSettings ([pscustomobject]@{Slug=$S;Matter='Northwind Wire Transfer Matter';Organization='Northwind Shelters';Accounts='sam.example, sam@northwind.example';Computers='WORKSTATION-01';People='Sam Example';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';MainStart='2026-11-02';MainEnd='2026-11-03';Zone='Eastern';StillToObtain="Bank device detail for 203.0.113.77`nCarrier subscriber for 412-555-0142"}))
$m=M $S;Check ($m.Matter -eq 'Northwind Wire Transfer Matter' -and $m.Accounts -eq 'sam.example, sam@northwind.example' -and $m.MainStart -eq '2026-11-02' -and ($m.StillToObtain -split "`n").Count -eq 2) 'case settings saved'
# publish
$need=@($m.Rows | Where-Object {$_.NeedsReview});$err='';try{[void](Invoke-UiCtPublish ([pscustomobject]@{Slug=$S;Draft=$false}))}catch{$err=$_.Exception.Message}
Check ($need.Count -ge 1 -and $err -eq ([string]$need.Count+' rows still need review. Review them, or publish as a draft.')) ('a version cannot be published while rows need review ('+$need.Count+' new after the phone records joined)')
foreach($q in $need){[void](Invoke-UiCtRow ([pscustomobject]@{Slug=$S;Id=$q.Id}))};$m=M $S;Check ($m.Summary.NeedsReview -eq 0) 'saving a row as it is marks it reviewed'
$p=Invoke-UiCtPublish ([pscustomobject]@{Slug=$S;Draft=$false;Zone='Pacific'})
Check (@($p.ZoneCheck).Count -eq 1 -and @($p.ZoneCheck)[0].Id -eq $t.Id -and @($p.ZoneCheck)[0].Before -like '*10:36 AM*' -and @($p.ZoneCheck)[0].After -like '*7:36 AM*') 'times in your wording converted to another zone are shown for checking before publishing'
$p=Invoke-UiCtPublish ([pscustomobject]@{Slug=$S;Draft=$false;Zone='Pacific';ZoneChecked=$true})
Check ($p.Version -eq 1 -and (Test-Path -LiteralPath $p.Html) -and $p.Message -like 'Version 1 published*') ('version 1 published: '+$p.Message)
$p2=Invoke-UiCtPublish ([pscustomobject]@{Slug=$S;Draft=$true;Zone='Case'});$m=M $S;$vs=@($m.Versions)
Check ($p2.Version -eq 2 -and $vs.Count -eq 2 -and $vs[0].N -eq 2 -and $vs[0].Draft -and $vs[1].Final -and $vs[1].Zone -eq 'Pacific' -and $vs[0].Zone -eq 'Eastern' -and (Test-Path -LiteralPath $vs[1].Html)) 'every publish is a new version; earlier ones are kept'
Check (@($m.Rows | Where-Object {$_.T -match '^T\d+'}).Count -ge 4) 'published rows keep their T-numbers'
$li=@((Get-UiCtList).Items);Check ($li[0].Last.N -eq 2 -and $li[0].Rows -ge 5) 'the list shows the last version'
if($env:TC_DUMP){[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'ct-case.json'),(Get-UiCtCase ([pscustomobject]@{Slug=$S})).Json);[IO.File]::WriteAllText((Join-Path $env:TC_DUMP 'ct-row.json'),(ConvertTo-Json (Get-UiCtRow ([pscustomobject]@{Slug=$S;Id=$t.Id})) -Depth 5))}
}finally{
  if($env:TC_KEEP){"kept: $env:RAR_DATA"}else{Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
