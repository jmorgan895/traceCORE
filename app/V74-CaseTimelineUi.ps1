# traceCORE 7.4 - Case timeline in the main window.
#
# The engine is unchanged: a case timeline is a folder Cases\<slug>\ made by V72-Case.ps1 (case.json, sources.json,
# copies of every imported file, labels.csv, records.csv), drafted by V72-Draft.ps1 (rows.csv), reviewed with
# V72-Review.ps1 (review-log.csv, every change logged) and published by V72-Publish.ps1 (published\v<n>_<date>\,
# never overwritten). This file lists and opens those folders and calls the same functions, for the screen.
# Case-Timeline.ps1 stays as the classic window. Needs V74-HealthUi.ps1 (shared helpers).

$script:TcCtHere=$(if($PSScriptRoot){$PSScriptRoot}else{[IO.Path]::GetDirectoryName($PSCommandPath)})
foreach($f in 'V7-Evidence.ps1','V72-Case.ps1','V72-Pack.ps1','V72-Draft.ps1','V72-Review.ps1','Pdf-Writer.ps1','V72-Publish.ps1'){
    $p=Join-Path $script:TcCtHere $f
    if(Test-Path -LiteralPath $p){. $p}
}
$script:TcCtZones=[ordered]@{Eastern='Eastern Standard Time';Central='Central Standard Time';Mountain='Mountain Standard Time';Arizona='US Mountain Standard Time';Pacific='Pacific Standard Time';Alaska='Alaskan Standard Time';Hawaii='Hawaiian Standard Time';UTC='UTC'}
$script:TcCtTrust=@('Unknown','Ours','Trusted','Suspicious','Attacker')

function Get-TcCtAppRoot {if($env:RAR_ROOT -and (Test-Path -LiteralPath $env:RAR_ROOT)){return $env:RAR_ROOT};return $script:TcCtHere}
function Get-TcCtRoot {return (Join-Path (Get-TcHcDataRoot) 'Cases')}
function Test-TcCtFolder {
    # A case timeline folder (V72-Case), not a 7.3 matter: its case.json has the matching settings and records.csv exists.
    param([string]$Dir)
    $j=Read-TcHcJson (Join-Path $Dir 'case.json');if($null -eq $j){return $false}
    return ($null -ne $j.PSObject.Properties['MatchMinutes']) -and (Test-Path -LiteralPath (Join-Path $Dir 'records.csv'))
}
function Get-TcCtCase {
    param([string]$Slug)
    if(-not $Slug -or $Slug -match '[\\/]|\.\.'){throw 'Not a case timeline.'}
    $d=Join-Path (Get-TcCtRoot) $Slug
    if(-not (Test-TcCtFolder $d)){throw ('Case timeline not found: '+$Slug)}
    return (Get-RcCase $d)
}
function Get-TcCtZoneWord {param([string]$Id) foreach($k in $script:TcCtZones.Keys){if($script:TcCtZones[$k] -eq $Id){return $k}};if($Id){return $Id};return 'Eastern'}
function ConvertTo-TcCtZoneId {
    param([string]$Word)
    if(-not $Word){return 'Eastern Standard Time'}
    if($script:TcCtZones.Contains($Word)){return $script:TcCtZones[$Word]}
    foreach($v in $script:TcCtZones.Values){if($v -eq $Word){return $v}}
    throw ('Unknown time zone: '+$Word)
}
function Test-TcCtDate {param([string]$S) $d=[datetime]::MinValue;return [datetime]::TryParseExact($S,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture,'None',[ref]$d)}
function Split-TcCtList {param([string]$T) return @(([string]$T) -split '\s*[,;\r\n]+\s*' | ForEach-Object {$_.Trim()} | Where-Object {$_})}
function Get-TcCtVersions {
    param($Case)
    $pub=Join-Path $Case.Path 'published';$out=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-ChildItem -LiteralPath $pub -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '^v\d+_'})){
        $j=Read-TcHcJson (Join-Path $d.FullName 'publish.json');if($null -eq $j){continue}
        $pdf=@(Get-ChildItem -LiteralPath $d.FullName -Filter '*.pdf' -File -ErrorAction SilentlyContinue | Select-Object -First 1);$html=@(Get-ChildItem -LiteralPath $d.FullName -Filter '*.html' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
        $rf=@(Get-ChildItem -LiteralPath $d.FullName -Filter '*-rows.csv' -File -ErrorAction SilentlyContinue | Select-Object -First 1);$n=0;if($rf.Count){$n=@(Import-Csv -LiteralPath $rf[0].FullName).Count}
        $out.Add([pscustomobject]@{N=[int](Get-TcHcP $j 'Version' 0);Status=[string](Get-TcHcP $j 'Status' '');Final=[bool](Get-TcHcP $j 'Final' $false);Draft=[bool](Get-TcHcP $j 'Draft' $false);Zone=[string](Get-TcHcP $j 'Zone' '')
            By=[string](Get-TcHcP $j 'PublishedBy' '');When=[string](Get-TcHcP $j 'Published' '');Rows=$n;Pdf=$(if($pdf.Count){$pdf[0].FullName}else{''});Html=$(if($html.Count){$html[0].FullName}else{''});Folder=$d.FullName})}
    return @($out.ToArray() | Sort-Object N -Descending)
}
function Get-TcCtTNumbers {
    param($Case)
    $m=@{};$p=Join-Path $Case.Path 'numbers.csv'
    if(Test-Path -LiteralPath $p){foreach($n in @(Import-Csv -LiteralPath $p)){$m[[string]$n.RowId]=[string]$n.TNumber}}
    return $m
}

function Get-UiCtList {
    # The case timelines on this drive, newest first.
    $root=Get-TcCtRoot;$out=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)){
        if(-not (Test-TcCtFolder $d.FullName)){continue}
        try{
            $c=Get-RcCase $d.FullName;$rows=@(Get-RcRows $c);$need=@($rows | Where-Object {Test-RcNeedsReview $_}).Count;$v=@(Get-TcCtVersions $c)
            $out.Add([pscustomobject]@{Slug=$d.Name;Name=[string](Get-RcProp $c 'Matter' $c.Name);Organization=[string](Get-RcProp $c 'Organization' '');Sources=@(Get-RcSources $c).Count;Rows=$rows.Count;NeedsReview=$need
                Last=$(if($v.Count){[pscustomobject]@{N=$v[0].N;Status=$v[0].Status;When=$v[0].When}}else{$null})})
        }catch{}
    }
    return [pscustomobject]@{Items=$out.ToArray();Zones=@($script:TcCtZones.Keys)}
}
function Invoke-UiCtNew {
    # A: Name, Organization, From, To (yyyy-MM-dd), Zone (Eastern ...), Accounts, Computers, People (comma separated).
    param($A)
    $name=([string](Get-TcHcP $A 'Name' '')).Trim();if(-not $name){throw 'Give the case a name.'}
    if($name.Length -gt 120){throw 'The case name is too long.'}
    $from=[string](Get-TcHcP $A 'From' '');$to=[string](Get-TcHcP $A 'To' '')
    if(-not (Test-TcCtDate $from) -or -not (Test-TcCtDate $to)){throw 'Choose both dates of the period.'}
    if($to -lt $from){throw 'The period must end on or after its start.'}
    $zone=ConvertTo-TcCtZoneId ([string](Get-TcHcP $A 'Zone' 'Eastern'))
    $root=Get-TcCtRoot;[void](New-Item -ItemType Directory -Force -Path $root)
    if(Test-Path -LiteralPath (Join-Path $root (Get-RcSlug $name))){throw ('A case called '+$name+' already exists on this drive. Open it, or choose another name.')}
    $c=New-RcCase -Root (Get-TcHcDataRoot) -Name $name -Organization ([string](Get-TcHcP $A 'Organization' '')).Trim() -Accounts (Split-TcCtList ([string](Get-TcHcP $A 'Accounts' ''))) -Computers (Split-TcCtList ([string](Get-TcHcP $A 'Computers' ''))) -People (Split-TcCtList ([string](Get-TcHcP $A 'People' ''))) -PeriodStart $from -PeriodEnd $to -TimeZone $zone
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'CaseTimeline' ('Case timeline created: '+$c.Path)}
    return [pscustomobject]@{Slug=(Split-Path -Leaf $c.Path)}
}
function Get-TcCtModel {
    param($Case)
    $tz=Get-TcCtZoneWord ([string](Get-RcProp $Case 'TimeZone' ''))
    $held=@{};foreach($h in @(Get-RcHeldSources $Case)){$held[[string]$h.Code]=1}
    $sources=@(Get-RcSources $Case | ForEach-Object {$z=[string](Get-RcProp $_ 'Zone' '')
        $zw=$(if($held.ContainsKey([string]$_.Code)){'Not known yet'}elseif(-not $z -or $z -match '^(?i)(case|local)$'){'Case'}else{$z})
        [pscustomobject]@{Code=[string]$_.Code;Type=[string]$_.Type;Description=[string]$_.Description;Zone=$zw;Held=$held.ContainsKey([string]$_.Code);Records=[int](Get-RcProp $_ 'Records' 0);NeedsChecking=[int](Get-RcProp $_ 'NeedsChecking' 0);File=[string]$_.File;Person=[string](Get-RcProp $_ 'Person' '')}})
    $runs=@(Get-ChildItem -LiteralPath (Join-Path $Case.Path 'collected') -Directory -ErrorAction SilentlyContinue | ForEach-Object {$j=Read-TcHcJson (Join-Path $_.FullName 'collection.json');if($null -ne $j){[pscustomobject]@{Computer=[string](Get-TcHcP $j 'Computer' '');Run=[string](Get-TcHcP $j 'Run' $_.Name);Records=[int](Get-TcHcP $j 'Records' 0)}}})
    $labels=@(Get-RcLabels $Case | ForEach-Object {[pscustomobject]@{Value=[string]$_.Value;Type=[string]$_.Type;Label=[string]$_.Label;Trust=$(if([string]$_.Trust){[string]$_.Trust}else{'Unknown'});Note=[string]$_.Note}})
    $tn=Get-TcCtTNumbers $Case;$i=0
    $rows=@(Get-RcRows $Case | ForEach-Object {$i++
        [pscustomobject]@{Id=[string]$_.RowId;T=$(if($tn.ContainsKey([string]$_.RowId)){$tn[[string]$_.RowId]}else{'#'+$i});Day=[string]$_.Day;Section=[string]$_.Section;Time=[string]$_.TimeText;Record=[string]$_.Record;Address=[string]$_.Address
            Draft=[string]$_.Shows;Edit=[string]$_.EditedShows;Out=([string]$_.Decision -eq 'Out');Status=[string]$_.Status;Highlight=([string]$_.Highlight -eq 'yes');Notes=[string]$_.Notes;NeedsReview=[bool](Test-RcNeedsReview $_)}})
    $sum=Get-RcReviewSummary $Case
    return [pscustomobject]@{Slug=(Split-Path -Leaf $Case.Path);Name=[string]$Case.Name;Matter=[string](Get-RcProp $Case 'Matter' $Case.Name);Organization=[string](Get-RcProp $Case 'Organization' '')
        Accounts=(@(Get-RcProp $Case.Subject 'Accounts' @()) -join ', ');Computers=(@(Get-RcProp $Case.Subject 'Computers' @()) -join ', ');People=(@(Get-RcProp $Case.Subject 'People' @()) -join ', ')
        PeriodStart=[string](Get-RcProp $Case 'PeriodStart' '');PeriodEnd=[string](Get-RcProp $Case 'PeriodEnd' '');MainStart=[string](Get-RcProp $Case 'MainStart' (Get-RcProp $Case 'PeriodStart' ''));MainEnd=[string](Get-RcProp $Case 'MainEnd' (Get-RcProp $Case 'PeriodEnd' ''))
        Zone=$tz;Status=[string](Get-RcProp $Case 'Status' '');StillToObtain=(@(Get-RcProp $Case 'StillToObtain' @()) -join "`n")
        Sources=$sources;Runs=$runs;Labels=$labels;Rows=$rows;Drafted=(Test-Path -LiteralPath (Join-Path $Case.Path 'rows.csv'))
        Summary=[pscustomobject]@{Rows=$sum.Rows;Kept=$sum.Kept;Out=$sum.Out;NeedsReview=$sum.NeedsReview;Edited=$sum.Edited;Highlighted=$sum.Highlighted}
        Held=@($held.Keys);Versions=@(Get-TcCtVersions $Case);Folder=$Case.Path;Zones=@($script:TcCtZones.Keys)}
}
function Get-UiCtCase {param($A) return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-TcCtModel (Get-TcCtCase ([string](Get-TcHcP $A 'Slug' '')))) -Depth 6)}}
function Invoke-UiCtSettings {
    # A: Slug, Matter, Organization, Accounts, Computers, People, PeriodStart, PeriodEnd, MainStart, MainEnd, Zone, StillToObtain.
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''))
    $ps=[string](Get-TcHcP $A 'PeriodStart' $c.PeriodStart);$pe=[string](Get-TcHcP $A 'PeriodEnd' $c.PeriodEnd);$ms=[string](Get-TcHcP $A 'MainStart' $ps);$me=[string](Get-TcHcP $A 'MainEnd' $pe)
    foreach($d in $ps,$pe,$ms,$me){if(-not (Test-TcCtDate $d)){throw 'Dates must look like 2026-11-02.'}}
    if($pe -lt $ps){throw 'The period ends before it starts.'}
    if($me -lt $ms){throw 'The main period ends before it starts.'}
    $m=([string](Get-TcHcP $A 'Matter' $c.Matter)).Trim();if(-not $m){throw 'The timeline needs a title.'}
    $c.Matter=$m;$c.Organization=([string](Get-TcHcP $A 'Organization' $c.Organization)).Trim()
    $c.Subject=[pscustomobject]@{Accounts=@(Split-TcCtList ([string](Get-TcHcP $A 'Accounts' '')));Computers=@(Split-TcCtList ([string](Get-TcHcP $A 'Computers' '')));People=@(Split-TcCtList ([string](Get-TcHcP $A 'People' '')))}
    $c.TimeZone=ConvertTo-TcCtZoneId ([string](Get-TcHcP $A 'Zone' 'Eastern'))
    $c.StillToObtain=@(([string](Get-TcHcP $A 'StillToObtain' '')) -split "`r?`n" | ForEach-Object {$_.Trim()} | Where-Object {$_})
    foreach($k in @(@('PeriodStart',$ps),@('PeriodEnd',$pe),@('MainStart',$ms),@('MainEnd',$me))){$c | Add-Member -NotePropertyName $k[0] -NotePropertyValue $k[1] -Force}
    Save-RcCase $c;Add-RcLog $c.Path 'case' 'Case settings saved'
    return [pscustomobject]@{Message='Case settings saved.'}
}
function Invoke-UiCtAddSource {
    # A: Slug, File, Code, Type (SignIn, Call, Document, Statement, Known, Event), Description, Zone (Case, Eastern ..., Not known yet), Person.
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''))
    $file=[string](Get-TcHcP $A 'File' '');if(-not $file -or -not (Test-Path -LiteralPath $file -PathType Leaf)){throw 'Choose the file first.'}
    $code=([string](Get-TcHcP $A 'Code' '')).Trim();if(-not $code){throw 'Give the source a short code, for example B01 or C01.'}
    if($code.Length -gt 24){throw 'Keep the code short (24 characters at most).'}
    $type=[string](Get-TcHcP $A 'Type' '');if(-not $script:RcSourceTypes.Contains($type)){throw 'Choose what the file is.'}
    $desc=([string](Get-TcHcP $A 'Description' '')).Trim();if(-not $desc){throw 'Say in a few words what the file is (it is printed under Sources).'}
    $zone=[string](Get-TcHcP $A 'Zone' 'Case');if($zone -match '^(?i)not known yet$'){$zone='Unknown'}
    if($zone -ne 'Unknown' -and $null -eq (Resolve-RcZone $c $zone)){throw ('Unknown time zone: '+$zone)}
    $s=Add-RcSource $c $file $code $type $desc -Zone $zone -Person ([string](Get-TcHcP $A 'Person' '')).Trim()
    $r=@();$err=''
    try{$r=@(Import-RcSource $c $s.Code)}catch{$err=$_.Exception.Message}
    try{[void](Update-RcRecords $c)}catch{}
    $need=@($r | Where-Object {[string](Get-RcProp $_ 'Checked' '') -ne 'yes'}).Count
    $msg=$(if($err){$code+' was added and fingerprinted, but could not be read: '+$err}else{$code+': '+$r.Count+' records read'+$(if($zone -eq 'Unknown'){', held until its time zone is set'}else{''})+'. Update the draft to see them in the rows.'})
    return [pscustomobject]@{Code=$code;Records=$r.Count;NeedsChecking=$need;Message=$msg}
}
function Invoke-UiCtReread {
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''));$code=[string](Get-TcHcP $A 'Code' '')
    if(-not @(Get-RcSources $c | Where-Object {$_.Code -eq $code}).Count){throw ('No source '+$code)}
    $n=@(Import-RcSource $c $code).Count;[void](Update-RcRecords $c)
    return [pscustomobject]@{Message=($code+' read again: '+$n+' records. The copy in the case was read; the original was not touched.')}
}
function Invoke-UiCtSourceZone {
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''));$code=[string](Get-TcHcP $A 'Code' '');$z=[string](Get-TcHcP $A 'Zone' '')
    if($z -eq 'Case'){$z='Case'}
    $n=Set-RcSourceZone $c $code $z
    $held=($z -match '^(?i)(unknown|not known yet)$')
    return [pscustomobject]@{Message=($code+': times in the file are '+$(if($held){'not known yet. Its records are held out of the timeline until a zone is set.'}else{$z+'. The file was not changed; its '+$n+' records were read again. Update the draft to see the change.'}))}
}
function Get-UiCtRuns {
    # Incident trace runs in Reports that can be brought into a case (loose or packed).
    $rep=Get-TcHcReports;$out=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-ChildItem -LiteralPath $rep -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -notlike '_*'} | Sort-Object LastWriteTime -Descending)){
        $cands=@($d) + @(Get-ChildItem -LiteralPath $d.FullName -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -like 'IncidentTrace_*' -or $_.Name -like 'RemoteAccess_*'})
        foreach($x in $cands){if(Test-TcRunFolder $x.FullName){$out.Add([pscustomobject]@{Name=$x.Name;Path=$x.FullName;When=$x.LastWriteTime.ToString('MMM d',[Globalization.CultureInfo]::InvariantCulture)});break}}
        if($out.Count -ge 30){break}
    }
    return [pscustomobject]@{Items=$out.ToArray()}
}
function Invoke-UiCtAddRun {
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''));$run=[string](Get-TcHcP $A 'Folder' '')
    if(-not $run -or -not (Test-Path -LiteralPath $run -PathType Container)){throw 'Choose the incident trace folder.'}
    if(-not (Test-Path -LiteralPath (Join-Path $run 'events.csv'))){$inner=@(Get-ChildItem -LiteralPath $run -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -like 'IncidentTrace_*' -or $_.Name -like 'RemoteAccess_*'});if($inner.Count){$run=$inner[0].FullName}}
    if(-not (Test-TcRunFolder $run)){throw 'That folder is not an incident trace run (no events.csv, loose or in Evidence-*.zip).'}
    $x=Import-RcCaseReviewRun $c $run;[void](Update-RcRecords $c)
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'CaseTimeline' ('Collection run added: '+$run) @{Records=$x.Records}}
    $failed=@($x.Parts | Where-Object {[string]$_.Records -like 'failed*'} | ForEach-Object {$_.Part})
    return [pscustomobject]@{Computer=$x.Computer;Records=$x.Records;Key=$x.Key;Message=($x.Computer+': '+$x.Records+' records in the case period, '+$x.Key+' key events.'+$(if($failed.Count){' Not read: '+($failed -join ', ')+'.'}else{''})+' Your edits, Keep/Leave out choices and approved links are kept when you update the draft.')}
}
function Invoke-UiCtLabels {
    # A: Slug, Rows [{Value, Type, Label, Trust, Note}]. Definitions already written are kept.
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''))
    $old=@{};foreach($l in @(Get-RcLabels $c)){$old[[string]$l.Value]=$l}
    $rows=New-Object 'System.Collections.Generic.List[object]';$seen=@{}
    foreach($x in @(Get-TcHcP $A 'Rows' @())){if($null -eq $x){continue}
        $v=([string](Get-TcHcP $x 'Value' '')).Trim();if(-not $v){continue};if($seen.ContainsKey($v)){throw ($v+' is listed twice.')};$seen[$v]=1
        $t=[string](Get-TcHcP $x 'Trust' 'Unknown');if($t -notin $script:TcCtTrust){throw ('Trust must be one of: '+($script:TcCtTrust -join ', ')+'.')}
        $def=$(if($old.ContainsKey($v)){[string]$old[$v].Definition}else{''})
        $rows.Add([pscustomobject]@{Value=$v;Type=[string](Get-TcHcP $x 'Type' '');Label=([string](Get-TcHcP $x 'Label' '')).Trim();Trust=$t;Definition=$def;Note=([string](Get-TcHcP $x 'Note' '')).Trim()})}
    Save-RcCsv $rows.ToArray() (Join-Path $c.Path 'labels.csv') $script:RcLabelColumns
    Add-RcLog $c.Path 'labels' ('Known numbers and IPs saved: '+$rows.Count)
    return [pscustomobject]@{Rows=$rows.Count;Message='Known numbers and IPs saved. Update the draft to use the new labels.'}
}
function Invoke-UiCtDraft {
    # Merges the records and drafts the rows again. Decisions and edits stay on rows whose ID is unchanged.
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''))
    [void](Update-RcRecords $c);$r=@(Invoke-RcDraft $c);$s=Get-RcReviewSummary $c
    $held=@(Get-RcHeldSources $c | ForEach-Object {$_.Code})
    return [pscustomobject]@{Rows=$r.Count;NeedsReview=$s.NeedsReview;Message=('Draft updated: '+$r.Count+' rows, '+$s.NeedsReview+' need review.'+$(if($held.Count){' Held until their time zone is set: '+($held -join ', ')+'.'}else{''}))}
}
function Get-UiCtRow {
    # The records behind one row and any proposed link waiting for approval.
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''));$id=[string](Get-TcHcP $A 'Id' '')
    $row=@(Get-RcRows $c | Where-Object {$_.RowId -eq $id});if(-not $row.Count){throw ('No row '+$id)}
    $recs=@(Get-RcRowRecords $c $row[0] | ForEach-Object {$t=[string]$_.Start;$what=@([string]$_.Action,[string]$_.Detail,[string]$_.Address) | Where-Object {$_}
        [pscustomobject]@{T=($t -replace '^\d{4}-\d\d-\d\d ','');Src=[string]$_.SourceCode;Text=(($what -join ' ' + [char]0x00B7 + ' ') -replace '\s+',' ').Trim();Ref=[string]$_.SourceRef}})
    $link=$null
    foreach($sid in @(([string]$row[0].RecordIds) -split ' ' | Where-Object {$_})){$l=@(Get-RcProposedLink $c $sid);if($l.Count -and [string]$l[0].Approved -ne 'yes'){$link=[pscustomobject]@{StatementId=$sid;Minutes=[string]$l[0].Minutes;Statement=[string]$l[0].Statement};break}}
    return [pscustomobject]@{Id=$id;Records=$recs;Link=$link;Note=[string]$row[0].ExaminerNote}
}
function Invoke-UiCtRow {
    # A: Slug, Id, Edit (empty = the tool's draft), Out (bool). Saving marks the row reviewed; every change is logged.
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''));$id=[string](Get-TcHcP $A 'Id' '')
    $ch=@{}
    if($A.PSObject.Properties['Edit']){$ch['EditedShows']=([string]$A.Edit).Trim()}
    if($A.PSObject.Properties['Out']){$ch['Decision']=$(if([bool]$A.Out){'Out'}else{'Keep'})}
    if($A.PSObject.Properties['Note']){$ch['ExaminerNote']=([string]$A.Note).Trim()}
    $r=Set-RcRow $c $id $ch
    if([string]$r.Status -in 'new','changed','no longer supported','draft'){$r=Set-RcRow $c $id @{Status='reviewed'}}
    return [pscustomobject]@{Id=$id;Status=[string]$r.Status;Message=($id+' saved and marked reviewed.')}
}
function Invoke-UiCtLink {
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''))
    Approve-RcLink $c ([string](Get-TcHcP $A 'StatementId' '')) ([bool](Get-TcHcP $A 'Approve' $true))
    $id=[string](Get-TcHcP $A 'Id' '');if($id){[void](Set-RcRow $c $id @{Status='reviewed'})}
    [void](Update-RcRecords $c);[void](Invoke-RcDraft $c)
    return [pscustomobject]@{Message=$(if([bool](Get-TcHcP $A 'Approve' $true)){'Link approved; the note says the time was corrected from the record. The draft was updated.'}else{'Link turned down. The draft was updated.'})}
}
function Invoke-UiCtPublish {
    # A: Slug, Draft (bool), Zone (Case, Eastern ...), ZoneChecked (bool). A new version every time; nothing is overwritten.
    # Rows you edited whose times would be converted come back as ZoneCheck for the examiner to confirm first.
    param($A)
    $c=Get-TcCtCase ([string](Get-TcHcP $A 'Slug' ''));$draft=[bool](Get-TcHcP $A 'Draft' $false)
    $z=[string](Get-TcHcP $A 'Zone' '');if($z -eq 'Case'){$z=''}
    try{$v=$(if($draft){Publish-RcTimeline $c -AsDraft -Root (Get-TcCtAppRoot) -Zone $z}else{Publish-RcTimeline $c -Final -Root (Get-TcCtAppRoot) -Zone $z -ZoneChecked:([bool](Get-TcHcP $A 'ZoneChecked' $false))})}
    catch{
        $m=[string]$_.Exception.Message
        if($m -like 'ZONECHECK:*'){$tn=Get-TcCtTNumbers $c;$rows=@(Get-RcRows $c)
            $list=@((($m -split ': ',3)[2]) -split ' \|\| ' | ForEach-Object {if($_ -match '^(\S+) "(.*)"$'){$rid=$Matches[1];$after=$Matches[2];$rw=@($rows | Where-Object {$_.RowId -eq $rid})
                [pscustomobject]@{Id=$rid;T=$(if($tn.ContainsKey($rid)){$tn[$rid]}else{$rid});Before=$(if($rw.Count){[string]$rw[0].EditedShows}else{''});After=$after}}})
            return [pscustomobject]@{ZoneCheck=$list;Message=''}}
        throw
    }
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'CaseTimeline' ('Timeline published: v'+$v.Version+' '+$v.Folder) @{Rows=$v.Rows;How=$v.How}}
    return [pscustomobject]@{ZoneCheck=@();Version=$v.Version;Pdf=$v.Pdf;Html=$v.Html;Folder=$v.Folder;Message=('Version '+$v.Version+$(if($draft){' (draft)'}else{''})+' published: '+$v.Rows+' rows. Earlier versions are kept as they were.')}
}
