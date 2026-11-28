# traceCORE 7.4 - Computer usage timeline in the main window.
#
# The timeline itself is unchanged: Usage-Run.ps1 runs V6-Usage / V6-Usage-Report / V7-Usage-Summary in a hidden
# worker, read only, and writes Reports\Usage_<computer>_<user>_<time>\ (request.json, progress.json, run-log.txt,
# days.csv, websites.csv, programs.csv, searches.csv, claimed-schedule-compared.csv, summary.json, the HTML and PDF
# report and SHA256-results.csv). This file only starts and stops that worker and reads what it writes, for the screen.
# Needs V74-HealthUi.ps1 (shared helpers).

$script:TcUsSteps=[ordered]@{2='Checking helper programs';8='Reading sign-in, lock and sleep records';25='Reading the Windows app-usage database (SRUM)';55='Reading browser history';70='Working out time per program and website';82='Writing the report';92='Writing the PDF summary';97='Fingerprinting the results'}

function Get-TcUsDir {
    param([string]$Run)
    if(-not $Run -or $Run -match '[\\/]|\.\.' -or $Run -notlike 'Usage_*'){throw 'Not a usage timeline.'}
    $d=Join-Path (Get-TcHcReports) $Run
    if(-not (Test-Path -LiteralPath (Join-Path $d 'request.json'))){throw ('Usage timeline not found: '+$Run)}
    return $d
}
function Get-TcUsRuns {
    $rep=Get-TcHcReports;if(-not (Test-Path -LiteralPath $rep)){return @()}
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-ChildItem -LiteralPath $rep -Directory -Filter 'Usage_*' -ErrorAction SilentlyContinue | Sort-Object CreationTime,Name -Descending)){
        $pr=Read-TcHcJson (Join-Path $d.FullName 'progress.json');$w=Read-TcHcJson (Join-Path $d.FullName 'worker.json')
        $state=$(if($null -eq $pr){if($null -ne $w -and (Test-TcHcPidAlive ([int](Get-TcHcP $w 'Pid' 0)))){'running'}elseif(Test-Path -LiteralPath (Join-Path $d.FullName 'days.csv')){'done'}else{'failed'}}
            elseif([bool](Get-TcHcP $pr 'Done' $false)){if([string](Get-TcHcP $pr 'Error' '')){'stopped'}else{'done'}}
            elseif($null -ne $w -and -not (Test-TcHcPidAlive ([int](Get-TcHcP $w 'Pid' 0)))){'failed'}else{'running'})
        $rq=Read-TcHcJson (Join-Path $d.FullName 'request.json')
        $out.Add([pscustomobject]@{Run=$d.Name;Path=$d.FullName;State=$state;User=((@(Get-TcHcP $rq 'Profiles' @())) -join ', ');When=$d.CreationTime.ToString('MMM d',[Globalization.CultureInfo]::InvariantCulture)})}
    return $out.ToArray()
}
function Get-TcUsProfiles {
    # Windows users with a profile on this computer, newest sign-in first (Windows only; empty elsewhere).
    $list=New-Object 'System.Collections.Generic.List[object]'
    if($env:OS -ne 'Windows_NT'){return @()}
    foreach($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)){
        if($k.PSChildName -notmatch '^S-1-(5-21|12-1)-'){continue}
        $path=[string](Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath;if($path){$path=[Environment]::ExpandEnvironmentVariables($path)}
        if(-not $path -or -not (Test-Path -LiteralPath $path)){continue}
        $last='';$nt=Join-Path $path 'NTUSER.DAT';try{if(Test-Path -LiteralPath $nt){$last=(Get-Item -LiteralPath $nt -Force).LastWriteTime.ToString('yyyy-MM-dd')}}catch{}
        $list.Add([pscustomobject]@{Name=(Split-Path $path -Leaf);LastSignIn=$last})}
    return @($list.ToArray() | Sort-Object LastSignIn -Descending)
}
function Get-UiUsageSetup {
    $runs=@(Get-TcUsRuns);$last=@($runs | Where-Object {$_.State -eq 'done'} | Select-Object -First 1);$run=@($runs | Where-Object {$_.State -eq 'running'} | Select-Object -First 1)
    $users=@(Get-TcUsProfiles)
    return [pscustomobject]@{Computer=[string]$env:COMPUTERNAME;Users=$users;Last=$(if($last.Count){[pscustomobject]@{Run=$last[0].Run;User=$last[0].User;When=$last[0].When}}else{$null});Running=$(if($run.Count){$run[0].Run}else{''})}
}
function ConvertFrom-TcUsClock {
    # '8:00 AM', '4:30 PM', '17:00' -> 'HH:mm', or '' when it is not a time.
    param([string]$T)
    $v=[datetime]::MinValue;foreach($f in @('h:mm tt','h:mmtt','H:mm','h tt','htt')){if([datetime]::TryParseExact($T.Trim().ToUpperInvariant(),$f,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AllowWhiteSpaces,[ref]$v)){return $v.ToString('HH:mm')}}
    return ''
}
function Invoke-UiUsageStart {
    # Starts a usage timeline with the technician's choices. Read only.
    param($A)
    $user=([string](Get-TcHcP $A 'User' '')).Trim();if(-not $user){throw 'Choose a Windows user.'}
    if($user -match '[\\/:*?"<>|]'){throw 'Not a Windows user name.'}
    if(@(Get-TcUsRuns | Where-Object {$_.State -eq 'running'}).Count){throw 'A usage timeline is already being built. Wait for it, or stop it first.'}
    $inv=[Globalization.CultureInfo]::InvariantCulture;$s=[datetime]::MinValue;$e=[datetime]::MinValue
    if(-not [datetime]::TryParseExact([string](Get-TcHcP $A 'From' ''),'yyyy-MM-dd',$inv,'None',[ref]$s) -or -not [datetime]::TryParseExact([string](Get-TcHcP $A 'To' ''),'yyyy-MM-dd',$inv,'None',[ref]$e)){throw 'Choose both dates.'}
    $end=$e.AddDays(1);if($end -le $s){throw 'The end of the period must be after the start.'}
    $ws=ConvertFrom-TcUsClock ([string](Get-TcHcP $A 'WorkStart' '8:00 AM'));$we=ConvertFrom-TcUsClock ([string](Get-TcHcP $A 'WorkEnd' '5:00 PM'))
    if(-not $ws -or -not $we){throw 'Work hours must look like 8:00 AM and 4:30 PM.'}
    if($we -le $ws){throw 'Work hours must end after they start.'}
    $days=@(@(Get-TcHcP $A 'WorkDays' @(1,2,3,4,5)) | ForEach-Object {[int]$_} | Where-Object {$_ -ge 0 -and $_ -le 6} | Sort-Object -Unique);if(-not $days.Count){throw 'Choose at least one work day.'}
    $claims=[string](Get-TcHcP $A 'Claims' '');if($claims -and -not (Test-Path -LiteralPath $claims -PathType Leaf)){throw 'The claimed schedule file was not found.'}
    $comp=([string]$env:COMPUTERNAME) -replace '[^A-Za-z0-9_-]','_';if(-not $comp){$comp='computer'}
    $name='Usage_'+$comp+'_'+($user -replace '[^A-Za-z0-9]+','_')+'_'+(Get-Date).ToString('yyyyMMdd_HHmmss');$out=Join-Path (Get-TcHcReports) $name
    [void](New-Item -ItemType Directory -Force -Path $out)
    $copy='';if($claims){$copy=Join-Path $out ('claimed-schedule-provided'+[IO.Path]::GetExtension($claims));Copy-Item -LiteralPath $claims -Destination $copy}
    $req=[pscustomobject]@{Profiles=@($user);Start=$s.ToString('yyyy-MM-dd HH:mm',$inv);End=$end.ToString('yyyy-MM-dd HH:mm',$inv);WorkStart=$ws;WorkEnd=$we;WorkDays=$days;WorkSites=[string](Get-TcHcP $A 'Sites' '')
        ClaimsPath=$copy;KeepFullAddresses=[bool](Get-TcHcP $A 'KeepFull' $false);AllowShadowCopy=[bool](Get-TcHcP $A 'Shadow' $true);CaseNumber=([string](Get-TcHcP $A 'CaseNumber' '')).Trim();Examiner=([string](Get-TcHcP $A 'Examiner' '')).Trim();OutputDirectory=$out}
    $rp=Join-Path $out 'request.json';[IO.File]::WriteAllText($rp,(ConvertTo-Json -InputObject $req -Depth 4),(New-Object Text.UTF8Encoding $false))
    $p=Start-UiWorker 'Usage-Run.ps1' @('-RequestPath',$rp)
    [IO.File]::WriteAllText((Join-Path $out 'worker.json'),(ConvertTo-Json -InputObject ([pscustomobject]@{Pid=[int]$p.Id;Started=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');By=[Environment]::UserName})),(New-Object Text.UTF8Encoding $false))
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Usage' ('Usage timeline started: '+$out) @{Pid=[int]$p.Id}}
    return [pscustomobject]@{Run=$name}
}
function Invoke-UiUsageTemplate {
    # A claimed-schedule template in Reports, from case\usage-claimed-schedule-TEMPLATE.csv, for the technician to fill in.
    $base=Get-TcHcDataRoot;$t=Join-Path $base 'case\usage-claimed-schedule-TEMPLATE.csv'
    if(-not (Test-Path -LiteralPath $t)){$t=Join-Path $(if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot}) 'case\usage-claimed-schedule-TEMPLATE.csv'}
    $rep=Get-TcHcReports;[void](New-Item -ItemType Directory -Force -Path $rep);$p=Join-Path $rep ('Claimed-schedule_'+(Get-Date).ToString('yyyyMMdd_HHmmss')+'.csv')
    if(Test-Path -LiteralPath $t){Copy-Item -LiteralPath $t -Destination $p}else{[IO.File]::WriteAllText($p,"Date,Start,End,Activity,Expected`r`n2026-11-03,8:00 AM,10:00 AM,Vendor invoices,excel; quickbooks`r`n",(New-Object Text.UTF8Encoding $true))}
    try{if($env:OS -eq 'Windows_NT'){Start-Process notepad.exe -ArgumentList ('"'+$p+'"')}}catch{}
    return [pscustomobject]@{Path=$p}
}
function Invoke-UiUsageStop {
    param($A)
    $d=Get-TcUsDir ([string]$A.Run);$w=Read-TcHcJson (Join-Path $d 'worker.json');$id=[int](Get-TcHcP $w 'Pid' 0)
    if($id){if(Get-Command Get-UiChildTree -ErrorAction SilentlyContinue){foreach($k in @(Get-UiChildTree $id | Sort-Object ProcessId -Descending)){try{Stop-Process -Id $k.ProcessId -Force -ErrorAction Stop}catch{}}}
        try{$wp=Get-Process -Id $id -ErrorAction Stop;Stop-Process -Id $id -Force -ErrorAction Stop;[void]$wp.WaitForExit(5000)}catch{}}
    $who=[Environment]::UserName;$when=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');$pr=Read-TcHcJson (Join-Path $d 'progress.json')
    if($null -eq $pr -or -not [bool](Get-TcHcP $pr 'Done' $false)){
        $f=[pscustomobject]@{Percent=[double](Get-TcHcP $pr 'Percent' 0);Text=[string](Get-TcHcP $pr 'Text' 'Stopped');Time=$when;Done=$true;Report='';Error=('Stopped by '+$who+' at '+$when+'. Nothing was changed on this computer.')}
        [IO.File]::WriteAllText((Join-Path $d 'progress.json'),(ConvertTo-Json -InputObject $f),(New-Object Text.UTF8Encoding $false))}
    return [pscustomobject]@{Run=[string]$A.Run;State='stopped'}
}
function Get-UiUsageStatus {
    param($A)
    $d=Get-TcUsDir ([string]$A.Run);$rq=Read-TcHcJson (Join-Path $d 'request.json');$pr=Read-TcHcJson (Join-Path $d 'progress.json');$w=Read-TcHcJson (Join-Path $d 'worker.json')
    $pct=[double](Get-TcHcP $pr 'Percent' 0);$text=[string](Get-TcHcP $pr 'Text' 'Starting');$done=[bool](Get-TcHcP $pr 'Done' $false);$err=[string](Get-TcHcP $pr 'Error' '')
    $state=$(if($done){if($err){'stopped'}else{'done'}}elseif($null -ne $w -and -not (Test-TcHcPidAlive ([int](Get-TcHcP $w 'Pid' 0)))){'failed'}else{'running'})
    if($state -eq 'failed'){$err='The timeline stopped unexpectedly. See run-log.txt in its folder, or save Diagnostics for support.'}
    $left='';$t0=[datetime]::MinValue
    if($state -eq 'running' -and $pct -ge 5 -and [datetime]::TryParse([string](Get-TcHcP $w 'Started' ''),[ref]$t0)){$el=((Get-Date)-$t0).TotalSeconds;$m=[int][Math]::Ceiling(($el*(100-$pct)/$pct)/60);$left=$(if($m -le 1){'about a minute left'}else{'about '+$m+' min left'})}
    return [pscustomobject]@{Run=[string]$A.Run;State=$state;Percent=[Math]::Round($pct);Text=$text;Error=$err;Left=$left;User=((@(Get-TcHcP $rq 'Profiles' @())) -join ', ');From=[string](Get-TcHcP $rq 'Start' '');To=[string](Get-TcHcP $rq 'End' '')}
}
function Get-TcUsResultModel {
    param([string]$Dir)
    $dp=Join-Path $Dir 'days.csv';if(-not (Test-Path -LiteralPath $dp)){throw 'This timeline has no results yet.'}
    $rq=Read-TcHcJson (Join-Path $Dir 'request.json');$sm=Read-TcHcJson (Join-Path $Dir 'summary.json');$pr=Read-TcHcJson (Join-Path $Dir 'progress.json')
    $rd={param([string]$f) $p=Join-Path $Dir $f;if(-not (Test-Path -LiteralPath $p)){return @()};$r=@(Import-Csv -LiteralPath $p);if($r.Count -eq 1 -and $r[0].PSObject.Properties.Count -eq 1){return @()};return $r}
    $num={param($v) $x=0.0;if([double]::TryParse([string]$v,[Globalization.NumberStyles]::Float,[Globalization.CultureInfo]::InvariantCulture,[ref]$x)){return $x};return 0.0}
    $wd=@(@(Get-TcHcP $rq 'WorkDays' @(1,2,3,4,5)) | ForEach-Object {[int]$_})
    $days=@(& $rd 'days.csv' | ForEach-Object {$dt=[datetime]::ParseExact([string]$_.Date,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture);$on=& $num $_.OnScreenMinutes;$nw=& $num $_.NonWorkSiteMinutes
        [pscustomobject]@{Date=[string]$_.Date;Day=$dt.ToString('ddd',[Globalization.CultureInfo]::InvariantCulture);Label=$dt.ToString('MMM d',[Globalization.CultureInfo]::InvariantCulture);WorkDay=($wd -contains [int]$dt.DayOfWeek)
            OnScreenHours=[Math]::Round($on/60,1);WorkHours=[Math]::Round([Math]::Max(0,$on-$nw)/60,1);OtherHours=[Math]::Round($nw/60,1);InUseHours=[Math]::Round((& $num $_.InUseMinutes)/60,1)
            FirstInput=([string]$_.FirstInput -replace '^\d{4}-\d\d-\d\d ','');LastInput=([string]$_.LastInput -replace '^\d{4}-\d\d-\d\d ','');OutsideMinutes=[Math]::Round((& $num $_.InUseOutsideWorkHoursMinutes));LockedMinutes=[Math]::Round((& $num $_.LockedMinutes));Pages=[int](& $num $_.PagesOpened)}})
    $sites=@(& $rd 'websites.csv');$top=@($sites | Sort-Object @{e={& $num $_.EstimatedMinutes};Descending=$true} | Select-Object -First 15 | ForEach-Object {[pscustomobject]@{Site=[string]$_.Site;Category=[string]$_.Category;Minutes=[Math]::Round((& $num $_.EstimatedMinutes));Visits=[int](& $num $_.Visits);Clicked=[int](& $num $_.ClickedLinks);Typed=[int](& $num $_.Typed);FromOther=[int](& $num $_.FromOtherPrograms)}})
    $cat=@(@(Get-TcHcP $sm 'Categories' @()) | Where-Object {$null -ne $_});$catTot=0.0;foreach($c in $cat){$catTot+=& $num $c.Minutes}
    $cats=@($cat | ForEach-Object {[pscustomobject]@{Name=[string]$_.Name;Pct=$(if($catTot -gt 0){[int][Math]::Round(100*(& $num $_.Minutes)/$catTot)}else{0})}} | Where-Object {$_.Pct -ge 1})
    $claims=@(& $rd 'claimed-schedule-compared.csv' | ForEach-Object {[pscustomobject]@{Start=[string]$_.StartLocal;End=[string]$_.EndLocal;Activity=[string]$_.Claim;Expected=[string]$_.Expected;Match=$(if([string]$_.ExpectedMatchPercent){[int](& $num $_.ExpectedMatchPercent)}else{-1})}})
    $work=@($days | Where-Object {$_.WorkDay -and $_.InUseHours -gt 0})
    $avg=$(if($work.Count){[Math]::Round((@($work | ForEach-Object {$_.OnScreenHours}) | Measure-Object -Sum).Sum/$work.Count,1)}else{0})
    $outside=@($days | Where-Object {$_.OutsideMinutes -ge 5}).Count
    $searches=@(& $rd 'searches.csv').Count
    $warn=@();if([bool](Get-TcHcP $sm 'NoProgramRecords' $false)){$warn+='No program-usage records were found for this user in this period: times on screen are missing.'};if([bool](Get-TcHcP $sm 'NoBrowserHistory' $false)){$warn+='No browser history was found for this user in this period: check that the right user was chosen.'}
    $html=@(Get-ChildItem -LiteralPath $Dir -Filter 'Usage-Timeline_*.html' -File -ErrorAction SilentlyContinue | Select-Object -First 1);$pdf=@(Get-ChildItem -LiteralPath $Dir -Filter 'Usage-Timeline_*.pdf' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
    return [pscustomobject]@{Run=(Split-Path -Leaf $Dir);Computer=[string](Get-TcHcP $sm 'Computer' $env:COMPUTERNAME);User=((@(Get-TcHcP $rq 'Profiles' @())) -join ', ');From=[string](Get-TcHcP $rq 'Start' '');To=[string](Get-TcHcP $rq 'End' '')
        WorkStart=[string](Get-TcHcP $rq 'WorkStart' '');WorkEnd=[string](Get-TcHcP $rq 'WorkEnd' '');WorkText=[string](Get-TcHcP $sm 'WorkText' '');KeepFull=[bool](Get-TcHcP $rq 'KeepFullAddresses' $false)
        Lead=[string](Get-TcHcP $sm 'Lead' '');NonWorkPct=[int](Get-TcHcP $sm 'NonWorkPct' 0);AvgWorkDayHours=$avg;OutsideDays=$outside;Sites=$sites.Count;Searches=$searches;Pages=[int](Get-TcHcP (Get-TcHcP $sm 'Totals' $null) 'PagesOpened' 0)
        Concerns=@(@(Get-TcHcP $sm 'Concerns' @()) | Where-Object {$null -ne $_});Normal=@(Get-TcHcP $sm 'Normal' @());Notes=@(Get-TcHcP $sm 'Notes' @());Warnings=$warn
        Days=$days;Categories=$cats;TopSites=$top;Claims=$claims;HasClaims=([bool][string](Get-TcHcP $rq 'ClaimsPath' ''));Finished=[string](Get-TcHcP $pr 'Text' '')
        Html=$(if($html.Count){$html[0].FullName}else{''});Pdf=$(if($pdf.Count){$pdf[0].FullName}else{''});Folder=$Dir}
}
function Get-UiUsageResult {
    param($A)
    $run=[string](Get-TcHcP $A 'Run' '')
    if(-not $run){$l=@(Get-TcUsRuns | Where-Object {$_.State -eq 'done'} | Select-Object -First 1);if(-not $l.Count){throw 'No finished usage timeline on this drive yet.'};$run=$l[0].Run}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-TcUsResultModel (Get-TcUsDir $run)) -Depth 6)}
}
