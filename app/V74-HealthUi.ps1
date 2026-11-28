# traceCORE 7.4 - IT health check and Diagnostics in the main window.
#
# The check itself is unchanged: Health-Run.ps1 runs V7-Health / V7-Health-Report in a hidden worker, read only, and
# writes Reports\Health_<computer>_<time>\ (request.json, progress.json, run-log.txt, collected.json, findings.csv,
# scores.csv, coverage.csv, the HTML and PDF report, an optional Fix-it script and SHA256-results.csv).
# This file only starts and stops that worker and reads what it writes, for the screen.

$script:TcHcAreas=[ordered]@{Performance='Performance & reliability';Security='Security health';Updates='Updates & software';Hardware='Hardware';Network='Network'}
$script:TcHcPhase=[ordered]@{Performance='^Performance and reliability';Security='^Security health';Updates='^Updates and software';Hardware='^Hardware:';Network='^Network:'}
$script:TcHcPri=@{Critical='act';High='soon';Medium='plan';Low='look'}
$script:TcHcOptNames=@('Autoruns','AccessChk','SystemSummary','Du','BatteryReport','QuickNetworkTest','OnlineUpdateSearch','WingetCheck','FixScript')

function Get-TcHcP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Get-TcHcDataRoot {if(Get-Command Get-UiDataRoot -ErrorAction SilentlyContinue){return (Get-UiDataRoot)};if($env:RAR_DATA){return $env:RAR_DATA};return $PSScriptRoot}
function Get-TcHcReports {return (Join-Path (Get-TcHcDataRoot) 'Reports')}
function Read-TcHcJson {param([string]$P) if(-not (Test-Path -LiteralPath $P)){return $null};try{$j=[IO.File]::ReadAllText($P) | ConvertFrom-Json;return $j}catch{return $null}}
function Get-TcHcDir {
    # A health check folder by its name, only inside Reports.
    param([string]$Run)
    if(-not $Run -or $Run -match '[\\/]|\.\.'){throw 'Not a health check.'}
    $d=Join-Path (Get-TcHcReports) $Run
    if(-not (Test-Path -LiteralPath $d -PathType Container) -or -not (Test-Path -LiteralPath (Join-Path $d 'request.json'))){
        # a rebuilt report lives one level down, in the original check's folder
        $p=@(Get-ChildItem -LiteralPath (Get-TcHcReports) -Directory -Filter 'Health_*' -ErrorAction SilentlyContinue | ForEach-Object {Join-Path $_.FullName $Run} | Where-Object {Test-Path -LiteralPath (Join-Path $_ 'findings.csv')} | Select-Object -First 1)
        if($p.Count){return $p[0]};throw ('Health check not found: '+$Run)}
    return $d
}
function Test-TcHcCaseOpen {try{if(Get-Command Get-TcOpenCase -ErrorAction SilentlyContinue){return ($null -ne (Get-TcOpenCase))}}catch{};return $false}
function Test-TcHcPidAlive {param([int]$Id) if($Id -le 0){return $false};try{$p=Get-Process -Id $Id -ErrorAction Stop;return -not $p.HasExited}catch{return $false}}
function Get-TcHcRuns {
    # Health check folders, newest first, with their state.
    $rep=Get-TcHcReports;if(-not (Test-Path -LiteralPath $rep)){return @()}
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($d in @(Get-ChildItem -LiteralPath $rep -Directory -Filter 'Health_*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending)){
        $pr=Read-TcHcJson (Join-Path $d.FullName 'progress.json');$w=Read-TcHcJson (Join-Path $d.FullName 'worker.json')
        $state=$(if($null -eq $pr){if($null -ne $w -and (Test-TcHcPidAlive ([int](Get-TcHcP $w 'Pid' 0)))){'running'}elseif(Test-Path -LiteralPath (Join-Path $d.FullName 'findings.csv')){'done'}else{'failed'}}
            elseif([bool](Get-TcHcP $pr 'Done' $false)){if([string](Get-TcHcP $pr 'Error' '')){'stopped'}else{'done'}}
            elseif($null -ne $w -and -not (Test-TcHcPidAlive ([int](Get-TcHcP $w 'Pid' 0)))){'failed'}else{'running'})
        $out.Add([pscustomobject]@{Run=$d.Name;Path=$d.FullName;State=$state;When=$d.CreationTime.ToString('yyyy-MM-dd HH:mm');Progress=$pr})}
    return $out.ToArray()
}
function Get-UiHealthSetup {
    $runs=@(Get-TcHcRuns);$last=@($runs | Where-Object {$_.State -eq 'done'} | Select-Object -First 1);$run=@($runs | Where-Object {$_.State -eq 'running'} | Select-Object -First 1)
    $isAdmin=$false;try{$isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}catch{}
    $root=$(if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot});$sys=$false
    foreach($f in @('addons\tools.local.json','addons\tools.manifest.json')){$j=Read-TcHcJson (Join-Path $root $f);if($null -ne $j -and @(@(Get-TcHcP $j 'files' @()) | Where-Object {[string]$_.path -like 'Tools\Sysinternals\*'}).Count){$sys=$true}}
    $days=30;try{if(Get-Command Get-TcSettings -ErrorAction SilentlyContinue){$g=Get-TcSettings;$days=[int](Get-TcHcP $g 'HealthDays' 30)}}catch{}
    $lastSum=$null;if($last.Count){try{$r=Get-TcHcResultModel $last[0].Path;$lastSum=[pscustomobject]@{Run=$last[0].Run;When=$r.Checked;Overall=$r.Overall;Score=$r.OverallScore}}catch{}}
    return [pscustomobject]@{Computer=[string]$env:COMPUTERNAME;Admin=$isAdmin;CaseOpen=(Test-TcHcCaseOpen);SysReady=$sys;Days=$days;Last=$lastSum;Running=$(if($run.Count){$run[0].Run}else{''})}
}
function Invoke-UiHealthStart {
    # Starts a check with the technician's choices. Read only; the Fix-it script is never written while a case is open.
    param($A)
    $areas=@(@(Get-TcHcP $A 'Areas' @()) | ForEach-Object {[string]$_} | Where-Object {@('Performance','Security','Updates','Hardware') -contains $_} | Sort-Object {@('Performance','Security','Updates','Hardware').IndexOf($_)} | Select-Object -Unique)
    if(-not $areas.Count){throw 'Choose at least one thing to check.'}
    if(@(Get-TcHcRuns | Where-Object {$_.State -eq 'running'}).Count){throw 'A health check is already running. Wait for it, or stop it first.'}
    $inv=[Globalization.CultureInfo]::InvariantCulture;$from=[string](Get-TcHcP $A 'From' '');$to=[string](Get-TcHcP $A 'To' '')
    if($from -or $to){$s=[datetime]::MinValue;$e=[datetime]::MinValue
        if(-not [datetime]::TryParseExact($from,'yyyy-MM-dd',$inv,'None',[ref]$s) -or -not [datetime]::TryParseExact($to,'yyyy-MM-dd',$inv,'None',[ref]$e)){throw 'Choose both dates.'}
        $start=$s;$end=$e.AddDays(1)}
    else{$days=[int](Get-TcHcP $A 'Days' 30);if($days -lt 1 -or $days -gt 365){$days=30};$start=(Get-Date).Date.AddDays(-$days);$end=(Get-Date).AddMinutes(1)}
    if($end -le $start){throw 'The end date must be after the start date.'}
    $o=Get-TcHcP $A 'Options' $null;$opt=[ordered]@{}
    $def=@{Autoruns=$true;AccessChk=$true;SystemSummary=$true;Du=$true;BatteryReport=$true;QuickNetworkTest=$true;OnlineUpdateSearch=$false;WingetCheck=$false;FixScript=$false}
    foreach($k in $script:TcHcOptNames){$opt[$k]=[bool](Get-TcHcP $o $k $def[$k])}
    $note='';if($opt.FixScript -and (Test-TcHcCaseOpen)){$opt.FixScript=$false;$note='The Fix-it script is not written while a case is open.'}
    $comp=([string]$env:COMPUTERNAME) -replace '[^A-Za-z0-9_-]','_';if(-not $comp){$comp='computer'}
    $name='Health_'+$comp+'_'+(Get-Date).ToString('yyyyMMdd_HHmmss');$out=Join-Path (Get-TcHcReports) $name
    [void](New-Item -ItemType Directory -Force -Path $out)
    $req=[pscustomobject]@{Areas=$areas;Start=$start.ToString('yyyy-MM-dd HH:mm',$inv);End=$end.ToString('yyyy-MM-dd HH:mm',$inv);Options=[pscustomobject]$opt
        CaseNumber=([string](Get-TcHcP $A 'Ticket' '')).Trim();Examiner=([string](Get-TcHcP $A 'Examiner' '')).Trim();Purpose=([string](Get-TcHcP $A 'Reason' '')).Trim();OutputDirectory=$out}
    $rp=Join-Path $out 'request.json';[IO.File]::WriteAllText($rp,(ConvertTo-Json -InputObject $req -Depth 4),(New-Object Text.UTF8Encoding $false))
    $p=Start-UiWorker 'Health-Run.ps1' @('-RequestPath',$rp)
    [IO.File]::WriteAllText((Join-Path $out 'worker.json'),(ConvertTo-Json -InputObject ([pscustomobject]@{Pid=[int]$p.Id;Started=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');By=[Environment]::UserName})),(New-Object Text.UTF8Encoding $false))
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Health' ('IT health check started: '+$out) @{Pid=[int]$p.Id;Areas=($areas -join ',')}}
    return [pscustomobject]@{Run=$name;Note=$note}
}
function Invoke-UiHealthStop {
    # Ends the worker and every program it started. Nothing on the computer was changed; what was written so far stays.
    param($A)
    $d=Get-TcHcDir ([string]$A.Run);$w=Read-TcHcJson (Join-Path $d 'worker.json');$id=[int](Get-TcHcP $w 'Pid' 0)
    if($id){if(Get-Command Get-UiChildTree -ErrorAction SilentlyContinue){foreach($k in @(Get-UiChildTree $id | Sort-Object ProcessId -Descending)){try{Stop-Process -Id $k.ProcessId -Force -ErrorAction Stop}catch{}}}
        try{$wp=Get-Process -Id $id -ErrorAction Stop;Stop-Process -Id $id -Force -ErrorAction Stop;[void]$wp.WaitForExit(5000)}catch{}}
    $who=[Environment]::UserName;$when=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $pr=Read-TcHcJson (Join-Path $d 'progress.json')
    if($null -eq $pr -or -not [bool](Get-TcHcP $pr 'Done' $false)){
        $f=[pscustomobject]@{Percent=[double](Get-TcHcP $pr 'Percent' 0);Text=[string](Get-TcHcP $pr 'Text' 'Stopped');Time=$when;Done=$true;Report='';Error=('Stopped by '+$who+' at '+$when+'. Nothing was changed on this computer.')}
        [IO.File]::WriteAllText((Join-Path $d 'progress.json'),(ConvertTo-Json -InputObject $f),(New-Object Text.UTF8Encoding $false))
        try{[IO.File]::AppendAllText((Join-Path $d 'run-log.txt'),($when+' Stopped by '+$who+[Environment]::NewLine),[Text.Encoding]::UTF8)}catch{}}
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Health' ('IT health check stopped: '+$d)}
    return [pscustomobject]@{Run=[string]$A.Run;State='stopped'}
}
function Read-TcHcLog {
    # run-log.txt -> lines for the screen: time, text, and whether it is a note or a problem.
    param([string]$Dir,[int]$Max=80)
    $p=Join-Path $Dir 'run-log.txt';if(-not (Test-Path -LiteralPath $p)){return @()}
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($l in @(Get-Content -LiteralPath $p -Encoding UTF8 -ErrorAction SilentlyContinue)){
        if($l -notmatch '^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) (.*)$'){continue};$t=$Matches[2];$x=$Matches[3] -replace '^\[\d+%\] ',''
        $kind=$(if($x -match '(?i)failed:|^FAILED|HASH MISMATCH|Signature not valid|Stopped by'){'problem'}elseif($x -match '(?i)^Not linked|^Not on the drive|not used|not available|not readable|Fix-it script not written|partial'){'note'}else{''})
        $out.Add([pscustomobject]@{T=$t;Text=$x;Kind=$kind})}
    return @($out.ToArray() | Select-Object -Last $Max)
}
function Get-UiHealthStatus {
    param($A)
    $d=Get-TcHcDir ([string]$A.Run);$rq=Read-TcHcJson (Join-Path $d 'request.json');$pr=Read-TcHcJson (Join-Path $d 'progress.json');$w=Read-TcHcJson (Join-Path $d 'worker.json')
    $pct=[double](Get-TcHcP $pr 'Percent' 0);$text=[string](Get-TcHcP $pr 'Text' 'Starting');$done=[bool](Get-TcHcP $pr 'Done' $false);$err=[string](Get-TcHcP $pr 'Error' '')
    $alive=Test-TcHcPidAlive ([int](Get-TcHcP $w 'Pid' 0))
    $state=$(if($done){if($err){'stopped'}else{'done'}}elseif($null -ne $w -and -not $alive){'failed'}else{'running'})
    if($state -eq 'failed'){$err='The check stopped unexpectedly. See run-log.txt in its folder, or save Diagnostics for support.'}
    $plan=@();foreach($ar in @(Get-TcHcP $rq 'Areas' @())){$plan+=[string]$ar;if([string]$ar -eq 'Hardware'){$plan+='Network'}}
    $cur=-1;for($i=0;$i -lt $plan.Count;$i++){if($text -match $script:TcHcPhase[$plan[$i]]){$cur=$i}}
    if($cur -lt 0 -and $pct -ge 85){$cur=$plan.Count}
    $areas=@(for($i=0;$i -lt $plan.Count;$i++){$st=$(if($state -eq 'done' -or $i -lt $cur){'Done'}elseif($i -eq $cur -and $state -eq 'running'){'Working'}elseif($i -eq $cur){'Stopped'}else{$(if($state -eq 'running'){'Waiting'}else{'Not run'})})
        [pscustomobject]@{Id=$plan[$i];Name=$script:TcHcAreas[$plan[$i]];Status=$st}})
    $curName=$(if($state -eq 'done'){'Finished'}elseif($cur -ge 0 -and $cur -lt $plan.Count){$script:TcHcAreas[$plan[$cur]]}elseif($pct -lt 40){'Reading the event logs'}else{'Finishing'})
    $left='';$st0=[string](Get-TcHcP $w 'Started' '');$t0=[datetime]::MinValue
    if($state -eq 'running' -and $pct -ge 5 -and [datetime]::TryParse($st0,[ref]$t0)){$el=((Get-Date)-$t0).TotalSeconds;$m=[int][Math]::Ceiling(($el*(100-$pct)/$pct)/60);$left=$(if($m -le 1){'about a minute left'}else{'about '+$m+' min left'})}
    $log=@(Read-TcHcLog $d)
    return [pscustomobject]@{Run=[string]$A.Run;State=$state;Percent=[Math]::Round($pct);Text=$text;Error=$err;Area=$curName;Left=$left;Areas=$areas
        Period=((Get-TcHcP $rq 'Start' '')+' to '+(Get-TcHcP $rq 'End' ''));Log=$log;Notes=@($log | Where-Object {$_.Kind -eq 'note'}).Count;Problems=@($log | Where-Object {$_.Kind -eq 'problem'}).Count}
}
function Get-TcHcResultModel {
    param([string]$Dir)
    $fp=Join-Path $Dir 'findings.csv';if(-not (Test-Path -LiteralPath $fp)){throw 'This check has no results yet.'}
    $hm=Read-TcHcJson (Join-Path $Dir 'collected.json')
    if($null -eq $hm){$hm=Read-TcHcJson (Join-Path (Split-Path -Parent $Dir) 'collected.json')}
    $F=@(Import-Csv -LiteralPath $fp);$Sc=@();if(Test-Path -LiteralPath (Join-Path $Dir 'scores.csv')){$Sc=@(Import-Csv -LiteralPath (Join-Path $Dir 'scores.csv'))}
    $cv=@();if(Test-Path -LiteralPath (Join-Path $Dir 'coverage.csv')){$cv=@(Import-Csv -LiteralPath (Join-Path $Dir 'coverage.csv'))}
    $n=@{};foreach($s in 'Critical','High','Medium','Low'){$n[$s]=@($F | Where-Object {$_.Severity -eq $s}).Count}
    $overall=$(if($n.Critical){'Act now'}elseif($n.High){'Needs attention'}elseif($n.Medium){'Fair'}else{'Good'})
    $gaps=@($cv | Where-Object {$_.Status -ne 'Collected' -and $_.Status -ne 'Log not present on this computer'});$tried=@($cv | Where-Object {$_.Status -notmatch '^Skipped|Log not present'}).Count
    if($tried -gt 0 -and $gaps.Count/[double]$tried -gt 0.5 -and $overall -ne 'Act now'){$overall='Incomplete check'}
    $comp=[string](Get-TcHcP $hm 'Computer' $env:COMPUTERNAME)
    $head=$comp+' '+@{'Act now'='needs action now';'Needs attention'='needs attention';'Fair'='is in fair shape';'Good'='is in good shape';'Incomplete check'='was only partly checked'}[$overall]
    $osc=$(if($Sc.Count){[int][Math]::Round((@($Sc | ForEach-Object {[double]$_.Score}) | Measure-Object -Average).Average)}else{100})
    # Fix-it script: its items, and which findings it covers (the same rule the script uses)
    $fx=@(Get-ChildItem -LiteralPath $Dir -Filter 'Fix-It_*.ps1' -File -ErrorAction SilentlyContinue | Select-Object -First 1);$items=@();$manual=0
    if($fx.Count){$src=[IO.File]::ReadAllText($fx[0].FullName);$items=@([regex]::Matches($src,"\[pscustomobject\]@\{Title='((?:[^']|'')*)'") | ForEach-Object {$_.Groups[1].Value -replace "''","'"})
        $manual=@([regex]::Matches($src,"(?m)^\s*'\[(Act now|Fix soon|Plan to fix)\]")).Count}
    $autoRx='updates|definitions|real-time|unwanted|Firewall is off|SMB|WDigest|Guest|Remote Desktop|User Account Control|SmartScreen|Office|winget|Program updates'
    $rank=@{Critical=0;High=1;Medium=2;Low=3};$i=0
    $find=@($F | Sort-Object @{e={$rank[[string]$_.Severity]}} | ForEach-Object {$i++
        $act=$(if($fx.Count -and $items.Count -and [string]$_.Title -match $autoRx -and $_.Severity -ne 'Low'){'In Fix-it script'}elseif($_.Severity -eq 'Low'){'Recorded'}else{'Needs a decision'})
        [pscustomobject]@{Id=('f'+$i);P=$script:TcHcPri[[string]$_.Severity];Area=[string]$_.Area;Title=[string]$_.Title;Found=[string]$_.WhatWeFound;Why=[string]$_.WhyItMatters;Todo=[string]$_.WhatToDo;Source=[string]$_.Evidence;Action=$act}})
    $tb=Get-TcHcP $hm 'Tables' $null
    $prod=@(@(Get-TcHcP $tb 'security-products' @()) | Where-Object {$null -ne $_} | ForEach-Object {[pscustomobject]@{Type=[string](Get-TcHcP $_ 'Type' '');Name=[string](Get-TcHcP $_ 'Name' '');State=[string](Get-TcHcP $_ 'Mode' $(if([bool](Get-TcHcP $_ 'On' $false)){'On'}else{'Off'}));On=[bool](Get-TcHcP $_ 'On' $false);UpToDate=[string](Get-TcHcP $_ 'UpToDate' '');Path=[string](Get-TcHcP $_ 'Program' '');Signer=[string](Get-TcHcP $_ 'Signer' '');SigOk=([string](Get-TcHcP $_ 'Signature' 'Valid') -eq 'Valid')}})
    $hist=@(@(Get-TcHcP $tb 'security-history' @()) | Where-Object {$null -ne $_} | ForEach-Object {[pscustomobject]@{Time=[string](Get-TcHcP $_ 'TimeLocal' '');Kind=[string](Get-TcHcP $_ 'Kind' '');What=([string](Get-TcHcP $_ 'Product' '')+' '+[string](Get-TcHcP $_ 'Change' '')).Trim();Source=[string](Get-TcHcP $_ 'Source' '')}})
    $html=@(Get-ChildItem -LiteralPath $Dir -Filter 'Health-Check_*.html' -File -ErrorAction SilentlyContinue | Select-Object -First 1);$pdf=@(Get-ChildItem -LiteralPath $Dir -Filter 'Health-Check_*.pdf' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
    $pt={param([string]$s) $d=[datetime]::MinValue;if([datetime]::TryParseExact($s,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture,'None',[ref]$d)){return $d};return $null}
    $p0=& $pt ([string](Get-TcHcP $hm 'Start' ''));$p1=& $pt ([string](Get-TcHcP $hm 'End' ''));$pr=& $pt ([string](Get-TcHcP $hm 'Produced' ''))
    $days=$(if($p0 -and $p1){[int][Math]::Round(($p1-$p0).TotalDays)}else{0})
    $cnt=@();if($n.Critical){$cnt+=([string]$n.Critical+' act now')};if($n.High){$cnt+=([string]$n.High+' fix soon')};if($n.Medium){$cnt+=([string]$n.Medium+' plan to fix')};if($n.Low){$cnt+=([string]$n.Low+' worth a look')}
    return [pscustomobject]@{Run=(Split-Path -Leaf $Dir);Computer=$comp;Overall=$overall;Headline=$head;OverallScore=$osc
        Checked=$(if($pr){$pr.ToString('MMM d, yyyy',[Globalization.CultureInfo]::InvariantCulture)}else{''});Period=$(if($days){'last '+$days+' days'}else{''});Counts=$(if($cnt.Count){$cnt -join ', '}else{'no problems found'})
        NotAdmin=-not [bool](Get-TcHcP $hm 'IsAdmin' $true);Gaps=$gaps.Count
        Scores=@($Sc | ForEach-Object {[pscustomobject]@{Area=[string]$_.Area;Name=[string]$_.Name;Score=[int]$_.Score;Grade=[string]$_.Grade}});Findings=$find
        Fix=$(if($fx.Count){[pscustomobject]@{Name=$fx[0].Name;Path=$fx[0].FullName;Items=@($items);Manual=$manual}}else{$null})
        Security=[pscustomobject]@{Products=$prod;History=$hist};Html=$(if($html.Count){$html[0].FullName}else{''});Pdf=$(if($pdf.Count){$pdf[0].FullName}else{''});Folder=$Dir}
}
function Get-UiHealthResult {
    param($A)
    $run=[string](Get-TcHcP $A 'Run' '')
    if(-not $run){$l=@(Get-TcHcRuns | Where-Object {$_.State -eq 'done'} | Select-Object -First 1);if(-not $l.Count){throw 'No finished health check on this drive yet.'};$run=$l[0].Run}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-TcHcResultModel (Get-TcHcDir $run)) -Depth 6)}
}
function Invoke-UiHealthRebuild {
    # Re-creates the reports from a check's saved data (collected.json) into a new folder beside it. Nothing is read
    # from the computer.
    param($A)
    $d=Get-TcHcDir ([string]$A.Run);$cj=Join-Path $d 'collected.json';if(-not (Test-Path -LiteralPath $cj)){throw 'This check has no saved data to rebuild from.'}
    $name='rebuilt_'+(Get-Date).ToString('yyyyMMdd_HHmmss');$out=Join-Path $d $name
    [void](Start-UiWorker 'Health-Run.ps1' @('-RebuildFrom',$cj,'-OutDir',$out))
    return [pscustomobject]@{Run=$name;Folder=$out}
}
# ---------------------------------------------------------------------------------------------- diagnostics
$script:TcDgCat=[ordered]@{AccessDenied=@('ACCESS DENIED','access','red');Blocked=@('BLOCKED','blocked','red');MissingTool=@('MISSING TOOL','missing','orange');Timeout=@('TIMEOUT','timeout','orange');InUse=@('IN USE','inuse','gray');Network=@('NETWORK','network','gray');NotFound=@('NOT FOUND','notfound','gray');Data=@('DATA','data','orange');Unknown=@('OTHER','other','gray')}
function Get-UiDiagnostics {
    # What went wrong in the last 14 days (from the run logs) and this computer now. Logs only, never evidence.
    $s=Get-RarDiagSummary;$items=New-Object 'System.Collections.Generic.List[object]'
    foreach($p in @($s.Problems | Select-Object -First 40)){$c=$script:TcDgCat[[string]$p.Category];if($null -eq $c){$c=$script:TcDgCat['Unknown']}
        $items.Add([pscustomobject]@{Cat=$c[0];Key=$c[1];Kind=$c[2];Title=[string]$p.Message;Help=[string]$p.Hint;Where=((@([string]$p.Where,[string]$p.Tool,([string]$p.Times+' time'+$(if([int]$p.Times -eq 1){''}else{'s'})),([string]$p.Runs+' run'+$(if([int]$p.Runs -eq 1){''}else{'s'}))) | Where-Object {$_}) -join ' - ')})}
    $e=Get-RarEnvironment;$g={param([string]$k) if($e.Contains($k)){[string]$e[$k]}else{''}}
    $envRows=@(@('Windows',(& $g 'Windows')),@('Administrator',$(if((& $g 'IsAdmin') -eq 'True'){'Yes'}else{'No'})),@('PowerShell',((& $g 'PowerShell')+' - '+(& $g 'LanguageMode'))),@('Execution policy',(& $g 'ExecutionPolicy')),@('Defender',(& $g 'Defender')),@('Smart App Control',(& $g 'SmartAppControl')),@('Code signature',(& $g 'CodeSignature')),@('Edition',(& $g 'Edition')),@('Tool drive',(& $g 'ToolDrive'))) | ForEach-Object {[pscustomobject]@{K=$_[0];V=$_[1]}}
    $cats=@(@($items | Group-Object Key) | ForEach-Object {[pscustomobject]@{Key=$_.Name;Label=($_.Group[0].Cat.Substring(0,1)+$_.Group[0].Cat.Substring(1).ToLowerInvariant());Count=$_.Count}})
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Runs=[int]$s.Runs;Days=14;Items=$items.ToArray();Categories=$cats;Env=$envRows}) -Depth 5)}
}
function Save-UiDiagnostics {$z=Save-RarDiagnostics;try{if($env:OS -eq 'Windows_NT'){Start-Process -FilePath explorer.exe -ArgumentList ('/select,"'+$z+'"')}}catch{};return [pscustomobject]@{Path=[string]$z;Name=(Split-Path -Leaf ([string]$z))}}
