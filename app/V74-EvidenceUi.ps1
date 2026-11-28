# traceCORE 7.4 - Evidence timeline in the main window.
#
# The engine is unchanged: Evidence-Run.ps1 -Extract reads the files in a review folder (Reports\Evidence_<case>_<time>\
# sources) into extracted.csv; the examiner's checked copy is reviewed.csv; -Build writes timeline_<time>\ with
# combined-timeline.csv, the comparisons, the HTML and PDF report and SHA256-results.csv. This file only prepares the
# review folder, starts and stops the worker and reads and saves what the screen shows.
# Needs V74-HealthUi.ps1 (shared helpers); loads V7-Evidence.ps1 and V7-Evidence-Report.ps1.

$script:TcEvKinds=[ordered]@{SignIn='Sign-in log (bank, vendor, Microsoft 365)';Call='Calls and texts (phone carrier)';Known='Known IP addresses and phone numbers';Statement='Statements (what people said or wrote)';Event='Other dated records';Auto='Let the tool decide'}
$script:TcEvZones=@('Eastern','Central','Mountain','Arizona','Pacific','UTC','Local')
$script:TcEvEdit=@('Include','Kind','Time','Direction','Number','IP','User','Action','Location','Duration','Person','Detail','Approximate','Check')
$script:TcEvTrust=@('Trusted','Ours','Attacker','Suspicious','Unknown')

# the engine's readers (no name clashes with the rest of the app)
if(-not (Get-Command Invoke-EvBuild -ErrorAction SilentlyContinue)){foreach($f in @('V7-Evidence.ps1','V7-Evidence-Report.ps1')){. (Join-Path $PSScriptRoot $f)}}
function Get-TcEvDir {
    param([string]$Session)
    if(-not $Session -or $Session -match '[\\/]|\.\.' -or $Session -notlike 'Evidence_*'){throw 'Not an evidence review.'}
    $d=Join-Path (Get-TcHcReports) $Session
    if(-not (Test-Path -LiteralPath (Join-Path $d 'session.json'))){throw ('Evidence review not found: '+$Session)}
    return $d
}
function Get-TcEvKnownPath {return (Join-Path (Get-TcHcDataRoot) 'case\known-values.csv')}
function Read-TcEvKnownRows {
    param([string]$Path)
    if(-not $Path -or -not (Test-Path -LiteralPath $Path)){return @()}
    return @(Import-Csv -LiteralPath $Path | Where-Object {$_.Value -and ([string]$_.Value) -notmatch '^\s*#'} | ForEach-Object {[pscustomobject]@{Value=[string]$_.Value;Type=[string](Get-TcHcP $_ 'Type' '');Label=[string](Get-TcHcP $_ 'Label' '');Trust=[string](Get-TcHcP $_ 'Trust' 'Unknown');Note=[string](Get-TcHcP $_ 'Note' '')}})
}
function Save-TcEvCsv {
    param($Rows,[string[]]$Cols,[string]$Path)
    $rows=@(@($Rows) | Where-Object {$null -ne $_})
    if($rows.Count){@($rows | ForEach-Object {$o=[ordered]@{};foreach($c in $Cols){$o[$c]=[string](Get-TcHcP $_ $c '')};[pscustomobject]$o}) | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8}
    else{[IO.File]::WriteAllText($Path,('"'+($Cols -join '","')+'"'+"`r`n"),(New-Object Text.UTF8Encoding $true))}
}
function Get-TcEvState {
    param([string]$Dir)
    $pr=Read-TcHcJson (Join-Path $Dir 'progress.json');$w=Read-TcHcJson (Join-Path $Dir 'worker.json');$mode=[string](Get-TcHcP $w 'Mode' '')
    if($null -eq $pr){if($null -ne $w -and (Test-TcHcPidAlive ([int](Get-TcHcP $w 'Pid' 0)))){return @('running',$mode)};return @($(if($null -ne $w){'failed'}else{'new'}),$mode)}
    if([bool](Get-TcHcP $pr 'Done' $false)){return @($(if([string](Get-TcHcP $pr 'Error' '')){'stopped'}else{'done'}),$mode)}
    if($null -ne $w -and -not (Test-TcHcPidAlive ([int](Get-TcHcP $w 'Pid' 0)))){return @('failed',$mode)};return @('running',$mode)
}
function Get-TcEvSessions {
    $rep=Get-TcHcReports;if(-not (Test-Path -LiteralPath $rep)){return @()}
    return @(Get-ChildItem -LiteralPath $rep -Directory -Filter 'Evidence_*' -ErrorAction SilentlyContinue | Where-Object {Test-Path -LiteralPath (Join-Path $_.FullName 'session.json')} | Sort-Object CreationTime,Name -Descending | ForEach-Object {
        $s=Read-TcHcJson (Join-Path $_.FullName 'session.json');$st=Get-TcEvState $_.FullName
        [pscustomobject]@{Session=$_.Name;Case=[string](Get-TcHcP $s 'Case' '');State=$st[0];Mode=$st[1];Read=(Test-Path -LiteralPath (Join-Path $_.FullName 'extracted.csv'));Built=@(Get-ChildItem -LiteralPath $_.FullName -Directory -Filter 'timeline_*' -ErrorAction SilentlyContinue).Count -gt 0;When=$_.CreationTime.ToString('MMM d',[Globalization.CultureInfo]::InvariantCulture)}})
}
function Get-UiEvidenceSetup {
    $rep=Get-TcHcReports;$folders=@()
    if(Test-Path -LiteralPath $rep){$folders=@(Get-ChildItem -LiteralPath $rep -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '^(Health|Usage|Case)_'} | Sort-Object CreationTime -Descending | Select-Object -First 20 | ForEach-Object {
        [pscustomobject]@{Name=$_.Name;Kind=$(switch -Regex ($_.Name){'^Health_'{'IT health check'}'^Usage_'{'Usage timeline'}default{'Incident trace'}});When=$_.CreationTime.ToString('MMM d',[Globalization.CultureInfo]::InvariantCulture)}})}
    $z=[TimeZoneInfo]::Local.Id;$zone=$(switch -Regex ($z){'Eastern|New_York|Detroit'{'Eastern'}'Central|Chicago'{'Central'}'Pacific|Los_Angeles'{'Pacific'}'Arizona|Phoenix'{'Arizona'}'Mountain|Denver'{'Mountain'}'^UTC$|Etc/UTC'{'UTC'}default{'Local'}})
    $sess=@(Get-TcEvSessions)
    return [pscustomobject]@{Kinds=@($script:TcEvKinds.Keys | ForEach-Object {[pscustomobject]@{Id=$_;Name=$script:TcEvKinds[$_]}});Zones=$script:TcEvZones;Zone=$zone;Known=@(Read-TcEvKnownRows (Get-TcEvKnownPath));Folders=$folders
        Last=$(if($sess.Count){$sess[0]}else{$null});Running=$(if(@($sess | Where-Object {$_.State -eq 'running'}).Count){@($sess | Where-Object {$_.State -eq 'running'})[0].Session}else{''})}
}
function Get-TcEvGuessKind {
    param([string]$Name)
    $n=$Name.ToLowerInvariant()
    if($n -match 'call|carrier|verizon|t-?mobile|sprint|phone|usage'){return 'Call'};if($n -match 'login|log-?in|sign-?in|session|audit|access|bank'){return 'SignIn'}
    if($n -match 'statement|notes|interview|account of'){return 'Statement'};if($n -match 'known|ioc|block|allow'){return 'Known'};return 'Auto'
}
function Get-UiEvidenceGuess {param($A) $p=[string]$A.Path;return [pscustomobject]@{Path=$p;Name=(Split-Path -Leaf $p);Kind=(Get-TcEvGuessKind (Split-Path -Leaf $p));Bytes=$(try{(Get-Item -LiteralPath $p).Length}catch{0})}}
function Start-TcEvWorker {
    param([string]$Dir,[string]$Mode)
    Remove-Item -LiteralPath (Join-Path $Dir 'progress.json') -Force -ErrorAction SilentlyContinue
    $p=Start-UiWorker 'Evidence-Run.ps1' @('-SessionDir',$Dir,('-'+$Mode))
    [IO.File]::WriteAllText((Join-Path $Dir 'worker.json'),(ConvertTo-Json -InputObject ([pscustomobject]@{Pid=[int]$p.Id;Mode=$Mode;Started=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');By=[Environment]::UserName})),(New-Object Text.UTF8Encoding $false))
}
function Invoke-UiEvidenceRead {
    # A new review folder: the files are copied in (originals untouched), described in session.json and read.
    param($A)
    $files=@(@(Get-TcHcP $A 'Files' @()) | Where-Object {$null -ne $_});if(-not $files.Count){throw 'Add at least one file.'}
    if(@(Get-TcEvSessions | Where-Object {$_.State -eq 'running'}).Count){throw 'Evidence files are already being read. Wait for it, or stop it first.'}
    foreach($f in $files){$p=[string](Get-TcHcP $f 'Path' '');if(-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)){throw ('File not found: '+$p)}
        if([IO.Path]::GetExtension($p) -notmatch '^(?i)\.(csv|tsv|txt|xlsx|pdf|png|jpe?g|bmp|tiff?|gif)$'){throw ((Split-Path -Leaf $p)+': save it as CSV, Excel, PDF or a picture.')}
        if(-not $script:TcEvKinds.Contains([string](Get-TcHcP $f 'Kind' 'Auto'))){throw 'Choose what each file is.'};if($script:TcEvZones -notcontains [string](Get-TcHcP $f 'Zone' 'Local')){throw 'Choose the time zone of each file.'}}
    $case=([string](Get-TcHcP $A 'Case' '')).Trim();if(-not $case){$case='Evidence'}
    $name='Evidence_'+(($case -replace '[^A-Za-z0-9]+','_').Trim('_'))+'_'+(Get-Date).ToString('yyyyMMdd_HHmmss');$dir=Join-Path (Get-TcHcReports) $name;$src=Join-Path $dir 'sources'
    [void](New-Item -ItemType Directory -Force -Path $src)
    $used=@{};$list=@()
    foreach($f in $files){$p=[string]$f.Path;$fn=[IO.Path]::GetFileName($p);$b=[IO.Path]::GetFileNameWithoutExtension($fn);$e=[IO.Path]::GetExtension($fn);$i=1
        while($used.ContainsKey($fn.ToLowerInvariant())){$i++;$fn=$b+'_'+$i+$e};$used[$fn.ToLowerInvariant()]=1
        Copy-Item -LiteralPath $p -Destination (Join-Path $src $fn)
        $list+=[pscustomobject]@{Name=$fn;Original=$p;Kind=[string](Get-TcHcP $f 'Kind' 'Auto');Zone=[string](Get-TcHcP $f 'Zone' 'Local');Engine=[string](Get-TcHcP $f 'Engine' 'Auto');Person=([string](Get-TcHcP $f 'Person' '')).Trim()}}
    $sess=[pscustomobject]@{Case=$case;Examiner=([string](Get-TcHcP $A 'Examiner' '')).Trim();Files=$list;WindowMinutes=15;ComputerFolders=@()}
    [IO.File]::WriteAllText((Join-Path $dir 'session.json'),(ConvertTo-Json -InputObject $sess -Depth 4),(New-Object Text.UTF8Encoding $false))
    $kn=@(Get-TcHcP $A 'Known' $null);if(-not @($kn | Where-Object {$null -ne $_}).Count){$kn=@(Read-TcEvKnownRows (Get-TcEvKnownPath))}
    Save-TcEvCsv $kn @('Value','Type','Label','Trust','Note') (Join-Path $dir 'known-values.csv')
    Start-TcEvWorker $dir 'Extract'
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Evidence' ('Evidence review started: '+$dir)}
    return [pscustomobject]@{Session=$name}
}
function Get-UiEvidenceStatus {
    param($A)
    $d=Get-TcEvDir ([string]$A.Session);$pr=Read-TcHcJson (Join-Path $d 'progress.json');$st=Get-TcEvState $d
    $err=[string](Get-TcHcP $pr 'Error' '');if($st[0] -eq 'failed'){$err='The worker stopped unexpectedly. See run-log.txt in the review folder, or save Diagnostics for support.'}
    return [pscustomobject]@{Session=[string]$A.Session;State=$st[0];Mode=$st[1];Percent=[Math]::Round([double](Get-TcHcP $pr 'Percent' 0));Text=[string](Get-TcHcP $pr 'Text' 'Starting');Error=$err}
}
function Invoke-UiEvidenceStop {
    param($A)
    $d=Get-TcEvDir ([string]$A.Session);$w=Read-TcHcJson (Join-Path $d 'worker.json');$id=[int](Get-TcHcP $w 'Pid' 0)
    if($id){if(Get-Command Get-UiChildTree -ErrorAction SilentlyContinue){foreach($k in @(Get-UiChildTree $id | Sort-Object ProcessId -Descending)){try{Stop-Process -Id $k.ProcessId -Force -ErrorAction Stop}catch{}}}
        try{$wp=Get-Process -Id $id -ErrorAction Stop;Stop-Process -Id $id -Force -ErrorAction Stop;[void]$wp.WaitForExit(5000)}catch{}}
    $pr=Read-TcHcJson (Join-Path $d 'progress.json')
    if($null -eq $pr -or -not [bool](Get-TcHcP $pr 'Done' $false)){$when=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        [IO.File]::WriteAllText((Join-Path $d 'progress.json'),(ConvertTo-Json -InputObject ([pscustomobject]@{Percent=[double](Get-TcHcP $pr 'Percent' 0);Text=[string](Get-TcHcP $pr 'Text' 'Stopped');Done=$true;Report='';Error=('Stopped by '+[Environment]::UserName+' at '+$when+'.')})),(New-Object Text.UTF8Encoding $false))}
    return [pscustomobject]@{Session=[string]$A.Session;State='stopped'}
}
function Get-UiEvidenceRecords {
    # The records to check (the examiner's saved copy when there is one), the files read and the known list.
    param($A)
    $d=Get-TcEvDir ([string]$A.Session);$s=Read-TcHcJson (Join-Path $d 'session.json')
    $rp=Join-Path $d 'reviewed.csv';$saved=Test-Path -LiteralPath $rp;if(-not $saved){$rp=Join-Path $d 'extracted.csv'}
    if(-not (Test-Path -LiteralPath $rp)){throw 'The files have not been read yet.'}
    $rows=@(Import-Csv -LiteralPath $rp | ForEach-Object {$o=[ordered]@{};foreach($p in $_.PSObject.Properties){$o[$p.Name]=[string]$p.Value};[pscustomobject]$o})
    $src=@();if(Test-Path -LiteralPath (Join-Path $d 'sources.csv')){$src=@(Import-Csv -LiteralPath (Join-Path $d 'sources.csv') | ForEach-Object {[pscustomobject]@{File=[string]$_.File;Kind=[string]$_.WhatItIs;Zone=[string]$_.TimesIn;ReadWith=[string]$_.ReadWith;Result=[string]$_.Result;Sha256=[string]$_.SHA256}})}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Session=[string]$A.Session;Case=[string](Get-TcHcP $s 'Case' '');Examiner=[string](Get-TcHcP $s 'Examiner' '');Saved=$saved;Rows=$rows;Sources=$src;Known=@(Read-TcEvKnownRows (Join-Path $d 'known-values.csv'));Window=[int](Get-TcHcP $s 'WindowMinutes' 15);Folders=@(Get-TcHcP $s 'ComputerFolders' @())}) -Depth 5)}
}
function Invoke-UiEvidenceSave {
    # Saves the examiner's checked records as reviewed.csv (extracted.csv stays as it was read). Times are checked first.
    param($A)
    $d=Get-TcEvDir ([string]$A.Session);$ex=Join-Path $d 'extracted.csv';if(-not (Test-Path -LiteralPath $ex)){throw 'The files have not been read yet.'}
    $cols=@((Get-Content -LiteralPath $ex -TotalCount 1 -Encoding UTF8).Trim([char]0xFEFF).Trim('"') -split '","')
    $bad=@();$out=@();$n=0
    foreach($r in @(@(Get-TcHcP $A 'Rows' @()) | Where-Object {$null -ne $_})){$n++;$o=[ordered]@{};foreach($c in $cols){$o[$c]=([string](Get-TcHcP $r $c '')) -replace '[\r\n]+',' '}
        if(-not $o['Id']){$o['Id']='m'+$n};if(@('yes','no') -notcontains $o['Include']){$o['Include']='yes'}
        $t=$o['Time'];if($t){$v=[datetime]::MinValue;if(-not [datetime]::TryParseExact($t,[string[]]@('yyyy-MM-dd HH:mm:ss','yyyy-MM-dd HH:mm'),[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$v)){$bad+=[string]$o['Id']}else{$o['Time']=$v.ToString('yyyy-MM-dd HH:mm:ss')}}
        elseif($o['Kind'] -ne 'Known' -and $o['Include'] -eq 'yes'){$bad+=[string]$o['Id']}
        $out+=[pscustomobject]$o}
    if($bad.Count){return [pscustomobject]@{Saved=$false;Bad=$bad;Message=('Time must be a date and time, for example 2026-11-02 16:19:00 ('+$bad.Count+' row'+$(if($bad.Count -eq 1){''}else{'s'})+').')}}
    Save-TcEvCsv $out $cols (Join-Path $d 'reviewed.csv')
    return [pscustomobject]@{Saved=$true;Bad=@();Rows=$out.Count;Message=('Saved '+$out.Count+' checked records.')}
}
function Get-UiEvidencePicture {
    # The page or screenshot a record was read from, for the screen to outline the line (PNG files in the review folder only).
    param($A)
    $d=Get-TcEvDir ([string]$A.Session);$img=[string]$A.Image;if(-not $img){throw 'This record was not read from a picture.'}
    $full=[IO.Path]::GetFullPath($(if([IO.Path]::IsPathRooted($img)){$img}else{Join-Path $d $img}))
    if(-not $full.StartsWith([IO.Path]::GetFullPath($d),[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetExtension($full) -ne '.png' -or -not (Test-Path -LiteralPath $full)){throw 'The picture is not in this review folder.'}
    $b=[IO.File]::ReadAllBytes($full);if($b.Length -lt 24 -or $b[1] -ne 0x50 -or $b[2] -ne 0x4E -or $b[3] -ne 0x47){throw 'Not a PNG picture.'}
    $w=($b[16] -shl 24) -bor ($b[17] -shl 16) -bor ($b[18] -shl 8) -bor $b[19];$h=($b[20] -shl 24) -bor ($b[21] -shl 16) -bor ($b[22] -shl 8) -bor $b[23]
    return [pscustomobject]@{Data=('data:image/png;base64,'+[Convert]::ToBase64String($b));Width=$w;Height=$h;Name=(Split-Path -Leaf $full)}
}
function Invoke-UiEvidenceKnown {
    # Saves the known numbers and IPs for this review, and as the drive's default list when asked.
    param($A)
    $rows=@(@(Get-TcHcP $A 'Rows' @()) | Where-Object {$null -ne $_ -and ([string](Get-TcHcP $_ 'Value' '')).Trim()} | ForEach-Object {$t=[string](Get-TcHcP $_ 'Trust' 'Unknown');if($script:TcEvTrust -notcontains $t){$t='Unknown'}
        [pscustomobject]@{Value=([string]$_.Value).Trim();Type=[string](Get-TcHcP $_ 'Type' '');Label=[string](Get-TcHcP $_ 'Label' '');Trust=$t;Note=[string](Get-TcHcP $_ 'Note' '')}})
    $cols=@('Value','Type','Label','Trust','Note');$done=@()
    $ses=[string](Get-TcHcP $A 'Session' '');if($ses){Save-TcEvCsv $rows $cols (Join-Path (Get-TcEvDir $ses) 'known-values.csv');$done+='this review'}
    if([bool](Get-TcHcP $A 'AsDefault' $false)){$kp=Get-TcEvKnownPath;[void](New-Item -ItemType Directory -Force -Path (Split-Path -Parent $kp));if(Test-Path -LiteralPath $kp){Copy-Item -LiteralPath $kp -Destination ($kp+'.'+(Get-Date).ToString('yyyyMMdd_HHmmss')+'.bak')};Save-TcEvCsv $rows $cols $kp;$done+='the drive''s default list (case\known-values.csv, the old one kept as .bak)'}
    return [pscustomobject]@{Rows=$rows.Count;Message=('Known values saved for '+($done -join ' and ')+'.')}
}
function Get-UiEvidenceUnlisted {
    # IP addresses and phone numbers in the records that are not in the known list yet.
    param($A)
    $d=Get-TcEvDir ([string]$A.Session);$rp=Join-Path $d 'reviewed.csv';if(-not (Test-Path -LiteralPath $rp)){$rp=Join-Path $d 'extracted.csv'}
    $have=@{};foreach($k in @(@(Get-TcHcP $A 'Known' @()) | Where-Object {$null -ne $_})){$v=[string]$k.Value;$have[$v.ToLowerInvariant()]=1;$p=Get-EvPhone $v;if($p){$have[$p]=1}}
    $out=@()
    foreach($r in @(Import-Csv -LiteralPath $rp)){foreach($pair in @(@([string]$r.IP,'IP'),@([string]$r.Number,'Phone'))){$v=$pair[0];if(-not $v){continue};$key=$(if($pair[1] -eq 'Phone'){Get-EvPhone $v}else{$v.ToLowerInvariant()})
        if(-not $key -or $have.ContainsKey($key)){continue};$have[$key]=1;$out+=[pscustomobject]@{Value=$v;Type=$pair[1];Label='';Trust='Unknown';Note=('first seen '+[string]$r.Time+' in '+[string]$r.SourceFile)}}}
    return [pscustomobject]@{Rows=$out}
}
function Invoke-UiEvidenceBuild {
    param($A)
    $d=Get-TcEvDir ([string]$A.Session);if(-not (Test-Path -LiteralPath (Join-Path $d 'extracted.csv'))){throw 'Read and check the files first.'}
    if((Get-TcEvState $d)[0] -eq 'running'){throw 'The worker is still running.'}
    $win=[int](Get-TcHcP $A 'Window' 15);if($win -lt 1 -or $win -gt 240){throw 'Match records within 1 to 240 minutes.'}
    $rep=[IO.Path]::GetFullPath((Get-TcHcReports));$fold=@()
    foreach($f in @(@(Get-TcHcP $A 'Folders' @()) | Where-Object {$_})){$n=[string]$f;if($n -match '[\\/]|\.\.' -or $n -notmatch '^(Health|Usage|Case)_'){throw 'Computer records come only from health checks, usage timelines and incident traces in Reports.'};$p=Join-Path $rep $n;if(-not (Test-Path -LiteralPath $p)){throw ('Not found in Reports: '+$n)};$fold+=$p}
    $sp=Join-Path $d 'session.json';$s=Read-TcHcJson $sp
    $s | Add-Member -NotePropertyName WindowMinutes -NotePropertyValue $win -Force;$s | Add-Member -NotePropertyName ComputerFolders -NotePropertyValue @($fold) -Force
    [IO.File]::WriteAllText($sp,(ConvertTo-Json -InputObject $s -Depth 4),(New-Object Text.UTF8Encoding $false))
    Start-TcEvWorker $d 'Build'
    return [pscustomobject]@{Session=[string]$A.Session}
}
function Get-UiEvidenceResult {
    param($A)
    $d=Get-TcEvDir ([string]$A.Session);$t=@(Get-ChildItem -LiteralPath $d -Directory -Filter 'timeline_*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1)
    if(-not $t.Count){throw 'The timeline has not been built yet.'};$o=$t[0].FullName
    $rows=@();$cp=Join-Path $o 'combined-timeline.csv';if(Test-Path -LiteralPath $cp){$rows=@(Import-Csv -LiteralPath $cp | ForEach-Object {[pscustomobject]@{Time=[string]$_.TimeLocal;Record=[string]$_.Record;What=[string]$_.What;Value=[string]$_.Value;Label=[string]$_.Label;Trust=[string]$_.Trust;Detail=[string]$_.Detail;Source=[string]$_.Source}})}
    $pr=Read-TcHcJson (Join-Path $d 'progress.json');$pdf=@(Get-ChildItem -LiteralPath $o -Filter '*.pdf' -File -ErrorAction SilentlyContinue | Select-Object -First 1);$html=@(Get-ChildItem -LiteralPath $o -Filter '*.html' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
    $cnt={param([string]$f) $p=Join-Path $o $f;if(Test-Path -LiteralPath $p){return @(Import-Csv -LiteralPath $p).Count};return 0}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Session=[string]$A.Session;Folder=$o;Rows=$rows;Summary=([string](Get-TcHcP $pr 'Text' '') -replace '^Timeline built: ','');Unlisted=(& $cnt 'not-in-known-list.csv')
        Pdf=$(if($pdf.Count){$pdf[0].FullName}else{''});Html=$(if($html.Count){$html[0].FullName}else{''})}) -Depth 4)}
}
function Invoke-UiEvidenceToCase {
    # "Use these records in the incident trace": the checked sign-ins, statements and "Ours" IPs go into the drive's case
    # files, each old file kept as .bak. Only when the examiner asks.
    param($A)
    $d=Get-TcEvDir ([string]$A.Session);$rp=Join-Path $d 'reviewed.csv';if(-not (Test-Path -LiteralPath $rp)){$rp=Join-Path $d 'extracted.csv'}
    if(-not (Test-Path -LiteralPath $rp)){throw 'Read and check the files first.'}
    $recs=@(Read-EvRecordsCsv $rp);$known=@(Read-EvKnown (Join-Path $d 'known-values.csv'))
    $done=@(Export-EvToCase $recs $known $(if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot}))
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Evidence' ('Written for the incident trace from '+$d+': '+($done -join ', '))}
    return [pscustomobject]@{Written=$done;Message=$(if($done.Count){'Written for the incident trace: '+($done -join ', ')+'. The old files were kept as .bak.'}else{'Nothing to write: no checked sign-ins or statements with times.'})}
}
