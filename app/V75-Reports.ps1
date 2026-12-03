# traceCORE 7.5 Phase H4 - reports for an audience, as verifiable report packs.
#
# A report is made from one case (and its matter) for one audience:
#   criminal   Criminal referral   police, FBI/IC3: source index and custody first, findings with their records
#   civil      Civil / attorney    issue chronology and numbered exhibits; statements apart from records
#   insurance  Insurance claim     incident chronology, affected systems, documented losses, what is still unknown
#   client     Client summary      plain language: what happened, what was found, what is still open
#   examiner   Examiner (full)     everything, unredacted, for the file
# Each type is a set of sections and default redactions; the examiner can change both each time.
#
# The pack: <case>\reports\v<N>_<type>_<yyyyMMdd-HHmmss>\ (inside the case, so an encrypted case keeps it encrypted)
#   report.pdf, chronology.csv, findings.csv, sources.csv (the exhibit index), losses.csv, unknowns.csv, affected.csv,
#   collection.csv, timeline.csv (optional), custody.jsonl (the case's log as it was), exhibits\E<n>_<name> (matter
#   inputs, only when nothing is redacted), redactions.json (kinds and counts, never the values), verify-report.py,
#   manifest.json (every file with size and SHA-256), SHA256SUMS.txt.
# Versions are numbered per case and never overwritten. The manifest's SHA-256 goes into the case's custody log
# ("Report made"): that entry, outside the pack, is the anchor (7.5 packs are not signed). Reports never claim the
# evidence is admissible; each says what traceCORE did, with which versions, and what it could not see.
# Records are chosen, not invented: pinned in the timeline, linked to findings, marked in Linked leads. Losses are the
# chosen payment records with an amount; the same reference in two sources is counted once.
# Needs V72-Cases.ps1, V72-Case.ps1, V74-Custody.ps1, V74-Findings.ps1, Pdf-Writer.ps1; uses V75-Leads.ps1,
# V75-Investigate.ps1, V74-Coverage.ps1, V74-Timeline.ps1 when loaded.
Set-StrictMode -Version 2.0

$script:TcRptHere=$(if($PSScriptRoot){$PSScriptRoot}else{[IO.Path]::GetDirectoryName($PSCommandPath)})
$script:TcRptSections=[ordered]@{
    summary='Summary';losses='Documented losses';chronology='Incident chronology';affected='Affected systems and accounts';findings='Findings'
    unknowns='What is still unknown';sources='Source index and exhibits';custody='Custody log';collection='How the evidence was collected';timeline='Full timeline (CSV)'
}
$script:TcRptRedactions=[ordered]@{
    homeips='Home and personal IP addresses (from the client profile)'
    people='People not involved: accounts and names not in any finding, shown as "Staff member 1, 2..."'
    exposure='Breach exposure details (kept as "exposure found: yes/no")'
    notes='Examiner notes on records'
    accountnums='Bank account and card numbers (last four kept)'
}
$script:TcRptTypes=[ordered]@{
    criminal=[pscustomobject]@{Name='Criminal referral';For='Police, FBI/IC3';Sections=@('summary','sources','custody','chronology','findings','collection','unknowns');Off=@('timeline','losses','affected');Redact=@()}
    civil=[pscustomobject]@{Name='Civil / attorney';For='Attorneys';Sections=@('summary','chronology','findings','sources','collection','unknowns');Off=@('timeline','losses','affected','custody');Redact=@('people','exposure')}
    insurance=[pscustomobject]@{Name='Insurance claim';For='Insurers and adjusters';Sections=@('summary','losses','chronology','affected','findings','unknowns','collection');Off=@('timeline','sources','custody');Redact=@('homeips','people','exposure','accountnums')}
    client=[pscustomobject]@{Name='Client summary';For='The client';Sections=@('summary','chronology','affected','findings','unknowns');Off=@('losses','collection','sources','custody','timeline');Redact=@('notes','exposure')}
    examiner=[pscustomobject]@{Name='Examiner (full)';For='The examiner''s file';Sections=@('summary','losses','chronology','affected','findings','unknowns','sources','custody','collection','timeline');Off=@();Redact=@()}
}

function Get-TcRptP {param($O,[string]$N,$D=$null) if($null -eq $O){return $D};if($O -is [hashtable]){if($O.ContainsKey($N)){return $O[$N]};return $D};$p=$O.PSObject.Properties[$N];if($null -eq $p -or $null -eq $p.Value){return $D};return $p.Value}
function Get-TcRptList {param($V) if($null -eq $V){return @()};return @($V | ForEach-Object {$_})}
function Get-TcRptDir {param($C) return (Join-Path $C.Path 'reports')}
function Get-TcRptAmount {
    # "amount -48730.00" in a payment record -> the absolute amount, or $null
    param([string]$Text)
    $m=[regex]::Match($Text,'(?i)amount\s+(-?)\$?([\d,]+\.\d{2}|[\d,]+)');if(-not $m.Success){return $null}
    $v=0.0;if([double]::TryParse(($m.Groups[2].Value -replace ',',''),[Globalization.NumberStyles]::Float,[Globalization.CultureInfo]::InvariantCulture,[ref]$v)){return [math]::Abs($v)};return $null
}
function Format-TcRptMoney {param([double]$V) return ('$'+$V.ToString('#,##0.00',[Globalization.CultureInfo]::InvariantCulture))}

function Get-TcRptOrder {
    param($Record,$Zone)
    try{
        if([string](Get-TcRptP $Record 'Hold' '') -or [string](Get-TcRptP $Record 'Approximate' '') -match 'clock-change hour'){return [long]::MaxValue}
        if([string]$Record.Utc){return ([datetimeoffset]::Parse([string]$Record.Utc,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)).UtcDateTime.Ticks}
        $local=[datetime]::SpecifyKind([datetime]::Parse([string]$Record.Start,[Globalization.CultureInfo]::InvariantCulture),[DateTimeKind]::Unspecified)
        if($Zone.IsInvalidTime($local) -or $Zone.IsAmbiguousTime($local)){return [long]::MaxValue}
        return [TimeZoneInfo]::ConvertTimeToUtc($local,$Zone).Ticks
    }catch{return [long]::MaxValue}
}

function Format-TcRptWhen {
    param([string]$Time,[string]$Precision)
    if($Precision -in @('day','date only') -and $Time -match '^\d{4}-\d{2}-\d{2}'){return $Time.Substring(0,10)}
    $dropSeconds=($Precision -eq 'minute' -or ($Precision -eq 'about' -and $Time -match ':00(?:\.0+)?(?:Z|[+-]\d{2}:\d{2})?$'))
    if($dropSeconds -and $Time -match '^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}):\d{2}(?:\.\d+)?(.*)$'){return ($Matches[1]+$Matches[2])}
    return $Time
}

# ---------------------------------------------------------------- gathering
function Get-TcRptData {
    # everything the sections need, from the case and its matter (nothing is invented; every row names its source)
    param($C,$M)
    $recs=@();$rp=Join-Path $M.Path 'records.csv';if(Test-Path -LiteralPath $rp){$recs=@(Import-Csv -LiteralPath $rp)}
    $byId=@{};foreach($r in $recs){$byId[[string]$r.RecordId]=$r}
    $srcs=@(Get-TcSources $M.Path);$srcBy=@{};foreach($s in $srcs){$srcBy[[string]$s.Code]=$s}
    $findings=@(Read-TcFindings $C)
    $marks=@{};if(Get-Command Read-TcTlMarks -ErrorAction SilentlyContinue){try{$marks=Read-TcTlMarks $C}catch{}}
    $leadMarks=@();if(Get-Command Read-TcLeadMarks -ErrorAction SilentlyContinue){$leadMarks=@(Read-TcLeadMarks $M)}
    # which records: pinned, linked to findings, marked in Linked leads, payments
    $why=@{}
    foreach($k in @($marks.Keys)){if([bool](Get-TcRptP $marks[$k] 'Pinned' $false)){$why[$k]='pinned'}}
    foreach($f in $findings){foreach($ref in (@(Get-TcRptList $f.For)+@(Get-TcRptList $f.Against))){if([string]$ref -like 'timeline:*'){$id=([string]$ref).Substring(9);if(-not $why.ContainsKey($id)){$why[$id]=('finding '+[string]$f.Id)}}}}
    foreach($mk in $leadMarks){foreach($id in @([string]$mk.Record,[string]$mk.By)){if($id -and -not $why.ContainsKey($id)){$why[$id]='linked lead'}}}
    $contra=@{};foreach($mk in $leadMarks){$contra[[string]$mk.Record]=@(@(Get-TcRptList $contra[[string]$mk.Record])+[pscustomobject]@{By=[string]$mk.By;Note=[string]$mk.Note})}
    $reportZone=Get-RcTz $M
    $chron=@($why.Keys | Where-Object {$byId.ContainsKey($_)} | ForEach-Object {$byId[$_]} | Sort-Object @{e={Get-TcRptOrder $_ $reportZone}},@{e={[string]$_.Start}},@{e={[string]$_.RecordId}})
    # losses: the payment records the examiner chose (pinned, linked to a finding, marked), with an amount. A bank export
    # also holds payroll and fees: traceCORE does not decide which payments are losses.
    $loss=@();foreach($r in @($recs | Where-Object {[string]$_.Kind -eq 'Payment' -and $why.ContainsKey([string]$_.RecordId)})){$a=Get-TcRptAmount ([string]$r.Detail+' '+[string]$r.Action);if($null -eq $a){continue}
        $ref=@([regex]::Matches([string]$r.Detail,'\bRef ([A-Za-z0-9][A-Za-z0-9\-/]{2,40})') | ForEach-Object {$_.Groups[1].Value});$loss+=[pscustomobject]@{Rec=$r;Amount=$a;Ref=$(if($ref.Count){$ref[0]}else{''})}}
    # affected systems: the matter's cases; accounts in findings' records
    $tree=$null;try{$tree=Get-UiCasesTree}catch{}
    $cases=@();if($null -ne $tree){foreach($mm in @($tree.Matters)){if([string]$mm.Slug -eq (Split-Path $M.Path -Leaf)){$cases=@($mm.Cases)}}}
    $plan=$null;if(Get-Command Get-UiCasePlan -ErrorAction SilentlyContinue){try{$plan=Get-UiCasePlan ([pscustomobject]@{Matter=(Split-Path $M.Path -Leaf);Case=[string]$C.Id})}catch{}}
    $cov=$null;if(Get-Command Get-TcCoverageModel -ErrorAction SilentlyContinue){try{$cov=Get-TcCoverageModel $C $M}catch{}}
    $client=$null;try{foreach($cl in @(Get-TcClients)){if([string]$cl.Id -eq [string](Get-TcRptP $M 'ClientId' '')){$client=$cl}}}catch{}
    $acq=@();if(Get-Command Read-TcAcquisitions -ErrorAction SilentlyContinue){$ad=@(Get-TcCaseRunFolders $C);if(Get-Command Get-TcM365Runs -ErrorAction SilentlyContinue){try{$ad+=@(Get-TcM365Runs $C)}catch{}};foreach($d in $ad){try{$acq+=@(Read-TcAcquisitions $d.FullName)}catch{}}}
    return [pscustomobject]@{Case=$C;Matter=$M;Records=$recs;ById=$byId;Sources=$srcs;SourceBy=$srcBy;Findings=$findings;Marks=$marks;Why=$why;Contra=$contra;Chron=$chron;Losses=$loss;Cases=$cases;Plan=$plan;Coverage=$cov;Client=$client;Acq=$acq}
}

# ---------------------------------------------------------------- redaction (kinds and counts are recorded, never values)
function New-TcRptRedactor {
    param($Data,[string[]]$Kinds)
    $rules=New-Object 'System.Collections.Generic.List[object]'
    if($Kinds -contains 'homeips'){
        $p=Get-TcRptP $Data.Client 'Profile' $null;$ips=@(([string](Get-TcRptP $p 'HomeIPs' '')) -split '[\s,;]+' | Where-Object {$_})
        foreach($ip in $ips){$rules.Add([pscustomobject]@{Kind='homeips';Rx=New-Object regex ('(?<![\d.])'+[regex]::Escape($ip)+'(?![\d.])');With='[home IP removed]'})}
    }
    if($Kinds -contains 'people'){
        $inv=New-Object 'System.Collections.Generic.HashSet[string]'([StringComparer]::OrdinalIgnoreCase)
        foreach($f in $Data.Findings){foreach($rs in (Get-TcRptList $f.Records)){foreach($kv in (Get-TcRptList $rs.Raw)){if(@('Account','User','Person','Who') -contains [string]$kv.K -and [string]$kv.V){[void]$inv.Add(([string]$kv.V).Trim())}}}
            foreach($ref in @((Get-TcRptList $f.For)+(Get-TcRptList $f.Against))){if([string]$ref -like 'timeline:*'){$r=$Data.ById[([string]$ref).Substring(9)];if($null -ne $r){foreach($v in @([string]$r.Account,[string]$r.Person)){if($v){[void]$inv.Add($v.Trim())}}}}}}
        $others=@($Data.Chron | ForEach-Object {[string]$_.Account;[string]$_.Person} | Where-Object {$_ -and -not $inv.Contains($_.Trim())} | Sort-Object -Unique)
        $n=0;foreach($o in $others){$n++;$rules.Add([pscustomobject]@{Kind='people';Rx=New-Object regex ('(?i)(?<![\w@.])'+[regex]::Escape($o.Trim())+'(?![\w@])');With=('Staff member '+$n)})}
    }
    if($Kinds -contains 'accountnums'){$rules.Add([pscustomobject]@{Kind='accountnums';Rx=New-Object regex '(?<![\d\-/.])\d{4,13}(\d{4})(?![\d\-/.])';With='****$1'})}
    $o=[pscustomobject]@{Rules=$rules;Kinds=@($Kinds);Counts=@{}}
    foreach($k in $Kinds){$o.Counts[$k]=0}
    return $o
}
function Invoke-TcRedact {
    param($R,[string]$Text)
    if(-not $Text -or $null -eq $R){return $Text}
    $t=$Text
    foreach($rule in $R.Rules){$n=$rule.Rx.Matches($t).Count;if($n){$t=$rule.Rx.Replace($t,$rule.With);$R.Counts[$rule.Kind]=[int]$R.Counts[$rule.Kind]+$n}}
    return $t
}

# ---------------------------------------------------------------- the plan the window shows before making it
function Get-TcRptPlan {
    param($C,$M,[string]$Type,$Data=$null)
    if(-not $script:TcRptTypes.Contains($Type)){throw ('Unknown report type: '+$Type)}
    $t=$script:TcRptTypes[$Type];if($null -eq $Data){$Data=Get-TcRptData $C $M}
    $sup=@($Data.Findings | Where-Object {[string]$_.Status -eq 'Supported'}).Count;$hyp=@($Data.Findings | Where-Object {[string]$_.Status -eq 'Hypothesis'}).Count
    $q=@();if($null -ne $Data.Plan -and [bool](Get-TcRptP $Data.Plan 'Set' $false)){$q=@(Get-TcRptList $Data.Plan.Questions | Where-Object {[string]$_.Status -ne 'HAS RECORDS'})}
    $lossSum=0.0;foreach($g in @($Data.Losses | Group-Object {if($_.Ref){$_.Ref}else{[string]$_.Rec.RecordId}})){$lossSum+=(@($g.Group | ForEach-Object {$_.Amount}) | Measure-Object -Maximum).Maximum}
    $sec=@($script:TcRptSections.Keys | ForEach-Object {$k=$_;$on=($t.Sections -contains $k)
        $what=switch($k){
            'summary'{'the matter, period, counts and the main facts below, in plain words'}
            'losses'{$(if($Data.Losses.Count){[string]$Data.Losses.Count+' chosen payment record(s), '+(Format-TcRptMoney $lossSum)+' by reference (the same payment in two sources counted once)'}else{'no payments chosen yet: pin the payments that are losses in the timeline'})}
            'chronology'{[string]$Data.Chron.Count+' records: pinned, linked to findings, marked in Linked leads, and payments; each with its source'}
            'affected'{[string]@($Data.Cases).Count+' case(s): '+((@($Data.Cases) | ForEach-Object {[string]$_.Name}) -join ', ')}
            'findings'{[string]$sup+' supported, '+[string]$hyp+' hypothesis, each labelled with its records for and against'}
            'unknowns'{[string]$q.Count+' question(s) partly or not answered'+$(if($null -ne $Data.Coverage -and -not [bool](Get-TcRptP $Data.Coverage 'NoRun' $true)){', and coverage gaps'}else{''})}
            'sources'{[string]$Data.Sources.Count+' matter input(s) and the case''s runs, numbered as exhibits with their SHA-256'}
            'custody'{'the case''s custody log as it is now, with its chain check'}
            'collection'{'authority and scope, consent, versions used, acquisitions ('+[string]$Data.Acq.Count+')'}
            'timeline'{[string]$Data.Records.Count+' records as CSV'}
        }
        [pscustomobject]@{Id=$k;Name=$script:TcRptSections[$k];On=$on;What=$what}})
    $warn=@()
    if($hyp){$warn+=([string]$hyp+' finding(s) still a hypothesis.')}
    if($q.Count){$warn+=([string]$q.Count+' question(s) partly or not answered.')}
    if($t.Sections -contains 'losses' -and -not $Data.Losses.Count -and @($Data.Records | Where-Object {[string]$_.Kind -eq 'Payment'}).Count){$warn+='No payments are chosen as losses: pin the payments that are losses in the timeline (payroll and fees in a bank export are not counted on their own).'}
    if(-not $Data.Chron.Count){$warn+='No records are pinned, linked to findings or marked yet: the chronology will be empty. Pin records in the timeline first.'}
    if(-not $Data.Records.Count){$warn+='The matter timeline has not been built: build it (Timeline) first.'}
    $nAdmin=@($Data.Acq | Where-Object {[string](Get-TcRptP $_ 'Admin' '') -eq 'False' -or [string](Get-TcRptP $_ 'Method' '') -match 'without administrator'}).Count;if($nAdmin){$warn+=([string]$nAdmin+' collection(s) ran without administrator rights.')}
    $next=1;$d=Get-TcRptDir $C;if(Test-Path -LiteralPath $d){foreach($x in @(Get-ChildItem -LiteralPath $d -Directory -ErrorAction SilentlyContinue)){if($x.Name -match '^v(\d+)_'){$v=[int]$Matches[1];if($v -ge $next){$next=$v+1}}}}
    return [pscustomobject]@{Type=$Type;TypeName=$t.Name;For=$t.For;Sections=$sec;Redactions=@($script:TcRptRedactions.Keys | ForEach-Object {[pscustomobject]@{Id=$_;Name=$script:TcRptRedactions[$_];On=($t.Redact -contains $_)}});Warnings=$warn;NextVersion=$next
        Types=@($script:TcRptTypes.Keys | ForEach-Object {[pscustomobject]@{Id=$_;Name=$script:TcRptTypes[$_].Name;For=$script:TcRptTypes[$_].For}})}
}

# ---------------------------------------------------------------- making the pack
function Write-TcRptCsv {param($Rows,[string]$Path) if(@($Rows).Count){@($Rows) | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8}else{[IO.File]::WriteAllText($Path,"(none)`r`n")}}
function Get-TcRptSourceName {param($Data,[string]$Code) $s=$Data.SourceBy[$Code];if($null -ne $s){return ([string]$s.Code+' '+[string]$s.Description)};return $Code}

function Add-TcRptChronology {
    # Six-column, source-linked output. Split long rows at line boundaries; repeat headings on every page.
    # Full RecordId is kept in chronology.csv; display IDs are deterministic prefixes, extended on collision.
    param($D,$Rows)
    $widths=@(53.0,101.0,72.0,89.0,242.0,151.0)
    $headers=@('ID','TIME / PRECISION','RECORD','ADDRESS / NUMBER','WHAT THE RECORD SHOWS','SOURCE')
    $head={
        param([string]$Day,[bool]$Continued=$false)
        Add-ReviewPdfPage $D 'Incident chronology' $D.Title
        Add-PdfParagraph $D ($Day+$(if($Continued){' (continued)'}else{''})) 12 '#123047' $true 0 8
        $x=42.0;Draw-PdfRectangle $D 42 $D.Y 708 30 '#123047'
        for($col=0;$col -lt 6;$col++){
            $top=$D.Y+5
            foreach($line in @(Get-PdfLines $D $headers[$col] ($widths[$col]-12) 7.2 'Helvetica-Bold')){Draw-PdfText $D $line ($x+6) $top 7.2 '#FFFFFF' 'Helvetica-Bold';$top+=9}
            $x+=$widths[$col]
        };$D.Y+=30
    }
    $day='';$rowNo=0;$used=@{}
    foreach($item in @($Rows)){
        $date=$(if([string]$item.Time -match '^\d{4}-\d{2}-\d{2}'){([string]$item.Time).Substring(0,10)}else{'Date not resolved'})
        if($date -ne $day){$day=$date;& $head $day}
        $id=[string]$item.RecordId;$sha=[Security.Cryptography.SHA256]::Create()
        try{$hex=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($id))) -replace '-','').ToLowerInvariant()}finally{$sha.Dispose()}
        $length=8;$display='T-'+$hex.Substring(0,$length)
        while($used.ContainsKey($display) -and $used[$display] -ne $id){if($length -ge 64){throw 'Chronology display ID collision; the report was not finalized.'};$length+=4;$display='T-'+$hex.Substring(0,$length)}
        $used[$display]=$id
        $when=Format-TcRptWhen ([string]$item.Time) ([string]$item.Precision)
        if($item.PSObject.Properties['End'] -and $item.End -and [string]$item.End -ne [string]$item.Time){
            $end=Format-TcRptWhen ([string]$item.End) ([string]$item.Precision)
            $when+=' to '+$(if($item.Kind -eq 'Call' -and $item.Precision -eq 'minute'){'about '}else{''})+$end
        }
        $when+='; '+[string]$item.Precision
        if([string](Get-TcRptP $item 'Hold' '')){$when+='; TIME NOT RESOLVED: '+[string]$item.Hold}
        if([string](Get-TcRptP $item 'RecordedZone' '')){$when+='; source clock '+[string]$item.RecordedZone}
        $approx=[string](Get-TcRptP $item 'Approximate' '')
        if($approx -and $approx -notin @('no','false','0')){$when+='; '+$approx+' (approximate)'}
        $detail=[string]$item.What
        if($item.Detail){$detail+=$(if($detail){'. '}else{''})+[string]$item.Detail}
        if($item.PSObject.Properties['Written'] -and $item.Written){$detail+=' | Statement written: '+[string]$item.Written}
        if($item.ContradictedBy){$detail+=' | Contradicted by: '+[string]$item.ContradictedBy}
        if($item.Note){$detail+=' | Examiner note: '+[string]$item.Note}
        $source=[string]$item.Source+$(if($item.PSObject.Properties['SourceRef'] -and $item.SourceRef){'; locator '+[string]$item.SourceRef}else{'; locator not supplied'})+'; record '+$id
        $cells=@($display,$when,[string]$item.Kind,[string](Get-TcRptP $item 'Address' ''),$detail,$source)
        $lines=@();for($col=0;$col -lt 6;$col++){$lines+=,@(Get-PdfLines $D $cells[$col] ($widths[$col]-12) 7.5)}
        $at=0;$max=0;foreach($set in $lines){if($set.Count -gt $max){$max=$set.Count}}
        while($at -lt $max){
            $room=[int][Math]::Floor(((Get-PdfPageHeight $D)-54-$D.Y-12)/10)
            if($room -lt 2){& $head $day $true;continue}
            $take=[Math]::Min($room,$max-$at);$height=12+10*$take;$x=42.0
            $fill=$(if($item.Kind -like 'Statement*'){'#edf4fc'}elseif($item.ContradictedBy){'#fff4de'}elseif($rowNo % 2 -eq 0){'#f2f6f9'}else{'#ffffff'})
            Draw-PdfRectangle $D 42 $D.Y 708 $height $fill
            for($col=0;$col -lt 6;$col++){
                $top=$D.Y+6
                if($at -gt 0 -and $col -eq 0){foreach($part in @(Get-PdfLines $D ($display+' (cont.)') ($widths[$col]-12) 6)){Draw-PdfText $D $part ($x+6) $top 6 '#536677';$top+=8}}
                else{
                    $firstLine=$at
                    if($at -gt 0 -and $col -ne 4 -and $at -ge $lines[$col].Count){$firstLine=0}
                    for($lineNo=$firstLine;$lineNo -lt [Math]::Min($firstLine+$take,$lines[$col].Count);$lineNo++){
                    Draw-PdfText $D $lines[$col][$lineNo] ($x+6) $top 7.5 '#123047';$top+=10
                }}
                $x+=$widths[$col]
            }
            $D.Y+=$height;$at+=$take
            if($at -lt $max){& $head $day $true}
        };$rowNo++
    }
}
function New-TcReport {
    # A: Type, Sections (ids; default the type's), Redact (ids; default the type's), Summary (the examiner's own words, optional)
    param($C,$M,$A)
    $type=[string](Get-TcRptP $A 'Type' '');if(-not $script:TcRptTypes.Contains($type)){throw 'Choose who the report is for.'}
    $t=$script:TcRptTypes[$type]
    $secs=@(Get-TcRptList (Get-TcRptP $A 'Sections' $t.Sections) | ForEach-Object {[string]$_} | Where-Object {$script:TcRptSections.Contains($_)})
    if(-not $secs.Count){throw 'Choose at least one section.'}
    $red=@(Get-TcRptList (Get-TcRptP $A 'Redact' $t.Redact) | ForEach-Object {[string]$_} | Where-Object {$script:TcRptRedactions.Contains($_)})
    $data=Get-TcRptData $C $M
    $plan=Get-TcRptPlan $C $M $type $data
    $Rdx=$(if($red.Count){New-TcRptRedactor $data $red}else{$null})
    $X={param([string]$s) Invoke-TcRedact $Rdx $s}
    $ver=[int]$plan.NextVersion;$stamp=(Get-Date).ToString('yyyyMMdd-HHmmss');$name=('v'+$ver+'_'+$type+'_'+$stamp)
    $root=Get-TcRptDir $C;[void](New-Item -ItemType Directory -Force -Path $root)
    $dir=Join-Path $root $name;if(Test-Path -LiteralPath $dir){throw 'A report with this name already exists.'}
    $tmp=Join-Path $root ('.making-'+$name);if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Recurse -Force};[void](New-Item -ItemType Directory -Path $tmp)
    $who=$(if(Get-Command Get-TcCustodyWho -ErrorAction SilentlyContinue){Get-TcCustodyWho}else{$env:USERNAME})
    $app=$(if(Get-Command Get-TcAppVersion -ErrorAction SilentlyContinue){Get-TcAppVersion}else{'7.5.0'})
    $pin=$null;if(Get-Command Get-TcDefinitionPin -ErrorAction SilentlyContinue){try{$pin=Get-TcDefinitionPin $C.Path}catch{}}
    $defs=$(if($null -ne $pin){[string](Get-TcRptP $pin 'Version' '')}else{''})
    $tz=Get-RcTz $M;$zw=Get-RcZoneWord $tz
    try{
        # --- rows
        $chron=@($data.Chron | ForEach-Object {$r=$_;$cx=@(Get-TcRptList $data.Contra[[string]$r.RecordId])
            [pscustomobject]@{Time=[string]$r.Start;Utc=[string]$r.Utc;Precision=[string]$r.Precision;Kind=$(if([string]$r.Side -eq 'Statement'){'Statement (what a person said)'}else{[string]$r.Kind});What=(& $X ((@([string]$r.Action,[string]$r.Account,[string]$r.Address) | Where-Object {$_}) -join ' - '))
                Detail=(& $X ([string]$r.Detail));Source=(Get-TcRptSourceName $data ([string]$r.SourceCode));Computer=(& $X ([string]$r.Computer));Why=[string]$data.Why[[string]$r.RecordId]
                ContradictedBy=((@($cx | ForEach-Object {$b=$data.ById[$_.By];if($null -ne $b){[string]$b.Start+' '+(Get-TcRptSourceName $data ([string]$b.SourceCode))+$(if($_.Note -and $red -notcontains 'notes'){' ('+(& $X $_.Note)+')'}else{''})}}) -join '; '))
                Note=$(if($red -contains 'notes'){''}else{& $X ([string](Get-TcRptP $data.Marks[[string]$r.RecordId] 'Note' ''))});RecordId=[string]$r.RecordId
                End=[string](Get-TcRptP $r 'End' '');Address=(& $X ([string]$r.Address));SourceRef=(& $X ([string](Get-TcRptP $r 'SourceRef' '')));Written=[string](Get-TcRptP $r 'Written' '');Approximate=[string](Get-TcRptP $r 'Approximate' '');Hold=(& $X ([string](Get-TcRptP $r 'Hold' '')));RecordedZone=[string](Get-TcRptP $r 'RecordedZone' '')}})
        $finds=@($data.Findings | ForEach-Object {[pscustomobject]@{Id=[string]$_.Id;Status=[string]$_.Status;Statement=(& $X ([string]$_.Statement));Why=(& $X ([string]$_.Why));OtherExplanations=(& $X ([string]$_.Alt));RecordsFor=@(Get-TcRptList $_.For).Count;RecordsAgainst=@(Get-TcRptList $_.Against).Count}})
        $losses=@($data.Losses | Sort-Object {[string]$_.Rec.Start} | ForEach-Object {[pscustomobject]@{Date=([string]$_.Rec.Start).Substring(0,[math]::Min(10,([string]$_.Rec.Start).Length));What=(& $X ([string]$_.Rec.Action));Amount=(Format-TcRptMoney $_.Amount);Reference=[string]$_.Ref;Source=(Get-TcRptSourceName $data ([string]$_.Rec.SourceCode));Detail=(& $X ([string]$_.Rec.Detail))}})
        $lossSum=0.0;foreach($g in @($data.Losses | Group-Object {if($_.Ref){$_.Ref}else{[string]$_.Rec.RecordId}})){$lossSum+=(@($g.Group | ForEach-Object {$_.Amount}) | Measure-Object -Maximum).Maximum}
        $unk=@();if($null -ne $data.Plan -and [bool](Get-TcRptP $data.Plan 'Set' $false)){foreach($q in @(Get-TcRptList $data.Plan.Questions | Where-Object {[string]$_.Status -ne 'HAS RECORDS'})){$miss=@(Get-TcRptList $q.Sources | Where-Object {@('IN CASE','IN MATTER') -notcontains [string]$_.State} | ForEach-Object {[string]$_.Name+' ('+[string]$_.State+')'})
            $unk+=[pscustomobject]@{Area='Question';Item=[string]$q.Text;Status=[string]$q.Status;Detail=('Not available: '+($miss -join '; '))}}}
        if($null -ne $data.Coverage -and -not [bool](Get-TcRptP $data.Coverage 'NoRun' $true)){foreach($s in @(Get-TcRptList $data.Coverage.Sources | Where-Object {[string]$_.Status -notin @('ok','full')})){$unk+=[pscustomobject]@{Area='Coverage';Item=[string]$s.Name;Status=[string]$s.Status;Detail=([string]$s.Text+$(if($s.From){' (from '+[string]$s.From+')'}else{''}))}}}
        $aff=@($data.Cases | ForEach-Object {[pscustomobject]@{Case=[string]$_.Name;Kind=[string]$_.Kind;Computer=(& $X ([string]$_.Computer));Mailbox=(& $X ([string]$_.Mailbox));Runs=@(Get-TcRptList $_.Runs).Count;Encrypted=$(if($null -ne (Get-TcRptP $_ 'Crypt' $null) -and [string]$_.Crypt.State){'yes'}else{'no'})}})
        $ex=0;$srcRows=@($data.Sources | ForEach-Object {$ex++;[pscustomobject]@{Exhibit=('E'+$ex);Code=[string]$_.Code;Kind=[string]$_.Type;Description=(& $X ([string]$_.Description));File=[string]$_.File;Bytes=[long](Get-TcRptP $_ 'Bytes' 0);SHA256=([string]$_.SHA256).ToLowerInvariant();ProvidedBy=(& $X ([string](Get-TcRptP $_ 'ProvidedBy' '')));ProvidedOn=[string](Get-TcRptP $_ 'ProvidedOn' '');Added=[string](Get-TcRptP $_ 'Added' '')}})
        foreach($aq in $data.Acq){$ex++;$srcRows+=[pscustomobject]@{Exhibit=('E'+$ex);Code=[string]$aq.Id;Kind=('Acquisition: '+[string]$aq.Kind);Description=(& $X ([string]$aq.Computer+', '+[string]$aq.StartUtc+' to '+[string]$aq.EndUtc+' UTC'));File=('('+@(Get-TcRptList $aq.Files).Count+' files)');Bytes=0;SHA256='';ProvidedBy=(& $X ([string]$aq.Operator));ProvidedOn='';Added=''}}
        $auth=$(if(Get-Command Get-TcAuthority -ErrorAction SilentlyContinue){Get-TcAuthority $M}else{$null});$cons=$(if(Get-Command Get-TcConsent -ErrorAction SilentlyContinue){Get-TcConsent $C}else{$null})
        $coll=@([pscustomobject]@{Item='Authority';Value=$(if($null -ne $auth -and (Get-Command Format-TcAuthorityText -ErrorAction SilentlyContinue)){& $X (Format-TcAuthorityText $auth)}else{'(not recorded)'})}
            [pscustomobject]@{Item='Scope';Value=(& $X ([string](Get-TcRptP $auth 'Scope' '')))},[pscustomobject]@{Item='Not in scope';Value=(& $X ([string](Get-TcRptP $auth 'NotScope' '')))}
            [pscustomobject]@{Item='Custodian and basis';Value=(& $X ([string](Get-TcRptP $cons 'Custodian' '')+' - '+[string](Get-TcRptP $cons 'Basis' '')))}
            [pscustomobject]@{Item='traceCORE';Value=$app},[pscustomobject]@{Item='Artifact definitions (pinned to this case)';Value=$(if($defs){$defs}else{'(not pinned)'})}
            [pscustomobject]@{Item='Time zone of this report';Value=($zw+' (UTC kept in the CSV files)')}
            [pscustomobject]@{Item='Packages';Value='Not signed in 7.5. The custody entry "Report made" in the case names this pack''s manifest SHA-256.'})
        foreach($aq in $data.Acq){$coll+=[pscustomobject]@{Item=('Acquisition '+[string]$aq.Id);Value=(& $X ([string]$aq.Kind+' on '+[string]$aq.Computer+' by '+[string]$aq.Operator+'; '+[string](Get-TcRptP $aq 'Method' '')))}}
        # --- files
        if($secs -contains 'chronology'){
            # Keep the existing CSV interface; extra layout metadata is only used in the PDF.
            Write-TcRptCsv @($chron | Select-Object Time,Utc,Precision,Kind,What,Detail,Source,Computer,Why,ContradictedBy,Note,RecordId) (Join-Path $tmp 'chronology.csv')
        }
        if($secs -contains 'findings'){Write-TcRptCsv $finds (Join-Path $tmp 'findings.csv')}
        if($secs -contains 'losses'){Write-TcRptCsv $losses (Join-Path $tmp 'losses.csv')}
        if($secs -contains 'unknowns'){Write-TcRptCsv $unk (Join-Path $tmp 'unknowns.csv')}
        if($secs -contains 'affected'){Write-TcRptCsv $aff (Join-Path $tmp 'affected.csv')}
        if($secs -contains 'collection'){Write-TcRptCsv $coll (Join-Path $tmp 'collection.csv')}
        if($secs -contains 'sources'){
            Write-TcRptCsv $srcRows (Join-Path $tmp 'sources.csv')
            if(-not $red.Count){$ed=Join-Path $tmp 'exhibits';[void](New-Item -ItemType Directory -Path $ed)
                foreach($row in @($srcRows | Where-Object {$_.Kind -notlike 'Acquisition*'})){$f=Join-Path (Join-Path $M.Path 'sources') $row.File;if(Test-Path -LiteralPath $f){Copy-Item -LiteralPath $f -Destination (Join-Path $ed ($row.Exhibit+'_'+(([string]$row.File) -replace '[^A-Za-z0-9._-]','_')))}}}
        }
        if($secs -contains 'custody' -and (Test-Path -LiteralPath (Join-Path $C.Path 'custody.jsonl'))){Copy-Item -LiteralPath (Join-Path $C.Path 'custody.jsonl') -Destination (Join-Path $tmp 'custody.jsonl')}
        if($secs -contains 'timeline'){
            $tl=@($data.Records | ForEach-Object {[pscustomobject]@{Time=[string]$_.Start;Utc=[string]$_.Utc;Precision=[string]$_.Precision;Kind=[string]$_.Kind;Account=(& $X ([string]$_.Account));Address=(& $X ([string]$_.Address));Action=(& $X ([string]$_.Action));Detail=(& $X ([string]$_.Detail));Computer=(& $X ([string]$_.Computer));Source=[string]$_.SourceCode;RecordId=[string]$_.RecordId}})
            Write-TcRptCsv $tl (Join-Path $tmp 'timeline.csv')
        }
        # --- the PDF
        if(-not (Get-Command New-ReviewPdf -ErrorAction SilentlyContinue)){. (Join-Path $script:TcRptHere 'Pdf-Writer.ps1')}
        $null=. {  # the PDF writer reports where it drew each line; that is not wanted here
        $D=New-ReviewPdf (Join-Path $tmp 'report.pdf') ([string]$t.Name+' report: '+[string]$M.Name) (Join-Path $script:TcRptHere 'pdf-font-widths.json')
        $D | Add-Member -NotePropertyName PageW -NotePropertyValue 792.0 -Force
        $D | Add-Member -NotePropertyName PageH -NotePropertyValue 612.0 -Force
        $D.Brand=('TRACECORE / '+([string]$t.Name).ToUpperInvariant()+' REPORT / v'+$ver);$D.Continued=([string]$t.Name+' report (continued)')
        $D | Add-Member -NotePropertyName Footer -NotePropertyValue ('CONFIDENTIAL | '+[string]$t.Name+' report v'+$ver+' | Check it with verify-report.py; the manifest SHA-256 is in the case custody log.') -Force
        Add-ReviewPdfPage $D ([string]$M.Name+' - '+(& $X ([string]$C.Name))) ('Matter period '+[string](Get-TcRptP $M 'PeriodStart' '')+' to '+[string](Get-TcRptP $M 'PeriodEnd' '')+' - times in '+$zw+' time - made '+(Get-Date).ToString('d MMM yyyy HH:mm')+' by '+$who+' - traceCORE '+$app+$(if($defs){', definitions '+$defs}else{''}))
        Add-PdfHeading $D 'Read this report with its evidence limits'
        Add-PdfParagraph $D 'Only examiner-selected records appear in the chronology. Statements remain attributed; a correction or contradiction does not replace the original. Times retain the source precision and clock basis. Missing records are not proof an event did not happen. Each printed row names its full record ID, which is also in chronology.csv, and its source locator when supplied.' 9 '#536677'
        foreach($gap in @($unk | Where-Object {$_.Area -eq 'Coverage'})){Add-PdfParagraph $D ($gap.Item+': '+$gap.Status+'. '+$gap.Detail) 8.5 '#8a5a00' $false 0 3}
        if(-not @($unk | Where-Object {$_.Area -eq 'Coverage'}).Count){Add-PdfParagraph $D 'No source-retention gaps were supplied to this report. This is not a claim that every source or date is covered.' 8.5 '#536677'}
        foreach($s in $secs){
            switch($s){
                'summary' {Add-PdfHeading $D 'Summary'
                    $own=([string](Get-TcRptP $A 'Summary' '')).Trim();if($own){Add-PdfParagraph $D (& $X $own)}
                    Add-PdfMetrics $D @([pscustomobject]@{Value=[string]$chron.Count;Label='records in the chronology';Color='#123047'},[pscustomobject]@{Value=[string]@($data.Findings | Where-Object {[string]$_.Status -eq 'Supported'}).Count;Label='supported findings';Color='#1d6b2f'},[pscustomobject]@{Value=[string]@($data.Findings | Where-Object {[string]$_.Status -eq 'Hypothesis'}).Count;Label='hypotheses (not proven)';Color='#8a5a00'},[pscustomobject]@{Value=$(if($data.Losses.Count){Format-TcRptMoney $lossSum}else{'-'});Label='payments chosen as losses, by reference';Color='#7a140c'})
                    foreach($w in @($plan.Warnings)){Add-PdfParagraph $D ('Note: '+$w) 9 '#8a5a00' $false 0 3}}
                'losses' {Add-PdfHeading $D 'Documented losses'
                    if(-not $losses.Count){Add-PdfParagraph $D 'No payments were chosen as losses (pinned in the timeline or linked to a finding).'}
                    foreach($l in $losses){Add-PdfParagraph $D ($l.Date+'  '+$l.What+'  '+$l.Amount+$(if($l.Reference){'  ref '+$l.Reference}else{''})+'  ('+$l.Source+')') 9 '#123047' $false 0 3}
                    if($losses.Count){Add-PdfParagraph $D ('Total by reference: '+(Format-TcRptMoney $lossSum)+'. The same payment recorded in two sources is counted once. Amounts are as the records show them; recoveries are not deducted.') 9 '#536677' $false 0 6}}
                'chronology' {
                    if(-not $chron.Count){Add-PdfHeading $D 'Incident chronology';Add-PdfParagraph $D 'No records were pinned, linked to findings or marked in Linked leads.'}
                    else{Add-TcRptChronology $D $chron}}
                'affected' {Add-PdfHeading $D 'Affected systems and accounts'
                    foreach($af in $aff){Add-PdfParagraph $D ($af.Case+' ('+$af.Kind+$(if($af.Computer){', '+$af.Computer}else{''})+$(if($af.Mailbox){', '+$af.Mailbox}else{''})+'): '+$af.Runs+' collection(s)') 9 '#123047' $false 0 3}}
                'findings' {Add-PdfHeading $D 'Findings'
                    if(-not $finds.Count){Add-PdfParagraph $D 'No findings were written.'}
                    foreach($f in $finds){Add-PdfParagraph $D ($f.Id+' '+([string]$f.Status).ToUpperInvariant()+': '+$f.Statement) 9.5 $(if($f.Status -eq 'Supported'){'#1d6b2f'}elseif($f.Status -eq 'Hypothesis'){'#8a5a00'}else{'#123047'}) $true 0 2
                        Add-PdfParagraph $D ($(if($f.Why){'Why: '+$f.Why+' '}else{''})+'Records for: '+$f.RecordsFor+', against: '+$f.RecordsAgainst+'.'+$(if($f.OtherExplanations){' Other explanations considered: '+$f.OtherExplanations}else{''})) 8.5 '#536677' $false 12 6}}
                'unknowns' {Add-PdfHeading $D 'What is still unknown'
                    if(-not $unk.Count){Add-PdfParagraph $D 'Nothing recorded as unknown. That does not mean the evidence is complete; see how it was collected.'}
                    foreach($u in $unk){Add-PdfParagraph $D ($u.Item+' ('+$u.Status+'): '+$u.Detail) 9 '#123047' $false 0 3}}
                'sources' {Add-PdfHeading $D 'Source index and exhibits'
                    foreach($s2 in $srcRows){Add-PdfParagraph $D ($s2.Exhibit+'  '+$s2.Code+' - '+$s2.Description+' ('+$s2.Kind+')'+$(if($s2.SHA256){'  SHA-256 '+$s2.SHA256}else{''})) 8.5 '#123047' $false 0 3}
                    if($red.Count){Add-PdfParagraph $D 'The original files are not included because this report is redacted; they are kept in the case and their SHA-256 are listed above.' 8.5 '#536677' $false 0 6}}
                'custody' {Add-PdfHeading $D 'Custody log'
                    $cu=Read-TcCustody $C.Path;Add-PdfParagraph $D ([string]$cu.Count+' entries; '+$(if($cu.Ok){'the hash chain checks out.'}else{'PROBLEM: '+[string]$cu.Problem})+' The full log is custody.jsonl in this pack.') 9}
                'collection' {Add-PdfHeading $D 'How the evidence was collected'
                    foreach($co in $coll){if($co.Value){Add-PdfParagraph $D ($co.Item+': '+$co.Value) 9 '#123047' $false 0 3}}}
                'timeline' {Add-PdfHeading $D 'Full timeline';Add-PdfParagraph $D ('timeline.csv in this pack: '+$data.Records.Count+' records with their UTC time and source.') 9}
            }
        }
        Add-PdfHeading $D 'About this report'
        Add-PdfParagraph $D ('This report was made by traceCORE '+$app+' from the records listed. It says what was found and what could not be seen; it does not say the evidence is admissible, and it is not legal advice. Times are '+$zw+' time unless marked UTC. Records from different sources keep their own clocks.') 8.5 '#536677'
        if($red.Count){Add-PdfParagraph $D ('Redacted in this report: '+((@($red | ForEach-Object {$script:TcRptRedactions[$_]})) -join '; ')+'. The case keeps everything.') 8.5 '#536677'}
        Add-PdfParagraph $D 'To check this pack on any computer with Python 3: python3 verify-report.py <this folder>. Every file''s SHA-256 is in manifest.json and SHA256SUMS.txt.' 8.5 '#536677'
        Save-ReviewPdf $D
        }
        # --- redactions, verifier, manifest
        $applied=@();if($null -ne $Rdx){$applied=@($red | ForEach-Object {[pscustomobject]@{Kind=$_;Name=$script:TcRptRedactions[$_];Count=[int]$Rdx.Counts[$_]}})}
        [IO.File]::WriteAllText((Join-Path $tmp 'redactions.json'),(ConvertTo-Json -Depth 4 ([pscustomobject]@{Applied=$applied;Note='Kinds and counts only. The case keeps the unredacted records.'})),(New-Object Text.UTF8Encoding $false))
        $vr=Join-Path $script:TcRptHere ('exchange'+[IO.Path]::DirectorySeparatorChar+'verify_report.py');if(Test-Path -LiteralPath $vr){Copy-Item -LiteralPath $vr -Destination (Join-Path $tmp 'verify-report.py')}
        $files=@(Get-ChildItem -LiteralPath $tmp -Recurse -File | Sort-Object FullName | ForEach-Object {[pscustomobject]@{Path=$_.FullName.Substring($tmp.Length).TrimStart('\','/').Replace('\','/');Bytes=$_.Length;Sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}})
        $man=[pscustomobject]@{Kind='traceCORE report pack';Format=1;Type=$type;TypeName=[string]$t.Name;Version=$ver;Name=$name;Matter=[string]$M.Name;Case=[string]$C.Name;CaseId=[string]$C.Id
            Made=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');MadeUtc=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss');MadeBy=$who;Computer=$env:COMPUTERNAME;App=$app;Definitions=$defs;TimeZone=$zw
            Sections=$secs;Redactions=@($applied | ForEach-Object {$_.Kind});Signed=$false;Admissibility='Not claimed.';Files=$files}
        $mj=ConvertTo-Json -Depth 5 $man;[IO.File]::WriteAllText((Join-Path $tmp 'manifest.json'),$mj,(New-Object Text.UTF8Encoding $false))
        $msha=(Get-FileHash -LiteralPath (Join-Path $tmp 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant()
        $sums=@($files | ForEach-Object {$_.Sha256+'  '+$_.Path})+@($msha+'  manifest.json')
        [IO.File]::WriteAllText((Join-Path $tmp 'SHA256SUMS.txt'),(($sums -join "`n")+"`n"),(New-Object Text.UTF8Encoding $false))
        Move-Item -LiteralPath $tmp -Destination $dir
    }catch{if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue};throw}
    [void](Add-TcCustody $C.Path 'Report made' ($name+'; manifest SHA-256 '+$msha+'; '+$files.Count+' files') ([string]$t.Name+$(if($applied.Count){'; redacted: '+((@($applied | ForEach-Object {$_.Kind})) -join ', ')}else{''})))
    return [pscustomobject]@{Name=$name;Folder=$dir;Version=$ver;Type=$type;ManifestSha256=$msha;Files=$files.Count;Redactions=$applied;Warnings=@($plan.Warnings)}
}
function Get-TcReports {
    param($C)
    $d=Get-TcRptDir $C;if(-not (Test-Path -LiteralPath $d)){return @()}
    $out=@();foreach($x in @(Get-ChildItem -LiteralPath $d -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '^v\d+_'})){
        $mp=Join-Path $x.FullName 'manifest.json';$m=$null;try{$m=[IO.File]::ReadAllText($mp) | ConvertFrom-Json}catch{}
        $out+=[pscustomobject]@{Name=$x.Name;Version=[int](Get-TcRptP $m 'Version' 0);Type=[string](Get-TcRptP $m 'Type' '');TypeName=[string](Get-TcRptP $m 'TypeName' '');Made=[string](Get-TcRptP $m 'Made' '');MadeBy=[string](Get-TcRptP $m 'MadeBy' '');Files=@(Get-TcRptList (Get-TcRptP $m 'Files' @())).Count;Redactions=@(Get-TcRptList (Get-TcRptP $m 'Redactions' @()));Sections=@(Get-TcRptList (Get-TcRptP $m 'Sections' @()));Folder=$x.FullName}}
    return @($out | Sort-Object Version -Descending)
}
function Test-TcReport {
    # the pack against its manifest (verify_report.py), and its manifest against the case's custody log (the anchor)
    param($C,[string]$Folder)
    $v=Invoke-TcxTool @('verify',$Folder)
    $anchor=$null
    if($null -ne $C){$cu=Read-TcCustody $C.Path;if($cu.Ok -and [string]$v.ManifestSha256 -match '^[0-9a-f]{64}$'){foreach($e in @($cu.Entries)){if([string]$e.Action -eq 'Report made' -and [string]$e.Item -match [regex]::Escape([string]$v.ManifestSha256)){$anchor=$e}}}}
    $sourceCount=0;$sourceOk=$null
    if($null -ne $C -and [string]$v.Kind -eq 'report pack'){
        $matterObj=Get-TcMatter (Split-Path (Split-Path (Split-Path $C.Path -Parent) -Parent) -Leaf)
        $originals=@(Get-TcSources $matterObj.Path)
        $sourceOk=$true
        foreach($entry in @(Get-TcRptList (Get-TcRptP $v 'ExhibitSources' @()))){
            $sourceMatches=@($originals | Where-Object {[string]$_.Code -eq [string]$entry.Code -and [string]$_.File -eq [string]$entry.File})
            if($sourceMatches.Count -ne 1 -or [string]$entry.SHA256 -notmatch '^[0-9a-fA-F]{64}$' -or ([string]$sourceMatches[0].SHA256).ToLowerInvariant() -ne ([string]$entry.SHA256).ToLowerInvariant()){
                $sourceOk=$false
                $v.Problems=@($v.Problems)+[pscustomobject]@{Code='exhibit-original';Item=[string]$entry.Exhibit;Text='The source index does not match the fingerprint recorded when this source was imported.'}
            }else{$sourceCount++}
        }
        if(-not $sourceOk){$v.Ok=$false}
    }
    $v | Add-Member -NotePropertyName OriginalSourcesOk -NotePropertyValue $sourceOk -Force
    $v | Add-Member -NotePropertyName OriginalSourcesChecked -NotePropertyValue $sourceCount -Force
    $v | Add-Member -NotePropertyName Anchored -NotePropertyValue ($null -ne $anchor) -Force
    $v | Add-Member -NotePropertyName AnchorEntry -NotePropertyValue $(if($null -ne $anchor){[pscustomobject]@{Seq=$anchor.Seq;TimeUtc=[string]$anchor.TimeUtc;Who=[string]$anchor.Who}}else{$null}) -Force
    return $v
}
function Save-TcReportCopy {
    # the pack copied to a folder to send, as a folder and a ZIP of it; the copy is checked before it is reported done
    param($C,[string]$Name,[string]$Folder)
    if($Name -notmatch '^v[0-9]+_(criminal|civil|insurance|client|examiner)_[0-9]{8}-[0-9]{6}$'){throw 'No such report.'}
    $src=Join-Path (Get-TcRptDir $C) $Name;if(-not (Test-Path -LiteralPath $src)){throw 'No such report.'}
    if(-not $Folder -or -not (Test-Path -LiteralPath $Folder -PathType Container)){throw 'Choose a folder.'}
    $dst=Join-Path $Folder $Name;if(Test-Path -LiteralPath $dst){throw ('Already there: '+$dst)}
    Copy-Item -LiteralPath $src -Destination $dst -Recurse
    $zip=$dst+'.zip';if(Test-Path -LiteralPath $zip){throw ('Already there: '+$zip)}
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    [IO.Compression.ZipFile]::CreateFromDirectory($dst,$zip,[IO.Compression.CompressionLevel]::Optimal,$true)
    $v1=Invoke-TcxTool @('verify',$dst);$v2=Invoke-TcxTool @('verify',$zip)
    if(-not $v1.Ok -or -not $v2.Ok){throw 'The copy did not verify; it was left where it is for you to check.'}
    [void](Add-TcCustody $C.Path 'Report copied' ($Name+' to '+$Folder+' (folder and ZIP, both verified)') '')
    return [pscustomobject]@{Folder=$dst;Zip=$zip;ManifestSha256=[string]$v1.ManifestSha256}
}

# ---------------------------------------------------------------- window commands
function Get-UiReportPlan {param($A) $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter);return [pscustomobject]@{Json=(ConvertTo-Json -Depth 6 (Get-TcRptPlan $c $m ([string](Get-TcRptP $A 'Type' 'insurance'))))}}
function Invoke-UiReportMake {param($A) $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter);return [pscustomobject]@{Json=(ConvertTo-Json -Depth 6 (New-TcReport $c $m $A))}}
function Get-UiCaseReports {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case)
    $list=@(Get-TcReports $c | ForEach-Object {$r=$_;$v=$null;try{$v=Test-TcReport $c $r.Folder}catch{}
        $r | Add-Member -NotePropertyName Verified -NotePropertyValue $(if($null -ne $v){[bool]$v.Ok -and [bool]$v.Anchored}else{$false}) -Force
        $r | Add-Member -NotePropertyName Anchored -NotePropertyValue $(if($null -ne $v){[bool]$v.Anchored}else{$false}) -Force
        $r | Add-Member -NotePropertyName Checked -NotePropertyValue $(if($null -ne $v){[int]$v.Checked}else{0}) -Force
        $r | Add-Member -NotePropertyName Problems -NotePropertyValue $(if($null -ne $v){@($v.Problems).Count}else{-1}) -Force;$r})
    return [pscustomobject]@{Json=(ConvertTo-Json -Depth 5 ([pscustomobject]@{Reports=$list}))}
}
function Invoke-UiReportVerify {param($A) if([string]$A.Name -notmatch '^v[0-9]+_(criminal|civil|insurance|client|examiner)_[0-9]{8}-[0-9]{6}$'){throw 'No such report.'};$c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);return [pscustomobject]@{Json=(ConvertTo-Json -Depth 6 (Test-TcReport $c (Join-Path (Get-TcRptDir $c) ([string]$A.Name))))}}
function Invoke-UiReportCopy {param($A) $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);return (Save-TcReportCopy $c ([string]$A.Name) ([string]$A.Folder))}
