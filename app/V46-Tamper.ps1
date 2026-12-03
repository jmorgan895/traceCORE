# v4.6 glue: missing logs, anti-forensics and security-software tampering. Dot-sourced by Review-RemoteAccess.ps1.
# Runs on every collection (it does not need the bank log).

function Invoke-V46Tamper {
    param([string]$Folder,[string]$ToolRoot,$Meta,$Rsa)
    $result=[pscustomobject]@{Status='Not run';Detail='';Findings=@();Questions=@();Folder='tamper-and-missing-logs-v4.6'}
    try {
        $mod=Join-Path $ToolRoot 'addons\Modules\TamperEvidence.psm1'
        $pkg=Join-Path $ToolRoot 'PACKAGE-SHA256.json'
        if(Test-Path -LiteralPath $pkg){
            $expected=(Get-Content -LiteralPath $pkg -Raw | ConvertFrom-Json).PSObject.Properties['addons/Modules/TamperEvidence.psm1']
            if($expected -and (Get-FileHash -LiteralPath $mod -Algorithm SHA256).Hash -ne ([string]$expected.Value).ToUpperInvariant()){throw 'TamperEvidence module hash does not match PACKAGE-SHA256.json; not loaded.'}
        }
        Write-Host 'V4.6: checking for missing logs, cleared logs, anti-forensic tools and disabled/blocked security software ...'
        Import-Module $mod -Force -DisableNameChecking
        $start=[datetime]::Parse($Meta.StartUtc).ToLocalTime();$end=[datetime]::Parse($Meta.EndUtc).ToLocalTime()
        $cs=$null;try{$cs=[datetime]::Parse($Meta.CollectionStartUtc).ToLocalTime()}catch{}
        $pf=@();$ua=@()
        if($Rsa -and $Rsa.PSObject.Properties['Prefetch']){$pf=@($Rsa.Prefetch)}
        if($Rsa -and $Rsa.PSObject.Properties['UserAssist']){$ua=@($Rsa.UserAssist)}
        # Earlier runs of this tool on the same drive (their own wevtutil/auditpol/reg use is not tampering).
        $own=@()
        # 7.2.1: the old code took the parent of the tool folder, which is empty when the tool runs from a drive root
        # ("D:"); that failed the whole step on the first real run. Look in the data root's Reports folder instead.
        $dataRoot=if($env:RAR_DATA){$env:RAR_DATA}else{$ToolRoot}
        $repRoot=Join-Path ($dataRoot.TrimEnd('\')+'\') 'Reports'
        $reqs=@();if($repRoot -and (Test-Path -LiteralPath $repRoot)){$reqs=@(Get-ChildItem -LiteralPath $repRoot -Filter 'request.json' -Recurse -Depth 2 -File -ErrorAction SilentlyContinue | Where-Object {$_.FullName -match '\\Reports\\Case_'})}
        foreach($req in $reqs){
            $st=$req.Directory.CreationTime;$en=$st.AddHours(3)
            $res=Join-Path $req.DirectoryName 'result.json';if(Test-Path -LiteralPath $res){$en=(Get-Item -LiteralPath $res).LastWriteTime}
            $own+=[pscustomobject]@{Start=$st;End=$en}
        }
        $r=Invoke-TamperEvidence -OutputRoot $Folder -Start $start -End $end -CollectionStart $cs -Prefetch $pf -UserAssist $ua -OwnRuns $own
        $result.Status='Collected';$result.Findings=@($r.Findings);$result.Questions=@($r.Questions)
        $result.Detail=$(if(@($r.StepErrors).Count){'Partial: '+(@($r.StepErrors) -join ' | ')}else{'See tamper-and-missing-logs-v4.6\tamper-findings.csv.'})
    } catch { $result.Status='Unavailable or failed';$result.Detail=$_.Exception.Message }
    finally { Remove-Module TamperEvidence -ErrorAction SilentlyContinue }
    return $result
}

function Add-V46ToModel {
    param($Model,$T)
    $Model.Version='4.6'
    $Model | Add-Member NoteProperty TamperReview $T -Force
    if($T.Status -ne 'Collected'){$Model.Gaps=@(@('v4.6 tamper review: '+$T.Status+'. '+$T.Detail)+@($Model.Gaps))}
    elseif($T.Detail -like 'Partial*'){$Model.Gaps=@(@('v4.6 tamper review: '+$T.Detail)+@($Model.Gaps))}
    return $Model
}

function Add-V46FindingTable {
    # One row per date and time (settings found now are shown as "Now").
    param($D,$Rows)
    $cols=@(@('Date',42,66),@('Time',108,52),@('What was found',160,300),@('Rating',460,110))
    $head={Draw-PdfRectangle $D 42 $D.Y 528 18 '#123047';foreach($c in $cols){Draw-PdfText $D $c[0] ($c[1]+4) ($D.Y+5) 7.6 '#FFFFFF' 'Helvetica-Bold'};$D.Y+=18}
    if($D.Y+40 -gt 738){Add-ReviewPdfPage $D 'Signs of tampering (continued)' $D.Title}
    & $head
    $i=0
    foreach($x in @($Rows)){
        $lines=@(Get-PdfLines $D ([string]$x.What) 292 7.4);if($lines.Count -gt 3){$lines=@($lines[0..2]);$lines[2]+=' ...'}
        $h=[Math]::Max(18,6+$lines.Count*10)
        if($D.Y+$h -gt 738){Add-ReviewPdfPage $D 'Signs of tampering (continued)' $D.Title;& $head}
        $fill=$(if($x.Rating -eq 'LIKELY'){'#FDF1F0'}elseif($i%2){'#F4F7FA'}else{'#FFFFFF'});$i++
        Draw-PdfRectangle $D 42 $D.Y 528 $h $fill
        $date='Now';$time='(setting)'
        if([string]$x.TimeLocal -match '^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})'){$dt=[datetime]::ParseExact($Matches[1]+' '+$Matches[2],'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture);$date=$dt.ToString('ddd MM/dd/yy');$time=$dt.ToString('h:mm:ss tt')}
        Draw-PdfText $D $date 46 ($D.Y+5) 7.4
        Draw-PdfText $D $time 112 ($D.Y+5) 7.4 '#123047' 'Helvetica-Bold'
        $t=$D.Y+5;foreach($l in $lines){Draw-PdfText $D $l 164 $t 7.4;$t+=10}
        $c=$script:V45Colors[[string]$x.Rating];if(-not $c){$c='#6B7B8A'}
        Draw-PdfRectangle $D 464 ($D.Y+3) 96 12 $c;Draw-PdfText $D ([string]$x.Rating) 468 ($D.Y+5) 7 '#FFFFFF' 'Helvetica-Bold'
        $D.Y+=$h
    }
    $D.Y+=10
}

function Add-V46ExecutivePdfSection {
    param($D,$M,[string]$Subtitle)
    if(-not $M.PSObject.Properties['TamperReview'] -or $null -eq $M.TamperReview -or $M.TamperReview.Status -eq 'Not run'){return}
    $t=$M.TamperReview
    Add-ReviewPdfPage $D 'Log coverage and security settings requiring review' $Subtitle
    if($t.Status -ne 'Collected'){Add-PdfCallout $D 'TAMPER REVIEW DID NOT RUN' ([string]$t.Detail) '#A46A12' '#FFF4DE';return}
    $likely=@($t.Findings | Where-Object {$_.Rating -eq 'LIKELY'}).Count;$poss=@($t.Findings | Where-Object {$_.Rating -eq 'POSSIBLE'}).Count
    Add-PdfCallout $D $(if($likely){'RECORDS AND SETTINGS REQUIRING REVIEW'}elseif($poss){'ITEMS TO REVIEW'}else{'NO SUPPORTED TAMPERING CONCLUSION'}) ("$likely likely and $poss possible records/settings requiring review. Missing coverage, disabled settings and program names do not by themselves establish malicious tampering. Context-only findings remain in the full CSV; the table shows the items with supporting records or settings.") $(if($likely){'#B94D4D'}elseif($poss){'#A46A12'}else{'#536677'}) $(if($likely){'#FDF1F0'}else{'#FFF4DE'})
    foreach($q in @($t.Questions)){Add-V45Rating $D ([string]$q.Rating) ([string]$q.Question) ([string]$q.Answer)}
    $rows=@($t.Findings | Where-Object {$_.Rating -in @('LIKELY','POSSIBLE')} | Sort-Object @{e={if($_.Rating -eq 'LIKELY'){0}else{1}}},TimeLocal | Select-Object -First 60)
    if($rows.Count){Add-PdfHeading $D 'Each item, by date and time';Add-V46FindingTable $D @($rows | Sort-Object @{e={if($_.TimeLocal -match '^\d'){$_.TimeLocal}else{'0'}}})}
    Add-PdfParagraph $D 'Full detail: tamper-and-missing-logs-v4.6\tamper-findings.csv, event-log-health.csv, event-log-record-gaps.csv, security-software-status.csv, security-software-failures.csv, program-blocks-and-redirects.csv, anti-forensic-tools-and-settings.csv, security-software-logs\.' 8.5 '#536677'
}
