# traceCORE - stage 4: the examiner's review of the drafted rows.
# Every change is written to rows.csv and logged to review-log.csv (who, when, which row, old and new value).
# Needs V72-Case.ps1 and V72-Draft.ps1 dot-sourced first.

$script:RcLogColumns=@('Time','User','RowId','Field','Old','New')
function Get-RcUser {try{[Security.Principal.WindowsIdentity]::GetCurrent().Name}catch{[Environment]::UserName}}
function Get-RcRows {param($Case) $p=Join-Path $Case.Path 'rows.csv';if(Test-Path -LiteralPath $p){@(Import-Csv -LiteralPath $p)}else{@()}}
function Add-RcReviewLog {
    param($Case,[string]$RowId,[string]$Field,[string]$Old,[string]$New)
    $p=Join-Path $Case.Path 'review-log.csv'
    $r=[pscustomobject]@{Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');User=(Get-RcUser);RowId=$RowId;Field=$Field;Old=$Old;New=$New}
    if(Test-Path -LiteralPath $p){$r | Export-Csv -LiteralPath $p -NoTypeInformation -Encoding UTF8 -Append}else{$r | Export-Csv -LiteralPath $p -NoTypeInformation -Encoding UTF8}
}
function Set-RcRow {
    # Changes one row. Fields: Decision (Keep|Out), EditedShows, EditedRecord, EditedAddress, ExaminerNote, Status.
    # An empty Edited* value means "use the tool's draft". Saving any change marks the row reviewed.
    param($Case,[string]$RowId,[hashtable]$Changes,[switch]$NoReviewMark)
    $rows=@(Get-RcRows $Case);$hit=@($rows | Where-Object {$_.RowId -eq $RowId});if(-not $hit.Count){throw ('No row '+$RowId)}
    $row=$hit[0];$any=$false
    foreach($k in $Changes.Keys){
        if($k -notin 'Decision','EditedShows','EditedRecord','EditedAddress','ExaminerNote','Status'){throw ('Field '+$k+' cannot be changed here.')}
        $new=[string]$Changes[$k];$old=[string]$row.$k
        if($k -eq 'Decision' -and $new -notin 'Keep','Out'){throw 'Decision is Keep or Out.'}
        if($k -eq 'EditedShows' -and $new -eq [string]$row.Shows){$new=''}
        if($k -eq 'EditedRecord' -and $new -eq [string]$row.Record){$new=''}
        if($k -eq 'EditedAddress' -and $new -eq [string]$row.Address){$new=''}
        if($old -ne $new){$row.$k=$new;Add-RcReviewLog $Case $RowId $k $old $new;$any=$true}
    }
    if($any -and -not $NoReviewMark -and -not $Changes.ContainsKey('Status') -and $row.Status -ne 'reviewed'){Add-RcReviewLog $Case $RowId 'Status' $row.Status 'reviewed';$row.Status='reviewed'}
    if($any){Save-RcCsv $rows (Join-Path $Case.Path 'rows.csv') $script:RcRowColumns}
    return $row
}
function Approve-RcLink {
    # The examiner accepts a proposed link between a statement and a record more than 75 minutes away.
    param($Case,[string]$StatementId,[bool]$Approve=$true)
    $p=Join-Path $Case.Path 'review-links.csv';if(-not (Test-Path -LiteralPath $p)){throw 'No proposed links in this case.'}
    $links=@(Import-Csv -LiteralPath $p);$hit=@($links | Where-Object {$_.StatementId -eq $StatementId});if(-not $hit.Count){throw ('No proposed link for '+$StatementId)}
    $old=[string]$hit[0].Approved;$hit[0].Approved=$(if($Approve){'yes'}else{'no'})
    Save-RcCsv $links $p @('StatementId','RecordId','Minutes','Statement','Approved')
    Add-RcReviewLog $Case $StatementId 'Link' $old $hit[0].Approved
}
function Get-RcProposedLink {param($Case,[string]$StatementId) $p=Join-Path $Case.Path 'review-links.csv';if(Test-Path -LiteralPath $p){@(Import-Csv -LiteralPath $p | Where-Object {$_.StatementId -eq $StatementId})}else{@()}}
function Get-RcRowRecords {
    # The records behind a row, for the review panel.
    param($Case,$Row,$All=$null)
    if($null -eq $All){$All=@(Import-Csv -LiteralPath (Join-Path $Case.Path 'records.csv'))}
    $ids=@(([string]$Row.RecordIds) -split ' ' | Where-Object {$_})
    $set=@{};foreach($i in $ids){$set[$i]=1}
    @($All | Where-Object {$set.ContainsKey([string]$_.RecordId)} | Sort-Object Start)
}
function Get-RcSourceFileFor {
    # The copied original for a record (to show the picture or open the file).
    param($Case,$Record)
    $src=@(Get-RcSources $Case | Where-Object {$_.Code -eq $Record.SourceCode})
    if($src.Count){return (Join-Path (Join-Path $Case.Path 'sources') $src[0].File)}
    return ''
}
function Get-RcReviewSummary {
    param($Case)
    $rows=@(Get-RcRows $Case)
    [pscustomobject]@{Rows=$rows.Count;Kept=@($rows | Where-Object {$_.Decision -ne 'Out' -and $_.Status -ne 'no longer supported'}).Count;Out=@($rows | Where-Object {$_.Decision -eq 'Out'}).Count
        NeedsReview=@($rows | Where-Object {$_.Status -in 'new','changed','no longer supported' -or ($_.Notes -match 'Proposed link' -and $_.Status -ne 'reviewed')}).Count
        Edited=@($rows | Where-Object {$_.EditedShows -or $_.EditedRecord -or $_.EditedAddress}).Count;Highlighted=@($rows | Where-Object {$_.Highlight -eq 'yes'}).Count}
}
function Test-RcNeedsReview {param($Row) ($Row.Status -in 'new','changed','no longer supported') -or ($Row.Notes -match 'Proposed link' -and $Row.Status -ne 'reviewed')}
