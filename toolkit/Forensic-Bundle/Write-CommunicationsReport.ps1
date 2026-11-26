#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$CaseDirectory)
$ErrorActionPreference='Stop';$root=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $root 'adapters/Pdf-Writer.ps1')
$m=Get-Content -LiteralPath (Join-Path $CaseDirectory 'communications/assessment.json') -Raw | ConvertFrom-Json
function Format-CommUtc($Value){if($Value -is [datetime]){return $Value.ToUniversalTime().ToString('o')};return [string]$Value}
$path=Join-Path $CaseDirectory 'communications/Report.pdf'
$d=New-ReviewPdf $path 'Offline Outlook and Teams evidence' (Join-Path $root 'adapters/pdf-font-widths.json')
Add-ReviewPdfPage $d 'Outlook and Teams evidence' 'Local analysis / No installation / No cloud access'
Add-PdfCallout $d 'PARTIAL LOCAL EVIDENCE - REVIEW COVERAGE' 'This report examines available local/acquired records. It does not establish complete mailbox or chat history, prove reading/clicking, or issue a clean/compromised verdict.'
Add-PdfParagraph $d ('UTC: '+(Format-CommUtc $m.StartUtc)+' to '+(Format-CommUtc $m.EndUtcExcluded)+' (end excluded).') 9 '#536677'
Add-PdfMetrics $d @(
 [pscustomobject]@{Value=$m.Metrics.TotalRecords;Label='All normalized local records';Color='#326EB8'},
 [pscustomobject]@{Value=$m.Metrics.SelectedWindowRecords;Label='Selected-window records';Color='#007F83'},
 [pscustomobject]@{Value=$m.Metrics.UndatedRecords;Label='Undated records / candidates';Color='#A46A12'},
 [pscustomobject]@{Value=$m.Metrics.InWindowReviewIndicators;Label='In-window content review hints';Color='#A46A12'})
Add-PdfHeading $d 'What the counts mean'
Add-PdfParagraph $d 'Records may include multiple cache versions and candidates. Counts are not unique conversations, incidents or people. Content rules identify wording or attachment types to review; they do not diagnose malware or unauthorized access.'
Add-PdfHeading $d 'Important limitations'
foreach($l in $m.Limitations){Add-PdfParagraph $d ('- '+$l) 9.5 '#536677'}
Add-PdfParagraph $d 'New Outlook native binary caches and encrypted/unsupported formats can remain undecoded. Classic PST/OST parsing is limited to supported allocated records. Teams/IndexedDB results depend on local retention and application schemas.' 9.5 '#A46A12'
Add-ReviewPdfPage $d 'Content requiring review' 'Selected-window messages and cache candidates / Full records remain in JSONL'
if(-not $m.Findings.Count){Add-PdfParagraph $d 'No selected-window records matched these content rules. This does not establish absence of malicious messages, missing chats, earlier activity or compromise.'}
foreach($r in @($m.Findings | Select-Object -First 40)){
 Add-PdfHeading $d ($r.Application+': '+$(if($r.Subject){$r.Subject}else{$r.Sender}))
 Add-PdfParagraph $d ((Format-CommUtc $r.TimeUtc)+' | '+$r.Confidence+' | '+$r.EvidenceId) 8.5 '#536677'
 Add-PdfParagraph $d (@($r.Indicators) -join '; ') 9.5 '#A46A12'
 $body=[string]$r.Body;if($body.Length -gt 450){$body=$body.Substring(0,450)+' [display truncated]'}
 Add-PdfParagraph $d $body 9
 Add-PdfParagraph $d ($r.SourceId+' | '+$r.Locator) 8 '#536677'
}
if($m.Findings.Count -gt 40){Add-PdfParagraph $d 'PDF displays first 40 findings; full structured records are retained.' 9 '#A46A12'}
Add-ReviewPdfPage $d 'Coverage and evidence trail' 'Local caches are not a server archive / Check failures and missing data'
foreach($c in $m.Coverage){
 Add-PdfParagraph $d ($c.Source+': '+$c.Status) 10 '#143247' $true
 Add-PdfParagraph $d $c.Detail 8.5 '#536677'
}
Add-PdfHeading $d 'Preserved evidence'
Add-PdfParagraph $d 'collection.json identifies source roots and capture limits. acquisition/ retains byte snapshots; Acquisition-SHA256.json/.csv identifies copied files and hashes. mail-exports/ retains allocated mailbox records and worker status. communications/messages.jsonl, in-window.jsonl, undated-candidates.jsonl and assessment.json contain normalized evidence. Final-SHA256.csv covers final output except itself.' 9
Add-PdfParagraph $d 'Live copying is not atomic. Locked, changing, missing or unsupported data limits conclusions. Hashes check file consistency, not authenticity or complete chain of custody. No Outlook/Teams client was launched, no sign-in was attempted and no installer was run.' 9 '#536677'
Add-PdfParagraph $d 'Validation limit: actual Windows reader execution and current customer application schemas require testing on a Windows test endpoint. Display-only unsupported characters may be substituted; full Unicode stays in structured files.' 9 '#536677'
$bounds=@(Save-ReviewPdf $d)
ConvertTo-Json -InputObject $bounds -Depth 5 | Set-Content (Join-Path $CaseDirectory 'communications/pdf-layout.json') -Encoding UTF8
Write-Host ('PDF saved: '+$path)
