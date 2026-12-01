$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# H4b real bridge command sequence, using only synthetic data in a disposable case.
$sourceApp=(Resolve-Path $args[0]).Path
$work=Join-Path ([IO.Path]::GetTempPath()) ('tcrptui-'+[guid]::NewGuid())
[void](New-Item -ItemType Directory -Path $work)
$app=Join-Path $work 'app';Copy-Item -LiteralPath $sourceApp -Destination $app -Recurse
$env:RAR_DATA=Join-Path $work 'data'
[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$env:RAR_ROOT=$app
$fail=0
function Check([bool]$ok,[string]$what){if($ok){"ok   $what"}else{"FAIL $what";$script:fail++}}
function Ui([string]$Name,$A){$r=(Invoke-UiCommand $Name (ConvertTo-Json -InputObject $A -Depth 6 -Compress)) | ConvertFrom-Json;if(-not $r.ok){throw $r.error};return $r.value}
try{
    . (Join-Path $app 'UI-Bridge.ps1')
    [void](Ui 'caseNewClient' @{Name='Northwind Shelters'})
    [void](Ui 'caseNewMatter' @{ClientId='Northwind-Shelters';Name='Report UI';TimeZone='Eastern Standard Time';AuthBy='Sam Example';AuthHow='Signed engagement letter';Scope='Synthetic report test'})
    $ms=(Get-TcMatterDirs)[0].Name
    [void](Ui 'caseNewCase' @{Matter=$ms;Name='Microsoft 365';Kind='M365';Custodian='Sam Example';Owner='Northwind Shelters';ConsentBasis='Custodian consented in writing'})
    $cs=(Get-TcOpenCase).Case
    $a=@{Matter=$ms;Case=$cs;Type='insurance'}
    $p=(Ui 'reportPlan' $a).Json | ConvertFrom-Json
    Check ($p.Type -eq 'insurance' -and @($p.Types).Count -eq 5 -and $p.NextVersion -eq 1) 'insurance audience plan offers five types and the next version'
    $sections=@($p.Sections | Where-Object {$_.On} | ForEach-Object {$_.Id})
    $reds=@($p.Redactions | Where-Object {$_.On} | ForEach-Object {$_.Id})
    $before=((Ui 'caseReports' $a).Json | ConvertFrom-Json).Reports
    Check (@($before).Count -eq 0) 'reading a preview plan makes no report files'
    $made=(Ui 'reportMake' @{Matter=$ms;Case=$cs;Type=$p.Type;Sections=$sections;Redact=$reds;Summary='Synthetic report UI check.'}).Json | ConvertFrom-Json
    $rows=@(((Ui 'caseReports' $a).Json | ConvertFrom-Json).Reports)
    Check ($rows.Count -eq 1 -and $rows[0].Verified -and $rows[0].Name -eq $made.Name) 'the case panel lists the new insurance report as verified'
    $v=(Ui 'reportVerify' @{Matter=$ms;Case=$cs;Name=$made.Name}).Json | ConvertFrom-Json
    Check ($v.Ok -and $v.Anchored -and $null -ne $v.AnchorEntry -and $v.Checked -eq $v.Files) 'the verify view has all files checked and a custody anchor'
    $external=Ui 'exVerify' @{Path=$made.Folder}
    Check ($external.Result.Kind -eq 'report pack' -and $external.Result.Anchored) 'Verify evidence routes report packs and checks the open case anchor'
    [void](Ui 'caseClose' @{})
    $outside=Ui 'exVerify' @{Path=$made.Folder}
    Check ($outside.Result.Ok -and -not $outside.Result.Anchored -and -not $outside.OpenCase) 'without the source case files verify but the anchor is unknown'
}finally{if(Test-Path -LiteralPath $work){Remove-Item -LiteralPath $work -Recurse -Force}}
"$fail failure(s)";if($fail){exit 1}
