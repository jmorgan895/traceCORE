$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$app=$args[0];$fx=$args[1]
. (Join-Path $app 'V72-Case.ps1')
$dir=Join-Path ([IO.Path]::GetTempPath()) ('tccase-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $dir);'[]' | Set-Content -LiteralPath (Join-Path $dir 'sources.json')
$case=[pscustomobject]@{Path=$dir;TimeZone='Eastern Standard Time'}
$exp=Get-Content -Raw (Join-Path $fx 'expected.json') | ConvertFrom-Json
$recs=@(Import-Csv -LiteralPath (Join-Path $fx 'times-eastern.csv') | ForEach-Object {$r=New-RcRecord;$r.Start=$_.Start;$r.Account=$_.Account;$r.Address=$_.Address;$r.Action=$_.Action;$r.Detail=$_.Detail;$r})
$held=Set-RcRecordTimes $case $recs
$fail=0
foreach($e in $exp.times){
  $r=@($recs | Where-Object {$_.Start -eq $e.start})[0]
  if($r.Utc -ne $e.utc){"FAIL $($e.start): utc [$($r.Utc)] expected [$($e.utc)]";$fail++}
  $isHeld=[bool]$r.Hold; $wantHeld=($e.PSObject.Properties['held'] -and $e.held)
  if($isHeld -ne [bool]$wantHeld){"FAIL $($e.start): held=$isHeld hold='$($r.Hold)'";$fail++}
  if($e.PSObject.Properties['approximate'] -and ([string]$r.Approximate) -notlike "*$($e.approximate)*"){"FAIL $($e.start): approximate [$($r.Approximate)]";$fail++}
  if(-not $e.PSObject.Properties['approximate'] -and [string]$r.Approximate){"FAIL $($e.start): unexpected approximate [$($r.Approximate)]";$fail++}
  if($r.RecordedTime -ne $e.start){"FAIL $($e.start): recorded time changed to [$($r.RecordedTime)]";$fail++}
}
if($held -ne 1){"FAIL held count $held (expected 1)";$fail++}
# re-running must not stack the clock-change note
[void](Set-RcRecordTimes $case $recs)
$amb=@($recs | Where-Object {$_.Start -eq '2026-11-01 01:30:00'})[0]
if(([regex]::Matches([string]$amb.Approximate,'clock-change')).Count -ne 1){"FAIL note repeated: $($amb.Approximate)";$fail++}
Remove-Item -LiteralPath $dir -Recurse -Force
if($fail){"times: $fail failures";exit 1}else{"times: all passed ($(@($exp.times).Count) clock-change cases, held=$held)"}
