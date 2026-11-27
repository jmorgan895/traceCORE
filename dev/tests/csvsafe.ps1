$ErrorActionPreference='Stop'
. (Join-Path $args[0] 'V72-Diag.ps1')
$f=Join-Path ([IO.Path]::GetTempPath()) ('tccsv-'+[guid]::NewGuid()+'.csv')
$vals=@('=HYPERLINK("http://x","y")','+cmd|calc','-enc AAAA','@SUM(A1)',"`tTab","'=already",'-5','+1.25','12','plain','',"'quoted",'1e5','-.5','+1 412 555 0142')
$rows=$vals | ForEach-Object {[pscustomobject]@{V=$_;N=7;D=[datetime]'2026-03-08 02:30'}}
$rows | Export-Csv -LiteralPath $f -NoTypeInformation -Encoding UTF8
[pscustomobject]@{V='=append';N=1;D=[datetime]'2026-01-01'} | Export-Csv -LiteralPath $f -NoTypeInformation -Encoding UTF8 -Append
$raw=Get-Content -LiteralPath $f -Raw
$back=@(Import-Csv -LiteralPath $f -ErrorAction Stop)
$fail=0
for($i=0;$i -lt $vals.Count;$i++){if($back[$i].V -ne $vals[$i]){"FAIL roundtrip [$($vals[$i])] -> [$($back[$i].V)]";$fail++}}
if($back[-1].V -ne '=append'){'FAIL append';$fail++}
foreach($bad in @('"=HYPERLINK','"+cmd','"-enc','"@SUM','"=append')){if($raw.Contains($bad)){"FAIL unescaped $bad";$fail++}}
foreach($ok in @('"-5"','"+1.25"','"1e5"','"-.5"')){if(-not $raw.Contains($ok)){"FAIL number changed $ok";$fail++}}
if(-not $raw.Contains("""'+1 412 555 0142""")){"FAIL phone not escaped";$fail++}
# empty pipeline must not throw and must not create junk
@() | Export-Csv -LiteralPath ($f+'.empty') -NoTypeInformation
Remove-Item -LiteralPath $f -Force
if($fail){"csvsafe: $fail failures";exit 1}else{'csvsafe: all passed ('+$vals.Count+' values + append + numbers)'}
