$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() -NoEnumerate } }
# Runs on a fresh temporary drive folder with the made-up Northwind trace run. Args: app folder, fixtures\northwind folder.
$app=$(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'});$fx=$(if($args.Count -ge 2){$args[1]}elseif(Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../fixtures/northwind')){Join-Path $PSScriptRoot '../../fixtures/northwind'}else{Join-Path $PSScriptRoot '../fixtures/northwind'})
if(-not $env:TC_PYTHON -and -not $IsWindows){$env:TC_PYTHON='/usr/bin/python3'}
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tctr-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
function Get-UiProp {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N]){return $O.$N};return $D}
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V72-Mail.ps1')
. (Join-Path $app 'V74-Trust.ps1')
$env:RAR_ROOT=$app
$kp=Get-TcKeyPath;$gm=Get-TcGhMarkPath;$bk=@{}
foreach($f in @($kp,$gm)){if(Test-Path -LiteralPath $f){$bk[$f]=[IO.File]::ReadAllBytes($f);Remove-Item -LiteralPath $f}}
[void](New-Item -ItemType Directory -Force -Path (Split-Path $kp))
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
$tr=(Resolve-Path (Join-Path $fx 'trust')).Path;$app=(Resolve-Path $app).Path;$tmp=Join-Path $env:RAR_DATA 'trust';[void](New-Item -ItemType Directory -Path $tmp)
function V($m,$s,$k){ return (Invoke-TcMailEngine -Arguments @('verify-manifest','--in',$m,'--out',$s,'--report',$k) -TimeoutSec 60 | ConvertFrom-Json) }
try{
$r=V (Join-Path $tr 'update.json') (Join-Path $tr 'update.json.sig') (Join-Path $tr 'test-key.json')
Check ($r.Ok -and $r.KeyId -eq 'test-only' -and $r.Version -eq '7.4.0' -and $r.Parts -eq 3) 'a signed manifest checks out with its key'
$t=[IO.File]::ReadAllText((Join-Path $tr 'update.json')).Replace('"Size": 8','"Size": 9');[IO.File]::WriteAllText((Join-Path $tmp 'update.json'),$t)
$r=V (Join-Path $tmp 'update.json') (Join-Path $tr 'update.json.sig') (Join-Path $tr 'test-key.json')
Check (-not $r.Ok -and $r.Message -like 'The signature does not match*') 'one changed character in the manifest: refused'
$r=V (Join-Path $tr 'update.json') (Join-Path $tr 'update.json.sig') (Join-Path $app 'addons\update-key.json')
Check (-not $r.Ok -and $r.Message -like '*no update key yet*') 'a development build (no key) trusts nothing'
$k2=Get-Content -Raw (Join-Path $tr 'test-key.json') | ConvertFrom-Json;$b=[Convert]::FromBase64String($k2.PublicKey);$b[5]=$b[5] -bxor 1;$k2.PublicKey=[Convert]::ToBase64String($b)
[IO.File]::WriteAllText((Join-Path $tmp 'other-key.json'),(ConvertTo-Json $k2));$r=V (Join-Path $tr 'update.json') (Join-Path $tr 'update.json.sig') (Join-Path $tmp 'other-key.json')
Check (-not $r.Ok) 'someone else''s key: refused'
$ki=Get-TcUpdateKeyInfo;Check (-not $ki.Present) 'this build reports that it has no update key yet'
# a part is only kept when its SHA-256 matches the signed manifest
$py=$(if($env:TC_PYTHON){$env:TC_PYTHON}else{'python'})
$good=Join-Path $tmp 'part.bin';[IO.File]::WriteAllText($good,'zipdata');$u=([Uri]::new((Resolve-Path $good).Path)).AbsoluteUri
$code=Join-Path $tmp 'fetch.py';[IO.File]::WriteAllText($code,"import sys,json`nsys.path.insert(0,sys.argv[1])`nimport tctrust`nd=open(sys.argv[2],'rb').read()`nm={'Parts':[{'Id':'app','Url':sys.argv[3],'Sha256':sys.argv[4],'Size':len(d)}]}`nprint(json.dumps(tctrust.fetch_part(m,'app',sys.argv[5])))`n")
$h=(Get-FileHash -LiteralPath $good -Algorithm SHA256).Hash.ToLowerInvariant()
$r=(& $py $code (Join-Path $app 'mail') $good $u $h (Join-Path $tmp 'kept.bin')) | ConvertFrom-Json
Check ($r.Ok -and (Test-Path -LiteralPath (Join-Path $tmp 'kept.bin'))) 'a download that matches the manifest is kept'
$r=(& $py $code (Join-Path $app 'mail') $good $u ('0'*64) (Join-Path $tmp 'bad.bin')) | ConvertFrom-Json
Check (-not $r.Ok -and -not (Test-Path -LiteralPath (Join-Path $tmp 'bad.bin')) -and $r.Message -like '*does not match the signed manifest*') 'a download that does not match is refused and not kept'
# sign-in
$g=Get-UiGhStatus;Check (-not $g.SignedIn -and -not $g.Ready) 'sign-in not set up in this build: the screen says so'
$err='';try{[void](Invoke-UiGhStart ([pscustomobject]@{Passphrase='correct horse battery'}))}catch{$err=$_.Exception.Message};Check ($err -like '*not set up in this build*') 'starting sign-in without the GitHub App explains what is missing'
$pass='correct horse battery staple'
Protect-TcKeys -Keys @{vt='x'*40} -Passphrase $pass
$err='';try{[void](Get-TcGhAccess $pass)}catch{$err=$_.Exception.Message};Check ($err -like 'This drive is not signed in*') 'no saved sign-in: asks to sign in'
$now=[int64]((Get-Date).ToUniversalTime()-[datetime]'1970-01-01').TotalSeconds
$k=Read-TcKeys -Passphrase $pass;$k['gh']=(ConvertTo-Json -Compress ([pscustomobject]@{Access='ghu_test';Refresh='';Expires=$now+3600;RefreshExpires=0}));Protect-TcKeys -Keys $k -Passphrase $pass
[IO.File]::WriteAllText($gm,'{"Login":"tech1","Since":"2026-11-27 20:00:00","Repo":"jmorgan895/tracecore-internal"}')
Check ((Get-TcGhAccess $pass) -eq 'ghu_test' -and (Get-UiGhStatus).Login -eq 'tech1') 'saved sign-in is read back with the passphrase'
Check (-not ([IO.File]::ReadAllText($kp)).Contains('ghu_test') -and -not ([IO.File]::ReadAllText($gm)).Contains('ghu_')) 'the token is stored encrypted; the status file holds no secret'
$k=Read-TcKeys -Passphrase $pass;$k['gh']=(ConvertTo-Json -Compress ([pscustomobject]@{Access='ghu_old';Refresh='';Expires=$now-10;RefreshExpires=0}));Protect-TcKeys -Keys $k -Passphrase $pass
$err='';try{[void](Get-TcGhAccess $pass)}catch{$err=$_.Exception.Message};Check ($err -like '*has ended*') 'an expired sign-in without a refresh asks to sign in again'
$err='';try{[void](Get-TcGhAccess 'wrong passphrase here')}catch{$err=$_.Exception.Message};Check ($err -ne '') 'the wrong passphrase does not open the saved sign-in'
$d=Invoke-UiGhDisconnect ([pscustomobject]@{Passphrase=$pass});$k=Read-TcKeys -Passphrase $pass
Check (-not $d.SignedIn -and -not $k.ContainsKey('gh') -and $k.ContainsKey('vt') -and -not (Test-Path -LiteralPath $gm)) 'disconnect erases the sign-in and keeps the other keys'
}finally{
  foreach($f in @($kp,$gm)){Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue;if($bk.ContainsKey($f)){[IO.File]::WriteAllBytes($f,$bk[$f])}}
  Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
