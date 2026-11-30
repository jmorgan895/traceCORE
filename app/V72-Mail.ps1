#requires -Version 5.1
# traceCORE 7.3 - Email check (window commands) and the encrypted store for online-lookup keys.
# The checking itself is done by mail\tcmail.py on the Python that ships on this drive; nothing is installed.
# Keys: config\online-keys.dat, AES-256 + HMAC-SHA256 with a key derived from the drive passphrase
# (PBKDF2, 200 000 rounds). The passphrase and the keys are never written to logs, reports or cases.

Set-StrictMode -Version 2.0
$script:TcMailHere=[IO.Path]::GetDirectoryName($PSCommandPath)

function Get-TcMailRoot {
    if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){return $env:RAR_DATA.TrimEnd('\','/')}
    return $script:TcMailHere
}
function Get-TcPython {
    if($env:TC_PYTHON -and (Test-Path -LiteralPath $env:TC_PYTHON)){return $env:TC_PYTHON}
    $unix=((Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue) -and $IsMacOS) -or ((Get-Variable -Name IsLinux -ErrorAction SilentlyContinue) -and $IsLinux)
    if(-not $unix){
        foreach($rel in @('tools\Forensic-Bundle\runtimes\python\python.exe','tools/Forensic-Bundle/runtimes/python/python.exe')){
            $p=Join-Path $script:TcMailHere $rel;if(Test-Path -LiteralPath $p){return $p}
        }
    }else{
        # 7.5 macOS and Linux: the drive's own Python for this computer first, then an installed Python 3.
        $os=$(if($IsMacOS){'osx'}else{'linux'});$arch=$(if([string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64'){'arm64'}else{'x64'})
        # 7.5 H1: the universal drive keeps it in platform/<macos|linux>-<arch>/python (TC_PLATFORM_DIR when staged).
        $pos=$(if($IsMacOS){'macos'}else{'linux'})
        $plat=$(if($env:TC_PLATFORM_DIR -and (Test-Path -LiteralPath $env:TC_PLATFORM_DIR)){$env:TC_PLATFORM_DIR}else{Join-Path $script:TcMailHere ('platform/'+$pos+'-'+$arch)})
        $cands=@((Join-Path $plat 'python/bin/python3'),(Join-Path $script:TcMailHere ('tools/Forensic-Bundle/runtimes/python-'+$os+'-'+$arch+'/bin/python3')),'/opt/homebrew/bin/python3','/usr/local/bin/python3','/usr/bin/python3')
        foreach($p in $cands){if(Test-Path -LiteralPath $p){return $p}}
    }
    throw 'The Python that ships with traceCORE was not found (tools\Forensic-Bundle\runtimes\python). Email check needs it.'
}
function Invoke-TcMailEngine {
    # Runs tcmail.py and returns its JSON text. StdIn (keys) is passed through a pipe, never on the command line.
    param([string[]]$Arguments,[string]$StdIn='',[int]$TimeoutSec=90)
    $py=Get-TcPython
    $script=Join-Path $script:TcMailHere 'mail\tcmail.py'
    $info=New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName=$py
    $all=@('-B','-s',$script)+$Arguments
    $info.Arguments=(($all | ForEach-Object {'"'+([string]$_).Replace('"','\"')+'"'}) -join ' ')
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$info.RedirectStandardInput=$true
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8
    $info.EnvironmentVariables['PYTHONIOENCODING']='utf-8'
    $info.EnvironmentVariables['PYTHONDONTWRITEBYTECODE']='1'
    $info.WorkingDirectory=Join-Path $script:TcMailHere 'mail'
    $p=[System.Diagnostics.Process]::Start($info)
    try{
        $errTask=$p.StandardError.ReadToEndAsync()
        $outTask=$p.StandardOutput.ReadToEndAsync()
        if($StdIn){$p.StandardInput.Write($StdIn)}
        $p.StandardInput.Close()
        if(-not $p.WaitForExit($TimeoutSec*1000)){try{$p.Kill()}catch{};throw ('Email check did not finish within '+$TimeoutSec+' seconds.')}
        $out=$outTask.Result;$err=$errTask.Result
    }finally{$p.Dispose()}
    if(-not $out){throw ('Email check failed: '+(($err -split "`n") | Select-Object -Last 3) -join ' ')}
    if($out -match '^\{"Error":\s*"'){$e=$out | ConvertFrom-Json;throw [string]$e.Error}
    return $out
}

# ---------------------------------------------------------------- where reports go
function Get-TcMailSlug {param([string]$Text) $t=($Text -replace '[^A-Za-z0-9 _-]','' -replace '\s+','-').Trim('-');if($t.Length -gt 40){$t=$t.Substring(0,40)};if(-not $t){$t='email'};return $t}
function New-TcMailFolder {
    param([string]$Name,[string]$Parent='')
    if(-not $Parent){$Parent=Join-Path (Get-TcMailRoot) 'Reports\Email'}
    if(-not (Test-Path -LiteralPath $Parent)){[void](New-Item -ItemType Directory -Path $Parent -Force)}
    $f=Join-Path $Parent ((Get-Date -Format 'yyyyMMdd-HHmmss')+'_'+(Get-TcMailSlug ([IO.Path]::GetFileNameWithoutExtension($Name))))
    $i=1;$base=$f;while(Test-Path -LiteralPath $f){$i++;$f=$base+'-'+$i}
    [void](New-Item -ItemType Directory -Path $f -Force)
    return $f
}
function Test-TcInside {param([string]$Path) $p=[IO.Path]::GetFullPath($Path);$r=[IO.Path]::GetFullPath((Get-TcMailRoot));return $p.StartsWith($r,[StringComparison]::OrdinalIgnoreCase)}

function Invoke-UiEmailCheck {
    # Args: Path (a file chosen on this computer) | Name + B64 (a dropped file) | Headers (pasted text). Optional Parent (case folder).
    param($A)
    $path=[string](Get-UiProp $A 'Path' '');$b64=[string](Get-UiProp $A 'B64' '');$hdr=[string](Get-UiProp $A 'Headers' '')
    $name=[string](Get-UiProp $A 'Name' '')
    if($path){
        if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw ('Not found: '+$path)}
        $bytes=[IO.File]::ReadAllBytes($path);if(-not $name){$name=[IO.Path]::GetFileName($path)}
    }elseif($b64){
        $bytes=[Convert]::FromBase64String($b64);if(-not $name){$name='dropped.eml'}
    }elseif($hdr){
        $bytes=(New-Object Text.UTF8Encoding $false).GetBytes($hdr);$name='pasted-headers.txt'
    }else{throw 'Choose an .eml or .msg file, drop one here, or paste the headers.'}
    if($bytes.Length -gt 60MB){throw 'This file is larger than 60 MB. Save the message without its attachments and try again.'}
    # 7.3: saved in the open case (with the client's profile), unless this is a Quick check
    $parent=[string](Get-UiProp $A 'Parent' '');$caseProfile='';$caseName=''
    if(-not $parent -and -not [bool](Get-UiProp $A 'Quick' $false) -and (Get-Command Get-TcOpenCase -ErrorAction SilentlyContinue)){
        $oc=Get-TcOpenCase;if($null -ne $oc){Assert-TcCollectAllowed $oc;$parent=Join-Path $oc.CaseObj.Path 'email';$caseProfile=Get-TcCaseProfileFile;$caseName=[string]$oc.CaseObj.Name}
    }
    $folder=New-TcMailFolder -Name $name -Parent $parent
    $ext=[IO.Path]::GetExtension($name);if(-not $ext){$ext='.eml'}
    $orig=Join-Path $folder ('original'+$ext)
    [IO.File]::WriteAllBytes($orig,$bytes)
    try{(Get-Item -LiteralPath $orig).IsReadOnly=$true}catch{}
    $args2=@('analyze','--in',$orig,'--out',$folder,'--name',$name)
    if($hdr){$args2+=@('--kind','headers')}
    $defs=Join-Path $script:TcMailHere 'definitions\mailintel'
    if(Test-Path -LiteralPath $defs){$args2+=@('--defs',$defs)}
    $prof=[string](Get-UiProp $A 'Profile' '');if(-not $prof){$prof=$caseProfile};if($prof -and (Test-Path -LiteralPath $prof)){$args2+=@('--profile',$prof)}
    $json=Invoke-TcMailEngine -Arguments $args2 -TimeoutSec 120
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'EmailCheck' ('Checked '+$name) @{Folder=$folder}}
    if($caseName -and (Get-Command Add-TcCustody -ErrorAction SilentlyContinue)){[void](Add-TcCustody $oc.CaseObj.Path 'Email check' ($name+' -> '+(Split-Path -Leaf $folder)+'; original SHA-256 '+(Get-FileHash -LiteralPath $orig -Algorithm SHA256).Hash.ToLowerInvariant()) '')}
    return [pscustomobject]@{Folder=$folder;Json=$json;Case=$caseName}
}
function Invoke-UiEmailOnline {
    param($A)
    $folder=[string]$A.Folder
    if(-not (Test-TcInside $folder)){throw 'Only reports on this drive can be updated.'}
    $rep=Join-Path $folder 'report.json';if(-not (Test-Path -LiteralPath $rep)){throw 'This folder has no report.json.'}
    $keys=@{}
    $pass=[string](Get-UiProp $A 'Passphrase' '')
    if($pass -and (Test-Path -LiteralPath (Get-TcKeyPath))){$keys=Read-TcKeys -Passphrase $pass}
    $stdin=(ConvertTo-Json -InputObject ([pscustomobject]$keys) -Compress)
    $args2=@('online','--report',$rep)
    $defs=Join-Path $script:TcMailHere 'definitions\mailintel';if(Test-Path -LiteralPath $defs){$args2+=@('--defs',$defs)}
    $json=Invoke-TcMailEngine -Arguments $args2 -StdIn $stdin -TimeoutSec 180
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'EmailCheck' 'Online checks added' @{Folder=$folder;KeysUsed=(@($keys.Keys) -join ',')}}
    return [pscustomobject]@{Folder=$folder;Json=$json}
}
function Get-UiEmailReport {
    param($A)
    $folder=[string]$A.Folder
    if(-not $folder){throw 'Choose a report folder.'}
    $rep=Join-Path $folder 'report.json'
    if(-not (Test-Path -LiteralPath $rep)){throw 'That folder has no Email check report (report.json).'}
    return [pscustomobject]@{Folder=$folder;Json=[IO.File]::ReadAllText($rep,[Text.Encoding]::UTF8)}
}
function Get-UiEmailList {
    # Email checks saved on this drive, newest first (Reports\Email and every case's email folder).
    $out=New-Object 'System.Collections.Generic.List[object]'
    $roots=@((Join-Path (Get-TcMailRoot) 'Reports\Email'))
    if(Get-Command Get-TcOpenCase -ErrorAction SilentlyContinue){$oc=Get-TcOpenCase;if($null -ne $oc){$roots=@((Join-Path $oc.CaseObj.Path 'email'))+$roots}}
    foreach($r in $roots){
        if(-not (Test-Path -LiteralPath $r)){continue}
        foreach($d in @(Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 40)){
            $rj=Join-Path $d.FullName 'report.json';if(-not (Test-Path -LiteralPath $rj)){continue}
            try{
                $j=[IO.File]::ReadAllText($rj,[Text.Encoding]::UTF8) | ConvertFrom-Json
                $out.Add([pscustomobject]@{InCase=($r -notlike '*Reports*');Folder=$d.FullName;Subject=[string]$j.Message.Subject;From=[string]$j.Message.FromAddress;File=[string]$j.File.Name;Level=[string]$j.Verdict.Level;Label=[string]$j.Verdict.Label;When=$d.LastWriteTime.ToString('d MMM HH:mm');Online=[bool]($null -ne $j.Online)})
            }catch{}
        }
    }
    return [pscustomobject]@{Items=$out.ToArray()}
}

# ---------------------------------------------------------------- encrypted key store
function Get-TcKeyPath {return (Join-Path $script:TcMailHere 'config\online-keys.dat')}
function Get-TcKdf {
    param([byte[]]$Pass,[byte[]]$Salt,[int]$Iter)
    $kdf=$null;$alg='pbkdf2-sha256'
    try{$kdf=New-Object Security.Cryptography.Rfc2898DeriveBytes -ArgumentList $Pass,$Salt,$Iter,([Security.Cryptography.HashAlgorithmName]::SHA256)}catch{$kdf=New-Object Security.Cryptography.Rfc2898DeriveBytes -ArgumentList $Pass,$Salt,$Iter;$alg='pbkdf2-sha1'}
    try{return [pscustomobject]@{Bytes=$kdf.GetBytes(64);Alg=$alg}}finally{$kdf.Dispose()}
}
function Protect-TcKeys {
    param([hashtable]$Keys,[string]$Passphrase)
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    $salt=New-Object byte[] 16;$iv=New-Object byte[] 16;$rng.GetBytes($salt);$rng.GetBytes($iv)
    $k=Get-TcKdf ([Text.Encoding]::UTF8.GetBytes($Passphrase)) $salt 200000
    $enc=New-Object byte[] 32;$mac=New-Object byte[] 32;[Array]::Copy($k.Bytes,0,$enc,0,32);[Array]::Copy($k.Bytes,32,$mac,0,32)
    $plain=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject ([pscustomobject]$Keys) -Compress))
    $aes=[Security.Cryptography.Aes]::Create();$aes.Key=$enc;$aes.IV=$iv;$aes.Mode='CBC';$aes.Padding='PKCS7'
    $ct=$aes.CreateEncryptor().TransformFinalBlock($plain,0,$plain.Length);$aes.Dispose()
    $h=New-Object Security.Cryptography.HMACSHA256 (,$mac);$tag=$h.ComputeHash([byte[]]($iv+$ct));$h.Dispose()
    $last=@{};foreach($id in $Keys.Keys){$v=[string]$Keys[$id];$last[$id]=$(if($v.Length -ge 4){$v.Substring($v.Length-4)}else{'****'})}
    $o=[pscustomobject]@{V=1;Kdf=$k.Alg;Iter=200000;Salt=[Convert]::ToBase64String($salt);IV=[Convert]::ToBase64String($iv);Mac=[Convert]::ToBase64String($tag);Data=[Convert]::ToBase64String($ct);Last4=[pscustomobject]$last}
    $p=Get-TcKeyPath;$d=Split-Path -Parent $p;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Path $d -Force)}
    [IO.File]::WriteAllText($p,(ConvertTo-Json -InputObject $o -Compress),(New-Object Text.UTF8Encoding $false))
}
function Read-TcKeys {
    param([string]$Passphrase)
    $p=Get-TcKeyPath;if(-not (Test-Path -LiteralPath $p)){return @{}}
    $o=[IO.File]::ReadAllText($p) | ConvertFrom-Json
    $salt=[Convert]::FromBase64String($o.Salt);$iv=[Convert]::FromBase64String($o.IV);$ct=[Convert]::FromBase64String($o.Data);$tag=[Convert]::FromBase64String($o.Mac)
    $pb=[Text.Encoding]::UTF8.GetBytes($Passphrase)
    if([string]$o.Kdf -eq 'pbkdf2-sha1'){$kdf=New-Object Security.Cryptography.Rfc2898DeriveBytes -ArgumentList $pb,$salt,([int]$o.Iter);$kb=$kdf.GetBytes(64);$kdf.Dispose()}else{$kb=(Get-TcKdf $pb $salt ([int]$o.Iter)).Bytes}
    $enc=New-Object byte[] 32;$mac=New-Object byte[] 32;[Array]::Copy($kb,0,$enc,0,32);[Array]::Copy($kb,32,$mac,0,32)
    $h=New-Object Security.Cryptography.HMACSHA256 (,$mac);$chk=$h.ComputeHash([byte[]]($iv+$ct));$h.Dispose()
    $diff=0;for($i=0;$i -lt 32;$i++){$diff=$diff -bor ($chk[$i] -bxor $tag[$i])}
    if($diff -ne 0){throw 'Wrong passphrase.'}
    $aes=[Security.Cryptography.Aes]::Create();$aes.Key=$enc;$aes.IV=$iv;$aes.Mode='CBC';$aes.Padding='PKCS7'
    $plain=$aes.CreateDecryptor().TransformFinalBlock($ct,0,$ct.Length);$aes.Dispose()
    $j=[Text.Encoding]::UTF8.GetString($plain) | ConvertFrom-Json
    $h2=@{};foreach($pr in $j.PSObject.Properties){$h2[$pr.Name]=[string]$pr.Value}
    return $h2
}
function Get-UiKeysStatus {
    $p=Get-TcKeyPath
    if(-not (Test-Path -LiteralPath $p)){return [pscustomobject]@{Exists=$false;Last4=[pscustomobject]@{}}}
    $o=[IO.File]::ReadAllText($p) | ConvertFrom-Json
    return [pscustomobject]@{Exists=$true;Last4=$o.Last4}
}
function Test-TcPassphrase {param([string]$P) if($P.Length -lt 12){throw 'Use a passphrase of at least 12 characters (a short sentence works well).'}}
function Invoke-UiKeysCreate {param($A) $p=[string]$A.Passphrase;Test-TcPassphrase $p;if(Test-Path -LiteralPath (Get-TcKeyPath)){throw 'A passphrase is already set. Unlock with it, or remove all keys first.'};Protect-TcKeys -Keys @{} -Passphrase $p;Get-UiKeysStatus}
function Invoke-UiKeysUnlock {param($A) [void](Read-TcKeys -Passphrase ([string]$A.Passphrase));Get-UiKeysStatus}
function Invoke-UiKeysSave {
    # Tests the key with its service first, then saves it.
    param($A)
    $id=[string]$A.Id;if($id -notin @('vt','us','mx','hibp')){throw 'Unknown service.'}
    $key=([string]$A.Key).Trim()
    if($id -eq 'hibp' -and $key -notmatch '^[0-9a-fA-F]{32}$'){throw 'A Have I Been Pwned key is 32 letters and numbers (0-9, a-f). Copy it from haveibeenpwned.com > API key.'}
    if($id -eq 'mx' -and $key -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'){throw 'An MXToolbox key looks like xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx. Copy it from MXToolbox > API.'}
    if($key.Length -lt 20){throw 'That does not look like a complete key. Copy the whole key from the service''s account page.'}
    $pass=[string]$A.Passphrase
    $keys=@{};if(Test-Path -LiteralPath (Get-TcKeyPath)){$keys=Read-TcKeys -Passphrase $pass}else{Test-TcPassphrase $pass}
    $test=Test-TcServiceKey $id $key
    if(-not $test.Ok){throw ('The key was not accepted: '+[string]$test.Message)}
    $keys[$id]=$key;Protect-TcKeys -Keys $keys -Passphrase $pass
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Keys' ('Key saved for '+$id)}
    return [pscustomobject]@{Status=(Get-UiKeysStatus);Usage=[string]$test.Message}
}
function Test-TcServiceKey {
    # Asks the service whether the key works. Have I Been Pwned (7.5) is checked by the exposure tool, the rest by the email engine.
    param([string]$Id,[string]$Key)
    if($Id -eq 'hibp'){$r=Invoke-TcExposeTool @('testkey','--provider','hibp') $Key 30;return [pscustomobject]@{Ok=[bool]$r.Ok;Message=[string]$r.Message}}
    return (Invoke-TcMailEngine -Arguments @('testkey','--id',$Id) -StdIn $Key -TimeoutSec 30 | ConvertFrom-Json)
}
function Invoke-UiKeysTest {
    param($A)
    $id=[string]$A.Id;$keys=Read-TcKeys -Passphrase ([string]$A.Passphrase)
    if(-not $keys.ContainsKey($id)){throw 'No key saved for this service.'}
    $test=Test-TcServiceKey $id $keys[$id]
    return [pscustomobject]@{Ok=[bool]$test.Ok;Usage=[string]$test.Message}
}
function Invoke-UiKeysRemove {
    param($A)
    $id=[string]$A.Id;$keys=Read-TcKeys -Passphrase ([string]$A.Passphrase)
    if($keys.ContainsKey($id)){$keys.Remove($id)}
    Protect-TcKeys -Keys $keys -Passphrase ([string]$A.Passphrase)
    return (Get-UiKeysStatus)
}
function Invoke-UiKeysForget {$p=Get-TcKeyPath;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Keys' 'All online lookup keys removed'};Get-UiKeysStatus}

function Test-UiInternet {
    # True when this computer can reach the internet (HTTPS to the DNS-over-HTTPS service the online checks use).
    # Nothing is sent: a TCP connection is opened to port 443 and closed again.
    $ok=$false
    foreach($h in @('cloudflare-dns.com','dns.google')){
        $c=New-Object Net.Sockets.TcpClient
        try{$t=$c.BeginConnect($h,443,$null,$null);if($t.AsyncWaitHandle.WaitOne(2500) -and $c.Connected){$ok=$true}}catch{}finally{$c.Close()}
        if($ok){break}
    }
    return [pscustomobject]@{Online=$ok}
}
