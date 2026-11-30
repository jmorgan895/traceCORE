# traceCORE 7.5 Phase H2b - encrypted cases (age, age-encryption.org). Design: docs/7.5/CASE-STORAGE.md.
#
# Keys
#   drive key      an age identity made at setup, kept only in config/case-keys.dat (AES-256 + HMAC-SHA256, key from
#                  the drive passphrase by PBKDF2, the same scheme as the online key store). Its public half is in
#                  config/case-crypt.json.
#   recovery key   an age identity shown once at setup and never stored; its public half is in config/case-crypt.json.
#   case key       one age identity per case, in <case>/crypt/case-key.age, encrypted to the drive key and the recovery key.
# Files of a case are encrypted to the case key and the recovery key, so the recovery key and the standard age tool
# open any case without traceCORE. Sealing needs no passphrase (public keys only). Every encrypted copy is also
# encrypted to a throwaway key that lives only inside the sealing process, which decrypts it once and compares SHA-256
# before the plain copy is overwritten and removed; that key is then dropped.
#
# A sealed case folder holds: case-crypt.json (plain: kind, state, name and kind of case for the list), crypt/,
# sealed/<random>.age (one per file) and sealed/index.age (paths, sizes, SHA-256; encrypted). Locks stay plain.
# Keys are passed to age on standard input only (age -d -i -). age writes checked chunks as it goes, so a damaged file
# can leave part of its plain text: traceCORE always decrypts to a temporary name and removes it on any error.

$script:TcCryptHere=$PSScriptRoot
$script:TcCryptPlain=@('case-crypt.json','case-writer.lock','case.lock','crypt','sealed','.tcopen.json')
function Get-TcCryptP {param($O,[string]$N,$D) if($null -eq $O){return $D};if($O -is [hashtable]){if($O.ContainsKey($N)){return $O[$N]};return $D};$p=$O.PSObject.Properties[$N];if($null -eq $p -or $null -eq $p.Value){return $D};return $p.Value}
function Read-TcCryptJson {param([string]$Path) if(-not (Test-Path -LiteralPath $Path)){return $null};$t=[IO.File]::ReadAllText($Path);if($PSVersionTable.PSVersion.Major -ge 7 -and $PSVersionTable.PSVersion.Minor -ge 5){return (Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $t -DateKind String)};return ($t | Microsoft.PowerShell.Utility\ConvertFrom-Json)}
function Write-TcCryptJson {param($Obj,[string]$Path) $t=ConvertTo-Json -InputObject $Obj -Depth 6;if(Get-Command Write-TcStoreText -ErrorAction SilentlyContinue){Write-TcStoreText $Path $t}else{$d=Split-Path -Parent $Path;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)};[IO.File]::WriteAllText($Path,$t,(New-Object Text.UTF8Encoding $false))}}
function Get-TcCryptSha {param([string]$Path) $s=[IO.File]::OpenRead($Path);try{$h=[Security.Cryptography.SHA256]::Create();return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose()}}
function Get-TcCryptConfigDir {return (Join-Path $script:TcCryptHere 'config')}

# ---------------------------------------------------------------- age
function Get-TcCryptIsWindows {return (-not ((Test-Path variable:IsWindows) -and -not $IsWindows))}
function Get-TcAgeExe {
    param([string]$Tool='age')
    $ext=$(if(Get-TcCryptIsWindows){'.exe'}else{''})
    if($env:TC_AGE){$p=Join-Path $env:TC_AGE ($Tool+$ext);if(Test-Path -LiteralPath $p){return $p}}
    $cands=@()
    if(Get-TcCryptIsWindows){$cands+=Join-Path (Join-Path (Join-Path $script:TcCryptHere 'bin') 'age') ($Tool+$ext)}
    else{
        $arch=$(try{[string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture}catch{'X64'});$a=$(if($arch -match 'Arm64'){'arm64'}else{'x64'})
        $os=$(if((Test-Path variable:IsMacOS) -and $IsMacOS){'macos'}else{'linux'})
        $cands+=Join-Path (Join-Path (Join-Path (Join-Path $script:TcCryptHere 'platform') ($os+'-'+$a)) 'age') $Tool
    }
    foreach($c in $cands){if(Test-Path -LiteralPath $c){return $c}}
    throw ('The age tool is not on this drive ('+$Tool+'). Case encryption needs the 7.5 drive build.')
}
function Invoke-TcAge {
    # runs age or age-keygen; Stdin (a key) is written and the stream closed; works in Windows PowerShell 5.1
    param([string]$Tool,[string]$Arguments,[string]$Stdin=$null)
    $i=New-Object Diagnostics.ProcessStartInfo;$i.FileName=(Get-TcAgeExe $Tool);$i.Arguments=$Arguments;$i.UseShellExecute=$false;$i.CreateNoWindow=$true
    $i.RedirectStandardInput=$true;$i.RedirectStandardOutput=$true;$i.RedirectStandardError=$true
    # Windows PowerShell 5.1 (.NET Framework) writes the console input encoding's byte-order mark into standard input as
    # the process starts; age then rejects the key. Start with a mark-free UTF-8 input encoding, then put it back.
    $oldEnc=$null
    if($PSVersionTable.PSVersion.Major -lt 6){
        try{$cur=[Console]::InputEncoding;if($cur.GetPreamble().Length -gt 0){$oldEnc=$cur;[Console]::InputEncoding=(New-Object Text.UTF8Encoding $false)}}catch{$oldEnc=$null}
        if($null -ne $Stdin){$pre=$(try{[Console]::InputEncoding.GetPreamble().Length}catch{0});if($pre -gt 0){throw 'Cannot pass the key to age safely here (the console input encoding adds a byte-order mark). Run traceCORE from its window.'}}
    }
    try{$p=[Diagnostics.Process]::Start($i)}finally{if($null -ne $oldEnc){try{[Console]::InputEncoding=$oldEnc}catch{}}}
    $eTask=$p.StandardError.ReadToEndAsync();$oTask=$p.StandardOutput.ReadToEndAsync()
    # bytes straight to the stream: Windows PowerShell 5.1's writer would put a UTF-8 byte-order mark before the key,
    # which age rejects (unknown identity type); closing the stream (not the writer) keeps the mark out at the end too
    $bs=$p.StandardInput.BaseStream;if($null -ne $Stdin){$kb=[Text.Encoding]::ASCII.GetBytes($Stdin);$bs.Write($kb,0,$kb.Length);$bs.Flush()};$bs.Close()
    $p.WaitForExit();$o=$oTask.Result;$e=$eTask.Result
    return [pscustomobject]@{Code=$p.ExitCode;Out=$o;Err=(($e -split "`n" | Where-Object {$_ -and $_ -notmatch 'report unexpected or unhelpful errors'}) -join ' ').Trim()}
}
function Get-TcAgeQ {param([string]$Path) return ('"'+$Path+'"')}
function New-TcAgeIdentity {
    $r=Invoke-TcAge 'age-keygen' '';if($r.Code -ne 0){throw ('age-keygen failed: '+$r.Err)}
    $id=@(($r.Out -split "`n") | Where-Object {$_ -like 'AGE-SECRET-KEY-*'})[0].Trim()
    $rc=@(($r.Out -split "`n") | Where-Object {$_ -like '# public key: *'})[0].Trim().Substring(14)
    return [pscustomobject]@{Identity=$id;Recipient=$rc}
}
function Protect-TcAgeFile {
    # encrypts In to Out (temporary name, then renamed) for every recipient
    param([string]$In,[string]$Out,[string[]]$Recipients)
    foreach($r in $Recipients){if($r -notmatch '^age1[0-9a-z]+$'){throw 'Not an age public key.'}}
    $tmp=$Out+'.tctmp';$args2=(($Recipients | ForEach-Object {'-r '+$_}) -join ' ')+' -o '+(Get-TcAgeQ $tmp)+' '+(Get-TcAgeQ $In)
    $r=Invoke-TcAge 'age' $args2
    if($r.Code -ne 0){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue;throw ('Encrypting failed: '+$r.Err)}
    if(Get-Command Move-TcStoreReplace -ErrorAction SilentlyContinue){Move-TcStoreReplace $tmp $Out}else{if(Test-Path -LiteralPath $Out){Remove-Item -LiteralPath $Out -Force};Move-Item -LiteralPath $tmp -Destination $Out}
}
function Unprotect-TcAgeFile {
    # decrypts In to Out; on any error nothing is left at Out (age may have written checked chunks before failing)
    param([string]$In,[string]$Out,[string]$Identity)
    $d=Split-Path -Parent $Out;if($d -and -not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)}
    $tmp=$Out+'.tcdec'
    $r=Invoke-TcAge 'age' ('-d -i - -o '+(Get-TcAgeQ $tmp)+' '+(Get-TcAgeQ $In)) ($Identity+"`n")
    if($r.Code -ne 0){if(Test-Path -LiteralPath $tmp){Clear-TcPlainFile $tmp};throw ('Decrypting '+(Split-Path $In -Leaf)+' failed: '+$r.Err)}
    if(Get-Command Move-TcStoreReplace -ErrorAction SilentlyContinue){Move-TcStoreReplace $tmp $Out}else{if(Test-Path -LiteralPath $Out){Remove-Item -LiteralPath $Out -Force};Move-Item -LiteralPath $tmp -Destination $Out}
}
function Unprotect-TcAgeText {
    # small encrypted files (keys, indexes) straight to memory
    param([string]$In,[string]$Identity)
    $r=Invoke-TcAge 'age' ('-d -i - '+(Get-TcAgeQ $In)) ($Identity+"`n")
    if($r.Code -ne 0){throw ('Decrypting '+(Split-Path $In -Leaf)+' failed: '+$r.Err)}
    return $r.Out
}
function Protect-TcAgeText {
    param([string]$Text,[string]$Out,[string[]]$Recipients)
    $tmp=$Out+'.plain.tctmp';[IO.File]::WriteAllText($tmp,$Text,(New-Object Text.UTF8Encoding $false))
    try{Protect-TcAgeFile $tmp $Out $Recipients}finally{Clear-TcPlainFile $tmp}
}
function Clear-TcPlainFile {
    # overwrites a plain copy with zeros, flushes it to the device, then removes it (defeats ordinary undelete; flash
    # wear-levelling can still keep old cells, as the docs say)
    param([string]$Path)
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){return}
    try{
        $fi=Get-Item -LiteralPath $Path -Force;if($fi.IsReadOnly){$fi.IsReadOnly=$false}
        $fs=New-Object IO.FileStream($Path,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$z=New-Object byte[] 1048576;$left=$fs.Length;while($left -gt 0){$n=[int][math]::Min($left,$z.Length);$fs.Write($z,0,$n);$left-=$n};$fs.Flush($true)}finally{$fs.Dispose()}
    }catch{}
    Remove-Item -LiteralPath $Path -Force
}

# ---------------------------------------------------------------- the drive keyring (drive key behind the passphrase)
function Get-TcCryptKeyringPath {return (Join-Path (Get-TcCryptConfigDir) 'case-keys.dat')}
function Get-TcCryptConfigPath {return (Join-Path (Get-TcCryptConfigDir) 'case-crypt.json')}
function Protect-TcCryptRing {
    param([string]$DriveIdentity,[string]$Passphrase)
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create();$salt=New-Object byte[] 16;$iv=New-Object byte[] 16;$rng.GetBytes($salt);$rng.GetBytes($iv)
    $k=Get-TcKdf ([Text.Encoding]::UTF8.GetBytes($Passphrase)) $salt 200000
    $enc=New-Object byte[] 32;$mac=New-Object byte[] 32;[Array]::Copy($k.Bytes,0,$enc,0,32);[Array]::Copy($k.Bytes,32,$mac,0,32)
    $plain=[Text.Encoding]::UTF8.GetBytes($DriveIdentity)
    $aes=[Security.Cryptography.Aes]::Create();$aes.Key=$enc;$aes.IV=$iv;$aes.Mode='CBC';$aes.Padding='PKCS7';$ct=$aes.CreateEncryptor().TransformFinalBlock($plain,0,$plain.Length);$aes.Dispose()
    $h=New-Object Security.Cryptography.HMACSHA256 (,$mac);$tag=$h.ComputeHash([byte[]]($iv+$ct));$h.Dispose()
    Write-TcCryptJson ([pscustomobject]@{Kind='traceCORE case keyring';V=1;Kdf=$k.Alg;Iter=200000;Salt=[Convert]::ToBase64String($salt);IV=[Convert]::ToBase64String($iv);Mac=[Convert]::ToBase64String($tag);Data=[Convert]::ToBase64String($ct)}) (Get-TcCryptKeyringPath)
}
function Read-TcCryptRing {
    # -> the drive identity (memory only)
    param([string]$Passphrase)
    $o=Read-TcCryptJson (Get-TcCryptKeyringPath);if($null -eq $o){throw 'Case encryption is not set up on this drive.'}
    $salt=[Convert]::FromBase64String($o.Salt);$iv=[Convert]::FromBase64String($o.IV);$ct=[Convert]::FromBase64String($o.Data);$tag=[Convert]::FromBase64String($o.Mac)
    $kb=(Get-TcKdf ([Text.Encoding]::UTF8.GetBytes($Passphrase)) $salt ([int]$o.Iter)).Bytes
    $enc=New-Object byte[] 32;$mac=New-Object byte[] 32;[Array]::Copy($kb,0,$enc,0,32);[Array]::Copy($kb,32,$mac,0,32)
    $h=New-Object Security.Cryptography.HMACSHA256 (,$mac);$chk=$h.ComputeHash([byte[]]($iv+$ct));$h.Dispose()
    $diff=0;for($i=0;$i -lt 32;$i++){$diff=$diff -bor ($chk[$i] -bxor $tag[$i])};if($diff -ne 0){throw 'Wrong passphrase.'}
    $aes=[Security.Cryptography.Aes]::Create();$aes.Key=$enc;$aes.IV=$iv;$aes.Mode='CBC';$aes.Padding='PKCS7';$plain=$aes.CreateDecryptor().TransformFinalBlock($ct,0,$ct.Length);$aes.Dispose()
    return [Text.Encoding]::UTF8.GetString($plain)
}
function Get-TcCryptConfig {return (Read-TcCryptJson (Get-TcCryptConfigPath))}
function Test-TcCryptOn {$c=Get-TcCryptConfig;return ($null -ne $c -and [bool](Get-TcCryptP $c 'Confirmed' $false))}
function Initialize-TcCaseCrypt {
    # setup: drive key behind the passphrase, recovery key made and returned once. Not active until confirmed.
    param([string]$Passphrase)
    if(Get-Command Test-TcPassphrase -ErrorAction SilentlyContinue){Test-TcPassphrase $Passphrase}
    if(Get-Command Get-TcKeyPath -ErrorAction SilentlyContinue){if(Test-Path -LiteralPath (Get-TcKeyPath)){[void](Read-TcKeys -Passphrase $Passphrase)}}
    $c=Get-TcCryptConfig;if($null -ne $c -and [bool](Get-TcCryptP $c 'Confirmed' $false)){throw 'Case encryption is already set up on this drive.'}
    $drive=New-TcAgeIdentity;$rec=New-TcAgeIdentity
    Protect-TcCryptRing $drive.Identity $Passphrase
    Write-TcCryptJson ([pscustomobject]@{Kind='traceCORE case encryption';Format='age v1';DriveRecipient=$drive.Recipient;RecoveryRecipient=$rec.Recipient;RecoveryEnd=$rec.Identity.Substring($rec.Identity.Length-6);Created=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Confirmed=$false}) (Get-TcCryptConfigPath)
    return [pscustomobject]@{RecoveryIdentity=$rec.Identity;RecoveryRecipient=$rec.Recipient}
}
function Confirm-TcCaseCrypt {
    param([string]$LastSix)
    $c=Get-TcCryptConfig;if($null -eq $c){throw 'Set up case encryption first.'}
    if(([string]$LastSix).Trim().ToUpperInvariant() -ne ([string]$c.RecoveryEnd).ToUpperInvariant()){throw 'Those are not the last 6 characters of the recovery key.'}
    $c.Confirmed=$true;$c | Add-Member -NotePropertyName ConfirmedAt -NotePropertyValue (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') -Force
    $c.PSObject.Properties.Remove('RecoveryEnd');Write-TcCryptJson $c (Get-TcCryptConfigPath);return $c
}

# ---------------------------------------------------------------- a case's key and state
function Get-TcCaseCryptPath {param([string]$CaseDir) return (Join-Path $CaseDir 'case-crypt.json')}
function Get-TcCaseCrypt {param([string]$CaseDir) return (Read-TcCryptJson (Get-TcCaseCryptPath $CaseDir))}
function New-TcCaseKey {
    # one key per case, stored encrypted to the drive key and the recovery key; needs no passphrase
    param([string]$CaseDir)
    $c=Get-TcCryptConfig;if($null -eq $c -or -not [bool](Get-TcCryptP $c 'Confirmed' $false)){throw 'Case encryption is not set up on this drive.'}
    $k=New-TcAgeIdentity;$kd=Join-Path $CaseDir 'crypt';if(-not (Test-Path -LiteralPath $kd)){[void](New-Item -ItemType Directory -Force -Path $kd)}
    Protect-TcAgeText $k.Identity (Join-Path $kd 'case-key.age') @([string]$c.DriveRecipient,[string]$c.RecoveryRecipient)
    return [pscustomobject]@{Recipient=$k.Recipient;Recipients=@($k.Recipient,[string]$c.RecoveryRecipient)}
}
function Get-TcCaseIdentity {
    # the case key, from the drive key (passphrase) or the recovery key
    param([string]$CaseDir,[string]$Identity)
    return (Unprotect-TcAgeText (Join-Path (Join-Path $CaseDir 'crypt') 'case-key.age') $Identity).Trim()
}
function Get-TcCasePlainFiles {
    # the case's own files (paths relative to the case folder, '/' separated), not the encryption parts or locks
    param([string]$CaseDir)
    $out=@()
    foreach($f in @(Get-ChildItem -LiteralPath $CaseDir -Recurse -File -Force -ErrorAction SilentlyContinue)){
        $r=$f.FullName.Substring($CaseDir.TrimEnd('\','/').Length).TrimStart('\','/').Replace('\','/')
        $top=$r.Split('/')[0];if($script:TcCryptPlain -contains $top){continue}
        if($r -like '*.tctmp' -or $r -like '*.tcdec' -or $r -like '*.tcold'){continue}
        $out+=$r
    }
    return $out
}
function Set-TcCaseCryptState {param([string]$CaseDir,$State) Write-TcCryptJson $State (Get-TcCaseCryptPath $CaseDir)}

# ---------------------------------------------------------------- seal (needs no passphrase) and open
function Invoke-TcCaseSeal {
    # encrypts what is new or changed since opening, checks each encrypted copy, removes the plain files.
    # $Label: name and kind kept plain for the case list. $Progress: scriptblock (pct, text).
    param([string]$CaseDir,$Label=$null,[scriptblock]$Progress=$null)
    $st=Get-TcCaseCrypt $CaseDir;$cfg=Get-TcCryptConfig
    $recips=$null;$newCase=$false
    if($null -eq $st){$k=New-TcCaseKey $CaseDir;$recips=$k.Recipients;$newCase=$true;$st=[pscustomobject]@{Kind='traceCORE encrypted case';Format='age v1';CaseRecipient=$k.Recipient;RecoveryRecipient=[string]$cfg.RecoveryRecipient;State='open';Label=$Label;Sealed='';Objects=0}}
    else{$recips=@([string]$st.CaseRecipient,[string]$st.RecoveryRecipient)}
    if($null -ne $Label){$st.Label=$Label}
    $sd=Join-Path $CaseDir 'sealed';if(-not (Test-Path -LiteralPath $sd)){[void](New-Item -ItemType Directory -Force -Path $sd)}
    $wf=Join-Path $CaseDir '.tcopen.json';$work=Read-TcCryptJson $wf
    $old=@{};if($null -ne $work){foreach($e in @($work.Files)){$old[[string]$e.Rel]=$e}}elseif(-not $newCase -and (Test-Path -LiteralPath (Join-Path $sd 'index.age'))){throw 'This case is not open (no working list); nothing to seal.'}
    $files=@(Get-TcCasePlainFiles $CaseDir);$n=0;$changed=0;$kept=0;$bytes=[long]0
    # H2b-2: files left sealed at opening (Lazy) and, after a seal cut off while removing plain copies (Phase clearing),
    # listed files whose plain copy is already gone stay in the case as they are
    $have=@{};foreach($r in $files){$have[$r]=1}
    $lazyKeep=@{};if($null -ne $work){foreach($r in @(Get-TcCryptP $work 'Lazy' @())){$lazyKeep[[string]$r]=1};if([string](Get-TcCryptP $work 'Phase' '') -eq 'clearing'){foreach($k0 in $old.Keys){$lazyKeep[$k0]=1}}}
    $carry=@();foreach($k0 in $old.Keys){if($lazyKeep.ContainsKey($k0) -and -not $have.ContainsKey($k0) -and (Test-Path -LiteralPath (Join-Path $sd ([string]$old[$k0].Id+'.age')))){$carry+=$old[$k0]}}
    $verify=New-TcAgeIdentity   # throwaway: proves each encrypted copy decrypts to the same bytes, then dropped
    $index=New-Object 'System.Collections.Generic.List[object]';$drop=@()
    $st.State='sealing';Set-TcCaseCryptState $CaseDir $st
    foreach($r in $files){
        $n++;if($Progress){& $Progress (100.0*$n/[math]::Max(1,$files.Count)) $r}
        $p=Join-Path $CaseDir ($r.Replace('/',[IO.Path]::DirectorySeparatorChar));$fi=Get-Item -LiteralPath $p -Force;$sha=Get-TcCryptSha $p
        $o=$(if($old.ContainsKey($r)){$old[$r]}else{$null})
        if($null -ne $o -and [string]$o.Sha256 -eq $sha -and (Test-Path -LiteralPath (Join-Path $sd ([string]$o.Id+'.age')))){$index.Add($o);$kept++;continue}
        $id=[guid]::NewGuid().ToString('N');$obj=Join-Path $sd ($id+'.age')
        Protect-TcAgeFile $p $obj (@($recips)+@($verify.Recipient))
        $chk=$obj+'.check';try{Unprotect-TcAgeFile $obj $chk $verify.Identity;$ok=((Get-TcCryptSha $chk) -eq $sha)}finally{Clear-TcPlainFile $chk}
        if(-not $ok){Remove-Item -LiteralPath $obj -Force;throw ('The encrypted copy of '+$r+' did not match; nothing was removed.')}
        if($null -ne $o){$drop+=[string]$o.Id}
        $index.Add([pscustomobject]@{Rel=$r;Id=$id;Sha256=$sha;Size=[long]$fi.Length;Modified=$fi.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')});$changed++;$bytes+=$fi.Length
    }
    foreach($e in $carry){$index.Add($e);$kept++}
    foreach($k2 in $old.Keys){if(-not $have.ContainsKey($k2) -and -not @($carry | Where-Object {[string]$_.Rel -eq $k2}).Count){$drop+=[string]$old[$k2].Id}}
    # the new index first (encrypted, checked), then the plain files go, then objects no longer listed
    $ix=Join-Path $sd 'index.age';$ixNew=$ix+'.new'
    $ixText=ConvertTo-Json -InputObject ([pscustomobject]@{Kind='traceCORE sealed case index';Files=$index.ToArray()}) -Depth 4 -Compress
    Protect-TcAgeText $ixText $ixNew (@($recips)+@($verify.Recipient))
    if((Unprotect-TcAgeText $ixNew $verify.Identity) -ne $ixText){Remove-Item -LiteralPath $ixNew -Force;throw 'The encrypted index did not check out; nothing was removed.'}
    if(Get-Command Move-TcStoreReplace -ErrorAction SilentlyContinue){Move-TcStoreReplace $ixNew $ix}else{Move-Item -LiteralPath $ixNew -Destination $ix -Force}
    # the working list now names the new index: a seal cut off from here on finishes without losing files
    Write-TcCryptJson ([pscustomobject]@{Kind='traceCORE open case (working list)';Opened=[string](Get-TcCryptP $work 'Opened' '');Phase='clearing';Files=$index.ToArray();Lazy=@()}) $wf
    # the custody log and case.json go last, so a seal cut off here can still be logged when it is finished
    $order=@($files | Where-Object {$_ -notin @('custody.jsonl','case.json')})+@($files | Where-Object {$_ -in @('custody.jsonl','case.json')})
    foreach($r in $order){Clear-TcPlainFile (Join-Path $CaseDir ($r.Replace('/',[IO.Path]::DirectorySeparatorChar)))}
    $keep=@{};foreach($e in $index){$keep[[string]$e.Id+'.age']=1};$keep['index.age']=1
    foreach($x in @(Get-ChildItem -LiteralPath $sd -File -Force)){if(-not $keep.ContainsKey($x.Name)){Remove-Item -LiteralPath $x.FullName -Force}}   # replaced objects and leftovers of a cut-off seal
    foreach($d in @(Get-ChildItem -LiteralPath $CaseDir -Recurse -Directory -Force | Sort-Object {$_.FullName.Length} -Descending)){$top=$d.FullName.Substring($CaseDir.TrimEnd('\','/').Length).TrimStart('\','/').Split([char[]]'\/')[0];if($script:TcCryptPlain -contains $top){continue};if(-not @(Get-ChildItem -LiteralPath $d.FullName -Force).Count){Remove-Item -LiteralPath $d.FullName -Force}}
    if(Test-Path -LiteralPath $wf){Remove-Item -LiteralPath $wf -Force}
    $tb=[long]0;foreach($e in $index){$tb+=[long]$e.Size}
    $st.State='sealed';$st.Sealed=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');$st.Objects=$index.Count;$st | Add-Member -NotePropertyName Bytes -NotePropertyValue $tb -Force;Set-TcCaseCryptState $CaseDir $st
    $verify=$null
    return [pscustomobject]@{Files=$index.Count;Changed=$changed;Unchanged=$kept;Removed=$drop.Count;Bytes=$bytes;NewCase=$newCase}
}
function Invoke-TcCaseUnseal {
    # decrypts the case into its folder (the working copy). Files at or above -LazyBytes stay sealed until asked for.
    param([string]$CaseDir,[string]$CaseIdentity,[long]$LazyBytes=0,[scriptblock]$Progress=$null)
    $st=Get-TcCaseCrypt $CaseDir;if($null -eq $st){throw 'This case is not encrypted.'}
    if([string]$st.State -eq 'open'){return [pscustomobject]@{Files=0;Already=$true;Lazy=@()}}
    $sd=Join-Path $CaseDir 'sealed';$ix=Get-TcCryptJsonText (Unprotect-TcAgeText (Join-Path $sd 'index.age') $CaseIdentity)
    $files=@($ix.Files);$n=0;$lazy=@();$done=New-Object 'System.Collections.Generic.List[string]'
    try{
        foreach($e in $files){
            $n++;if($Progress){& $Progress (100.0*$n/[math]::Max(1,$files.Count)) ([string]$e.Rel)}
            if($LazyBytes -gt 0 -and [long]$e.Size -ge $LazyBytes){$lazy+=[string]$e.Rel;continue}
            $dst=Join-Path $CaseDir ([string]$e.Rel).Replace('/',[IO.Path]::DirectorySeparatorChar)
            Unprotect-TcAgeFile (Join-Path $sd ([string]$e.Id+'.age')) $dst $CaseIdentity
            if((Get-TcCryptSha $dst) -ne [string]$e.Sha256){Clear-TcPlainFile $dst;throw ('Decrypted '+$e.Rel+' does not match its recorded SHA-256.')}
            $done.Add($dst)
        }
    }catch{foreach($p in $done){Clear-TcPlainFile $p};throw}
    Write-TcCryptJson ([pscustomobject]@{Kind='traceCORE open case (working list)';Opened=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Files=$files;Lazy=$lazy}) (Join-Path $CaseDir '.tcopen.json')
    $st.State='open';Set-TcCaseCryptState $CaseDir $st
    return [pscustomobject]@{Files=$files.Count-$lazy.Count;Already=$false;Lazy=$lazy}
}
function Get-TcCryptJsonText {param([string]$Text) if($PSVersionTable.PSVersion.Major -ge 7 -and $PSVersionTable.PSVersion.Minor -ge 5){return (Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $Text -DateKind String)};return ($Text | Microsoft.PowerShell.Utility\ConvertFrom-Json)}
function Expand-TcSealedFile {
    # a file left sealed at opening (large evidence), decrypted when a step needs it
    param([string]$CaseDir,[string]$Rel,[string]$CaseIdentity)
    $w=Read-TcCryptJson (Join-Path $CaseDir '.tcopen.json');if($null -eq $w){throw 'The case is not open.'}
    $e=@(@($w.Files) | Where-Object {[string]$_.Rel -eq $Rel})[0];if($null -eq $e){throw ('Not in this case: '+$Rel)}
    $dst=Join-Path $CaseDir $Rel.Replace('/',[IO.Path]::DirectorySeparatorChar);if(Test-Path -LiteralPath $dst){return $dst}
    Unprotect-TcAgeFile (Join-Path (Join-Path $CaseDir 'sealed') ([string]$e.Id+'.age')) $dst $CaseIdentity
    if((Get-TcCryptSha $dst) -ne [string]$e.Sha256){Clear-TcPlainFile $dst;throw ('Decrypted '+$Rel+' does not match its recorded SHA-256.')}
    return $dst
}
function Invoke-TcCaseRecoverExport {
    # with the recovery key (or a case key): every file of a sealed case decrypted to another folder
    param([string]$CaseDir,[string]$Identity,[string]$To)
    $id=$Identity;try{$id=Get-TcCaseIdentity $CaseDir $Identity}catch{}
    $ix=Get-TcCryptJsonText (Unprotect-TcAgeText (Join-Path (Join-Path $CaseDir 'sealed') 'index.age') $id)
    foreach($e in @($ix.Files)){$dst=Join-Path $To ([string]$e.Rel).Replace('/',[IO.Path]::DirectorySeparatorChar);Unprotect-TcAgeFile (Join-Path (Join-Path $CaseDir 'sealed') ([string]$e.Id+'.age')) $dst $id;if((Get-TcCryptSha $dst) -ne [string]$e.Sha256){throw ('Decrypted '+$e.Rel+' does not match its recorded SHA-256.')}}
    return @($ix.Files).Count
}
function Get-TcCaseEncryptPlan {
    # for Encrypt this case: files, size, largest file, free space
    param([string]$CaseDir)
    $files=@(Get-TcCasePlainFiles $CaseDir);$b=[long]0;$big=[long]0
    foreach($r in $files){$l=(Get-Item -LiteralPath (Join-Path $CaseDir $r.Replace('/',[IO.Path]::DirectorySeparatorChar)) -Force).Length;$b+=$l;if($l -gt $big){$big=$l}}
    $free=[long]0;try{$root=[IO.Path]::GetPathRoot((Resolve-Path -LiteralPath $CaseDir).ProviderPath);$free=[long](New-Object IO.DriveInfo($root)).AvailableFreeSpace}catch{}
    return [pscustomobject]@{Files=$files.Count;Bytes=$b;Largest=$big;NeedBytes=($big*2+64MB);FreeBytes=$free;Enough=($free -eq 0 -or $free -ge ($big*2+64MB))}
}

# ================================================================ H2b-2: opening, closing and the screens
# The case key of an open case is kept in memory only, for the life of the traceCORE process (all its engine runspaces
# share it through the process): files left sealed at opening are decrypted with it when a step needs them. It is
# dropped when the case closes. The passphrase itself is never kept.
function Get-TcCryptMemName {param([string]$CaseDir) return ('traceCORE.casekey.'+([IO.Path]::GetFullPath($CaseDir).TrimEnd('\','/').ToLowerInvariant()))}
function Set-TcCaseKeyMem {param([string]$CaseDir,[string]$Identity) [AppDomain]::CurrentDomain.SetData((Get-TcCryptMemName $CaseDir),$Identity)}
function Get-TcCaseKeyMem {param([string]$CaseDir) $v=[AppDomain]::CurrentDomain.GetData((Get-TcCryptMemName $CaseDir));if($null -eq $v){return ''};return [string]$v}
function Clear-TcCaseKeyMem {param([string]$CaseDir) [AppDomain]::CurrentDomain.SetData((Get-TcCryptMemName $CaseDir),$null)}

$script:TcCryptLazyBytes=[long]2000000000   # files this large stay sealed at opening until a step needs them

function Get-TcCryptProgressPath {return (Join-Path (Get-TcCryptConfigDir) 'crypt-progress.json')}
function Set-TcCryptProgress {
    param([string]$Action,[string]$Case,[double]$Pct,[string]$Text)
    try{$d=Get-TcCryptConfigDir;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)};[IO.File]::WriteAllText((Get-TcCryptProgressPath),(ConvertTo-Json -Compress -InputObject ([pscustomobject]@{Action=$Action;Case=$Case;Pct=[math]::Round($Pct,1);Text=$Text;At=(Get-Date).ToString('HH:mm:ss')})))}catch{}
}
function Clear-TcCryptProgress {try{$p=Get-TcCryptProgressPath;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force}}catch{}}
function Get-UiCryptProgress {$o=Read-TcCryptJson (Get-TcCryptProgressPath);if($null -eq $o){return [pscustomobject]@{Busy=$false}};$o | Add-Member -NotePropertyName Busy -NotePropertyValue $true -Force;return $o}

function Get-TcCaseCryptView {
    # what the case list and the case screen show about a case's encryption ('' = not encrypted)
    param([string]$CaseDir)
    $st=Get-TcCaseCrypt $CaseDir;if($null -eq $st){return [pscustomobject]@{State='';Files=0;Bytes=0;Sealed='';Lazy=@();LazyBytes=0}}
    $lazy=@();$lb=[long]0
    if([string]$st.State -ne 'sealed'){$w=Read-TcCryptJson (Join-Path $CaseDir '.tcopen.json');if($null -ne $w){foreach($r in @(Get-TcCryptP $w 'Lazy' @())){$e=@(@($w.Files) | Where-Object {[string]$_.Rel -eq [string]$r})[0];if($null -ne $e -and -not (Test-Path -LiteralPath (Join-Path $CaseDir ([string]$r).Replace('/',[IO.Path]::DirectorySeparatorChar)))){$lazy+=[pscustomobject]@{Rel=[string]$r;Size=[long]$e.Size};$lb+=[long]$e.Size}}}}
    return [pscustomobject]@{State=[string]$st.State;Files=[int](Get-TcCryptP $st 'Objects' 0);Bytes=[long](Get-TcCryptP $st 'Bytes' 0);Sealed=[string](Get-TcCryptP $st 'Sealed' '');Lazy=$lazy;LazyBytes=$lb}
}
function Get-TcCaseLabel {
    # the plain label of a case (name and kind for the list); nothing else about the case is readable while sealed
    param($C)
    return [pscustomobject]@{Id=[string]$C.Id;Name=[string]$C.Name;Kind=[string]$C.Kind;Computer=[string](Get-TcCryptP $C 'Computer' '');Mailbox=[string](Get-TcCryptP $C 'Mailbox' '');Created=[string](Get-TcCryptP $C 'Created' '')}
}
function Start-TcCryptNewCase {
    # a new case that opens at once: its key is made now and its files are sealed when it closes
    param([string]$CaseDir,$Label)
    $k=New-TcCaseKey $CaseDir;$cfg=Get-TcCryptConfig
    Set-TcCaseCryptState $CaseDir ([pscustomobject]@{Kind='traceCORE encrypted case';Format='age v1';CaseRecipient=$k.Recipient;RecoveryRecipient=[string]$cfg.RecoveryRecipient;State='open';Label=$Label;Sealed='';Objects=0;Bytes=0})
    Write-TcCryptJson ([pscustomobject]@{Kind='traceCORE open case (working list)';Opened=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Files=@();Lazy=@()}) (Join-Path $CaseDir '.tcopen.json')
}
function Invoke-TcCaseSealUi {
    # seal with progress for the window; the key in memory is dropped
    param([string]$CaseDir,[string]$Name,$Label=$null)
    try{
        Set-TcCryptProgress 'seal' $Name 0 'Starting'
        $r=Invoke-TcCaseSeal -CaseDir $CaseDir -Label $Label -Progress {param($p,$t) Set-TcCryptProgress 'seal' $Name $p ('Encrypting and checking '+$t)}
    }finally{Clear-TcCryptProgress}
    Clear-TcCaseKeyMem $CaseDir
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'CaseCrypt' ('Case sealed: '+$Name+' ('+$r.Files+' files, '+$r.Changed+' encrypted now)')}
    return $r
}
function Open-TcSealedCase {
    # passphrase -> drive key -> case key (memory only) -> working copy. Returns the unseal result.
    param([string]$CaseDir,[string]$Passphrase,[string]$Name)
    if(-not $Passphrase){throw 'Enter the drive passphrase.'}
    $drive=Read-TcCryptRing $Passphrase
    $id=Get-TcCaseIdentity $CaseDir $drive;$drive=$null
    try{
        Set-TcCryptProgress 'open' $Name 0 'Starting'
        $r=Invoke-TcCaseUnseal -CaseDir $CaseDir -CaseIdentity $id -LazyBytes $script:TcCryptLazyBytes -Progress {param($p,$t) Set-TcCryptProgress 'open' $Name $p ('Decrypting '+$t)}
    }finally{Clear-TcCryptProgress}
    Set-TcCaseKeyMem $CaseDir $id;$id=$null
    return $r
}
function Get-TcCaseUnlockFacts {
    # for the unlock dialog: what opening will decrypt now and what stays sealed until needed (sizes only, from the plain state)
    param([string]$CaseDir)
    $v=Get-TcCaseCryptView $CaseDir
    return [pscustomobject]@{Files=$v.Files;Bytes=$v.Bytes;LazyFrom=$script:TcCryptLazyBytes}
}
function Invoke-TcCryptSweep {
    # At start: a case left decrypted (the window ended or the drive was pulled out while it was open) is checked and sealed
    # again. Needs no passphrase. A case open in another live window or on another computer is left alone.
    param([string]$CasesRoot,[string]$OpenMatter='',[string]$OpenCase='')
    $out=@()
    if(-not $CasesRoot -or -not (Test-Path -LiteralPath $CasesRoot)){return $out}
    foreach($m in @(Get-ChildItem -LiteralPath $CasesRoot -Directory -ErrorAction SilentlyContinue)){
        $cd=Join-Path $m.FullName 'cases';if(-not (Test-Path -LiteralPath $cd)){continue}
        foreach($k in @(Get-ChildItem -LiteralPath $cd -Directory -ErrorAction SilentlyContinue)){
            $st=Get-TcCaseCrypt $k.FullName;if($null -eq $st -or [string]$st.State -eq 'sealed'){continue}
            $ls='None';if(Get-Command Get-TcCaseLock -ErrorAction SilentlyContinue){$ls=[string](Get-TcCaseLock $k.FullName).State}
            if($ls -in @('Mine','OtherWindow','OtherComputer')){continue}
            $name=[string](Get-TcCryptP (Get-TcCryptP $st 'Label' $null) 'Name' $k.Name)
            try{
                $chk=$null;if(Get-Command Test-TcCaseStore -ErrorAction SilentlyContinue){try{$chk=Test-TcCaseStore $k.FullName}catch{}}
                if((Test-Path -LiteralPath (Join-Path $k.FullName 'custody.jsonl')) -and (Get-Command Add-TcCustody -ErrorAction SilentlyContinue)){
                    $sum=$(if($null -ne $chk -and $chk.Changes){'checked first: '+(@($chk.Items | ForEach-Object {[string]$_.Text}) -join '; ')}else{'checked first: nothing to repair'})
                    [void](Add-TcCustody $k.FullName 'Case sealed at start' ('left decrypted on this drive; encrypted again on '+$env:COMPUTERNAME) $sum)
                }
                $r=Invoke-TcCaseSealUi $k.FullName $name
                if($ls -eq 'Ended' -and (Get-Command Get-TcWriterLockPath -ErrorAction SilentlyContinue)){$lp=Get-TcWriterLockPath $k.FullName;if(Test-Path -LiteralPath $lp){Remove-Item -LiteralPath $lp -Force}}
                $out+=[pscustomobject]@{Matter=$m.Name;Case=$k.Name;Name=$name;Ok=$true;Files=$r.Files;WasOpen=($m.Name -eq $OpenMatter -and $k.Name -eq $OpenCase)}
            }catch{
                $out+=[pscustomobject]@{Matter=$m.Name;Case=$k.Name;Name=$name;Ok=$false;Error=$_.Exception.Message;WasOpen=($m.Name -eq $OpenMatter -and $k.Name -eq $OpenCase)}
                if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Error' 'CaseCrypt' ('Could not seal '+$name+' at start: '+$_.Exception.Message)}
            }
        }
    }
    return $out
}

# ---------------------------------------------------------------- Settings > Case encryption
function Get-UiCryptStatus {
    $c=Get-TcCryptConfig;$age=$false;try{[void](Get-TcAgeExe);$age=$true}catch{}
    $pp=$false;if(Get-Command Get-TcKeyPath -ErrorAction SilentlyContinue){try{$pp=Test-Path -LiteralPath (Get-TcKeyPath)}catch{}}
    if(-not $pp){$pp=Test-Path -LiteralPath (Get-TcCryptKeyringPath)}
    return [pscustomobject]@{On=($null -ne $c -and [bool](Get-TcCryptP $c 'Confirmed' $false));Pending=($null -ne $c -and -not [bool](Get-TcCryptP $c 'Confirmed' $false));Created=[string](Get-TcCryptP $c 'Created' '');Confirmed=[string](Get-TcCryptP $c 'ConfirmedAt' '');AgeReady=$age;PassphraseSet=$pp;LazyFrom=$script:TcCryptLazyBytes}
}
function Invoke-UiCryptSetup {
    # returns the recovery key once, for the window to show; traceCORE keeps only its public half
    param($A)
    $c=Get-TcCryptConfig
    if($null -ne $c -and -not [bool](Get-TcCryptP $c 'Confirmed' $false)){Remove-Item -LiteralPath (Get-TcCryptConfigPath) -Force;$kr=Get-TcCryptKeyringPath;if(Test-Path -LiteralPath $kr){Remove-Item -LiteralPath $kr -Force}}   # an unfinished setup starts again
    $r=Initialize-TcCaseCrypt ([string](Get-TcCryptP $A 'Passphrase' ''))
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'CaseCrypt' 'Case encryption set up (waiting for the recovery key to be confirmed)'}
    return [pscustomobject]@{RecoveryKey=$r.RecoveryIdentity}
}
function Invoke-UiCryptConfirm {
    param($A)
    [void](Confirm-TcCaseCrypt ([string](Get-TcCryptP $A 'LastSix' '')))
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'CaseCrypt' 'Case encryption turned on'}
    return (Get-UiCryptStatus)
}
function Test-TcCryptOnThisDrive {
    # true when Path is on the drive traceCORE runs from
    param([string]$Path)
    try{$a=[IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Path));$b=[IO.Path]::GetPathRoot([IO.Path]::GetFullPath($script:TcCryptHere))
        if(Get-TcCryptIsWindows){return ($a.ToUpperInvariant() -eq $b.ToUpperInvariant())}
        # Mac and Linux: compare the mount the folder is on
        $ma=(& df -P $Path 2>$null | Select-Object -Last 1) -split '\s+';$mb=(& df -P $script:TcCryptHere 2>$null | Select-Object -Last 1) -split '\s+'
        return ($ma[-1] -eq $mb[-1])}catch{return $false}
}
function Get-TcRecoverySheet {
    param([string]$Key)
    $nl=[Environment]::NewLine
    return ('traceCORE case encryption - RECOVERY KEY'+$nl+'Made '+(Get-Date).ToString('yyyy-MM-dd HH:mm')+' for the traceCORE drive used on '+$env:COMPUTERNAME+$nl+$nl+$Key+$nl+$nl+
        'Keep this away from the traceCORE drive. With it, any encrypted case on that drive can be opened without the drive passphrase.'+$nl+$nl+
        'With traceCORE: Settings > Case encryption > Use the recovery key, choose the case and a folder; every file is decrypted there.'+$nl+
        'Without traceCORE: install age (https://age-encryption.org). Save the key line above in key.txt, then for each file in'+$nl+
        '  <case>\sealed\  run:  age -d -i key.txt -o <name> <file>.age'+$nl+
        'sealed\index.age lists each file''s real name, size and SHA-256 (decrypt it first, the same way).'+$nl)
}
function Invoke-UiCryptSaveRecovery {
    param($A)
    $key=[string](Get-TcCryptP $A 'Key' '');$dir=[string](Get-TcCryptP $A 'Folder' '')
    if($key -notmatch '^AGE-SECRET-KEY-1[0-9A-Z]+$'){throw 'That is not a recovery key.'}
    if(-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)){throw 'Choose a folder.'}
    if(Test-TcCryptOnThisDrive $dir){throw 'Choose a folder on another drive: a recovery key kept on this drive protects nothing.'}
    $p=Join-Path $dir ('traceCORE-recovery-key-'+(Get-Date).ToString('yyyyMMdd-HHmm')+'.txt')
    [IO.File]::WriteAllText($p,(Get-TcRecoverySheet $key),(New-Object Text.UTF8Encoding($false)))
    return [pscustomobject]@{Path=$p}
}
function Invoke-UiCryptRecover {
    # Use the recovery key: every file of a sealed case decrypted into a chosen folder (not this drive)
    param($A)
    $key=([string](Get-TcCryptP $A 'Key' '')).Trim();$dir=[string](Get-TcCryptP $A 'Folder' '')
    if($key -notmatch '^AGE-SECRET-KEY-1[0-9A-Z]+$'){throw 'Paste the whole recovery key (it starts AGE-SECRET-KEY-1).'}
    if(-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)){throw 'Choose a folder for the decrypted files.'}
    if(Test-TcCryptOnThisDrive $dir){throw 'Choose a folder on another drive: decrypted copies on this drive would defeat the encryption.'}
    $cd=Get-TcCaseDir ([string]$A.Matter) ([string]$A.Case);$st=Get-TcCaseCrypt $cd
    if($null -eq $st){throw 'This case is not encrypted.'};if([string]$st.State -ne 'sealed'){throw 'This case is open. Close it first (closing seals it), then use the recovery key.'}
    $name=[string](Get-TcCryptP (Get-TcCryptP $st 'Label' $null) 'Name' ([string]$A.Case))
    $to=Join-Path $dir ((Get-TcSafeSlug $name)+'-decrypted-'+(Get-Date).ToString('yyyyMMdd-HHmm'))
    if(Test-Path -LiteralPath $to){throw ('Already there: '+$to)}
    try{$n=Invoke-TcCaseRecoverExport $cd $key $to}catch{
        if(Test-Path -LiteralPath $to){Remove-Item -LiteralPath $to -Recurse -Force -ErrorAction SilentlyContinue}
        if($_.Exception.Message -match 'malformed secret key'){throw 'That is not a valid recovery key: check it for typing mistakes.'}
        if($_.Exception.Message -match 'no identity matched|incorrect identity|failed to decrypt'){throw 'That recovery key does not open this case.'};throw}
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'CaseCrypt' ('Case decrypted with the recovery key: '+$name+' ('+$n+' files) to '+$to)}
    return [pscustomobject]@{Files=$n;Folder=$to}
}
