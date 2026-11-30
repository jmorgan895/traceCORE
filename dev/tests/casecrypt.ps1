$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
# 7.5 Phase H2b-1: encrypted cases with age. Setup and recovery key, case keys without the passphrase, seal and open,
# changes only re-encrypted, large files left sealed until asked for, wrong passphrase, tampered files leave nothing
# plain behind, a cut-off seal finishes, recovery with the standard age tool. Runs in Windows PowerShell 5.1 and pwsh.
# Needs age: TC_AGE = folder with age and age-keygen (CI builds them from the pinned source), or the drive's copy.
# Args: app folder, fixtures\northwind folder (unused).
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Throws([scriptblock]$b,[string]$like){ try{& $b;return $false}catch{return ($_.Exception.Message -like $like)} }
$cfg=Join-Path $app 'config';$keep=@{};foreach($n in @('case-crypt.json','case-keys.dat')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){$keep[$n]=[IO.File]::ReadAllBytes($p);Remove-Item -LiteralPath $p}}
$work=Join-Path ([IO.Path]::GetTempPath()) ('tccrypt-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $work)
try{
. (Join-Path $app 'V72-Mail.ps1')
. (Join-Path $app 'V75-CaseStore.ps1')
. (Join-Path $app 'V75-CaseCrypt.ps1')
try{[void](Get-TcAgeExe 'age');[void](Get-TcAgeExe 'age-keygen')}catch{if($env:CI){throw};"skipped: $($_.Exception.Message) (set TC_AGE)";"0 failure(s)";return}
$ageVer=(Invoke-TcAge 'age' '--version').Out.Trim();"age: $ageVer"
$pass='correct horse battery staple'
function Sha([string]$f){Get-TcCryptSha $f}
function RT([string]$f){[IO.File]::ReadAllText($f)}
function W([string]$Root,[string]$Rel,[string]$Text){$p=Join-Path $Root $Rel;$d=Split-Path $p -Parent;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)};[IO.File]::WriteAllText($p,$Text)}

# ---------------------------------------------------------------- setup
Check (Throws {Initialize-TcCaseCrypt 'short'} '*at least 12 characters*') 'setup needs a passphrase of 12 characters or more'
$set=Initialize-TcCaseCrypt $pass;$c=Get-TcCryptConfig
Check ($set.RecoveryIdentity -like 'AGE-SECRET-KEY-1*' -and $c.RecoveryRecipient -like 'age1*' -and $c.DriveRecipient -like 'age1*' -and -not (Test-TcCryptOn)) 'setup: drive key and recovery key made; not active until the recovery key is confirmed'
$cfgText=[IO.File]::ReadAllText((Get-TcCryptConfigPath))+[IO.File]::ReadAllText((Get-TcCryptKeyringPath))
Check ($cfgText -notlike '*AGE-SECRET-KEY*') 'no secret key is written in plain text (the recovery key nowhere, the drive key only encrypted)'
Check (Throws {New-TcCaseKey $work} '*not set up*') 'nothing is encrypted before the recovery key is confirmed'
Check (Throws {Confirm-TcCaseCrypt 'ZZZZZZ'} '*not the last 6 characters*') 'confirming needs the last 6 characters of the recovery key'
[void](Confirm-TcCaseCrypt ($set.RecoveryIdentity.Substring($set.RecoveryIdentity.Length-6).ToLowerInvariant()));Check ((Test-TcCryptOn) -and -not ([IO.File]::ReadAllText((Get-TcCryptConfigPath)) -like '*RecoveryEnd*')) 'confirmed: case encryption on; the hint for checking is removed'
Check ((Read-TcCryptRing $pass) -like 'AGE-SECRET-KEY-1*' -and (Throws {Read-TcCryptRing 'wrong passphrase here'} 'Wrong passphrase.')) 'the drive key opens with the passphrase only'

# ---------------------------------------------------------------- a case
$cd=Join-Path $work 'Cases/Wire-fraud/cases/Northwind-Shelters-Microsoft-365'
W $cd 'case.json' '{"Name":"Northwind Shelters - Microsoft 365","Custodian":"IT"}'
W $cd 'custody.jsonl' "{`"Seq`":1}`n"
W $cd 'imports/20261130-0930/files/001_statements-oct.csv' ("Date,Amount`n"*5000)
W $cd ('notes/R'+[char]0x00E9+'sum'+[char]0x00E9+' tech.txt') 'accented name'
$big=Join-Path $cd 'evidence/memory.raw';[void](New-Item -ItemType Directory -Force -Path (Split-Path $big));$b=New-Object byte[] (3MB);(New-Object Random 7).NextBytes($b);[IO.File]::WriteAllBytes($big,$b)
W $cd 'case-writer.lock' '{"Computer":"X"}'
$before=@{};foreach($r in @(Get-TcCasePlainFiles $cd)){$before[$r]=Sha (Join-Path $cd $r)}
$plan=Get-TcCaseEncryptPlan $cd;Check ($plan.Files -eq 5 -and $plan.Largest -eq 3MB -and $plan.NeedBytes -ge 6MB) 'Encrypt this case: files, size and space needed are worked out first'
$r=Invoke-TcCaseSeal $cd ([pscustomobject]@{Name='Northwind Shelters - Microsoft 365';Kind='M365'})
$left=@(Get-TcCasePlainFiles $cd);$objs=@(Get-ChildItem (Join-Path $cd 'sealed') -Filter '*.age')
Check ($r.NewCase -and $r.Files -eq 5 -and $left.Count -eq 0 -and $objs.Count -eq 6 -and (Test-Path (Join-Path $cd 'case-writer.lock'))) 'encrypt a case: every file sealed (plus the index), no plain file left, the lock left alone'
$plainParts=[IO.File]::ReadAllText((Get-TcCaseCryptPath $cd))
Check ($plainParts -notlike '*statements*' -and $plainParts -notlike '*Custodian*' -and (Get-TcCaseCrypt $cd).State -eq 'sealed' -and (Get-TcCaseCrypt $cd).Label.Name -eq 'Northwind Shelters - Microsoft 365') 'what stays readable: the case name and kind for the list; file names and contents are encrypted'
$hdr=[Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($objs[0].FullName),0,400)
Check ($hdr.StartsWith('age-encryption.org/v1') -and ([regex]::Matches($hdr,'-> X25519 ')).Count -eq 3) 'each sealed file is a standard age file for the case key, the recovery key and the throwaway check key'

# ---------------------------------------------------------------- open
$drive=Read-TcCryptRing $pass;$cid=Get-TcCaseIdentity $cd $drive
Check ($cid -like 'AGE-SECRET-KEY-1*') 'the case key comes from the drive key (after the passphrase)'
$u=Invoke-TcCaseUnseal $cd $cid -LazyBytes 1MB
$same=$true;foreach($k in $before.Keys){if($k -eq 'evidence/memory.raw'){continue};if((Sha (Join-Path $cd $k)) -ne $before[$k]){$same=$false}}
Check ($u.Files -eq 4 -and $same -and @($u.Lazy).Count -eq 1 -and -not (Test-Path $big) -and (Get-TcCaseCrypt $cd).State -eq 'open') 'open: files decrypted and identical; the 3 MB evidence file stays sealed until needed'
$p=Expand-TcSealedFile $cd 'evidence/memory.raw' $cid;Check ((Sha $p) -eq $before['evidence/memory.raw']) 'a sealed large file is decrypted (and checked) when a step asks for it'
W $cd 'notes/finding.txt' 'new note';W $cd 'case.json' '{"Name":"Northwind Shelters - Microsoft 365","Custodian":"IT","Notes":"edited"}';Remove-Item (Join-Path $cd 'custody.jsonl')
$r2=Invoke-TcCaseSeal $cd
"   seal: $($r2.Files) files, $($r2.Changed) changed, $($r2.Unchanged) unchanged, $(@(Get-ChildItem (Join-Path $cd "sealed") -Filter "*.age").Count) objects";Check ($r2.Changed -eq 2 -and $r2.Unchanged -eq 3 -and $r2.Files -eq 5 -and @(Get-ChildItem (Join-Path $cd "sealed") -Filter "*.age").Count -eq 6 -and @(Get-TcCasePlainFiles $cd).Count -eq 0) 'close: only the new and changed files are encrypted again; removed files and replaced copies are dropped'
$u=Invoke-TcCaseUnseal $cd $cid;Check ((RT (Join-Path $cd 'notes/finding.txt')) -eq 'new note' -and (RT (Join-Path $cd 'case.json')) -like '*edited*' -and -not (Test-Path (Join-Path $cd 'custody.jsonl')) -and (Sha $big) -eq $before['evidence/memory.raw']) 'opening again gives the changed case back exactly'
[void](Invoke-TcCaseSeal $cd)

# ---------------------------------------------------------------- damage and interruption
$obj=@(Get-ChildItem (Join-Path $cd 'sealed') -Filter '*.age' | Where-Object {$_.Name -ne 'index.age'} | Sort-Object Length -Descending)[0].FullName
$keepObj=[IO.File]::ReadAllBytes($obj);$bad=[byte[]]$keepObj.Clone();$bad[$bad.Length-30]=$bad[$bad.Length-30] -bxor 1;[IO.File]::WriteAllBytes($obj,$bad)
$e='';try{[void](Invoke-TcCaseUnseal $cd $cid)}catch{$e=$_.Exception.Message}
Check ($e -like 'Decrypting *failed*' -and @(Get-TcCasePlainFiles $cd).Count -eq 0 -and @(Get-ChildItem $cd -Recurse -Filter '*.tcdec').Count -eq 0 -and (Get-TcCaseCrypt $cd).State -eq 'sealed') 'a damaged sealed file: opening stops, and no plain text (not even the checked part) is left behind'
[IO.File]::WriteAllBytes($obj,$keepObj)
$other=New-TcAgeIdentity;Check (Throws {Get-TcCaseIdentity $cd $other.Identity} '*no identity matched*') 'another key cannot open the case'
# a seal cut off half way (plain files still there, some objects written, no index for a first-time encryption)
$cd2=Join-Path $work 'Cases/Wire-fraud/cases/WORKSTATION-01'
if(Test-Path $cd2){Remove-Item $cd2 -Recurse -Force};W $cd2 'case.json' '{"Name":"WORKSTATION-01"}';W $cd2 'runs/r1/result.json' '{}'
$k2=New-TcCaseKey $cd2;Set-TcCaseCryptState $cd2 ([pscustomobject]@{Kind='traceCORE encrypted case';Format='age v1';CaseRecipient=$k2.Recipient;RecoveryRecipient=[string](Get-TcCryptConfig).RecoveryRecipient;State='sealing';Label=$null;Sealed='';Objects=0})
W $cd2 'sealed/0123456789abcdef.age' 'half-written object'
$r3=Invoke-TcCaseSeal $cd2
Check ($r3.Files -eq 2 -and -not (Test-Path (Join-Path $cd2 'sealed/0123456789abcdef.age')) -and (Get-TcCaseCrypt $cd2).State -eq 'sealed' -and @(Get-TcCasePlainFiles $cd2).Count -eq 0) 'a first encryption cut off half way is simply run again; leftovers are removed'

# ---------------------------------------------------------------- recovery
$to=Join-Path $work 'recovered';$n=Invoke-TcCaseRecoverExport $cd $set.RecoveryIdentity $to
Check ($n -eq 5 -and (RT (Join-Path $to 'notes/finding.txt')) -eq 'new note' -and (Sha (Join-Path $to 'evidence/memory.raw')) -eq $before['evidence/memory.raw']) 'the recovery key alone recovers the whole case (no passphrase)'
$ixPlain=Unprotect-TcAgeText (Join-Path $cd 'sealed/index.age') $set.RecoveryIdentity
$one=@((Get-TcCryptJsonText $ixPlain).Files | Where-Object {$_.Rel -eq 'notes/finding.txt'})[0]
$out=Join-Path $work 'by-age-tool.txt';$rr=Invoke-TcAge 'age' ('-d -i - -o "'+$out+'" "'+(Join-Path $cd ('sealed/'+$one.Id+'.age'))+'"') ($set.RecoveryIdentity+"`n")
Check ($rr.Code -eq 0 -and (RT $out) -eq 'new note') 'the standard age command with the recovery key decrypts a sealed file directly (no traceCORE needed)'

# ---------------------------------------------------------------- plain copies are overwritten before removal
if(-not ((Test-Path variable:IsWindows) -and $IsWindows) -and ($PSVersionTable.PSVersion.Major -ge 6)){
    $f=Join-Path $work 'wipe.txt';[IO.File]::WriteAllText($f,'SECRET-CONTENT');$hl=Join-Path $work 'wipe-link.txt';& ln $f $hl 2>$null
    if(-not (Test-Path $hl)){'skip removing a plain copy overwrites it first: this file system has no hard links to look through'}else{
    Clear-TcPlainFile $f;$t=[IO.File]::ReadAllBytes($hl);Check (-not (Test-Path $f) -and $t.Length -eq 14 -and -not @($t | Where-Object {$_ -ne 0}).Count) 'removing a plain copy overwrites its content first (seen through a second link to it)'}
}
}finally{
    foreach($n in @('case-crypt.json','case-keys.dat')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};if($keep.ContainsKey($n)){[IO.File]::WriteAllBytes($p,$keep[$n])}}
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
