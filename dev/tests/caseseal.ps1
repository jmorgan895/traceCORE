$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
function global:ConvertFrom-Json { param([Parameter(ValueFromPipeline=$true)]$InputObject) begin{$b=New-Object Text.StringBuilder} process{[void]$b.AppendLine([string]$InputObject)} end{ Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $b.ToString() } }
# 7.5 Phase H2b-2: encrypted cases in use. Setup through the window commands, new cases encrypted, closing seals,
# opening asks for the passphrase, large files stay sealed until needed, cases left decrypted are sealed at the next
# start, Encrypt this case, read-only opening, switching cases, the recovery key (save and use).
# Synthetic temporary drive. Needs age: TC_AGE = folder with age and age-keygen, or the drive's copy.
# Args: app folder, fixtures\northwind folder (unused).
$app=(Resolve-Path $(if($args.Count -ge 1){$args[0]}else{Join-Path $PSScriptRoot '../pkg60/RAR60'})).Path
if(-not $env:TC_PYTHON -and (Test-Path -LiteralPath '/usr/bin/python3')){$env:TC_PYTHON='/usr/bin/python3'}
$fail=0; function Check([bool]$ok,[string]$what){ if($ok){"ok   $what"}else{"FAIL $what";$script:fail++} }
function Throws([scriptblock]$b,[string]$like){ try{& $b;return $false}catch{return ($_.Exception.Message -like $like)} }
$env:RAR_DATA=Join-Path ([IO.Path]::GetTempPath()) ('tcseal-'+[guid]::NewGuid());[void](New-Item -ItemType Directory -Path $env:RAR_DATA)
$cfg=Join-Path $app 'config';$keep=@{};foreach($n in @('case-crypt.json','case-keys.dat','open-case.json','case-check.json','crypt-progress.json')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){$keep[$n]=[IO.File]::ReadAllBytes($p);Remove-Item -LiteralPath $p}}
$same=Join-Path (Split-Path -Parent $app) ('_tcseal-'+[guid]::NewGuid().ToString('N').Substring(0,8))
try{
. (Join-Path $app 'V72-Cases.ps1')
. (Join-Path $app 'V72-Mail.ps1')
. (Join-Path $app 'V74-Custody.ps1')
. (Join-Path $app 'V75-CaseStore.ps1')
. (Join-Path $app 'V75-CaseCrypt.ps1')
try{[void](Get-TcAgeExe 'age');[void](Get-TcAgeExe 'age-keygen')}catch{if($env:CI){throw};"skipped: $($_.Exception.Message) (set TC_AGE)";"0 failure(s)";return}
$pass='correct horse battery staple'
function Sha([string]$f){Get-TcCryptSha $f}
function W([string]$Root,[string]$Rel,[string]$Text){$p=Join-Path $Root $Rel;$d=Split-Path $p -Parent;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)};[IO.File]::WriteAllText($p,$Text)}
function Tree {return (Get-UiCasesTree)}
function CaseOf($T,[string]$Id){foreach($m in @($T.Matters)){foreach($k in @($m.Cases)){if([string]$k.Id -eq $Id){return $k}}};return $null}
function Actions([string]$Dir){return @((Read-TcCustody $Dir).Entries | ForEach-Object {[string]$_.Action})}
function Plain([string]$Dir){return @(Get-TcCasePlainFiles $Dir)}

# ---------------------------------------------------------------- Settings > Case encryption
$s0=Get-UiCryptStatus;Check (-not $s0.On -and -not $s0.Pending -and $s0.AgeReady) 'before setup: off, age found on the drive'
$set=Invoke-UiCryptSetup ([pscustomobject]@{Passphrase=$pass});$s1=Get-UiCryptStatus
Check ($set.RecoveryKey -like 'AGE-SECRET-KEY-1*' -and $s1.Pending -and -not $s1.On -and -not ((Get-Content -Raw (Get-TcCryptConfigPath)) -match [regex]::Escape($set.RecoveryKey))) 'setup: the recovery key goes to the window once; only its public half is kept'
$set2=Invoke-UiCryptSetup ([pscustomobject]@{Passphrase=$pass});Check ($set2.RecoveryKey -ne $set.RecoveryKey) 'an unfinished setup can start again (a new recovery key)'
$rk=$set2.RecoveryKey
Check (Throws {Invoke-UiCryptConfirm ([pscustomobject]@{LastSix='XXXXXX'})} '*not the last 6 characters*') 'finishing needs the last 6 characters of the recovery key'
$s2=Invoke-UiCryptConfirm ([pscustomobject]@{LastSix=$rk.Substring($rk.Length-6).ToLowerInvariant()});Check ($s2.On -and -not $s2.Pending) 'with them, case encryption is on'

# ---------------------------------------------------------------- a new case is encrypted; closing seals it
[void](Invoke-UiCaseNewClient ([pscustomobject]@{Name='Northwind Shelters';Profile=[pscustomobject]@{MailDomains='northwind-shelters.example'}}))
[void](Invoke-UiCaseNewMatter ([pscustomobject]@{ClientId='Northwind-Shelters';Name='Wire fraud';PeriodStart='2026-11-01';PeriodEnd='2026-11-05';TimeZone='Eastern Standard Time'}))
$ms=(Get-TcMatterDirs)[0].Name
$t=Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='Northwind Shelters - Microsoft 365';Kind='M365';Open=$true})
$k1=[string](Get-TcOpenCase).Case;$d1=Get-TcCaseDir $ms $k1;$v=(CaseOf $t $k1).Crypt
Check ($t.CryptOn -and $v.State -eq 'open' -and (Test-Path (Join-Path $d1 'crypt/case-key.age')) -and (Test-Path (Join-Path $d1 'case.json'))) 'a new case is encrypted: it has its key and works as plain files while open'
W $d1 'runs/m365-0940/signins.csv' ("Time,User,IP`n2026-11-02 09:40,ap@northwind-shelters.example,192.0.2.15`n")
W $d1 'email/check-1.json' '{"From":"billing@example.net"}'
$before=@{};foreach($r in (Plain $d1)){if($r -ne 'custody.jsonl'){$before[$r]=Sha (Join-Path $d1 $r)}}
$t=Invoke-UiCaseClose;$k=CaseOf $t $k1
Check (-not @(Plain $d1).Count -and -not (Test-Path (Join-Path $d1 'case.json')) -and $null -eq $t.Open -and $k.Sealed -and $k.Crypt.State -eq 'sealed' -and $k.Crypt.Files -eq ($before.Count+1)) 'closing seals it: no plain file left, the list still shows it (from its label)'
Check ($k.Name -eq 'Northwind Shelters - Microsoft 365' -and $k.Kind -eq 'M365' -and $k.Crypt.Bytes -gt 0 -and (Get-TcCaseLock $d1).State -eq 'None') 'the list shows its name, kind, file count and size; the lock is released'
$all=(Get-ChildItem -LiteralPath $d1 -Recurse -File | ForEach-Object {[IO.File]::ReadAllText($_.FullName)}) -join "`n"
Check (-not ($all -match 'ap@northwind|192\.0\.2\.15|billing@example')) 'nothing of the case can be read on the drive while it is sealed'

# ---------------------------------------------------------------- opening asks for the passphrase
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1})
Check ($null -ne $t.Prompt -and $t.Prompt.Kind -eq 'unlock' -and $t.Prompt.Files -eq ($before.Count+1) -and $null -eq $t.Open -and -not @(Plain $d1).Count) 'opening a sealed case asks for the passphrase (nothing is decrypted yet)'
Check (Throws {Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase='wrong passphrase here'})} '*Wrong passphrase*') 'a wrong passphrase is refused'
Check (-not @(Plain $d1).Count -and (Get-TcCaseLock $d1).State -eq 'None' -and $null -eq (Read-TcJsonFile (Get-TcOpenPath))) '...and leaves nothing decrypted, no lock, nothing open'
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase=$pass})
$same1=$true;foreach($r in $before.Keys){if((Sha (Join-Path $d1 $r)) -ne $before[$r]){$same1=$false}}
Check ($null -ne (Get-TcOpenCase) -and $same1 -and (Get-TcCaseLock $d1).State -eq 'Mine' -and (CaseOf $t $k1).Crypt.State -eq 'open') 'with the passphrase it opens: every file back as it was, locked by this window'
Check ((Get-TcCaseKeyMem $d1) -like 'AGE-SECRET-KEY-1*' -and -not ((Get-Content -Raw (Get-TcOpenPath)) -match 'AGE-SECRET|horse')) 'the case key is kept in memory only; the passphrase is not kept'
$cu=Read-TcCustody $d1;Check ($cu.Ok -and (Actions $d1) -contains 'Case encrypted' -and (Actions $d1) -contains 'Case closed' -and @((Actions $d1) | Where-Object {$_ -eq 'Case opened'}).Count -eq 2) 'the custody log records encryption, sealing and opening, and its chain checks out'
W $d1 'notes/n1.txt' 'call with the bank at 10:15'
$t=Invoke-UiCaseClose;Check (-not @(Plain $d1).Count -and (CaseOf $t $k1).Crypt.Files -eq ($before.Count+2) -and (Get-TcCaseKeyMem $d1) -eq '') 'closing again seals the new file too and drops the key from memory'

# ---------------------------------------------------------------- large files stay sealed until a step needs them
$script:TcCryptLazyBytes=[long]4096
[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase=$pass}))
$big='x'*20000;W $d1 'evidence/disk.img' $big;$bigSha=Sha (Join-Path $d1 'evidence/disk.img')
[void](Invoke-UiCaseClose)
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase=$pass});$lz=@((CaseOf $t $k1).Crypt.Lazy)
Check ($lz.Count -eq 1 -and $lz[0].Rel -eq 'evidence/disk.img' -and $lz[0].Size -eq 20000 -and -not (Test-Path (Join-Path $d1 'evidence/disk.img')) -and (Test-Path (Join-Path $d1 'case.json'))) 'opening leaves a large file sealed and lists it'
[void](Invoke-UiCaseClose);$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase=$pass})
Check (@((CaseOf $t $k1).Crypt.Lazy).Count -eq 1) 'closing without having needed it keeps it in the case (not dropped)'
$t=Invoke-UiCaseExpand ([pscustomobject]@{Rel='evidence/disk.img'})
Check ((Sha (Join-Path $d1 'evidence/disk.img')) -eq $bigSha -and -not @((CaseOf $t $k1).Crypt.Lazy).Count -and (Actions $d1) -contains 'File decrypted') 'a step that needs it decrypts it with the key in memory (logged)'
[void](Invoke-UiCaseClose);$script:TcCryptLazyBytes=[long]2000000000
Check (Throws {Invoke-UiCaseExpand ([pscustomobject]@{Rel='evidence/disk.img'})} '*No case is open*') 'nothing to decrypt when no case is open'

# ---------------------------------------------------------------- a seal cut off while removing plain copies finishes
[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase=$pass}))
$want=@{};foreach($r in (Plain $d1)){if($r -ne 'custody.jsonl'){$want[$r]=Sha (Join-Path $d1 $r)}}
$script:clr=0;Rename-Item function:Clear-TcPlainFile Clear-TcPlainFileReal
function Clear-TcPlainFile {param([string]$Path) if($Path -notlike '*.check' -and $Path -notlike '*.tcdec'){$script:clr++;if($script:clr -gt 2){throw 'drive pulled out'}};Clear-TcPlainFileReal $Path}
$cut=Throws {Invoke-TcCaseSeal $d1} 'drive pulled out'
Remove-Item function:Clear-TcPlainFile;Rename-Item function:Clear-TcPlainFileReal Clear-TcPlainFile
$wl=Read-TcJsonFile (Join-Path $d1 '.tcopen.json')
Check ($cut -and [string](Get-TcCaseCrypt $d1).State -eq 'sealing' -and [string]$wl.Phase -eq 'clearing' -and @(Plain $d1).Count -lt ($want.Count+1)) 'a seal cut off while removing plain copies leaves a working list that names the new index'
$o=New-TcCaseLockObj;$o.Pid=999999;$o.PidStart='2000-01-01 00:00:00';[IO.File]::WriteAllText((Get-TcWriterLockPath $d1),(ConvertTo-Json $o))
Remove-Variable -Name TcStoreResumed -Scope Script -ErrorAction SilentlyContinue;$t=Tree;$sw=@($t.Swept)
Check ($sw.Count -eq 1 -and $sw[0].Ok -and $sw[0].WasOpen -and $null -eq $t.Open -and [string](Get-TcCaseCrypt $d1).State -eq 'sealed' -and -not @(Plain $d1).Count) 'at the next start it is finished and sealed (the window had ended), and the case is no longer marked open'
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase=$pass});$same2=$true;foreach($r in $want.Keys){if(-not (Test-Path (Join-Path $d1 $r)) -or (Sha (Join-Path $d1 $r)) -ne $want[$r]){$same2=$false}}
Check ($same2 -and (Actions $d1) -contains 'Case sealed at start') '...with no file lost, and the custody log says so'

# ---------------------------------------------------------------- left open: sealed at the next start, unless another traceCORE has it
$o=New-TcCaseLockObj;$o.Pid=999999;$o.PidStart='2000-01-01 00:00:00';[IO.File]::WriteAllText((Get-TcWriterLockPath $d1),(ConvertTo-Json $o))
$o=New-TcCaseLockObj;$o.Computer='LAPTOP-7';$o.User='EXAMPLE\tech';[IO.File]::WriteAllText((Get-TcWriterLockPath $d1),(ConvertTo-Json $o))
$sw=@(Invoke-TcCryptSweep (Get-TcCasesRoot));Check (-not $sw.Count -and [string](Get-TcCaseCrypt $d1).State -eq 'open') 'a case open on another computer is left alone (its plain copy is that computer''s work)'
Remove-Item -LiteralPath (Get-TcWriterLockPath $d1) -Force
$sw=@(Invoke-TcCryptSweep (Get-TcCasesRoot));Check ($sw.Count -eq 1 -and $sw[0].Ok -and [string](Get-TcCaseCrypt $d1).State -eq 'sealed' -and -not @(Plain $d1).Count) 'with no live lock it is sealed (a drive pulled out while open)'
Remove-Item -LiteralPath (Get-TcOpenPath) -Force -ErrorAction SilentlyContinue

# ---------------------------------------------------------------- read-only opening and switching cases
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase=$pass;Mode='readonly'})
Check ([bool]$t.Open.ReadOnly -and (Get-TcCaseLock $d1).State -eq 'None' -and @(Plain $d1).Count -gt 0 -and $null -eq (Get-TcOpenCase)) 'read-only: decrypted to look at, no writer lock, takes no runs'
[void](Invoke-UiCaseClose);Check (-not @(Plain $d1).Count -and [string](Get-TcCaseCrypt $d1).State -eq 'sealed') 'closing a read-only case seals it again'
[void](Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='WORKSTATION-01';Kind='Computer';Computer='WORKSTATION-01';Open=$false;Plain=$true}))
$d2=Get-TcCaseDir $ms 'WORKSTATION-01'
[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase=$pass}))
$t=Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case='WORKSTATION-01'})
Check ([string]$t.Open.Case -eq 'WORKSTATION-01' -and -not @(Plain $d1).Count -and [string](Get-TcCaseCrypt $d1).State -eq 'sealed' -and [string](CaseOf $t 'WORKSTATION-01').Crypt.State -eq '') 'opening another case seals the encrypted one first'
[void](Invoke-UiCaseClose)
$t=Invoke-UiCaseNewCase ([pscustomobject]@{Matter=$ms;Name='LAPTOP-07';Kind='Computer';Computer='LAPTOP-07';Open=$false})
$d3=Get-TcCaseDir $ms 'LAPTOP-07';Check ((CaseOf $t 'LAPTOP-07').Sealed -and -not @(Plain $d3).Count) 'a new case not opened is sealed at once'

# ---------------------------------------------------------------- Encrypt this case (a plain case made before)
W $d2 'runs/health-1/report.html' '<p>WORKSTATION-01 health</p>';W $d2 'runs/health-1/data.json' '{"Disk":"ok"}'
$pl=Invoke-UiCaseEncryptPlan ([pscustomobject]@{Matter=$ms;Case='WORKSTATION-01'})
Check ($pl.Files -ge 3 -and $pl.Bytes -gt 0 -and $pl.Enough -and $pl.Name -eq 'WORKSTATION-01') 'the plan: files, size and free space needed'
[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case='WORKSTATION-01'}))
$t=Invoke-UiCaseEncrypt ([pscustomobject]@{Matter=$ms;Case='WORKSTATION-01'});$k=CaseOf $t 'WORKSTATION-01'
Check ($k.Sealed -and $k.Crypt.Files -eq $pl.Files -and -not @(Plain $d2).Count -and $null -eq $t.Open -and (Get-TcCaseLock $d2).State -eq 'None') 'Encrypt this case closes it, encrypts and checks every file, removes the plain copies'
Check (Throws {Invoke-UiCaseEncrypt ([pscustomobject]@{Matter=$ms;Case='WORKSTATION-01'})} '*Case not found*') 'a sealed case cannot be encrypted twice'
[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case='WORKSTATION-01';Passphrase=$pass}))
Check ([IO.File]::ReadAllText((Join-Path $d2 'runs/health-1/report.html')) -eq '<p>WORKSTATION-01 health</p>' -and (Actions $d2) -contains 'Case encrypted') 'it opens with the passphrase like any encrypted case; the custody log records the encryption'
[void](Invoke-UiCaseClose)

# ---------------------------------------------------------------- the recovery key
[void](New-Item -ItemType Directory -Path $same)
Check (Throws {Invoke-UiCryptSaveRecovery ([pscustomobject]@{Key=$rk;Folder=$same})} '*another drive*') 'the recovery key cannot be saved on this drive'
Check (Throws {Invoke-UiCryptRecover ([pscustomobject]@{Matter=$ms;Case=$k1;Key=$rk;Folder=$same})} '*another drive*') 'decrypted copies cannot go on this drive'
$other=[IO.Path]::GetTempPath();foreach($m in @('/tmp/wa/m1g',$env:TC_OTHER_DRIVE)){if($m -and (Test-Path -LiteralPath $m) -and -not (Test-TcCryptOnThisDrive $m)){$other=$m}}
if(Test-TcCryptOnThisDrive $other){'skip saving and using the recovery key: no folder on another drive here (set TC_OTHER_DRIVE)'}else{
    $od=Join-Path $other ('tcrec-'+[guid]::NewGuid().ToString('N').Substring(0,8));[void](New-Item -ItemType Directory -Path $od)
    try{
        $sv=Invoke-UiCryptSaveRecovery ([pscustomobject]@{Key=$rk;Folder=$od});$tx=[IO.File]::ReadAllText($sv.Path)
        Check ($tx -match [regex]::Escape($rk) -and $tx -match 'age -d -i key.txt') 'saved on another drive, with the steps to recover with or without traceCORE'
        Check (Throws {Invoke-UiCryptRecover ([pscustomobject]@{Matter=$ms;Case=$k1;Key=(New-TcAgeIdentity).Identity;Folder=$od})} '*does not open this case*') 'another key opens nothing'
        Check (Throws {Invoke-UiCryptRecover ([pscustomobject]@{Matter=$ms;Case=$k1;Key=($rk.Substring(0,$rk.Length-1)+$(if($rk.EndsWith('Q')){'P'}else{'Q'}));Folder=$od})} '*typing mistakes*') 'a mistyped recovery key is caught (checksum)'
        Check (-not @(Get-ChildItem -LiteralPath $od -Directory).Count) '...and leaves nothing behind'
        $rr=Invoke-UiCryptRecover ([pscustomobject]@{Matter=$ms;Case=$k1;Key=$rk;Folder=$od})
        Check ($rr.Files -eq ($want.Count+1)) 'the recovery key decrypts every file of a sealed case to a folder on another drive'
        Check ([IO.File]::ReadAllText((Join-Path $rr.Folder 'runs/m365-0940/signins.csv')) -match '192\.0\.2\.15' -and -not @(Plain $d1).Count -and [string](Get-TcCaseCrypt $d1).State -eq 'sealed') '...the files are the originals; the case on the drive stays sealed'
    }finally{Remove-Item -LiteralPath $od -Recurse -Force -ErrorAction SilentlyContinue}
}
[void](Invoke-UiCaseOpen ([pscustomobject]@{Matter=$ms;Case=$k1;Passphrase=$pass}))
$od2=Join-Path $other ('tcrec-'+[guid]::NewGuid().ToString('N').Substring(0,8));[void](New-Item -ItemType Directory -Path $od2)
if(-not (Test-TcCryptOnThisDrive $od2)){Check (Throws {Invoke-UiCryptRecover ([pscustomobject]@{Matter=$ms;Case=$k1;Key=$rk;Folder=$od2})} '*Close it first*') 'the recovery key is for sealed cases: an open case is closed first'}
Remove-Item -LiteralPath $od2 -Recurse -Force -ErrorAction SilentlyContinue
[void](Invoke-UiCaseClose)
Check ((Get-UiCryptProgress).Busy -eq $false) 'no progress left behind'
}finally{
    foreach($n in @('case-crypt.json','case-keys.dat','open-case.json','case-check.json','crypt-progress.json')){$p=Join-Path $cfg $n;if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force};if($keep.ContainsKey($n)){[IO.File]::WriteAllBytes($p,$keep[$n])}}
    Remove-Item -LiteralPath $env:RAR_DATA -Recurse -Force -ErrorAction SilentlyContinue
    if(Test-Path -LiteralPath $same){Remove-Item -LiteralPath $same -Recurse -Force -ErrorAction SilentlyContinue}
}
"$fail failure(s)";if($fail){exit 1}
