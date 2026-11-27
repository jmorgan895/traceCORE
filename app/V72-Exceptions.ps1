#requires -Version 5.1
# traceCORE 7.2 - antivirus exceptions the examiner approves, recorded, and removed after the run.
# Never automatic: each change is shown first and needs the examiner's yes (and administrator rights).
# Only this tool's own folders on the tool drive are excluded (never the computer's own drives or folders).
# Every add and remove is written to Reports\_exceptions\exceptions-log.csv (who, when, what, result) and the
# active set to exceptions.json; an incident trace copies both into its case folder and the chain of custody.
# Microsoft Defender exclusions are added with Add-MpPreference and removed with Remove-MpPreference. Other
# antivirus products (Malwarebytes and others) have no supported command for this: the tool shows exactly what to
# add, opens the product, and records the examiner's confirmation and later removal.

Set-StrictMode -Version 2.0

function Get-TcExcDataRoot {
    if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){return $env:RAR_DATA.TrimEnd('\','/')}
    if($env:RAR_ROOT -and (Test-Path -LiteralPath $env:RAR_ROOT)){return $env:RAR_ROOT.TrimEnd('\','/')}
    return (Split-Path -Parent $PSCommandPath)
}
function Get-TcExcAppRoot {
    if($env:RAR_ROOT -and (Test-Path -LiteralPath $env:RAR_ROOT)){return $env:RAR_ROOT.TrimEnd('\','/')}
    return (Split-Path -Parent $PSCommandPath)
}
function Get-TcExcFolder {$d=Join-Path (Join-Path (Get-TcExcDataRoot) 'Reports') '_exceptions';[void](New-Item -ItemType Directory -Force -Path $d);return $d}

function Get-TcExceptionPlan {
    # The folders this tool needs antivirus to leave alone: only those that exist, all on the tool drive.
    $app=Get-TcExcAppRoot
    $want=@(
        @('tools\Forensic-Bundle','Forensic toolkit (EZ tools, Hindsight, SQLite Dissect, CCL, private Python and .NET)'),
        @('tools\yara','YARA scanner'),
        @('rules','YARA rule files (malware signatures; antivirus often flags rule text)'),
        @('addons\Tools','Linked helper programs (Sysinternals, SQLite, ManagedEsent and others)')
    )
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($w in $want){$p=Join-Path $app $w[0];if(Test-Path -LiteralPath $p){$out.Add([pscustomobject]@{Path=[IO.Path]::GetFullPath($p);Why=$w[1]})}}
    return $out.ToArray()
}
function Get-TcActiveExceptions {
    $f=Join-Path (Get-TcExcFolder) 'exceptions.json'
    if(-not (Test-Path -LiteralPath $f)){return @()}
    try{$parsed=Get-Content -LiteralPath $f -Raw | ConvertFrom-Json;return @($parsed | Where-Object {$null -ne $_})}catch{return @()}
}
function Save-TcActiveExceptions {param($Items) $f=Join-Path (Get-TcExcFolder) 'exceptions.json';[IO.File]::WriteAllText($f,(ConvertTo-Json -InputObject @($Items) -Depth 4),(New-Object Text.UTF8Encoding $false))}
function Write-TcExceptionLog {
    param([string]$Action,[string]$Product,[string]$Item,[string]$Result,[string]$Note='',[string]$Case='')
    $f=Join-Path (Get-TcExcFolder) 'exceptions-log.csv'
    if(-not (Test-Path -LiteralPath $f)){[IO.File]::WriteAllText($f,'"TimeLocal","TimeUtc","Computer","WindowsUser","Action","Product","Item","Result","Note","Case"'+"`r`n",(New-Object Text.UTF8Encoding $false))}
    $now=Get-Date;$q={param($s) '"'+(([string]$s) -replace '"','""')+'"'}
    $line=((& $q $now.ToString('yyyy-MM-dd HH:mm:ss zzz')),(& $q ([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss'))),(& $q $env:COMPUTERNAME),(& $q ($env:USERDOMAIN+'\'+$env:USERNAME)),(& $q $Action),(& $q $Product),(& $q $Item),(& $q $Result),(& $q $Note),(& $q $Case)) -join ','
    [IO.File]::AppendAllText($f,$line+"`r`n",(New-Object Text.UTF8Encoding $false))
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog $(if($Result -like 'OK*'){'Info'}else{'Warn'}) 'Exceptions' ($Action+' '+$Product+': '+$Item+' - '+$Result)}
    # 7.4: also in the open case's custody log, so the report shows when exclusions were active
    if(Get-Command Add-TcCustodyOpenCase -ErrorAction SilentlyContinue){Add-TcCustodyOpenCase ('Antivirus exception: '+$Action) ($Product+': '+$Item+' - '+$Result) $Note}
}
function Test-TcExcAdmin {try{return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}catch{return $false}}

function Get-TcThirdPartyAv {
    # Antivirus products other than Defender that Windows Security Center lists (they need manual allow-listing).
    $out=@()
    try{foreach($p in @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)){if([string]$p.displayName -notmatch '(?i)Windows Defender|Microsoft Defender'){$out+=[string]$p.displayName}}}catch{}
    return @($out | Select-Object -Unique)
}

function Add-TcDefenderExceptions {
    # Adds the planned folders to Microsoft Defender's exclusion list. Folders already excluded before are left
    # as they were and marked PreExisting, so "Remove" never takes away an exclusion this tool did not add.
    param([string]$Case='',[string]$Reason='Toolkit programs blocked during preflight')
    if(-not (Test-TcExcAdmin)){throw 'Administrator rights are needed to change Microsoft Defender exclusions. Start traceCORE again and accept the administrator prompt.'}
    $before=@();try{$before=@((Get-MpPreference -ErrorAction Stop).ExclusionPath | Where-Object {$_})}catch{throw ('Microsoft Defender settings could not be read: '+$_.Exception.Message)}
    $active=New-Object 'System.Collections.Generic.List[object]';foreach($a in @(Get-TcActiveExceptions)){$active.Add($a)}
    $done=@()
    foreach($p in @(Get-TcExceptionPlan)){
        $pre=@($before | Where-Object {$_.TrimEnd('\') -ieq $p.Path.TrimEnd('\')}).Count -gt 0
        if($pre){Write-TcExceptionLog 'Add' 'Microsoft Defender' $p.Path 'OK (already excluded before; left unchanged)' $Reason $Case;continue}
        try{
            Add-MpPreference -ExclusionPath $p.Path -ErrorAction Stop
            $now=@((Get-MpPreference -ErrorAction Stop).ExclusionPath | Where-Object {$_})
            $ok=@($now | Where-Object {$_.TrimEnd('\') -ieq $p.Path.TrimEnd('\')}).Count -gt 0
            if($ok){
                $active.Add([pscustomobject]@{Product='Microsoft Defender';Kind='ExclusionPath';Item=$p.Path;Why=$p.Why;Added=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz');AddedBy=($env:USERDOMAIN+'\'+$env:USERNAME);Computer=$env:COMPUTERNAME;Case=$Case})
                Write-TcExceptionLog 'Add' 'Microsoft Defender' $p.Path 'OK' $Reason $Case;$done+=$p.Path
            }else{
                Write-TcExceptionLog 'Add' 'Microsoft Defender' $p.Path 'NOT APPLIED (Defender did not keep it; it may be managed by your organisation or Tamper Protection)' $Reason $Case
            }
        }catch{Write-TcExceptionLog 'Add' 'Microsoft Defender' $p.Path ('FAILED: '+$_.Exception.Message) $Reason $Case}
    }
    Save-TcActiveExceptions $active.ToArray()
    return $done
}
function Add-TcManualException {
    # For antivirus without a supported command: records that the examiner added the allow-list entry by hand.
    param([string]$Product,[string]$Item,[string]$Case='')
    $active=New-Object 'System.Collections.Generic.List[object]';foreach($a in @(Get-TcActiveExceptions)){$active.Add($a)}
    $active.Add([pscustomobject]@{Product=$Product;Kind='Manual';Item=$Item;Why='Added by the examiner in '+$Product;Added=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz');AddedBy=($env:USERDOMAIN+'\'+$env:USERNAME);Computer=$env:COMPUTERNAME;Case=$Case})
    Save-TcActiveExceptions $active.ToArray()
    Write-TcExceptionLog 'Add (by hand)' $Product $Item 'OK (confirmed by the examiner)' '' $Case
}
function Remove-TcExceptions {
    # Removes every exception this tool recorded as active. Defender ones are removed and checked; manual ones are
    # listed for the examiner to remove in that product, and recorded when confirmed ($ManualConfirmed).
    param([switch]$ManualConfirmed,[string]$Case='')
    $left=New-Object 'System.Collections.Generic.List[object]';$removed=@();$manual=@()
    foreach($a in @(Get-TcActiveExceptions)){
        if($a.Kind -eq 'ExclusionPath' -and $a.Product -eq 'Microsoft Defender'){
            if(-not (Test-TcExcAdmin)){$left.Add($a);Write-TcExceptionLog 'Remove' 'Microsoft Defender' $a.Item 'FAILED: administrator rights needed' '' $Case;continue}
            try{
                Remove-MpPreference -ExclusionPath $a.Item -ErrorAction Stop
                $still=@((Get-MpPreference -ErrorAction Stop).ExclusionPath | Where-Object {$_ -and $_.TrimEnd('\') -ieq ([string]$a.Item).TrimEnd('\')}).Count -gt 0
                if($still){$left.Add($a);Write-TcExceptionLog 'Remove' 'Microsoft Defender' $a.Item 'NOT REMOVED (still listed)' '' $Case}else{$removed+=$a.Item;Write-TcExceptionLog 'Remove' 'Microsoft Defender' $a.Item 'OK' '' $Case}
            }catch{$left.Add($a);Write-TcExceptionLog 'Remove' 'Microsoft Defender' $a.Item ('FAILED: '+$_.Exception.Message) '' $Case}
        }elseif($ManualConfirmed){$removed+=($a.Product+': '+$a.Item);Write-TcExceptionLog 'Remove (by hand)' $a.Product $a.Item 'OK (confirmed by the examiner)' '' $Case}
        else{$left.Add($a);$manual+=$a}
    }
    Save-TcActiveExceptions $left.ToArray()
    [pscustomobject]@{Removed=$removed;StillActive=$left.ToArray();ManualToRemove=$manual}
}
function Get-TcExceptionSummary {
    # One line per active exception, for the start window, the wizard and the chain of custody.
    $a=@(Get-TcActiveExceptions)
    if(-not $a.Count){return 'None.'}
    return ((@($a | ForEach-Object {$_.Product+' '+$(if($_.Kind -eq 'Manual'){'allow-list entry (by hand)'}else{'exclusion'})+': '+$_.Item+' (added '+$_.Added+' by '+$_.AddedBy+')'})) -join '; ')
}
function Copy-TcExceptionsToCase {
    # Called at the start and end of an incident trace: the case keeps its own copy of what was in effect.
    param([string]$CaseFolder,[string]$When='start')
    try{
        $src=Get-TcExcFolder
        foreach($n in 'exceptions-log.csv','exceptions.json'){$f=Join-Path $src $n;if(Test-Path -LiteralPath $f){Copy-Item -LiteralPath $f -Destination (Join-Path $CaseFolder ('antivirus-'+$n)) -Force}}
        Add-Content -LiteralPath (Join-Path $CaseFolder 'antivirus-exceptions.txt') -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')+'  at '+$When+' of the run: '+(Get-TcExceptionSummary)) -Encoding UTF8
    }catch{}
}

function Clear-TcMacMetadata {
    # Hidden files macOS writes when a folder is copied or unzipped onto a drive from a Mac (._name, .DS_Store,
    # .Spotlight-V100, .Trashes, .fseventsd, __MACOSX). They are not part of the tool and make the toolkit check fail.
    # Removed from the tool's own folders only - never from Reports, Cases or case (evidence and case inputs).
    param([string]$Root=(Get-TcExcDataRoot))
    $skip=@('Reports','Cases','case','System Volume Information')
    $gone=0;$failed=0
    $top=@(Get-ChildItem -LiteralPath $Root -Force -ErrorAction SilentlyContinue | Where-Object {$skip -notcontains $_.Name})
    $all=New-Object 'System.Collections.Generic.List[object]'
    foreach($t in $top){$all.Add($t);if($t.PSIsContainer -and -not ($t.Attributes -band [IO.FileAttributes]::ReparsePoint)){foreach($x in @(Get-ChildItem -LiteralPath $t.FullName -Recurse -Force -ErrorAction SilentlyContinue)){$all.Add($x)}}}
    foreach($x in @($all | Sort-Object {$_.FullName.Length} -Descending)){
        $isJunk=($x.Name -like '._*') -or ($x.Name -in '.DS_Store','.Spotlight-V100','.Trashes','.fseventsd','.TemporaryItems','__MACOSX')
        if(-not $isJunk){continue}
        try{Remove-Item -LiteralPath $x.FullName -Recurse -Force -ErrorAction Stop;$gone++}catch{$failed++}
    }
    if($gone -or $failed){
        try{$d=Join-Path (Join-Path (Get-TcExcDataRoot) 'Reports') '_logs';[void](New-Item -ItemType Directory -Force -Path $d);Add-Content -LiteralPath (Join-Path $d 'mac-metadata-removed.txt') -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+'  removed '+$gone+' macOS metadata file(s) from the tool folders'+$(if($failed){', '+$failed+' could not be removed'}else{''})) -Encoding UTF8}catch{}
        if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'MacMetadata' ('Removed '+$gone+' macOS metadata files from the tool folders'+$(if($failed){'; '+$failed+' failed'}else{''}))}
    }
    return [pscustomobject]@{Removed=$gone;Failed=$failed}
}
