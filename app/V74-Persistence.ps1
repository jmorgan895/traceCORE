# traceCORE 7.4 - persistence explorer ("What starts automatically")
#
# Collection (Save-TcPersistCollect) runs inside an incident trace on the examined PC. It only reads: registry values,
# scheduled task definitions, WMI subscriptions, startup folders, browser preference files, signatures and hashes.
# Nothing is written to the examined PC; the result goes to <run>\persistence.json on the drive.
#
# The model (Get-TcPersistModel) reads the newest trace run of a case and sorts every item into:
#   review    strong signs of abuse (hidden/encoded commands, back doors, Windows look-alikes, user-writable folders)
#   notyours  same product as the client's IT, not their instance (IT profiles)
#   unknown   not signed, or not from a store, but nothing stronger
#   known     signed by a vendor other than Microsoft
#   yours     matches the client's IT profile
#   microsoft signed by Microsoft (shown quietly, never hidden)
# Older runs without persistence.json fall back to inventory.json and additional-evidence (signatures not checked).

$script:TcPeCats=[ordered]@{run='Run and RunOnce keys';svc='Services';task='Scheduled tasks';startup='Startup folders';wmi='WMI event subscriptions';winlogon='Winlogon (Shell, Userinit)';ifeo='Image File Execution Options';com='COM hijacks (per user)';bits='BITS jobs';ext='Browser extensions';office='Office add-ins';lsa='LSA, AppInit and print monitors'}
$script:TcPeNone=@{run='No Run or RunOnce entries found';svc='No services found';task='No scheduled tasks found';startup='Nothing in the startup folders';wmi='No WMI event subscriptions found';winlogon='Winlogon values could not be read';ifeo='No debugger or exit-monitor settings';com='No per-user COM overrides';bits='No BITS jobs pending';ext='No browser extensions found';office='No Office add-ins registered';lsa='Only Windows defaults'}
$script:TcPeWinNames=@('svchost.exe','lsass.exe','csrss.exe','services.exe','winlogon.exe','explorer.exe','rundll32.exe','dllhost.exe','smss.exe','conhost.exe','taskhostw.exe','spoolsv.exe','wininit.exe','lsm.exe','searchindexer.exe','taskmgr.exe')
$script:TcPeAccess=@('sethc.exe','utilman.exe','osk.exe','magnify.exe','narrator.exe','displayswitch.exe','atbroker.exe')
$script:TcPeMsSigners=@('Microsoft Windows','Microsoft Corporation','Microsoft Windows Publisher')

function Get-TcPeP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}
function Get-TcPeList {param($V) if($null -eq $V){return @()};return @($V | ForEach-Object {$_})}

# ---------------------------------------------------------------- command line -> program path
function Get-TcPeTarget {
    param([string]$Cmd)
    $c=[Environment]::ExpandEnvironmentVariables([string]$Cmd).Trim();if(-not $c){return ''}
    if($c.StartsWith('"')){$e=$c.IndexOf('"',1);if($e -gt 1){return $c.Substring(1,$e-1)}}
    if($c -match '^(?i)(.+?\.(exe|dll|bat|cmd|ps1|vbs|js|com|scr|lnk))(\s|,|$)'){return $Matches[1]}
    return ($c -split '\s+')[0]
}
function Get-TcPeArgFile {
    # the script or DLL a Windows host runs (rundll32 x.dll, wscript x.vbs, powershell -File x.ps1)
    param([string]$Cmd)
    $c=[Environment]::ExpandEnvironmentVariables([string]$Cmd)
    if($c -match '(?i)(rundll32|regsvr32|wscript|cscript|mshta|powershell|pwsh|cmd)(\.exe)?"?\s+.*?"?([a-z]:\\[^",]+?\.(dll|vbs|js|jse|vbe|ps1|hta|bat|cmd|wsf))'){return $Matches[3]}
    return ''
}

# ---------------------------------------------------------------- collection on the examined PC (read only)
function Get-TcPeFileFacts {
    param([string]$Path,$Cache)
    if(-not $Path){return [pscustomobject]@{Path='';Exists=$false;Signer='';SignStatus='';Sha256='';CreatedUtc=''}}
    if(-not [IO.Path]::IsPathRooted($Path)){
        foreach($d in @((Join-Path $env:SystemRoot 'System32'),$env:SystemRoot)){foreach($x in @($Path,($Path+'.exe'))){$f=Join-Path $d $x;if(Test-Path -LiteralPath $f -PathType Leaf){$Path=$f;break}}}
    }
    $k=$Path.ToLowerInvariant();if($Cache.ContainsKey($k)){return $Cache[$k]}
    $o=[pscustomobject]@{Path=$Path;Exists=$false;Signer='';SignStatus='';Sha256='';CreatedUtc=''}
    try{if(Test-Path -LiteralPath $Path -PathType Leaf){
        $fi=Get-Item -LiteralPath $Path -Force -ErrorAction Stop;$o.Exists=$true;$o.CreatedUtc=$fi.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
        try{$s=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop;$o.SignStatus=[string]$s.Status
            if($null -ne $s.SignerCertificate -and $s.SignerCertificate.Subject -match 'O="?([^",]+)'){$o.Signer=$Matches[1].Trim()}elseif($null -ne $s.SignerCertificate -and $s.SignerCertificate.Subject -match 'CN="?([^",]+)'){$o.Signer=$Matches[1].Trim()}}catch{}
        if($fi.Length -le 200MB){try{$o.Sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}catch{}}
    }}catch{}
    $Cache[$k]=$o;return $o
}
function Get-TcPeUserHives {
    # loaded user hives only (never loads a hive): HKU\S-1-5-21-...
    $out=New-Object 'System.Collections.Generic.List[object]'
    try{foreach($k in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop)){if($k.PSChildName -match '^S-1-5-21-[\d-]+$'){
        $name=$k.PSChildName;try{$name=([Security.Principal.SecurityIdentifier]$k.PSChildName).Translate([Security.Principal.NTAccount]).Value}catch{}
        $out.Add([pscustomobject]@{Root=('Registry::HKEY_USERS\'+$k.PSChildName);Label=('HKU\'+$k.PSChildName);User=$name})}}}catch{}
    return $out.ToArray()
}
function Save-TcPersistCollect {
    param([string]$Folder)
    $items=New-Object 'System.Collections.Generic.List[object]';$status=[ordered]@{};$cache=@{}
    $add={param([string]$cat,[string]$name,[string]$where,[string]$cmd,[string]$user,[string]$when,[string]$basis,$extra)
        $tp=Get-TcPeTarget $cmd;$af=Get-TcPeArgFile $cmd;$ff=Get-TcPeFileFacts $tp $cache;$fa=$null;if($af){$fa=Get-TcPeFileFacts $af $cache}
        if(-not $when -and $ff.CreatedUtc){$when=$ff.CreatedUtc;$basis='Program file created'}
        $items.Add([pscustomobject]@{Cat=$cat;Name=$name;Where=$where;Cmd=$cmd;User=$user;Target=$ff.Path;Exists=$ff.Exists;Signer=$ff.Signer;SignStatus=$ff.SignStatus;Sha256=$ff.Sha256
            ArgFile=$af;ArgSigner=$(if($fa){$fa.Signer}else{''});ArgSignStatus=$(if($fa){$fa.SignStatus}else{''});ArgSha256=$(if($fa){$fa.Sha256}else{''});FirstSeenUtc=$when;Basis=$basis;Extra=$extra})}
    $step={param([string]$cat,[scriptblock]$sb) $b=$items.Count;try{& $sb;$status[$cat]=[pscustomobject]@{Status='Collected';Count=($items.Count-$b);Detail=''}}catch{$status[$cat]=[pscustomobject]@{Status='Failed';Count=($items.Count-$b);Detail=$_.Exception.Message}}}
    $hives=@(Get-TcPeUserHives)
    $regVals={param([string]$path) $o=[ordered]@{};if(Test-Path -LiteralPath $path){$v=Get-ItemProperty -LiteralPath $path -ErrorAction Stop;foreach($p in $v.PSObject.Properties){if($p.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$'){$o[$p.Name]=$p.Value}}};return $o}
    & $step 'run' {
        $keys=New-Object 'System.Collections.Generic.List[object]'
        foreach($s in @('Run','RunOnce','Policies\Explorer\Run')){$keys.Add(@(('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\'+$s),('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\'+$s),''));$keys.Add(@(('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\'+$s),('HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\'+$s),''))}
        foreach($h in $hives){foreach($s in @('Run','RunOnce','Policies\Explorer\Run')){$keys.Add(@(($h.Root+'\Software\Microsoft\Windows\CurrentVersion\'+$s),($h.Label+'\Software\Microsoft\Windows\CurrentVersion\'+$s),$h.User))}}
        foreach($k in $keys){$v=& $regVals $k[0];foreach($n in $v.Keys){& $add 'run' $n $k[1] ([string]$v[$n]) $k[2] '' '' $null}}
    }
    & $step 'svc' {foreach($s in @(Get-CimInstance Win32_Service -ErrorAction Stop)){if([string]$s.StartMode -eq 'Disabled'){continue}
        & $add 'svc' ([string]$s.DisplayName) ('HKLM\SYSTEM\CurrentControlSet\Services\'+[string]$s.Name) ([string]$s.PathName) ([string]$s.StartName) '' '' ([pscustomobject]@{Service=[string]$s.Name;StartMode=[string]$s.StartMode;State=[string]$s.State})}}
    & $step 'task' {foreach($t in @(Get-ScheduledTask -ErrorAction Stop)){
        $acts=@($t.Actions | Where-Object {$_.PSObject.Properties['Execute'] -and $_.Execute});if(-not $acts.Count){continue}
        $when='';$basis='';if($t.Date){$d=[datetime]::MinValue;if([datetime]::TryParse([string]$t.Date,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeLocal,[ref]$d)){$when=$d.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss');$basis='Task registration date'}}
        foreach($a in $acts){& $add 'task' ([string]$t.TaskPath+[string]$t.TaskName) ('C:\Windows\System32\Tasks'+[string]$t.TaskPath+[string]$t.TaskName) (('"'+[string]$a.Execute+'" '+[string]$a.Arguments).Trim()) ([string]$t.Principal.UserId) $when $basis ([pscustomobject]@{State=[string]$t.State;Author=[string]$t.Author;Triggers=(@($t.Triggers | ForEach-Object {$_.CimClass.CimClassName -replace '^MSFT_Task','' -replace 'Trigger$',''}) -join ', ');Hidden=[bool]$t.Settings.Hidden})}}}
    & $step 'startup' {
        $dirs=@(@((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'),'All users'))
        foreach($p in @(Get-ChildItem -LiteralPath (Split-Path $env:PUBLIC) -Directory -ErrorAction SilentlyContinue)){$dirs+=,@((Join-Path $p.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'),$p.Name)}
        $sh=$null;try{$sh=New-Object -ComObject WScript.Shell}catch{}
        foreach($d in $dirs){if(-not (Test-Path -LiteralPath $d[0])){continue};foreach($f in @(Get-ChildItem -LiteralPath $d[0] -File -Force -ErrorAction SilentlyContinue | Where-Object {$_.Name -ne 'desktop.ini'})){
            $cmd=$f.FullName;if($f.Extension -eq '.lnk' -and $null -ne $sh){try{$l=$sh.CreateShortcut($f.FullName);$cmd=(('"'+$l.TargetPath+'" '+$l.Arguments).Trim())}catch{}}
            & $add 'startup' $f.Name $d[0] $cmd $d[1] $f.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss') 'Startup entry created' $null}}}
    & $step 'wmi' {
        $filters=@{};foreach($f in @(Get-CimInstance -Namespace 'root/subscription' -ClassName __EventFilter -ErrorAction Stop)){$filters[[string]$f.Name]=[string]$f.Query}
        $binds=@(Get-CimInstance -Namespace 'root/subscription' -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue)
        foreach($cls in @('CommandLineEventConsumer','ActiveScriptEventConsumer')){foreach($c in @(Get-CimInstance -Namespace 'root/subscription' -ClassName $cls -ErrorAction SilentlyContinue)){
            $fq='';foreach($b in $binds){if([string]$b.Consumer -like ('*"'+[string]$c.Name+'"*') -or ([string]$b.Consumer.Name -eq [string]$c.Name)){$fn=[string]$b.Filter.Name;if(-not $fn -and [string]$b.Filter -match 'Name\s*=\s*"([^"]+)"'){$fn=$Matches[1]};$fq=$fn+': '+[string]$filters[$fn]}}
            $cmd=$(if($cls -eq 'CommandLineEventConsumer'){[string]$c.CommandLineTemplate}else{'['+[string]$c.ScriptingEngine+' script] '+([string]$c.ScriptText).Substring(0,[Math]::Min(400,([string]$c.ScriptText).Length))})
            & $add 'wmi' ([string]$c.Name) ('root\subscription\'+$cls) $cmd '' '' '' ([pscustomobject]@{Consumer=$cls;Filter=$fq})}}}
    & $step 'winlogon' {
        $v=& $regVals 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        foreach($n in @('Shell','Userinit','Taskman','AppSetup')){if($v.Contains($n) -and [string]$v[$n]){& $add 'winlogon' $n 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' ([string]$v[$n]) '' '' '' $null}}
        foreach($h in $hives){$u=& $regVals ($h.Root+'\Software\Microsoft\Windows NT\CurrentVersion\Winlogon');if($u.Contains('Shell') -and [string]$u['Shell']){& $add 'winlogon' 'Shell (per user)' ($h.Label+'\Software\Microsoft\Windows NT\CurrentVersion\Winlogon') ([string]$u['Shell']) $h.User '' '' $null}}}
    & $step 'ifeo' {
        foreach($base in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')){
            if(-not (Test-Path -LiteralPath $base)){continue};foreach($k in @(Get-ChildItem -LiteralPath $base -ErrorAction Stop)){$v=& $regVals $k.PSPath
                if($v.Contains('Debugger') -and [string]$v['Debugger']){& $add 'ifeo' ($k.PSChildName+' -> Debugger') ($base.Replace('HKLM:','HKLM')+'\'+$k.PSChildName) ([string]$v['Debugger']) '' '' '' ([pscustomobject]@{Image=$k.PSChildName})}}}
        $sp='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
        if(Test-Path -LiteralPath $sp){foreach($k in @(Get-ChildItem -LiteralPath $sp)){$v=& $regVals $k.PSPath;if($v.Contains('MonitorProcess') -and [string]$v['MonitorProcess']){& $add 'ifeo' ($k.PSChildName+' -> runs on exit') ('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\'+$k.PSChildName) ([string]$v['MonitorProcess']) '' '' '' ([pscustomobject]@{Image=$k.PSChildName})}}}}
    & $step 'com' {foreach($h in $hives){$base=$h.Root+'\Software\Classes\CLSID';if(-not (Test-Path -LiteralPath $base)){continue}
        foreach($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)){foreach($sub in @('InprocServer32','LocalServer32')){$p=Join-Path $k.PSPath $sub;if(-not (Test-Path -LiteralPath $p)){continue}
            $d='';try{$d=[string](& $regVals $p)['(default)']}catch{};if($d){& $add 'com' ($k.PSChildName+' '+$sub) ($h.Label+'\Software\Classes\CLSID\'+$k.PSChildName+'\'+$sub) $d $h.User '' '' $null}}}}}
    & $step 'bits' {if(-not (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue)){throw 'BITS module not available'}
        foreach($j in @(Get-BitsTransfer -AllUsers -ErrorAction Stop)){$urls=(@($j.FileList | ForEach-Object {[string]$_.RemoteName}) -join ' ; ')
            & $add 'bits' ([string]$j.DisplayName) ('BITS job '+[string]$j.JobId) $urls ([string]$j.OwnerAccount) $(if($j.CreationTime){([datetime]$j.CreationTime).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')}else{''}) 'BITS job created' ([pscustomobject]@{State=[string]$j.JobState;Files=(@($j.FileList | ForEach-Object {[string]$_.LocalName}) -join ' ; ')})}}
    & $step 'ext' {
        foreach($p in @(Get-ChildItem -LiteralPath (Split-Path $env:PUBLIC) -Directory -ErrorAction SilentlyContinue)){
            foreach($b in @(@('Chrome','AppData\Local\Google\Chrome\User Data'),@('Edge','AppData\Local\Microsoft\Edge\User Data'))){
                $ud=Join-Path $p.FullName $b[1];if(-not (Test-Path -LiteralPath $ud)){continue}
                foreach($prof in @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -eq 'Default' -or $_.Name -like 'Profile *'})){
                    foreach($pf in @('Secure Preferences','Preferences')){$f=Join-Path $prof.FullName $pf;if(-not (Test-Path -LiteralPath $f)){continue}
                        $j=$null;try{$j=[IO.File]::ReadAllText($f,[Text.Encoding]::UTF8) | ConvertFrom-Json}catch{continue}
                        $es=Get-TcPeP (Get-TcPeP $j 'extensions' $null) 'settings' $null;if($null -eq $es){continue}
                        foreach($e in $es.PSObject.Properties){$x=$e.Value;$m=Get-TcPeP $x 'manifest' $null;if($null -eq $m){continue}
                            $loc=[int](Get-TcPeP $x 'location' 0);if($loc -eq 5 -or $loc -eq 10){continue}   # 5 component, 10 external component: built into the browser
                            $perm=@(@(Get-TcPeList (Get-TcPeP $m 'permissions' $null))+@(Get-TcPeList (Get-TcPeP $m 'host_permissions' $null)) | ForEach-Object {[string]$_} | Where-Object {$_ -notlike '{*'})
                            $it=[string](Get-TcPeP $x 'install_time' '');$when='';if($it -match '^\d{15,}$'){try{$when=[datetime]::FromFileTimeUtc([int64]$it*10).ToString('yyyy-MM-dd HH:mm:ss')}catch{}}
                            & $add 'ext' ([string](Get-TcPeP $m 'name' $e.Name)+' ('+$b[0]+')') (Join-Path $prof.FullName ('Extensions\'+$e.Name)) ('Extension '+$e.Name) $p.Name $when $(if($when){'Extension installed'}else{''}) ([pscustomobject]@{Browser=$b[0];Id=$e.Name;Version=[string](Get-TcPeP $m 'version' '');FromWebStore=[bool](Get-TcPeP $x 'from_webstore' $false);Location=$loc;Permissions=($perm -join ', ');Profile=$prof.Name;PrefsFile=$pf})}
                        break}}}}}
    & $step 'office' {
        $roots=@(@('HKLM:\SOFTWARE\Microsoft\Office','HKLM\SOFTWARE\Microsoft\Office',''),@('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office','HKLM\SOFTWARE\WOW6432Node\Microsoft\Office',''))
        foreach($h in $hives){$roots+=,@(($h.Root+'\Software\Microsoft\Office'),($h.Label+'\Software\Microsoft\Office'),$h.User)}
        foreach($r in $roots){foreach($app in @('Word','Excel','Outlook','PowerPoint')){$base=$r[0]+'\'+$app+'\Addins';if(-not (Test-Path -LiteralPath $base)){continue}
            foreach($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)){$v=& $regVals $k.PSPath
                $prog=[string]$k.PSChildName;$dll='';try{$dll=[string](& $regVals ('Registry::HKEY_CLASSES_ROOT\'+$prog+'\CLSID'))['(default)'];if($dll){$dll=[string](& $regVals ('Registry::HKEY_CLASSES_ROOT\CLSID\'+$dll+'\InprocServer32'))['(default)']}}catch{$dll=''}
                $cmd=$(if($v.Contains('Manifest')){[string]$v['Manifest']}elseif($dll){$dll}else{$prog})
                & $add 'office' ([string]$(if($v.Contains('FriendlyName')){$v['FriendlyName']}else{$prog})+' ('+$app+')') ($r[1]+'\'+$app+'\Addins\'+$prog) $cmd $r[2] '' '' ([pscustomobject]@{LoadBehavior=[string]$v['LoadBehavior'];ProgId=$prog})}}}}
    & $step 'lsa' {
        $l=& $regVals 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        foreach($n in @('Authentication Packages','Notification Packages','Security Packages')){foreach($x in @(Get-TcPeList $l[$n])){if([string]$x -and [string]$x -ne '""'){& $add 'lsa' ($n+': '+[string]$x) 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' ([string]$x) '' '' '' ([pscustomobject]@{Kind='LSA'})}}}
        foreach($w in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')){$v=& $regVals $w;if([string]$v['AppInit_DLLs']){& $add 'lsa' 'AppInit_DLLs' ($w.Replace('HKLM:','HKLM')) ([string]$v['AppInit_DLLs']) '' '' '' ([pscustomobject]@{Kind='AppInit';Load=[string]$v['LoadAppInit_DLLs']})}}
        $pm='HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors';if(Test-Path -LiteralPath $pm){foreach($k in @(Get-ChildItem -LiteralPath $pm)){$v=& $regVals $k.PSPath;if([string]$v['Driver']){& $add 'lsa' ('Print monitor: '+$k.PSChildName) ('HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\'+$k.PSChildName) ([string]$v['Driver']) '' '' '' ([pscustomobject]@{Kind='PrintMonitor'})}}}}
    $doc=[pscustomobject]@{Kind='traceCORE persistence';Version=1;Computer=$env:COMPUTERNAME;CollectedUtc=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss');Status=[pscustomobject]$status;Items=$items.ToArray()}
    ConvertTo-Json -InputObject $doc -Depth 8 | Set-Content -LiteralPath (Join-Path $Folder 'persistence.json') -Encoding UTF8
    return [pscustomobject]@{Count=$items.Count;Failed=@($status.Keys | Where-Object {$status[$_].Status -ne 'Collected'})}
}

# ---------------------------------------------------------------- rules (pure: no access to the PC)
$script:TcPeDefaults=@{
    'Shell'='^explorer\.exe$';'Userinit'='^(c:\\windows\\system32\\)?userinit\.exe,?$';'Taskman'='^$';'AppSetup'='^$'
    'LSA'='^(msv1_0|scecli|kerberos|schannel|wdigest|tspkg|pku2u|cloudap|negoexts|livessp|rassfm|""|kerberos\.dll|msv1_0\.dll|wsauth|negotiate)$'
    'PrintMonitor'='^(localspl\.dll|tcpmon\.dll|usbmon\.dll|wsdmon\.dll|appmon\.dll|win32spl\.dll|fxsmon\.dll|pjlmon\.dll|mfmon\.dll)$'
}
function Get-TcPeReasons {
    # -> @{Strong=[reasons that make it 'review'];Weak=[reasons that make it 'unknown']}
    param($It)
    $strong=New-Object 'System.Collections.Generic.List[string]';$weak=New-Object 'System.Collections.Generic.List[string]'
    $cat=[string]$It.Cat;$cmd=[string]$It.Cmd;$tgt=[string]$It.Target;$leaf=$(if($tgt){([IO.Path]::GetFileName($tgt.Replace('\','/'))).ToLowerInvariant()}else{''})
    $signed=([string]$It.SignStatus -eq 'Valid');$ex=Get-TcPeP $It 'Extra' $null
    $pathAll=($tgt+' '+[string]$It.ArgFile)
    $userDir=($pathAll -match '(?i)\\(AppData|Temp|Users\\Public|ProgramData|Windows\\Temp|Downloads|Recycle)\\') -and ($pathAll -notmatch '(?i)\\ProgramData\\Microsoft\\Windows Defender\\')
    $userDir=$userDir -and -not ($pathAll -match '(?i)\\AppData\\Local\\(Microsoft\\(OneDrive|Teams|WindowsApps|Edge)|Programs\\)' -and $signed)
    if($cat -eq 'ext'){
        if($null -ne $ex){
            if(-not [bool](Get-TcPeP $ex 'FromWebStore' $false)){$weak.Add('Installed outside the browser''s web store')}
            if([string](Get-TcPeP $ex 'Permissions' '') -match '<all_urls>|\*://\*/\*|https?://\*/\*'){if([bool](Get-TcPeP $ex 'FromWebStore' $false)){$weak.Add('Can read and change every website you visit')}else{$strong.Add('Can read and change every website you visit')}}
        }
        return [pscustomobject]@{Strong=$strong.ToArray();Weak=$weak.ToArray()}
    }
    if($cat -eq 'bits'){if($cmd -and $cmd -notmatch '(?i)(windowsupdate|microsoft\.com|msftconnecttest|delivery\.mp\.microsoft)'){$weak.Add('Downloads from a site that is not Microsoft')};return [pscustomobject]@{Strong=$strong.ToArray();Weak=$weak.ToArray()}}
    # strong
    if($cmd -match '(?i)(powershell|pwsh)(\.exe)?"?\s.*(\s-e(nc|ncodedcommand)?\s|-w(indowstyle)?\s+h(idden)?|downloadstring|downloadfile|iex\b|invoke-expression|frombase64string)'){
        $strong.Add($(if($cmd -match '(?i)\s-e(nc|ncodedcommand)?\s'){'Runs encoded PowerShell'+$(if($cmd -match '(?i)-w(indowstyle)?\s+h'){' in a hidden window'}else{''})}elseif($cmd -match '(?i)download'){'PowerShell that downloads and runs code'}else{'PowerShell started hidden or running code from text'}))}
    if($cmd -match '(?i)mshta(\.exe)?"?\s+.*(https?:|javascript:|vbscript:)'){$strong.Add('mshta runs a script from the web or inline')}
    if($cmd -match '(?i)rundll32(\.exe)?"?\s+.*(javascript:|https?:|\\\\)'){$strong.Add('rundll32 runs script or a remote file')}
    if($cmd -match '(?i)regsvr32(\.exe)?"?\s+.*/i:\s*https?:'){$strong.Add('regsvr32 loads a script from the web (a known trick to get past application control)')}
    if($cmd -match '(?i)certutil(\.exe)?"?\s+.*-urlcache|bitsadmin(\.exe)?"?\s+.*/transfer'){$strong.Add('Uses a Windows tool to download files')}
    if($cmd -match '(?i)(wscript|cscript)(\.exe)?"?\s' -and $userDir){$strong.Add('Runs a script from a folder any program can write to')}
    if($cmd -match '(?i)cmd(\.exe)?"?\s+/c\s.*\^.*\^'){$strong.Add('Command line hidden with ^ characters')}
    if($leaf -and $script:TcPeWinNames -contains $leaf -and $tgt -notmatch '(?i)^(c:\\windows\\(system32|syswow64|winsxs)\\|c:\\windows\\[^\\]+$|%systemroot%|%windir%)' -and $tgt -match '\\'){$strong.Add('Named like a Windows program ('+$leaf+') but not in the Windows folder')}
    $argUser=([string]$It.ArgFile -match '(?i)\\(AppData|Temp|Users\\Public|ProgramData|Downloads)\\') -and [string]$It.ArgSignStatus -ne 'Valid'
    if(($userDir -and -not $signed -and [bool]$It.Exists) -or $argUser){$strong.Add('Not signed and runs from a folder any program can write to')}
    $msRun=($signed -and $script:TcPeMsSigners -contains [string]$It.Signer -and $cmd -notmatch '(?i)powershell|pwsh|mshta|wscript|cscript' -and (-not [string]$It.ArgFile -or [string]$It.ArgSignStatus -eq 'Valid'))
    if($cat -eq 'task' -and [string]$It.Name -like '\Microsoft\*' -and -not $msRun){$strong.Add('Placed under \Microsoft\ to look like a Windows task, but what it runs is not Microsoft''s')}
    if($cat -eq 'task' -and $null -ne $ex -and [bool](Get-TcPeP $ex 'Hidden' $false) -and -not $msRun){$strong.Add('Task is marked hidden')}
    if($cat -eq 'ifeo'){$img=([string](Get-TcPeP $ex 'Image' '')).ToLowerInvariant()
        if($script:TcPeAccess -contains $img){$strong.Add('Replaces '+$img+', which can be started from the sign-in screen: anyone at the sign-in screen gets this program as SYSTEM')}
        $strong.Add($(if([string]$It.Name -like '*on exit'){'Runs a program whenever '+$img+' closes'}else{'Starts this program instead of '+$img+' every time it runs; a well-known way to hide a back door'}))}
    if($cat -eq 'winlogon'){$n=([string]$It.Name -replace ' \(per user\)','');$v=([string]$cmd).Trim().ToLowerInvariant();if($script:TcPeDefaults.ContainsKey($n) -and $v -notmatch $script:TcPeDefaults[$n]){$strong.Add('Not the Windows default; runs '+$cmd+' at every sign-in')}}
    if($cat -eq 'wmi'){$strong.Add('Runs a command when a Windows event happens; normal software rarely does this, attackers use it to survive reboots')}
    if($cat -eq 'lsa' -and $null -ne $ex){$k=[string](Get-TcPeP $ex 'Kind' '');$v=([string]$cmd).Trim().ToLowerInvariant()
        if($k -eq 'AppInit'){$strong.Add('AppInit_DLLs loads this DLL into almost every program'+$(if([string](Get-TcPeP $ex 'Load' '') -eq '1'){''}else{' (loading is switched off now)'}))}
        elseif($script:TcPeDefaults.ContainsKey($k) -and $v -notmatch $script:TcPeDefaults[$k]){$strong.Add($(if($k -eq 'LSA'){'Not a Windows default: loaded into LSASS, which holds passwords'}else{'Not a Windows default print monitor: loaded into the print spooler as SYSTEM'}))}}
    if($cat -eq 'lsa'){return [pscustomobject]@{Strong=$strong.ToArray();Weak=$weak.ToArray()}}
    if($cat -eq 'com' -and ($userDir -or -not $signed)){$strong.Add('A per-user COM override: Windows programs load this instead of the system one')}
    # weak
    if($cmd -and -not $signed -and -not $strong.Count -and $cat -ne 'wmi'){$weak.Add($(if(-not [bool]$It.Exists -and $tgt){'The program it points to is missing (deleted or never there)'}else{'Not signed by anyone'}))}
    if([string]$It.ArgFile -and [string]$It.ArgSignStatus -ne 'Valid' -and -not $strong.Count){$weak.Add('Runs '+[IO.Path]::GetFileName(([string]$It.ArgFile).Replace('\','/'))+' through a Windows program; that file is not signed')}
    return [pscustomobject]@{Strong=@($strong | Select-Object -Unique);Weak=@($weak | Select-Object -Unique)}
}
function Find-TcPeCatalogApp {
    # -> @{App;Values} when the item is one of the catalog's tools (service name or program)
    param($It,$Cat)
    $svc=[string](Get-TcPeP (Get-TcPeP $It 'Extra' $null) 'Service' '');$nm=[string]$It.Name;$leaf=$(if([string]$It.Target){[IO.Path]::GetFileName(([string]$It.Target).Replace('\','/'))}else{''})
    foreach($a in @($Cat.Apps)){$hit=$false
        foreach($pat in @(Get-TcPeList $a.Services)){if(($svc -and $svc -like [string]$pat) -or $nm -like [string]$pat){$hit=$true}}
        foreach($pg in @(Get-TcPeList $a.Programs)){if($leaf -and $leaf -ieq [string]$pg){$hit=$true}}
        if(-not $hit){continue}
        $vals=[ordered]@{}
        if([string]$a.Id -eq 'screenconnect'){if(($svc+' '+$nm) -match '\(([0-9a-fA-F]{8,})\)'){$vals['Thumbprint']=$Matches[1].ToLowerInvariant()};if([string]$It.Cmd -match '[?&]h=([^&"\s]+)'){$vals['RelayHost']=$Matches[1].ToLowerInvariant()}}
        return [pscustomobject]@{App=$a;Values=$vals}
    }
    return $null
}

# ---------------------------------------------------------------- older runs: rebuild what we can from inventory.json
function Get-TcPeLegacyItems {
    param([string]$Dir)
    $out=New-Object 'System.Collections.Generic.List[object]';$st=[ordered]@{}
    $inv=Read-TcRaJson (Join-Path $Dir 'inventory.json');$items=@(Get-TcRaList (Get-TcRaP $inv 'Items' $inv))
    $mk={param($cat,$name,$where,$cmd,$user,$extra) $out.Add([pscustomobject]@{Cat=$cat;Name=$name;Where=$where;Cmd=$cmd;User=$user;Target=(Get-TcPeTarget $cmd);Exists=$true;Signer='';SignStatus='NotChecked';Sha256='';ArgFile=(Get-TcPeArgFile $cmd);ArgSigner='';ArgSignStatus='NotChecked';ArgSha256='';FirstSeenUtc='';Basis='';Extra=$extra})}
    foreach($it in $items){$det=$null;try{$det=([string]$it.Detail) | ConvertFrom-Json}catch{}
        switch([string]$it.Source){
            'Services'{if([string](Get-TcRaP $det 'StartMode' '') -ne 'Disabled'){& $mk 'svc' ([string](Get-TcRaP $det 'DisplayName' $it.Name)) ('HKLM\SYSTEM\CurrentControlSet\Services\'+[string]$it.Name) ([string](Get-TcRaP $det 'PathName' '')) ([string](Get-TcRaP $det 'StartName' '')) ([pscustomobject]@{Service=[string]$it.Name;StartMode=[string](Get-TcRaP $det 'StartMode' '');State=[string](Get-TcRaP $det 'State' '')})}}
            'Startup entries'{$loc=[string](Get-TcRaP $det 'Location' '');& $mk $(if($loc -match '(?i)startup'){'startup'}else{'run'}) ([string]$it.Name) $loc ([string](Get-TcRaP $det 'Command' '')) ([string](Get-TcRaP $det 'User' '')) $null}
            'Scheduled tasks'{foreach($a in @(Get-TcRaList (Get-TcRaP $det 'Actions' $null))){$exe=[string](Get-TcRaP $a 'Execute' '');if($exe){& $mk 'task' ([string]$it.Name) ('C:\Windows\System32\Tasks'+[string]$it.Name) (('"'+$exe+'" '+[string](Get-TcRaP $a 'Arguments' '')).Trim()) ([string](Get-TcRaP (Get-TcRaP $det 'Principal' $null) 'UserId' '')) $null}}}
        }}
    foreach($c in @('svc','task','run','startup')){$st[$c]=[pscustomobject]@{Status='Collected';Count=@($out | Where-Object {$_.Cat -eq $c}).Count;Detail='older trace'}}
    $ae=Join-Path $Dir 'additional-evidence'
    $wc=@(Get-TcRaList (Read-TcRaJson (Join-Path $ae 'wmi-command-consumers.json')));$ws=@(Get-TcRaList (Read-TcRaJson (Join-Path $ae 'wmi-script-consumers.json')))
    foreach($c in $wc){& $mk 'wmi' ([string]$c.Name) 'root\subscription\CommandLineEventConsumer' ([string]$c.CommandLineTemplate) '' ([pscustomobject]@{Consumer='CommandLineEventConsumer';Filter=''})}
    foreach($c in $ws){& $mk 'wmi' ([string]$c.Name) 'root\subscription\ActiveScriptEventConsumer' ('['+[string]$c.ScriptingEngine+' script] '+[string]$c.ScriptText) '' ([pscustomobject]@{Consumer='ActiveScriptEventConsumer';Filter=''})}
    if(Test-Path -LiteralPath (Join-Path $ae 'wmi-command-consumers.json')){$st['wmi']=[pscustomobject]@{Status='Collected';Count=($wc.Count+$ws.Count);Detail='older trace'}}
    return [pscustomobject]@{Status=[pscustomobject]$st;Items=$out.ToArray()}
}

# ---------------------------------------------------------------- the model for the Startup items screen
function Get-TcPersistModel {
    param($C,$M)
    $tz=Get-RcTz $M;$clientId=[string](Get-TcPeP $M 'ClientId' '')
    $from=[string](Get-TcPeP $M 'PeriodStart' '');$to=[string](Get-TcPeP $M 'PeriodEnd' '')
    $profiles=@(Get-TcClientItProfiles $clientId)
    $model=[ordered]@{CaseName=[string]$C.Name;Run='';NoRun=$false;Legacy=$false;Scope='';Window=@();Profiles=('Compared with: '+$(if($profiles.Count){(@($profiles | ForEach-Object {$_.Name}) -join ', ')}else{'no IT profile yet'})+'. Microsoft-signed items are kept but shown quietly.');Checked=[ordered]@{};Items=@();Recs=[ordered]@{}}
    $run=@(Get-TcRaRun $C)
    if(-not $run.Count){$model.NoRun=$true;$model.Scope='No incident trace in this case yet. Run one with the case open; this screen reads what it preserves.';return [pscustomobject]$model}
    $dir=$run[0].FullName;$model.Run=(Split-Path -Leaf $dir)
    $pj=Join-Path $dir 'persistence.json';$src='persistence.json'
    if(Test-Path -LiteralPath $pj){$doc=Read-TcRaJson $pj}else{$doc=Get-TcPeLegacyItems $dir;$model.Legacy=$true;$src='inventory.json';$pj=Join-Path $dir 'inventory.json'}
    $sha=$(if(Test-Path -LiteralPath $pj){(Get-FileHash -LiteralPath $pj -Algorithm SHA256).Hash.Substring(0,16).ToLowerInvariant()}else{''})
    $w0=$null;$w1=$null;if($from){$w0=[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($from,'yyyy-MM-dd',$null),$tz)};if($to){$w1=[TimeZoneInfo]::ConvertTimeToUtc([datetime]::ParseExact($to,'yyyy-MM-dd',$null).AddDays(1).AddMinutes(-1),$tz)}
    if($null -ne $w0 -and $null -eq $w1){$w1=$w0.AddDays(1).AddMinutes(-1)}
    $model.Window=$(if($null -ne $w0){@((Format-TcRaLocal $w0 $tz),(Format-TcRaLocal $w1 $tz))}else{@('','')})
    $cat=Get-TcItCatalog
    $status=Get-TcPeP $doc 'Status' $null
    foreach($k in $script:TcPeCats.Keys){$s=Get-TcPeP $status $k $null
        if($null -eq $s){$model.Checked[$k]=$(if($model.Legacy){'Not collected by this older trace; run a new incident trace to check'}else{'Not checked in this run'})}
        elseif([string]$s.Status -ne 'Collected'){$model.Checked[$k]=('Could not be read: '+[string]$s.Detail)}
        else{$model.Checked[$k]=$script:TcPeNone[$k]}}
    $list=New-Object 'System.Collections.Generic.List[object]';$n=0
    foreach($it in @(Get-TcPeList (Get-TcPeP $doc 'Items' $null))){$n++
        $id='p'+$n;$rs=Get-TcPeReasons $it;$why=New-Object 'System.Collections.Generic.List[string]';$st='';$prof=''
        $u=ConvertTo-TcRaUtc ([string]$it.FirstSeenUtc);$inWin=($null -ne $u -and $null -ne $w0 -and $u -ge $w0 -and $u -le $w1)
        $hit=Find-TcPeCatalogApp $it $cat
        if($null -ne $hit -and [string]$hit.App.Match -ne 'never'){$v=Get-TcItVerdict $clientId ([pscustomobject]@{App=[string]$hit.App.Id;Publisher=[string]$it.Signer;Values=[pscustomobject]$hit.Values})
            if($v.Status -eq 'yours'){$st='yours';$prof=[string]$v.Profile}elseif($v.Status -eq 'not-yours'){$st='notyours';$why.Add('Same product as your IT, but not your instance (see Remote access)')}}
        if($rs.Strong.Count){foreach($r in @(@($rs.Strong)+@($rs.Weak))){$why.Add($r)};if($st -ne 'notyours'){$st='review'}}
        if(-not $st){$signed=([string]$it.SignStatus -eq 'Valid')
            if($rs.Weak.Count){$st='unknown';foreach($r in $rs.Weak){$why.Add($r)}}
            elseif($signed -and $script:TcPeMsSigners -contains [string]$it.Signer){$st='microsoft'}
            elseif($signed){$st='known'}
            elseif([string]$it.Cat -eq 'ext'){$st='known'}
            elseif([string]$it.Cat -eq 'lsa'){$st='microsoft'}
            elseif([string]$it.SignStatus -eq 'NotChecked'){$st='unknown';$why.Add('Signature not checked by this older trace')}
            else{$st='unknown'}}
        if($inWin -and ($st -eq 'review' -or $st -eq 'notyours' -or $st -eq 'unknown')){$why.Add('First seen during the incident window')}
        $ex=Get-TcPeP $it 'Extra' $null
        $signer=$(if([string]$it.SignStatus -eq 'NotChecked'){'Not checked (older trace)'}elseif([string]$it.Signer -and [string]$it.SignStatus -eq 'Valid'){[string]$it.Signer}elseif([string]$it.Signer){[string]$it.Signer+' (signature '+[string]$it.SignStatus+')'}elseif([string]$it.Cat -eq 'lsa' -and -not $rs.Strong.Count){'Windows default'}elseif([string]$it.Cat -eq 'ext'){$(if([bool](Get-TcPeP $ex 'FromWebStore' $false)){'From the web store'}else{'Not from the web store'})}elseif(-not [bool]$it.Exists -and [string]$it.Target){'File not found'}else{'Not signed'})
        if([string]$it.ArgFile){$signer+=(' - runs '+[IO.Path]::GetFileName(([string]$it.ArgFile).Replace('\','/'))+': '+$(if([string]$it.ArgSignStatus -eq 'Valid'){[string]$it.ArgSigner}else{'not signed'}))}
        $rows=New-Object 'System.Collections.Generic.List[object]'
        $rows.Add(@('Source',('runs\'+$model.Run+'\'+$src+' (SHA-256 '+$sha+'...) - '+$script:TcPeCats[[string]$it.Cat])))
        foreach($p in @(@('Where it is set',[string]$it.Where),@('Name',[string]$it.Name),@('Command or value',[string]$it.Cmd),@('Program',[string]$it.Target),@('Signature',$(if([string]$it.SignStatus){[string]$it.SignStatus+$(if([string]$it.Signer){' - '+[string]$it.Signer}else{''})}else{''})),@('File SHA-256',[string]$it.Sha256),@('Script or DLL it runs',[string]$it.ArgFile),@('That file''s SHA-256',[string]$it.ArgSha256),@('Account',[string]$it.User),@(('First seen (UTC)'),$(if([string]$it.FirstSeenUtc){[string]$it.FirstSeenUtc+' - '+[string]$it.Basis}else{''})))){if($p[1]){$rows.Add($p)}}
        if($null -ne $ex){foreach($pp in $ex.PSObject.Properties){if([string]$pp.Value -ne ''){$rows.Add(@([string]$pp.Name,[string]$pp.Value))}}}
        $model.Recs[$id]=[pscustomobject]@{Title=$script:TcPeCats[[string]$it.Cat];Rows=@($rows | ForEach-Object {,@([string]$_[0],[string]$_[1])})}
        $list.Add([pscustomobject]@{Id=$id;Cat=[string]$it.Cat;Name=[string]$it.Name;Cmd=[string]$it.Cmd;Status=$st;Profile=$prof;When=$(if($null -ne $u){Format-TcRaLocal $u $tz}else{''});Signer=$signer;Where=[string]$it.Where;Sha=$(if([string]$it.Sha256){([string]$it.Sha256).Substring(0,[Math]::Min(12,([string]$it.Sha256).Length))+'...'}else{'-'});Basis=$(if([string]$it.Basis){[string]$it.Basis}else{'no time recorded'});Why=@($why);Rec=$id})
    }
    $model.Items=$list.ToArray()
    $model.Scope=('Run '+$model.Run+' - '+(Get-RcZoneWord $tz)+' time - '+$(if($model.Legacy){'older trace: services, tasks, Run keys and WMI only, signatures not checked'}else{'12 places Windows starts programs from'}))
    return [pscustomobject]$model
}
function Get-UiPersistence {
    param($A)
    $c=Get-TcCaseObj ([string]$A.Matter) ([string]$A.Case);$m=Get-TcMatter ([string]$A.Matter)
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject (Get-TcPersistModel $c $m) -Depth 10)}
}
