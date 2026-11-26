# traceCORE - Computer usage timeline.
# For one Windows user and a chosen period: when the computer was in use, which programs were on screen,
# which web pages were opened and HOW (clicked link, typed address, search, opened from another program,
# automatic redirect), estimated time per website, searches, downloads, and a comparison against a claimed
# schedule. Read-only: browser and SRUM databases are read from temporary copies on the tool drive that are
# deleted afterwards (their SHA-256 is recorded). No page content, passwords, cookies or form data are read.

$script:UsBrowserExe=@{'msedge.exe'='Edge';'chrome.exe'='Chrome';'firefox.exe'='Firefox';'brave.exe'='Brave';'opera.exe'='Opera';'iexplore.exe'='Internet Explorer'}
$script:UsChromium=@(@('Edge','AppData\Local\Microsoft\Edge\User Data'),@('Chrome','AppData\Local\Google\Chrome\User Data'),@('Brave','AppData\Local\BraveSoftware\Brave-Browser\User Data'),@('Opera','AppData\Roaming\Opera Software\Opera Stable'))
$script:UsFirefoxRel='AppData\Roaming\Mozilla\Firefox\Profiles'
$script:Us=$null

function Get-UsProp {param($Obj,[string]$Name,$Default=$null) if($null -ne $Obj -and $Obj.PSObject.Properties[$Name] -and $null -ne $Obj.$Name){$Obj.$Name}else{$Default}}
function Format-UsTime {param($T) if($null -eq $T){''}else{([datetime]$T).ToString('yyyy-MM-dd HH:mm:ss')}}
function Format-UsMin {
    param([double]$Seconds)
    $m=[int][Math]::Round($Seconds/60.0)
    if($m -lt 60){return ([string]$m+' min')}
    return ('{0}h {1:00}m' -f [Math]::Floor($m/60),($m%60))
}
function Write-UsLog {param([string]$Text) if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' 'Detail' $Text};if($script:Us -and $script:Us.Log){try{[IO.File]::AppendAllText($script:Us.Log,((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+' '+$Text+[Environment]::NewLine),[Text.Encoding]::UTF8)}catch{}}}
function Set-UsProgress {
    param([double]$Pct,[string]$Text)
    if(-not $script:Us -or -not $script:Us.Progress){return}
    $o=[pscustomobject]@{Percent=[Math]::Round($Pct,1);Text=$Text;Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$false;Report='';Error=''}
    try{[IO.File]::WriteAllText($script:Us.Progress+'.tmp',($o|ConvertTo-Json),[Text.Encoding]::UTF8);Move-Item -LiteralPath ($script:Us.Progress+'.tmp') -Destination $script:Us.Progress -Force}catch{}
    Write-UsLog ('['+[Math]::Round($Pct)+'%] '+$Text)
}
function Invoke-UsExe {
    param([string]$Exe,[string[]]$ArgList)
    $ErrorActionPreference='Continue'
    $swx=[Diagnostics.Stopwatch]::StartNew()
    $out=@(& $Exe @ArgList 2>&1 | ForEach-Object {[string]$_})
    $code=$LASTEXITCODE
    if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarProcess $Exe ($ArgList -join ' ') ([int]$code) $swx.Elapsed.TotalSeconds $(if($code){($out | Select-Object -First 5) -join ' '}else{''})}
    [pscustomobject]@{Code=$code;Output=($out -join "`n")}
}
function Test-UsTool {
    # Bundled helper programs are used only when their SHA-256 matches addons\tools.manifest.json.
    param([string]$Root,[string]$Rel)
    $kit=Join-Path $Root 'addons';$p=Join-Path $kit $Rel;$man=Join-Path $kit 'tools.manifest.json'
    if(-not(Test-Path -LiteralPath $p) -or -not(Test-Path -LiteralPath $man)){return $null}
    $parsed=Get-Content -LiteralPath $man -Raw | ConvertFrom-Json
    $entry=@(@($parsed.files) | Where-Object {$_.path -eq $Rel} | Select-Object -First 1)
    if(-not $entry.Count){Write-UsLog ('Not in manifest: '+$Rel);return $null}
    if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -ne ([string]$entry[0].sha256).ToUpperInvariant()){Write-UsLog ('HASH MISMATCH, not used: '+$Rel);return $null}
    return $p
}
function Get-UsProfiles {
    $list=@()
    foreach($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)){
        if($k.PSChildName -notmatch '^S-1-(5-21|12-1)-'){continue}
        $path=(Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if($path){$path=[Environment]::ExpandEnvironmentVariables([string]$path)}
        if($path -and (Test-Path -LiteralPath $path)){$list+=[pscustomobject]@{Sid=$k.PSChildName;Path=$path;Name=(Split-Path $path -Leaf)}}
    }
    return $list
}
function Copy-UsFile {
    # Shared-read copy (the program may still have the file open). Volume Shadow Copy only if allowed.
    param([string]$Source,[string]$Dest,[bool]$AllowVss=$false)
    [void](New-Item -ItemType Directory -Force -Path (Split-Path $Dest -Parent))
    try{
        $in=[IO.File]::Open($Source,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try{$out=[IO.File]::Create($Dest);try{$in.CopyTo($out)}finally{$out.Close()}}finally{$in.Close()}
        return $true
    }catch{}
    if($AllowVss -and $env:SystemRoot){
        try{[void](Invoke-UsExe (Join-Path $env:SystemRoot 'System32\esentutl.exe') @('/y',$Source,'/vss','/d',$Dest,'/o'));if(Test-Path -LiteralPath $Dest){Write-UsLog ('Copied in-use file through a shadow copy: '+$Source);return $true}}catch{}
    }
    Write-UsLog ('Could not copy '+$Source)
    return $false
}
function Add-UsSource {
    param([string]$What,[string]$Original,[string]$Copy)
    $h='';$b=0
    try{if($Copy -and (Test-Path -LiteralPath $Copy)){$h=(Get-FileHash -LiteralPath $Copy -Algorithm SHA256).Hash;$b=(Get-Item -LiteralPath $Copy).Length}}catch{}
    $script:Us.Sources.Add([pscustomobject]@{Source=$What;OriginalPath=$Original;CopySHA256=$h;Bytes=$b;Note='Read from a temporary copy that was deleted afterwards'})
}
function Invoke-UsSqlite {
    param([string]$Db,[string]$Sql)
    if(-not $script:Us.Sqlite){return @()}
    $tmp=Join-Path $script:Us.Work ('q_'+[guid]::NewGuid().ToString('N')+'.sql')
    [IO.File]::WriteAllText($tmp,$Sql,(New-Object Text.UTF8Encoding $false))
    $res=Invoke-UsExe $script:Us.Sqlite @('-csv','-header',$Db,(".read '"+($tmp -replace '\\','/')+"'"))
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    $text=@(($res.Output -split "`n") | Where-Object {$_ -ne ''})
    if(-not $text.Count){return @()}
    if($text[0] -match '^(Error|Parse error|Runtime error)'){Write-UsLog ('sqlite: '+$text[0]);return @()}
    return @($text | ConvertFrom-Csv)
}

# ---------------------------------------------------------------------------------------------
# Web address helpers
# ---------------------------------------------------------------------------------------------
function Get-UsSite {
    param([string]$Url)
    if($Url -match '^(?i)(file|edge|chrome|about|chrome-extension|extension|view-source|data|blob):'){return ($Url -replace '^(?i)([a-z\-]+):.*','$1:')}
    if($Url -match '^(?i)[a-z][a-z0-9+.\-]*://(?:[^/@]*@)?([^/:?#]+)'){$h=$Matches[1].ToLowerInvariant();return ($h -replace '^www\d?\.','')}
    return '(unknown)'
}
function Get-UsShortUrl {
    # Removes ?query and #fragment (they can hold session tokens and personal data) unless full addresses were requested.
    param([string]$Url,[bool]$Keep)
    if($Keep){return $Url}
    $u=$Url -replace '^(?i)([a-z][a-z0-9+.\-]*://)[^/@]*@','$1'
    $i=$u.IndexOfAny([char[]]@('?','#'));if($i -ge 0){$u=$u.Substring(0,$i)+$(if($u[$i] -eq '?'){'?...'}else{''})}
    return $u
}
function Get-UsSearchTerm {
    param([string]$Url)
    $engines=@(@('(^|\.)google\.[a-z.]+$','/search','q'),@('(^|\.)bing\.com$','/search','q'),@('(^|\.)duckduckgo\.com$','/','q'),@('(^|\.)search\.yahoo\.com$','/search','p'),@('(^|\.)search\.brave\.com$','/search','q'),@('(^|\.)ecosia\.org$','/search','q'),@('(^|\.)youtube\.com$','/results','search_query'),@('(^|\.)amazon\.com$','/s','k'))
    if($Url -notmatch '^(?i)https?://([^/:?#]+)(/[^?#]*)?\?([^#]*)'){return ''}
    $host2=$Matches[1].ToLowerInvariant();$path=[string]$Matches[2];$qs=$Matches[3]
    foreach($e in $engines){
        if($host2 -match $e[0] -and $path.StartsWith($e[1])){
            foreach($pair in $qs -split '&'){
                $kv=$pair -split '=',2
                if($kv.Count -eq 2 -and $kv[0] -eq $e[2]){try{return [Uri]::UnescapeDataString($kv[1].Replace('+',' ')).Trim()}catch{return $kv[1]}}
            }
        }
    }
    return ''
}
function Get-UsChromiumHow {
    # Chromium page-transition codes: low byte = how the page was reached; high bits = qualifiers.
    param([long]$T)
    $t=$T -band 0xFFFFFFFFL;$core=$t -band 0xFF
    $redirect=(($t -band 0x40000000L) -ne 0) -or (($t -band 0x80000000L) -ne 0)
    $chainStart=(($t -band 0x10000000L) -ne 0)
    $how=switch($core){0{'Clicked a link'}1{'Typed the address'}2{'Opened a bookmark/favorite'}3{'Loaded inside a page (frame)'}4{'Clicked inside a frame'}5{'Chose an address-bar suggestion or search'}6{'Opened automatically (start page / restored tab)'}7{'Submitted a form'}8{'Reloaded the page'}9{'Searched from the address bar'}10{'Address-bar search keyword'}default{'Other ('+$core+')'}}
    if(($t -band 0x01000000L) -ne 0){$how='Back/forward button'}
    if(($t -band 0x08000000L) -ne 0 -and $chainStart){$how='Opened from another program (for example a link in email)'}
    $chainEnd=(($t -band 0x20000000L) -ne 0)
    $user=($core -ne 3)
    if($redirect -and -not $chainStart){if($chainEnd){$how='Arrived here through a redirect (after the previous action)'}else{$how='Automatic redirect (passed through)';$user=$false}}
    [pscustomobject]@{How=$how;Core=[int]$core;UserAction=$user;Clicked=($core -in @(0,4) -and $user -and -not ($redirect -and -not $chainStart))}
}
function Get-UsFirefoxHow {
    param([int]$T)
    $how=switch($T){1{'Clicked a link'}2{'Typed the address'}3{'Opened a bookmark/favorite'}4{'Loaded inside a page (frame)'}5{'Automatic redirect'}6{'Automatic redirect'}7{'Download'}8{'Clicked inside a frame'}9{'Reloaded the page'}default{'Other ('+$T+')'}}
    [pscustomobject]@{How=$how;Core=$T;UserAction=($T -notin @(4,5,6));Clicked=($T -in @(1,8))}
}

# ---------------------------------------------------------------------------------------------
# Collection (Windows)
# ---------------------------------------------------------------------------------------------
function Get-UsEvents {
    param([string]$Log,[int[]]$Ids,[datetime]$From,[datetime]$To)
    $out=New-Object 'System.Collections.Generic.List[object]'
    try{$evs=@(Get-WinEvent -FilterHashtable @{LogName=$Log;Id=$Ids;StartTime=$From;EndTime=$To} -ErrorAction Stop)}
    catch{if($_.Exception.Message -notmatch 'No events were found'){Write-UsLog ('Events '+$Log+': '+$_.Exception.Message)};return $out.ToArray()}
    foreach($e in $evs){
        $d=@{}
        try{$x=[xml]$e.ToXml();foreach($n in @($x.Event.EventData.Data)){if($n -and $n.Name){$d[[string]$n.Name]=[string]$n.'#text'}}}catch{}
        $out.Add([pscustomobject]@{Time=$e.TimeCreated;Log=$Log;Provider=$e.ProviderName;Id=$e.Id;Data=$d})
    }
    return $out.ToArray()
}
function Get-UsSessionData {
    # Power (on / sleep / off) for the computer, and sign-in / lock for the chosen user (matched by SID).
    param([datetime]$From,[datetime]$To,[string[]]$Sids)
    $ev=New-Object 'System.Collections.Generic.List[object]';$sleep=New-Object 'System.Collections.Generic.List[object]'
    $a=$From.AddDays(-2);$b=$To.AddDays(1)
    foreach($e in (Get-UsEvents 'System' @(1,12,13,41,42,107,506,507,6005,6006,6008,1074) $a $b)){
        $st=$null;$det=''
        if($e.Provider -eq 'Microsoft-Windows-Kernel-Power'){switch($e.Id){42{$st='Sleep'}506{$st='Sleep';$det='Modern Standby'}107{$st='Wake'}507{$st='Wake';$det='Modern Standby'}41{$st='Power loss'}}}
        elseif($e.Provider -eq 'Microsoft-Windows-Power-Troubleshooter' -and $e.Id -eq 1){
            $st='Wake'
            try{if($e.Data.ContainsKey('SleepTime') -and $e.Data.ContainsKey('WakeTime')){$sleep.Add([pscustomobject]@{Start=([datetime]::Parse($e.Data['SleepTime'],[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal)).ToLocalTime();End=([datetime]::Parse($e.Data['WakeTime'],[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal)).ToLocalTime();State='Asleep';Source='System/Power-Troubleshooter 1'})}}catch{}
        }
        elseif($e.Provider -eq 'Microsoft-Windows-Kernel-General'){switch($e.Id){12{$st='Start-up'}13{$st='Shut down'}}}
        elseif($e.Provider -eq 'EventLog'){switch($e.Id){6005{$st='Start-up'}6006{$st='Shut down'}6008{$st='Unexpected shutdown'}}}
        elseif($e.Provider -eq 'User32' -and $e.Id -eq 1074){$st='Restart/shut down requested'}
        if($st){$ev.Add([pscustomobject]@{Time=$e.Time;State=$st;Detail=$det;Source=('System/'+$e.Provider+' '+$e.Id)})}
    }
    foreach($e in (Get-UsEvents 'Security' @(4624,4634,4647,4800,4801,4802,4803) $a $b)){
        $sid='';foreach($k in @('TargetUserSid','SubjectUserSid')){if(-not $sid -and $e.Data.ContainsKey($k)){$sid=$e.Data[$k]}}
        if($Sids -notcontains $sid){continue}
        $lt='';if($e.Data.ContainsKey('LogonType')){$lt=$e.Data['LogonType']}
        $st=$null
        switch($e.Id){4624{if($lt -eq '2'){$st='Signed in'}elseif($lt -eq '7'){$st='Unlocked'}elseif($lt -eq '11'){$st='Signed in (cached)'}elseif($lt -eq '10'){$st='Remote desktop sign-in'}}4647{$st='Signed out'}4800{$st='Locked'}4801{$st='Unlocked'}4802{$st='Screen saver on'}4803{$st='Screen saver off'}}
        if($st){$ev.Add([pscustomobject]@{Time=$e.Time;State=$st;Detail=('logon type '+$lt).Trim();Source=('Security '+$e.Id)})}
    }
    return [pscustomobject]@{Events=@($ev.ToArray() | Sort-Object Time);Sleep=$sleep.ToArray()}
}
function ConvertTo-UsInt {
    # ESE columns can come back as a number or as raw little-endian bytes, depending on the column type.
    param($V)
    if($null -eq $V){return -1}
    if($V -is [byte[]]){$b=[byte[]]$V;$n=0L;for($i=$b.Length-1;$i -ge 0;$i--){$n=($n -shl 8) -bor $b[$i]};return [int]$n}
    return [int]$V
}
function Get-UsSrumSlots {
    # SRUM Application Timeline: per-app "on screen" (in focus) and "keyboard/mouse input" bitmaps, about one-minute resolution.
    param([datetime]$From,[datetime]$To,[hashtable]$SidToName)
    $esent=Test-UsTool $script:Us.Root 'Tools\ManagedEsent\Esent.Interop.dll'
    if(-not $esent){throw 'ManagedEsent (Esent.Interop.dll) is missing or failed its hash check.'}
    Add-Type -Path $esent
    $work=Join-Path $script:Us.Work 'srum';[void](New-Item -ItemType Directory -Force -Path $work)
    $src=Join-Path $env:SystemRoot 'System32\sru';$db=Join-Path $work 'SRUDB.dat'
    if(-not (Copy-UsFile (Join-Path $src 'SRUDB.dat') $db $script:Us.AllowVss)){throw 'SRUDB.dat could not be copied (run as administrator).'}
    foreach($f in @(Get-ChildItem -LiteralPath $src -File -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '(?i)^SRU.*\.(log|chk|jrs)$'})){[void](Copy-UsFile $f.FullName (Join-Path $work $f.Name) $false)}
    Add-UsSource 'SRUM database (app usage)' (Join-Path $src 'SRUDB.dat') $db
    $es=Join-Path $env:SystemRoot 'System32\esentutl.exe'
    $hdr=(Invoke-UsExe $es @('/mh',$db)).Output;$page=32768;if($hdr -match 'cbDbPage:\s*(\d+)'){$page=[int]$Matches[1]}
    if($hdr -notmatch 'State:\s*Clean'){Push-Location $work;try{[void](Invoke-UsExe $es @('/r','SRU','/l',$work,'/s',$work,'/d',$work,'/i','/o'));$hdr=(Invoke-UsExe $es @('/mh',$db)).Output;if($hdr -notmatch 'State:\s*Clean'){[void](Invoke-UsExe $es @('/p',$db,'/o'))}}finally{Pop-Location}}
    $A=[Microsoft.Isam.Esent.Interop.Api];$P=[Microsoft.Isam.Esent.Interop.JET_param]
    $nilI=[Microsoft.Isam.Esent.Interop.JET_INSTANCE]::Nil;$nilS=[Microsoft.Isam.Esent.Interop.JET_SESID]::Nil
    [void]$A::JetSetSystemParameter($nilI,$nilS,$P::DatabasePageSize,[int]$page,$null)
    $inst=New-Object Microsoft.Isam.Esent.Interop.JET_INSTANCE
    [void]$A::JetCreateInstance([ref]$inst,('rarus'+[guid]::NewGuid().ToString('N').Substring(0,8)))
    $wd=$work.TrimEnd('\')+'\'
    foreach($pp in @(@($P::Recovery,0,'Off'),@($P::NoInformationEvent,1,$null),@($P::CircularLog,1,$null),@($P::TempPath,0,$wd),@($P::LogFilePath,0,$wd),@($P::SystemPath,0,$wd))){[void]$A::JetSetSystemParameter($inst,$nilS,$pp[0],[int]$pp[1],$pp[2])}
    [void]$A::JetInit([ref]$inst)
    $ses=New-Object Microsoft.Isam.Esent.Interop.JET_SESID;$dbid=New-Object Microsoft.Isam.Esent.Interop.JET_DBID
    $slots=New-Object 'System.Collections.Generic.List[object]'
    $ftFrom=$From.ToUniversalTime().ToFileTimeUtc();$ftTo=$To.AddHours(2).ToUniversalTime().ToFileTimeUtc()
    try{
        [void]$A::JetBeginSession($inst,[ref]$ses,'','')
        [void]$A::JetAttachDatabase($ses,$db,[Microsoft.Isam.Esent.Interop.AttachDatabaseGrbit]::ReadOnly)
        [void]$A::JetOpenDatabase($ses,$db,'',[ref]$dbid,[Microsoft.Isam.Esent.Interop.OpenDatabaseGrbit]::ReadOnly)
        $readTable={
            param([string]$Name,[string[]]$Want,[scriptblock]$Keep)
            $tbl=New-Object Microsoft.Isam.Esent.Interop.JET_TABLEID
            [void]$A::JetOpenTable($ses,$dbid,$Name,$null,0,[Microsoft.Isam.Esent.Interop.OpenTableGrbit]::ReadOnly,[ref]$tbl)
            $rows=New-Object 'System.Collections.Generic.List[object]'
            try{
                $cols=@{};foreach($ci in $A::GetTableColumns($ses,$tbl)){if($Want -contains $ci.Name){$cols[$ci.Name]=@($ci.Columnid,[int]$ci.Coltyp)}}
                if($A::TryMoveFirst($ses,$tbl)){
                    do{
                        $row=@{}
                        foreach($n in $Want){
                            if(-not $cols.ContainsKey($n)){$row[$n]=$null;continue}
                            $cid=$cols[$n][0]
                            switch($cols[$n][1]){1{$row[$n]=$A::RetrieveColumnAsByte($ses,$tbl,$cid)}2{$row[$n]=$A::RetrieveColumnAsByte($ses,$tbl,$cid)}3{$row[$n]=$A::RetrieveColumnAsInt16($ses,$tbl,$cid)}4{$row[$n]=$A::RetrieveColumnAsInt32($ses,$tbl,$cid)}5{$row[$n]=$A::RetrieveColumnAsInt64($ses,$tbl,$cid)}6{$row[$n]=$A::RetrieveColumnAsFloat($ses,$tbl,$cid)}7{$row[$n]=$A::RetrieveColumnAsDouble($ses,$tbl,$cid)}8{$row[$n]=$A::RetrieveColumnAsDateTime($ses,$tbl,$cid)}14{$row[$n]=$A::RetrieveColumnAsUInt32($ses,$tbl,$cid)}15{$row[$n]=$A::RetrieveColumnAsInt64($ses,$tbl,$cid)}17{$row[$n]=$A::RetrieveColumnAsUInt16($ses,$tbl,$cid)}default{$row[$n]=$A::RetrieveColumn($ses,$tbl,$cid)}}
                        }
                        if(-not $Keep -or (& $Keep $row)){$rows.Add($row)}
                    }while($A::TryMoveNext($ses,$tbl))
                }
            }finally{[void]$A::JetCloseTable($ses,$tbl)}
            return ,$rows.ToArray()
        }
        $ids=@{}
        foreach($r in (& $readTable 'SruDbIdMapTable' @('IdType','IdIndex','IdBlob') $null)){
            $bl=[byte[]]$r['IdBlob'];if(-not $bl){continue}
            if((ConvertTo-UsInt $r['IdType']) -eq 3){try{$ids[(ConvertTo-UsInt $r['IdIndex'])]=(New-Object Security.Principal.SecurityIdentifier($bl,0)).Value}catch{}}
            else{$ids[(ConvertTo-UsInt $r['IdIndex'])]=[Text.Encoding]::Unicode.GetString($bl).TrimEnd([char]0)}
        }
        $want=@('AppId','UserId','EndTime','DurationMS','SpanMS','InFocusTimeline','UserInputTimeline')
        $recs=& $readTable '{5C8CF1C7-7257-4F13-B223-970EF5939312}' $want {param($r) $r['EndTime'] -and [long]$r['EndTime'] -ge $ftFrom -and [long]$r['EndTime'] -le $ftTo}
        $tick=4.096
        foreach($r in $recs){
            $sid=[string]$ids[(ConvertTo-UsInt $r['UserId'])];if(-not $SidToName.ContainsKey($sid)){continue}
            $app=[string]$ids[(ConvertTo-UsInt $r['AppId'])];$parts=$app.Split('!')
            $exe=if($parts.Count -gt 2 -and $parts[2]){$parts[2]}elseif($app){Split-Path $app -Leaf}else{'Unknown app'}
            $end=[datetime]::FromFileTimeUtc([long]$r['EndTime']).ToLocalTime()
            $span=0.0;if($r['SpanMS']){$span=[double]$r['SpanMS']/1000}elseif($r['DurationMS']){$span=[double]$r['DurationMS']/1000}
            $slot=1;while(64*$slot*$tick -lt $span){$slot*=2};$sec=$slot*$tick
            foreach($kind in @('InFocus','UserInput')){
                $v=$r[$kind+'Timeline'];if(-not $v){continue}
                $bits=[BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$v),0)
                for($i=0;$i -lt 64;$i++){if((($bits -shr $i) -band 1) -eq 1){$slots.Add([pscustomobject]@{Start=$end.AddSeconds(-($i+1)*$sec);End=$end.AddSeconds(-$i*$sec);Kind=$kind;App=$exe;User=$SidToName[$sid]})}}
            }
        }
        Write-UsLog ('SRUM: '+$recs.Count+' timeline records, '+$slots.Count+' activity slots for the selected user(s)')
    }finally{
        try{[void]$A::JetCloseDatabase($ses,$dbid,[Microsoft.Isam.Esent.Interop.CloseDatabaseGrbit]::None)}catch{}
        try{[void]$A::JetDetachDatabase($ses,$db)}catch{}
        try{[void]$A::JetEndSession($ses,[Microsoft.Isam.Esent.Interop.EndSessionGrbit]::None)}catch{}
        try{[void]$A::JetTerm($inst)}catch{}
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    return @($slots.ToArray() | Sort-Object Start)
}
function Read-UsChromiumHistory {
    # Reads one copied Chromium History database. Returns visits, searches and downloads for the period.
    param([string]$Db,[datetime]$From,[datetime]$To,[string]$Browser,[string]$User,[bool]$KeepFull)
    $us0=[long](($From.ToUniversalTime()-[datetime]'1601-01-01').Ticks/10);$us1=[long](($To.ToUniversalTime()-[datetime]'1601-01-01').Ticks/10)
    $cols=@(Invoke-UsSqlite $Db "SELECT name FROM pragma_table_info('visits');" | ForEach-Object {$_.name})
    $dur=if($cols -contains 'visit_duration'){'v.visit_duration'}else{'0'}
    $fromv=if($cols -contains 'from_visit'){'v.from_visit'}else{'0'}
    $sql="SELECT v.id AS Id, v.visit_time AS T, u.url AS Url, replace(replace(coalesce(u.title,''),char(10),' '),char(13),' ') AS Title, v.transition AS Tr, $dur AS Dur, $fromv AS FromId, coalesce(fu.url,'') AS FromUrl FROM visits v JOIN urls u ON v.url=u.id LEFT JOIN visits fv ON fv.id=$fromv LEFT JOIN urls fu ON fu.id=fv.url WHERE v.visit_time BETWEEN $us0 AND $us1 ORDER BY v.visit_time;"
    if($fromv -eq '0'){$sql="SELECT v.id AS Id, v.visit_time AS T, u.url AS Url, replace(replace(coalesce(u.title,''),char(10),' '),char(13),' ') AS Title, v.transition AS Tr, $dur AS Dur, 0 AS FromId, '' AS FromUrl FROM visits v JOIN urls u ON v.url=u.id WHERE v.visit_time BETWEEN $us0 AND $us1 ORDER BY v.visit_time;"}
    $visits=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in (Invoke-UsSqlite $Db $sql)){
        $t=[datetime]::FromFileTimeUtc([long]$r.T*10).ToLocalTime()
        $h=Get-UsChromiumHow ([long]$r.Tr)
        $visits.Add([pscustomobject]@{Time=$t;User=$User;Browser=$Browser;Site=(Get-UsSite $r.Url);Url=(Get-UsShortUrl $r.Url $KeepFull);Title=[string]$r.Title;How=$h.How;UserAction=$h.UserAction;Clicked=$h.Clicked
            FromSite=$(if($r.FromUrl){Get-UsSite $r.FromUrl}else{''});FromUrl=$(if($r.FromUrl){Get-UsShortUrl $r.FromUrl $KeepFull}else{''});OpenSeconds=[Math]::Round([double]("0"+$r.Dur)/1e6,0);Search=(Get-UsSearchTerm $r.Url)})
    }
    $searches=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in (Invoke-UsSqlite $Db "SELECT k.term AS Term, u.last_visit_time AS T, u.url AS Url FROM keyword_search_terms k JOIN urls u ON u.id=k.url_id WHERE u.last_visit_time BETWEEN $us0 AND $us1;")){
        $searches.Add([pscustomobject]@{Time=[datetime]::FromFileTimeUtc([long]$r.T*10).ToLocalTime();User=$User;Browser=$Browser;Term=[string]$r.Term;Engine=(Get-UsSite $r.Url);Source='Browser search list (time of the last visit to the results page)'})
    }
    $downloads=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in (Invoke-UsSqlite $Db "SELECT start_time AS T, end_time AS E, target_path AS Target, tab_url AS Tab, total_bytes AS Bytes, opened AS Opened FROM downloads WHERE start_time BETWEEN $us0 AND $us1;")){
        $downloads.Add([pscustomobject]@{Time=[datetime]::FromFileTimeUtc([long]$r.T*10).ToLocalTime();User=$User;Browser=$Browser;File=(Split-Path ([string]$r.Target) -Leaf);SavedTo=[string]$r.Target;FromSite=(Get-UsSite ([string]$r.Tab));FromPage=(Get-UsShortUrl ([string]$r.Tab) $KeepFull);Bytes=[string]$r.Bytes;OpenedFromBrowser=([string]$r.Opened -eq '1')})
    }
    $cov=@(Invoke-UsSqlite $Db "SELECT min(visit_time) AS F, max(visit_time) AS L, count(*) AS N FROM visits;")
    $first=$null;$last=$null;$n=0
    if($cov.Count -and $cov[0].F){$first=[datetime]::FromFileTimeUtc([long]$cov[0].F*10).ToLocalTime();$last=[datetime]::FromFileTimeUtc([long]$cov[0].L*10).ToLocalTime();$n=[int]$cov[0].N}
    [pscustomobject]@{Visits=$visits.ToArray();Searches=$searches.ToArray();Downloads=$downloads.ToArray();Coverage=[pscustomobject]@{User=$User;Browser=$Browser;OldestVisitKept=(Format-UsTime $first);NewestVisit=(Format-UsTime $last);VisitsInDatabase=$n}}
}
function Read-UsFirefoxHistory {
    param([string]$Db,[datetime]$From,[datetime]$To,[string]$Browser,[string]$User,[bool]$KeepFull)
    $e0=[long](($From.ToUniversalTime()-[datetime]'1970-01-01').Ticks/10);$e1=[long](($To.ToUniversalTime()-[datetime]'1970-01-01').Ticks/10)
    $sql="SELECT v.visit_date AS T, p.url AS Url, replace(replace(coalesce(p.title,''),char(10),' '),char(13),' ') AS Title, v.visit_type AS Ty, coalesce(fp.url,'') AS FromUrl FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id LEFT JOIN moz_historyvisits fv ON fv.id=v.from_visit LEFT JOIN moz_places fp ON fp.id=fv.place_id WHERE v.visit_date BETWEEN $e0 AND $e1 ORDER BY v.visit_date;"
    $visits=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in (Invoke-UsSqlite $Db $sql)){
        $t=([datetime]'1970-01-01').AddTicks([long]$r.T*10);$t=[datetime]::SpecifyKind($t,'Utc').ToLocalTime()
        $h=Get-UsFirefoxHow ([int]$r.Ty)
        $visits.Add([pscustomobject]@{Time=$t;User=$User;Browser=$Browser;Site=(Get-UsSite $r.Url);Url=(Get-UsShortUrl $r.Url $KeepFull);Title=[string]$r.Title;How=$h.How;UserAction=$h.UserAction;Clicked=$h.Clicked
            FromSite=$(if($r.FromUrl){Get-UsSite $r.FromUrl}else{''});FromUrl=$(if($r.FromUrl){Get-UsShortUrl $r.FromUrl $KeepFull}else{''});OpenSeconds=0;Search=(Get-UsSearchTerm $r.Url)})
    }
    [pscustomobject]@{Visits=$visits.ToArray();Searches=@();Downloads=@();Coverage=[pscustomobject]@{User=$User;Browser=$Browser;OldestVisitKept='';NewestVisit='';VisitsInDatabase=$visits.Count}}
}
function Get-UsBrowserData {
    param($Profiles,[datetime]$From,[datetime]$To,[bool]$KeepFull)
    $visits=@();$searches=@();$downloads=@();$cov=@()
    foreach($p in $Profiles){
        foreach($b in $script:UsChromium){
            $ud=Join-Path $p.Path $b[1];if(-not(Test-Path -LiteralPath $ud)){continue}
            $dirs=@(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '^(Default|Profile \d+)$'})
            if($b[0] -eq 'Opera'){$dirs=@(Get-Item -LiteralPath $ud)}
            foreach($pr in $dirs){
                $hist=Join-Path $pr.FullName 'History';if(-not(Test-Path -LiteralPath $hist)){continue}
                $tag=$b[0]+'/'+$pr.Name;$copy=Join-Path $script:Us.Work ('h_'+[guid]::NewGuid().ToString('N').Substring(0,8))
                if(Copy-UsFile $hist (Join-Path $copy 'History') $false){
                    foreach($sfx in '-wal','-journal'){if(Test-Path -LiteralPath ($hist+$sfx)){[void](Copy-UsFile ($hist+$sfx) (Join-Path $copy ('History'+$sfx)) $false)}}
                    Add-UsSource ('Browser history '+$tag+' ('+$p.Name+')') $hist (Join-Path $copy 'History')
                    try{$r=Read-UsChromiumHistory (Join-Path $copy 'History') $From $To $tag $p.Name $KeepFull;$visits+=$r.Visits;$searches+=$r.Searches;$downloads+=$r.Downloads;$cov+=$r.Coverage}
                    catch{Write-UsLog ('History '+$tag+': '+$_.Exception.Message)}
                }
                Remove-Item -LiteralPath $copy -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        $ff=Join-Path $p.Path $script:UsFirefoxRel
        foreach($pr in @(Get-ChildItem -LiteralPath $ff -Directory -ErrorAction SilentlyContinue)){
            $pl=Join-Path $pr.FullName 'places.sqlite';if(-not(Test-Path -LiteralPath $pl)){continue}
            $copy=Join-Path $script:Us.Work ('f_'+[guid]::NewGuid().ToString('N').Substring(0,8))
            if(Copy-UsFile $pl (Join-Path $copy 'places.sqlite') $false){
                if(Test-Path -LiteralPath ($pl+'-wal')){[void](Copy-UsFile ($pl+'-wal') (Join-Path $copy 'places.sqlite-wal') $false)}
                Add-UsSource ('Browser history Firefox/'+$pr.Name+' ('+$p.Name+')') $pl (Join-Path $copy 'places.sqlite')
                try{$r=Read-UsFirefoxHistory (Join-Path $copy 'places.sqlite') $From $To ('Firefox/'+$pr.Name) $p.Name $KeepFull;$visits+=$r.Visits;$cov+=$r.Coverage}catch{Write-UsLog ('Firefox: '+$_.Exception.Message)}
            }
            Remove-Item -LiteralPath $copy -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    [pscustomobject]@{Visits=@($visits | Sort-Object Time);Searches=@($searches | Sort-Object Time);Downloads=@($downloads | Sort-Object Time);Coverage=$cov}
}

# ---------------------------------------------------------------------------------------------
# Analysis (no Windows dependencies; tested offline)
# ---------------------------------------------------------------------------------------------
$script:UsAppNames=@{'msedge.exe'='Microsoft Edge';'chrome.exe'='Google Chrome';'firefox.exe'='Firefox';'brave.exe'='Brave';'opera.exe'='Opera';'outlook.exe'='Outlook (classic)';'olk.exe'='Outlook (new)';'ms-teams.exe'='Microsoft Teams';'teams.exe'='Microsoft Teams (classic)';'excel.exe'='Excel';'winword.exe'='Word';'powerpnt.exe'='PowerPoint';'onenote.exe'='OneNote';'msaccess.exe'='Access';'explorer.exe'='File Explorer / desktop';'msedgewebview2.exe'='Embedded web view inside another app';'shellhost.exe'='Windows shell (Start, notifications)';'shellexperiencehost.exe'='Windows shell (Start, notifications)';'searchhost.exe'='Windows Search';'startmenuexperiencehost.exe'='Start menu';'lockapp.exe'='Lock screen';'widgets.exe'='Widgets';'snippingtool.exe'='Snipping Tool';'acrobat.exe'='Adobe Acrobat';'acrord32.exe'='Adobe Acrobat Reader';'qbw.exe'='QuickBooks Desktop';'qbw32.exe'='QuickBooks Desktop';'notepad.exe'='Notepad';'calc.exe'='Calculator';'calculatorapp.exe'='Calculator';'systemsettings.exe'='Settings';'applicationframehost.exe'='Store app window';'securidoneclient.exe'='RSA SecurID';'zoom.exe'='Zoom';'slack.exe'='Slack';'spotify.exe'='Spotify';'discord.exe'='Discord';'whatsapp.exe'='WhatsApp';'phoneexperiencehost.exe'='Phone Link';'video.ui.exe'='Movies & TV';'steam.exe'='Steam'}
function Get-UsAppName {
    param([string]$App)
    $k=([string]$App).ToLowerInvariant()
    if($script:UsAppNames.ContainsKey($k)){return ($script:UsAppNames[$k]+' ('+$App+')')}
    return $App
}
function Merge-UsIntervals {
    # Input: objects with Start/End (DateTime). Output: sorted, non-overlapping [long ticks start, end] pairs.
    param($Items,[datetime]$ClipFrom,[datetime]$ClipTo)
    $a=$ClipFrom.Ticks;$b=$ClipTo.Ticks
    $pairs=New-Object 'System.Collections.Generic.List[long[]]'
    foreach($i in @($Items)){if($null -eq $i){continue};$s=[Math]::Max(([datetime]$i.Start).Ticks,$a);$e=[Math]::Min(([datetime]$i.End).Ticks,$b);if($e -gt $s){$pairs.Add([long[]]@($s,$e))}}
    $sorted=@($pairs.ToArray() | Sort-Object {$_[0]})
    $out=New-Object 'System.Collections.Generic.List[long[]]'
    foreach($p in $sorted){
        if($out.Count -and $p[0] -le $out[$out.Count-1][1]){if($p[1] -gt $out[$out.Count-1][1]){$out[$out.Count-1][1]=$p[1]}}
        else{$out.Add([long[]]@($p[0],$p[1]))}
    }
    return ,$out.ToArray()
}
function Get-UsOverlapSeconds {
    param($Merged,[datetime]$From,[datetime]$To)
    $a=$From.Ticks;$b=$To.Ticks;$sum=0L
    foreach($p in $Merged){if($p[1] -le $a){continue};if($p[0] -ge $b){break};$sum+=([Math]::Min($p[1],$b)-[Math]::Max($p[0],$a))}
    return $sum/1e7
}
function Get-UsCategory {
    param([string]$Site,$Rules,[string[]]$WorkSites)
    foreach($w in $WorkSites){$w2=$w.Trim().ToLowerInvariant() -replace '^https?://','' -replace '/.*$','' -replace '^www\.','';if($w2 -and ($Site -eq $w2 -or $Site.EndsWith('.'+$w2))){return 'Work (examiner list)'}}
    foreach($r in $Rules){$d=([string]$r.Domain).ToLowerInvariant();if($d -and ($Site -eq $d -or $Site.EndsWith('.'+$d))){return [string]$r.Category}}
    if($Site -match '^(file|edge|chrome|about):$'){return 'Browser / local pages'}
    return 'Other / not categorized'
}
function Test-UsWorkTime {
    param([datetime]$T,$Work)
    if(-not $Work){return $true}
    if(@($Work.Days) -notcontains [int]$T.DayOfWeek){return $false}
    $m=$T.Hour*60+$T.Minute
    return ($m -ge $Work.StartMin -and $m -lt $Work.EndMin)
}
function Measure-UsUsage {
    param($Slots,$Visits,$Session,[datetime]$From,[datetime]$To,$Work,$Rules,[string[]]$WorkSites,$Claims)
    # Empty results arrive as $null; @($null) would hold one $null item, so drop nulls first.
    $Slots=@(@($Slots) | Where-Object {$null -ne $_});$Visits=@(@($Visits) | Where-Object {$null -ne $_});$Claims=@(@($Claims) | Where-Object {$null -ne $_});$Rules=@(@($Rules) | Where-Object {$null -ne $_});$WorkSites=@(@($WorkSites) | Where-Object {$_})
    if($null -eq $Session){$Session=[pscustomobject]@{Events=@();Sleep=@()}}
    $Session=[pscustomobject]@{Events=@(@($Session.Events) | Where-Object {$null -ne $_});Sleep=@(@($Session.Sleep) | Where-Object {$null -ne $_})}
    $isBrowser={param($app) $script:UsBrowserExe.ContainsKey(([string]$app).ToLowerInvariant())}
    $lockScr=@($Slots | Where-Object {$_.Kind -eq 'InFocus' -and ([string]$_.App) -ieq 'LockApp.exe'});$focus=@($Slots | Where-Object {$_.Kind -eq 'InFocus' -and ([string]$_.App) -ine 'LockApp.exe'});$inSlots=@($Slots | Where-Object {$_.Kind -eq 'UserInput'})
    $mFocus=Merge-UsIntervals $focus $From $To;$mInput=Merge-UsIntervals $inSlots $From $To
    $bFocus=@($focus | Where-Object {& $isBrowser $_.App});$mWeb=Merge-UsIntervals $bFocus $From $To
    # Sleep / off / locked spans from events.
    $spans=New-Object 'System.Collections.Generic.List[object]'
    foreach($s in @($Session.Sleep)){$spans.Add([pscustomobject]@{Start=$s.Start;End=$s.End;State='Asleep'})}
    $evs=@($Session.Events | Sort-Object Time)
    for($i=0;$i -lt $evs.Count;$i++){
        $e=$evs[$i]
        $endStates=$null;$state=$null
        if($e.State -in @('Shut down','Unexpected shutdown')){$state='Off';$endStates=@('Start-up')}
        elseif($e.State -eq 'Locked'){$state='Locked';$endStates=@('Unlocked','Signed in','Signed in (cached)','Shut down','Sleep')}
        elseif($e.State -eq 'Signed out'){$state='Signed out';$endStates=@('Signed in','Signed in (cached)','Unlocked')}
        elseif($e.State -eq 'Sleep' -and -not @($Session.Sleep).Count){$state='Asleep';$endStates=@('Wake','Start-up')}
        if(-not $state){continue}
        for($j=$i+1;$j -lt $evs.Count;$j++){if($evs[$j].State -in $endStates){$spans.Add([pscustomobject]@{Start=$e.Time;End=$evs[$j].Time;State=$state});break}}
    }
    $mAsleep=Merge-UsIntervals @($spans | Where-Object {$_.State -in @('Asleep','Off')}) $From $To
    $mLocked=Merge-UsIntervals (@($spans | Where-Object {$_.State -in @('Locked','Signed out')})+$lockScr) $From $To
    # Website time: each browser on-screen slot goes to the last page opened in that browser before it (estimate).
    $userVisits=@($Visits | Where-Object {$_.UserAction} | Sort-Object Time)
    $byFamily=@{}
    foreach($v in $userVisits){$f=([string]$v.Browser).Split('/')[0];if(-not $byFamily.ContainsKey($f)){$byFamily[$f]=New-Object 'System.Collections.Generic.List[object]'};$byFamily[$f].Add($v)}
    $siteSlots=@{}
    foreach($s in $bFocus){
        $fam=$script:UsBrowserExe[([string]$s.App).ToLowerInvariant()];$mid=$s.Start.AddSeconds(($s.End-$s.Start).TotalSeconds/2)
        $site='(page opened before the period, or not in history)'
        if($byFamily.ContainsKey($fam)){
            $list=$byFamily[$fam];$lo=0;$hi=$list.Count-1;$hit=-1
            while($lo -le $hi){$m=[int][Math]::Floor(($lo+$hi)/2);if($list[$m].Time -le $mid.AddSeconds(30)){$hit=$m;$lo=$m+1}else{$hi=$m-1}}
            if($hit -ge 0){$site=$list[$hit].Site}
        }
        if(-not $siteSlots.ContainsKey($site)){$siteSlots[$site]=New-Object 'System.Collections.Generic.List[object]'}
        $siteSlots[$site].Add($s)
    }
    $sites=New-Object 'System.Collections.Generic.List[object]';$siteMerged=@{}
    $allSites=@(@($siteSlots.Keys)+@($userVisits | ForEach-Object {$_.Site}) | Sort-Object -Unique)
    foreach($site in $allSites){
        $mm=@();if($siteSlots.ContainsKey($site)){$mm=Merge-UsIntervals $siteSlots[$site].ToArray() $From $To};$siteMerged[$site]=$mm
        $sec=0.0;foreach($p in $mm){$sec+=($p[1]-$p[0])/1e7}
        $vs=@($userVisits | Where-Object {$_.Site -eq $site -and $_.Time -ge $From -and $_.Time -lt $To})
        $cat=if($site -like '(*'){'Unknown page'}else{Get-UsCategory $site $Rules $WorkSites}
        $sites.Add([pscustomobject]@{Site=$site;Category=$cat;OnScreenSeconds=[Math]::Round($sec);Visits=$vs.Count;ClickedLinks=@($vs | Where-Object {$_.Clicked}).Count;Typed=@($vs | Where-Object {$_.How -like 'Typed*'}).Count;FromOtherPrograms=@($vs | Where-Object {$_.How -like 'Opened from another program*'}).Count;Searches=@($vs | Where-Object {$_.Search}).Count;FirstVisit=$(if($vs.Count){$vs[0].Time}else{$null});LastVisit=$(if($vs.Count){$vs[-1].Time}else{$null})})
    }
    $catSec=@{};foreach($s in $sites){if(-not $catSec.ContainsKey($s.Category)){$catSec[$s.Category]=0.0};$catSec[$s.Category]+=$s.OnScreenSeconds}
    $nonWorkCats=@('Social media','Video / streaming','Shopping','News / entertainment','Personal email','Games','Personal finance','Travel','Job search','Sports')
    $workCats=@('Work (examiner list)','Work tools / Microsoft 365')
    $mWorkSite=Merge-UsIntervals @($siteSlots.Keys | Where-Object {(Get-UsCategory $_ $Rules $WorkSites) -in $workCats} | ForEach-Object {$siteSlots[$_].ToArray()}) $From $To
    $mNonWork=Merge-UsIntervals @($siteSlots.Keys | Where-Object {$_ -notlike '(*' -and (Get-UsCategory $_ $Rules $WorkSites) -in $nonWorkCats} | ForEach-Object {$siteSlots[$_].ToArray()}) $From $To
    # Apps.
    $apps=New-Object 'System.Collections.Generic.List[object]'
    foreach($g in @($Slots | Group-Object App)){
        $f=Merge-UsIntervals @($g.Group | Where-Object {$_.Kind -eq 'InFocus'}) $From $To;$u=Merge-UsIntervals @($g.Group | Where-Object {$_.Kind -eq 'UserInput'}) $From $To
        $fs=0.0;foreach($p in $f){$fs+=($p[1]-$p[0])/1e7};$is=0.0;foreach($p in $u){$is+=($p[1]-$p[0])/1e7}
        if($fs -le 0 -and $is -le 0){continue}
        $apps.Add([pscustomobject]@{App=(Get-UsAppName $g.Name);Exe=$g.Name;IsBrowser=(& $isBrowser $g.Name);OnScreenSeconds=[Math]::Round($fs);InputSeconds=[Math]::Round($is)})
    }
    # Days and hours.
    $days=New-Object 'System.Collections.Generic.List[object]';$hours=New-Object 'System.Collections.Generic.List[object]'
    for($d=$From.Date;$d -lt $To;$d=$d.AddDays(1)){
        $a=if($d -lt $From){$From}else{$d};$b=$d.AddDays(1);if($b -gt $To){$b=$To}
        $ins=@($inSlots | Where-Object {$_.End -gt $a -and $_.Start -lt $b} | Sort-Object Start)
        $workA=$null;$workB=$null;if($Work -and (@($Work.Days) -contains [int]$d.DayOfWeek)){$workA=$d.AddMinutes($Work.StartMin);$workB=$d.AddMinutes($Work.EndMin)}
        $inWork=0.0;$outWork=0.0;$inSec=Get-UsOverlapSeconds $mInput $a $b
        if($workA){$inWork=Get-UsOverlapSeconds $mInput ([datetime]([Math]::Max($a.Ticks,$workA.Ticks))) ([datetime]([Math]::Min($b.Ticks,$workB.Ticks)));if($inWork -lt 0){$inWork=0}}
        $outWork=$inSec-$inWork
        $webWork=0.0;if($workA){$webWork=Get-UsOverlapSeconds $mWeb ([datetime]([Math]::Max($a.Ticks,$workA.Ticks))) ([datetime]([Math]::Min($b.Ticks,$workB.Ticks)))}
        $days.Add([pscustomobject]@{Date=$d;Day=$d.ToString('ddd');FirstInput=$(if($ins.Count){$ins[0].Start}else{$null});LastInput=$(if($ins.Count){$ins[-1].End}else{$null})
            InputSeconds=$inSec;OnScreenSeconds=(Get-UsOverlapSeconds $mFocus $a $b);InternetSeconds=(Get-UsOverlapSeconds $mWeb $a $b);InternetInWorkHoursSeconds=$webWork
            WorkSiteSeconds=(Get-UsOverlapSeconds $mWorkSite $a $b);NonWorkSiteSeconds=(Get-UsOverlapSeconds $mNonWork $a $b);LockedSeconds=(Get-UsOverlapSeconds $mLocked $a $b);AsleepOffSeconds=(Get-UsOverlapSeconds $mAsleep $a $b)
            InputInWorkHoursSeconds=$inWork;InputOutsideWorkHoursSeconds=$outWork;PagesOpened=@($userVisits | Where-Object {$_.Time -ge $a -and $_.Time -lt $b}).Count;WorkDay=[bool]$workA})
        for($h=0;$h -lt 24;$h++){
            $ha=$d.AddHours($h);$hb=$ha.AddHours(1);if($hb -le $From -or $ha -ge $To){continue}
            $hours.Add([pscustomobject]@{Date=$d;Hour=$h;InputSeconds=(Get-UsOverlapSeconds $mInput $ha $hb);InternetSeconds=(Get-UsOverlapSeconds $mWeb $ha $hb);NonWorkSeconds=(Get-UsOverlapSeconds $mNonWork $ha $hb);AsleepOffSeconds=(Get-UsOverlapSeconds $mAsleep $ha $hb);LockedSeconds=(Get-UsOverlapSeconds $mLocked $ha $hb)})
        }
    }
    # Program sessions: on-screen slots of one program, joined when less than 60 s apart.
    $sessions=New-Object 'System.Collections.Generic.List[object]'
    foreach($g in @($focus | Group-Object App)){
        $cur=$null
        foreach($s in @($g.Group | Sort-Object Start)){
            if($s.End -le $From -or $s.Start -ge $To){continue}
            if($cur -and ($s.Start-$cur.End).TotalSeconds -le 60){if($s.End -gt $cur.End){$cur.End=$s.End};continue}
            if($cur){$sessions.Add($cur)};$cur=[pscustomobject]@{Start=$s.Start;End=$s.End;App=(Get-UsAppName $g.Name)}
        }
        if($cur){$sessions.Add($cur)}
    }
    # Claims.
    $claimRows=New-Object 'System.Collections.Generic.List[object]'
    foreach($c in @($Claims)){
        $a=$c.Start;$b=$c.End;$len=($b-$a).TotalSeconds;if($len -le 0){continue}
        $inp=Get-UsOverlapSeconds $mInput $a $b;$web=Get-UsOverlapSeconds $mWeb $a $b;$slp=Get-UsOverlapSeconds $mAsleep $a $b;$lck=Get-UsOverlapSeconds $mLocked $a $b;$nw=Get-UsOverlapSeconds $mNonWork $a $b
        $topApps=@($Slots | Where-Object {$_.Kind -eq 'InFocus' -and $_.End -gt $a -and $_.Start -lt $b} | Group-Object App | ForEach-Object {$m=Merge-UsIntervals $_.Group $a $b;$t=0.0;foreach($p in $m){$t+=($p[1]-$p[0])/1e7};[pscustomobject]@{N=(Get-UsAppName $_.Name);S=$t}} | Sort-Object S -Descending | Select-Object -First 4)
        $topSites=@($siteMerged.Keys | ForEach-Object {[pscustomobject]@{N=$_;S=(Get-UsOverlapSeconds $siteMerged[$_] $a $b)}} | Where-Object {$_.S -gt 0} | Sort-Object S -Descending | Select-Object -First 4)
        $pages=@($userVisits | Where-Object {$_.Time -ge $a -and $_.Time -lt $b})
        $match=$null;$matchSec=0.0
        $kw=@(([string]$c.Expected) -split '[;,]' | ForEach-Object {$_.Trim().ToLowerInvariant()} | Where-Object {$_})
        if($kw.Count){
            $hitSlots=@($focus | Where-Object {$_.End -gt $a -and $_.Start -lt $b} | Where-Object {$app=(Get-UsAppName $_.App).ToLowerInvariant();@($kw | Where-Object {$app -like ('*'+$_+'*')}).Count})
            $hitSites=@($siteMerged.Keys | Where-Object {$st=$_;@($kw | Where-Object {$st -like ('*'+$_+'*')}).Count} | ForEach-Object {$siteSlots[$_].ToArray()})
            $hm=Merge-UsIntervals (@($hitSlots)+@($hitSites)) $a $b;foreach($p in $hm){$matchSec+=($p[1]-$p[0])/1e7}
            $on=Get-UsOverlapSeconds $mFocus $a $b
            $match=if($on -gt 0){[Math]::Round(100*$matchSec/$on)}else{0}
        }
        $claimRows.Add([pscustomobject]@{Start=$a;End=$b;Claim=$c.Activity;Expected=([string]$c.Expected);Minutes=[Math]::Round($len/60);InputSeconds=$inp;OnScreenSeconds=(Get-UsOverlapSeconds $mFocus $a $b);InternetSeconds=$web;NonWorkSiteSeconds=$nw;AsleepOffSeconds=$slp;LockedSeconds=$lck
            TopPrograms=(($topApps | ForEach-Object {$_.N+' '+(Format-UsMin $_.S)}) -join '; ');TopSites=(($topSites | ForEach-Object {$_.N+' '+(Format-UsMin $_.S)}) -join '; ');PagesOpened=$pages.Count;ExpectedMatchPercent=$match;ExpectedMatchSeconds=$matchSec})
    }
    # Chronological timeline (events, program sessions, pages opened by the user).
    $tl=New-Object 'System.Collections.Generic.List[object]'
    foreach($e in @($Session.Events | Where-Object {$_.Time -ge $From -and $_.Time -lt $To})){$tl.Add([pscustomobject]@{Time=$e.Time;End=$null;Type='Computer';What=$e.State;Detail=$e.Detail;Source=$e.Source})}
    foreach($s in $sessions){$tl.Add([pscustomobject]@{Time=$s.Start;End=$s.End;Type='Program on screen';What=$s.App;Detail=(Format-UsMin ($s.End-$s.Start).TotalSeconds);Source='SRUM app timeline'})}
    foreach($v in @($userVisits | Where-Object {$_.Time -ge $From -and $_.Time -lt $To})){$tl.Add([pscustomobject]@{Time=$v.Time;End=$null;Type='Web page';What=$v.Site;Detail=($v.How+$(if($v.Search){' | search: "'+$v.Search+'"'}else{''})+' | '+$v.Title+$(if($v.FromSite -and $v.Clicked){' | from '+$v.FromSite}else{''}));Source=('History '+$v.Browser)})}
    [pscustomobject]@{From=$From;To=$To;Days=$days.ToArray();Hours=$hours.ToArray();Apps=@($apps.ToArray() | Sort-Object OnScreenSeconds -Descending);Sites=@($sites.ToArray() | Sort-Object OnScreenSeconds,Visits -Descending);Categories=$catSec;Claims=$claimRows.ToArray();Timeline=@($tl.ToArray() | Sort-Object Time);Sessions=$sessions.ToArray();Spans=$spans.ToArray()
        Totals=[pscustomobject]@{InputSeconds=(Get-UsOverlapSeconds $mInput $From $To);OnScreenSeconds=(Get-UsOverlapSeconds $mFocus $From $To);InternetSeconds=(Get-UsOverlapSeconds $mWeb $From $To);WorkSiteSeconds=(Get-UsOverlapSeconds $mWorkSite $From $To);NonWorkSiteSeconds=(Get-UsOverlapSeconds $mNonWork $From $To);PagesOpened=@($userVisits | Where-Object {$_.Time -ge $From -and $_.Time -lt $To}).Count;ClickedLinks=@($userVisits | Where-Object {$_.Clicked -and $_.Time -ge $From -and $_.Time -lt $To}).Count}
        Merged=[pscustomobject]@{Input=$mInput;Focus=$mFocus;Web=$mWeb;Asleep=$mAsleep;Locked=$mLocked;NonWork=$mNonWork;WorkSite=$mWorkSite}}
}
