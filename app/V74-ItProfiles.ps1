#requires -Version 5.1
# traceCORE 7.4 - IT profiles: the tools a client's own IT runs, so they are marked "Your IT" and an attacker's copy
# of the same product still stands out.
#   itcatalog\catalog.json      public app catalog (how to recognise each tool, where its instance details live)
#   itcatalog\elemental.json    internal edition only: Elemental's extra apps and the Elemental MSP profile
#   definitions\itcatalog\      newer catalog downloaded from the public repository (used when newer)
#   config\it-profiles.json     profiles made on this drive and the first-launch choice (never exported)
#   Cases\clients.json          each client's ItProfiles (ids); no ids = the default profiles
# Matching: Match=instance tools are yours only when every recorded instance value matches what was seen;
# a tool with no recorded values never matches. Match=publisher tools are yours when signed by a listed publisher.
# Match=never tools (Quick Assist) are never yours. Detection reads this PC only: registry, services and file
# signatures. Nothing is installed or changed.

Set-StrictMode -Version 2.0

function Get-TcItHere {if($script:TcCasesHere){return $script:TcCasesHere};return (Split-Path -Parent $PSCommandPath)}
function Get-TcItConfigPath {return (Join-Path (Join-Path (Get-TcItHere) 'config') 'it-profiles.json')}
function Read-TcItJson {param([string]$Path) if(-not (Test-Path -LiteralPath $Path)){return $null};$t=[IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8);if(-not $t.Trim()){return $null};return ($t | ConvertFrom-Json)}
function Get-TcItList {param($V) if($null -eq $V){return @()};return @($V | ForEach-Object {$_})}
function Get-TcItP {param($O,[string]$N,$D=$null) if($null -ne $O -and $O.PSObject.Properties[$N] -and $null -ne $O.$N){return $O.$N};return $D}

# ---------------------------------------------------------------- catalog (public + downloaded + Elemental)
function Get-TcItCatalog {
    $here=Get-TcItHere
    $base=Read-TcItJson (Join-Path $here 'itcatalog\catalog.json')
    $dl=Read-TcItJson (Join-Path $here 'definitions\itcatalog\catalog.json')
    $pub=$base;if($null -ne $dl -and [string]$dl.Version -gt [string](Get-TcItP $base 'Version' '')){$pub=$dl}
    $el=Read-TcItJson (Join-Path $here 'itcatalog\elemental.json')
    $eldl=Read-TcItJson (Join-Path $here 'definitions\itcatalog\elemental.json')   # 7.4: downloaded by a signed-in internal drive
    if($null -ne $eldl -and ($null -eq $el -or [string](Get-TcItP $eldl 'Version' '') -ge [string](Get-TcItP $el 'Version' ''))){$el=$eldl}
    $apps=@{};$order=New-Object 'System.Collections.Generic.List[string]'
    foreach($layer in @($pub,$el)){if($null -eq $layer){continue};foreach($a in (Get-TcItList $layer.Apps)){if(-not $apps.ContainsKey([string]$a.Id)){$order.Add([string]$a.Id)};$apps[[string]$a.Id]=$a}}
    return [pscustomobject]@{Apps=@($order | ForEach-Object {$apps[$_]});ById=$apps;Version=[string](Get-TcItP $pub 'Version' '');Source=$(if($pub -eq $dl){'downloaded'}else{'built in'});ElementalVersion=$(if($null -ne $el){[string]$el.Version}else{''});ElementalProfiles=@(Get-TcItList (Get-TcItP $el 'Profiles' @()))}
}

# ---------------------------------------------------------------- profiles
function Read-TcItConfig {$c=Read-TcItJson (Get-TcItConfigPath);if($null -eq $c){$c=[pscustomobject]@{Profiles=@();Dismissed=$false;DefaultId=''}};return $c}
function Save-TcItConfig {param($C) $p=Get-TcItConfigPath;$d=Split-Path -Parent $p;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Force -Path $d)};[IO.File]::WriteAllText($p,(ConvertTo-Json -InputObject $C -Depth 10),(New-Object Text.UTF8Encoding $false))}
function Get-TcItProfiles {
    # Every profile this drive knows: the Elemental ones (read only, from the private pack) and the drive's own.
    $cat=Get-TcItCatalog;$cfg=Read-TcItConfig;$out=New-Object 'System.Collections.Generic.List[object]'
    foreach($p in $cat.ElementalProfiles){$out.Add([pscustomobject]@{Id=[string]$p.Id;Name=[string]$p.Name;Kind=[string]$p.Kind;Source='elemental';Version=$cat.ElementalVersion;Tools=@(Get-TcItList $p.Tools);Default=$false})}
    foreach($p in (Get-TcItList $cfg.Profiles)){$out.Add([pscustomobject]@{Id=[string]$p.Id;Name=[string]$p.Name;Kind=[string]$p.Kind;Source='drive';Version=[string](Get-TcItP $p 'Saved' '');Tools=@(Get-TcItList $p.Tools);Default=$false})}
    $def=[string](Get-TcItP $cfg 'DefaultId' '')
    if(-not $def){$e=@($out | Where-Object {$_.Source -eq 'elemental'});if($e.Count){$def=$e[0].Id}elseif($out.Count){$def=$out[0].Id}}
    foreach($p in $out){$p.Default=([string]$p.Id -eq $def)}
    return $out.ToArray()
}
function Get-TcClientItProfiles {
    # The profiles that apply to a client: its own list, or the default when it has none.
    param([string]$ClientId)
    $all=@(Get-TcItProfiles);$ids=@()
    if($ClientId -and (Get-Command Get-TcClients -ErrorAction SilentlyContinue)){$c=@(Get-TcClients | Where-Object {[string]$_.Id -eq $ClientId});if($c.Count){$ids=@(Get-TcItList (Get-TcItP $c[0] 'ItProfiles' @()) | ForEach-Object {[string]$_})}}
    if($ids.Count){return @($all | Where-Object {$ids -contains [string]$_.Id})}
    return @($all | Where-Object {$_.Default})
}

# ---------------------------------------------------------------- matching
function Test-TcItToolMatch {
    # -> 'yours' | 'not-yours' (same product, other instance or publisher) | 'not-set' (instance values missing)
    param($App,$Tool,$Seen)
    $m=[string]$App.Match
    if($m -eq 'never'){return 'not-yours'}
    if($m -eq 'publisher'){$pub=[string](Get-TcItP $Seen 'Publisher' '');if($pub -and @(Get-TcItList $App.Publishers | Where-Object {$pub -eq [string]$_}).Count){return 'yours'};return 'not-yours'}
    $vals=Get-TcItP $Tool 'Values' $null;$keys=@();if($null -ne $vals){$keys=@($vals.PSObject.Properties | Where-Object {[string]$_.Value} | ForEach-Object {$_.Name})}
    if(-not $keys.Count){return 'not-set'}
    foreach($k in $keys){$want=([string]$vals.$k).Trim().ToLowerInvariant();$got=([string](Get-TcItP (Get-TcItP $Seen 'Values' $null) $k '')).Trim().ToLowerInvariant();if($want -ne $got){return 'not-yours'}}
    $pubs=@(Get-TcItList $App.Publishers);$sp=[string](Get-TcItP $Seen 'Publisher' '')
    if($sp -and $pubs.Count -and -not @($pubs | Where-Object {$sp -eq [string]$_}).Count){return 'not-yours'}
    return 'yours'
}
function Get-TcItVerdict {
    # One observed tool (App id + Values + Publisher) against the client's profiles.
    # -> Status yours|not-yours|unknown, Profile (name), Text for the report
    param([string]$ClientId,$Seen)
    $cat=Get-TcItCatalog;$app=$cat.ById[[string]$Seen.App]
    if($null -eq $app){return [pscustomobject]@{Status='unknown';Profile='';Text='Not in the IT catalog.'}}
    if([string]$app.Match -eq 'never'){return [pscustomobject]@{Status='not-yours';Profile='';Text=([string]$app.Name+' is built into Windows and is never marked as your IT.')}}
    $had=$false;$unset=''
    foreach($p in (Get-TcClientItProfiles $ClientId)){foreach($t in (Get-TcItList $p.Tools)){if([string]$t.App -ne [string]$app.Id){continue}
        $r=Test-TcItToolMatch $app $t $Seen;if($r -eq 'yours'){return [pscustomobject]@{Status='yours';Profile=[string]$p.Name;Text=('Your IT: '+[string]$p.Name)}}
        if($r -eq 'not-set'){$unset=[string]$p.Name}else{$had=$true}}}
    if($had){return [pscustomobject]@{Status='not-yours';Profile='';Text=('Same product as your IT, not your instance: '+[string]$app.Name)}}
    if($unset){return [pscustomobject]@{Status='unknown';Profile=$unset;Text=([string]$app.Name+' is in '+$unset+' but its instance is not recorded yet. Detect it on a PC you manage.')}}
    return [pscustomobject]@{Status='unknown';Profile='';Text=([string]$app.Name+' is not in this client''s IT profiles.')}
}

# ---------------------------------------------------------------- detection on this PC (read only)
function Get-TcItRegValue {param([string]$Path,[string]$Name) try{$v=Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop;return [string]$v.$Name}catch{return ''}}
function Get-TcItSigner {
    param([string]$File)
    if(-not $File -or -not (Test-Path -LiteralPath $File)){return ''}
    try{$s=Get-AuthenticodeSignature -LiteralPath $File -ErrorAction Stop;if($s.Status -ne 'Valid' -or $null -eq $s.SignerCertificate){return ''};if($s.SignerCertificate.Subject -match 'O="?([^",]+)'){return $Matches[1].Trim()};return ''}catch{return ''}
}
function Find-TcItProgram {
    param([string[]]$Names)
    $roots=@($env:ProgramFiles,${env:ProgramFiles(x86)},$env:LOCALAPPDATA,(Join-Path $env:ProgramFiles 'WindowsApps')) | Where-Object {$_ -and (Test-Path -LiteralPath $_)}
    $known=@{'msedge.exe'='Microsoft\Edge\Application';'chrome.exe'='Google\Chrome\Application';'firefox.exe'='Mozilla Firefox';'vmware.exe'='VMware\VMware Workstation';'OneDrive.exe'='Microsoft\OneDrive';'SelfService.exe'='Citrix\ICA Client\SelfServicePlugin';'vmware-view.exe'='VMware\VMware Horizon View Client';'Zoom.exe'='Zoom\bin'}
    foreach($n in $Names){foreach($r in $roots){if($known.ContainsKey($n)){$f=Join-Path (Join-Path $r $known[$n]) $n;if(Test-Path -LiteralPath $f){return $f}}}}
    return ''
}
function Invoke-TcItDetectApp {
    # -> $null when not found, else App, Found (text), Publisher, Values (hashtable)
    param($App)
    $id=[string]$App.Id;$vals=[ordered]@{};$pub='';$found=''
    switch($id){
        'screenconnect'{
            foreach($s in @(Get-CimInstance Win32_Service -Filter "Name LIKE 'ScreenConnect Client (%'" -ErrorAction SilentlyContinue)){
                $found=('service '+$s.Name);if($s.Name -match '\(([0-9a-fA-F]{8,})\)'){$vals['Thumbprint']=$Matches[1].ToLowerInvariant()}
                if([string]$s.PathName -match '[?&]h=([^&"\s]+)'){$vals['RelayHost']=$Matches[1].ToLowerInvariant()}
                $exe=([string]$s.PathName -replace '^"([^"]+)".*$','$1');$pub=Get-TcItSigner $exe;break
            }
        }
        'mde'{$o=Get-TcItRegValue 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' 'OrgId';if($o){$vals['OrgId']=$o.ToLowerInvariant();$found='onboarded';$pub='Microsoft Corporation'}}
        'entra'{
            $k='HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo'
            if(Test-Path -LiteralPath $k){foreach($j in @(Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue)){$t=Get-TcItRegValue $j.PSPath 'TenantId';if($t){$vals['TenantId']=$t.ToLowerInvariant();$found='this PC is Entra joined';$pub='Microsoft Corporation'
                $n=Get-TcItRegValue ('HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\TenantInfo\'+$t) 'DisplayName';if($n){$vals['TenantName']=$n};break}}}
        }
        'intune'{
            if(Get-Service -Name 'IntuneManagementExtension' -ErrorAction SilentlyContinue){$found='service IntuneManagementExtension';$pub='Microsoft Corporation'}
            $k='HKLM:\SOFTWARE\Microsoft\Enrollments';if(Test-Path -LiteralPath $k){foreach($e in @(Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue)){$t=Get-TcItRegValue $e.PSPath 'AADTenantID';if($t){$vals['TenantId']=$t.ToLowerInvariant();if(-not $found){$found='enrolled'};break}}}
        }
        'onedrive'{$t=Get-TcItRegValue 'HKCU:\Software\Microsoft\OneDrive\Accounts\Business1' 'ConfiguredTenantId';if($t){$vals['TenantId']=$t.ToLowerInvariant();$found='signed in to a work account';$pub='Microsoft Corporation'}}
        'teamviewer'{$g=Get-TcItRegValue 'HKLM:\SOFTWARE\TeamViewer' 'ClientID';if($g){$found=('installed, ID '+$g);$pub='TeamViewer Germany GmbH'}}
        'anydesk'{$f=Join-Path $env:ProgramData 'AnyDesk\system.conf';if(Test-Path -LiteralPath $f){$found='installed';foreach($l in [IO.File]::ReadAllLines($f)){if($l -match '^ad\.anynet\.id=(\d+)'){$found=('installed, ID '+$Matches[1])}}}}
        'citrix'{
            foreach($k in @('HKCU:\Software\Citrix\Dazzle\Sites','HKCU:\Software\Citrix\Receiver\SR\Store')){if(-not (Test-Path -LiteralPath $k)){continue}
                foreach($x in @(Get-ChildItem -LiteralPath $k -Recurse -ErrorAction SilentlyContinue | Select-Object -First 40)){foreach($pn in @('Addr','ServiceRecordId','Url','URL')){$v=Get-TcItRegValue $x.PSPath $pn;if($v -match '^https?://'){$vals['StoreUrl']=$v;$found='1 store';break}};if($vals.Contains('StoreUrl')){break}}}
            if(-not $found){$f=Find-TcItProgram @('SelfService.exe');if($f){$found='installed, no store found';$pub=Get-TcItSigner $f}}
        }
        default{
            foreach($sv in (Get-TcItList $App.Services)){$s=@(Get-CimInstance Win32_Service -Filter ("Name LIKE '"+(([string]$sv) -replace '\*','%')+"'") -ErrorAction SilentlyContinue);if($s.Count){$found=('service '+$s[0].Name);$exe=([string]$s[0].PathName -replace '^"([^"]+)".*$','$1');$pub=Get-TcItSigner $exe;break}}
            if(-not $found){$f=Find-TcItProgram @(Get-TcItList $App.Programs | ForEach-Object {[string]$_});if($f){$pub=Get-TcItSigner $f;$found=$(if($pub){'signed by '+$pub}else{'installed'})}}
        }
    }
    if(-not $found){return $null}
    return [pscustomobject]@{App=$id;Found=$found;Publisher=$pub;Values=[pscustomobject]$vals}
}

# ---------------------------------------------------------------- commands
function Get-UiItProfiles {
    $cat=Get-TcItCatalog;$cfg=Read-TcItConfig
    $clients=@();if(Get-Command Get-TcClients -ErrorAction SilentlyContinue){$clients=@(Get-TcClients)}
    $profiles=@(Get-TcItProfiles | ForEach-Object {$p=$_
        $used=@($clients | Where-Object {$ids=@(Get-TcItList (Get-TcItP $_ 'ItProfiles' @()) | ForEach-Object {[string]$_});($ids.Count -and $ids -contains [string]$p.Id) -or (-not $ids.Count -and $p.Default)} | ForEach-Object {[string]$_.Name})
        [pscustomobject]@{Id=$p.Id;Name=$p.Name;Kind=$p.Kind;Source=$p.Source;Version=$p.Version;Default=$p.Default;Tools=@($p.Tools);UsedBy=$used}})
    $show=(-not [bool](Get-TcItP $cfg 'Dismissed' $false)) -and -not @(Get-TcItList $cfg.Profiles).Count
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Profiles=$profiles;Catalog=@($cat.Apps);CatalogVersion=$cat.Version;CatalogSource=$cat.Source;ElementalVersion=$cat.ElementalVersion;FirstRun=$show;Computer=$env:COMPUTERNAME}) -Depth 10)}
}
function Invoke-UiItDetect {
    # Looks on this PC for the chosen apps (read only).
    param($A)
    $cat=Get-TcItCatalog;$ids=@(Get-TcItList (Get-TcItP $A 'Apps' @()) | ForEach-Object {[string]$_})
    $out=foreach($id in $ids){$app=$cat.ById[$id];if($null -eq $app){continue}
        $r=$null;try{$r=Invoke-TcItDetectApp $app}catch{}
        if($null -eq $r){[pscustomobject]@{App=$id;Name=[string]$app.Name;Match=[string]$app.Match;Found=$false;State='Not found on this PC';Publisher='';Values=[pscustomobject]@{};Fields=@(Get-TcItList $app.Fields)}}
        else{[pscustomobject]@{App=$id;Name=[string]$app.Name;Match=[string]$app.Match;Found=$true;State=('Found - '+$r.Found);Publisher=$r.Publisher;Values=$r.Values;Fields=@(Get-TcItList $app.Fields)}}}
    return [pscustomobject]@{Json=(ConvertTo-Json -InputObject ([pscustomobject]@{Computer=$env:COMPUTERNAME;Items=@($out)}) -Depth 8)}
}
function Invoke-UiItSave {
    # Creates or replaces a profile made on this drive. Elemental profiles cannot be changed here.
    param($A)
    $cfg=Read-TcItConfig;$cat=Get-TcItCatalog
    $name=([string](Get-TcItP $A 'Name' '')).Trim();if(-not $name){throw 'Give the profile a name.'}
    $id=[string](Get-TcItP $A 'Id' '')
    if($id -and @(Get-TcItProfiles | Where-Object {$_.Id -eq $id -and $_.Source -eq 'elemental'}).Count){throw 'The Elemental profile comes from the private repository and cannot be changed on a drive.'}
    $tools=New-Object 'System.Collections.Generic.List[object]'
    foreach($t in (Get-TcItList (Get-TcItP $A 'Tools' @()))){
        $app=$cat.ById[[string]$t.App];if($null -eq $app){throw ('Unknown app: '+[string]$t.App)};if([string]$app.Match -eq 'never'){throw ([string]$app.Name+' can never be marked as your IT.')}
        $vals=[ordered]@{};$tv=Get-TcItP $t 'Values' $null
        if($null -ne $tv){foreach($f in (Get-TcItList $app.Fields)){$v=([string](Get-TcItP $tv ([string]$f.Key) '')).Trim();if($v){$vals[[string]$f.Key]=$v}}}
        $tools.Add([pscustomobject]@{App=[string]$app.Id;Values=[pscustomobject]$vals;Source=([string](Get-TcItP $t 'Source' 'Typed in'));Added=(Get-Date).ToString('yyyy-MM-dd HH:mm')})
    }
    $list=New-Object 'System.Collections.Generic.List[object]';$found=$false
    if(-not $id){$id=($name -replace '[^A-Za-z0-9]+','-').Trim('-').ToLowerInvariant();if(-not $id){$id='profile'};$b=$id;$i=1;while(@(Get-TcItProfiles | Where-Object {$_.Id -eq $id}).Count){$i++;$id=$b+'-'+$i}}
    $p=[pscustomobject]@{Id=$id;Name=$name;Kind=([string](Get-TcItP $A 'Kind' 'MSP'));Tools=$tools.ToArray();Saved=(Get-Date).ToString('yyyy-MM-dd HH:mm');SavedBy=$(try{[Security.Principal.WindowsIdentity]::GetCurrent().Name}catch{[Environment]::UserName})}
    foreach($x in (Get-TcItList $cfg.Profiles)){if([string]$x.Id -eq $id){$list.Add($p);$found=$true}else{$list.Add($x)}};if(-not $found){$list.Add($p)}
    $cfg | Add-Member -NotePropertyName Profiles -NotePropertyValue $list.ToArray() -Force
    if([bool](Get-TcItP $A 'MakeDefault' $false)){$cfg | Add-Member -NotePropertyName DefaultId -NotePropertyValue $id -Force}
    $cfg | Add-Member -NotePropertyName Dismissed -NotePropertyValue $true -Force
    Save-TcItConfig $cfg
    return (Get-UiItProfiles)
}
function Invoke-UiItDismiss {$cfg=Read-TcItConfig;$cfg | Add-Member -NotePropertyName Dismissed -NotePropertyValue $true -Force;Save-TcItConfig $cfg;return (Get-UiItProfiles)}
function Invoke-UiItSetDefault {param($A) $cfg=Read-TcItConfig;$cfg | Add-Member -NotePropertyName DefaultId -NotePropertyValue ([string]$A.Id) -Force;Save-TcItConfig $cfg;return (Get-UiItProfiles)}
function Invoke-UiItAssign {
    # The IT profiles that apply to one client (empty = the default).
    param($A)
    $cid=[string]$A.ClientId;$ids=@(Get-TcItList (Get-TcItP $A 'Ids' @()) | ForEach-Object {[string]$_})
    $known=@(Get-TcItProfiles | ForEach-Object {[string]$_.Id});foreach($i in $ids){if($known -notcontains $i){throw ('Unknown IT profile: '+$i)}}
    $cl=@(Get-TcClients);$hit=$false
    foreach($c in $cl){if([string]$c.Id -eq $cid){$c | Add-Member -NotePropertyName ItProfiles -NotePropertyValue $ids -Force;$hit=$true}}
    if(-not $hit){throw 'Client not found.'}
    Save-TcClients $cl
    return (Get-UiItProfiles)
}
function Invoke-UiItExport {
    # Writes one profile as a file for the Elemental pack (to be added to the private repository).
    param($A)
    $p=@(Get-TcItProfiles | Where-Object {$_.Id -eq [string]$A.Id});if(-not $p.Count){throw 'Profile not found.'}
    $root=$(if($env:RAR_DATA -and (Test-Path -LiteralPath $env:RAR_DATA)){$env:RAR_DATA}else{Get-TcItHere})
    $d=Join-Path $root 'Reports\_it-profiles';[void](New-Item -ItemType Directory -Force -Path $d)
    $f=Join-Path $d ('it-profile_'+$p[0].Id+'_'+(Get-Date).ToString('yyyyMMdd-HHmm')+'.json')
    [IO.File]::WriteAllText($f,(ConvertTo-Json -InputObject ([pscustomobject]@{Kind='traceCORE IT profile';Profile=$p[0]}) -Depth 8),(New-Object Text.UTF8Encoding $false))
    return [pscustomobject]@{Path=$f}
}
function Invoke-UiItCatalogUpdate {
    # Downloads the public catalog from the public repository; kept only when it is valid and newer.
    # 7.4: taken from the newest signed release (update.json lists it with its SHA-256) whenever this build has the
    # update key and a signed release exists; a bad signature or a mismatching download is refused. Before the first
    # signed release, the copy in the public repository is used and the result says it was not signed.
    $url='https://raw.githubusercontent.com/jmorgan895/traceCORE/main/app/itcatalog/catalog.json'
    $d=Join-Path (Get-TcItHere) 'definitions\itcatalog';[void](New-Item -ItemType Directory -Force -Path $d)
    $tmp=Join-Path $d 'catalog.json.new';$signed=$false;$note=''
    $haveKey=$false;if(Get-Command Get-TcUpdateKeyInfo -ErrorAction SilentlyContinue){$haveKey=(Get-TcUpdateKeyInfo).Present}
    if($haveKey){
        $r=Invoke-TcMailEngine -Arguments @('part-fetch','--repo','jmorgan895/traceCORE','--id','itcatalog','--out',$tmp) -TimeoutSec 60 | ConvertFrom-Json
        if($r.Ok){$signed=$true;$note=('Signed by Elemental Enterprise ('+[string]$r.KeyId+'), release '+[string]$r.Release)}
        elseif([string]$r.Signed -eq 'bad' -or [string]$r.Signed -eq 'ok'){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue;throw ('Catalog update refused: '+[string]$r.Message)}
        else{$note='No signed release yet: taken from the public repository, not signed.'}
    }else{$note='This build has no update key: taken from the public repository, not signed.'}
    if(-not $signed){try{[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12;Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop}catch{throw ('Could not download the catalog: '+$_.Exception.Message)}}
    $j=$null;try{$j=Read-TcItJson $tmp}catch{}
    if($null -eq $j -or [string]$j.Kind -ne 'traceCORE IT app catalog' -or [string]$j.Layer -ne 'public' -or -not @(Get-TcItList $j.Apps).Count){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue;throw 'The downloaded catalog is not valid; the current one is kept.'}
    $cur=Get-TcItCatalog
    if([string]$j.Version -le $cur.Version){Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue;return [pscustomobject]@{Updated=$false;Version=$cur.Version;Signed=$signed;Note=$note}}
    Move-Item -LiteralPath $tmp -Destination (Join-Path $d 'catalog.json') -Force
    return [pscustomobject]@{Updated=$true;Version=[string]$j.Version;Signed=$signed;Note=$note}
}
