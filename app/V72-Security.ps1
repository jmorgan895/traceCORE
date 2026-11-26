# traceCORE 7.2 - security software on this computer (or on an offline Windows disk).
# One module used by the IT health check, the offline examination, the incident trace and the case timeline.
#  - Live: every product Windows Security Center has registered (antivirus, anti-spyware, firewall): on/off,
#    up to date, its program and that program's signature. Falls back to services and installed programs when
#    Security Center is not there (Windows Server).
#  - Offline: installed programs, services and folders from the disk's registry copies and Program Files.
#  - History: Security Center state changes (Application log), Defender protection switched off/on and settings
#    changes (Defender Operational log), security services stopped, disabled or installed (System log).
#    Works on the live logs or on .evtx copies from an offline disk.
# Read-only. Nothing is changed and no product is contacted.

$script:TcSecCat=$null
$script:TcSecTypes=@(
    @('AntiVirusProduct','Antivirus'),
    @('AntiSpywareProduct','Anti-spyware'),
    @('FirewallProduct','Firewall')
)
$script:TcSecStateWords=@{
    'SECURITY_PRODUCT_STATE_ON'='turned on'
    'SECURITY_PRODUCT_STATE_OFF'='turned off'
    'SECURITY_PRODUCT_STATE_SNOOZED'='paused (snoozed)'
    'SECURITY_PRODUCT_STATE_EXPIRED'='subscription expired'
}

function Get-TcSecProp {param($O,[string]$Name,$Default=$null) if($null -ne $O -and $O.PSObject.Properties[$Name] -and $null -ne $O.$Name){return $O.$Name};return $Default}

function Get-TcSecCatalog {
    # addons\security-products.json, cached. Missing or broken file -> Defender only.
    param([string]$Root='')
    if($script:TcSecCat){return $script:TcSecCat}
    if(-not $Root){$Root=if($env:RAR_ROOT){$env:RAR_ROOT}else{$PSScriptRoot}}
    $p=Join-Path $Root 'addons\security-products.json'
    $list=@()
    try{$list=@((Get-Content -LiteralPath $p -Raw -ErrorAction Stop | ConvertFrom-Json).products)}catch{}
    if(-not $list.Count){$list=@([pscustomobject]@{id='defender';name='Microsoft Defender Antivirus';maker='Microsoft';match='Windows Defender|Microsoft Defender';services='^(WinDefend|Sense)$';folders=@();isDefender=$true;alongsideDefender=$true})}
    $script:TcSecCat=$list
    return $list
}
function Find-TcSecProduct {
    # Catalogue entry whose 'match' or 'services' fits the text, or $null.
    param([string]$Text,[string]$Service='')
    foreach($c in (Get-TcSecCatalog)){
        if($Text -and [string]$c.match -and $Text -match ('(?i)'+[string]$c.match)){return $c}
        if($Service -and [string]$c.services -and $Service -match ('(?i)'+[string]$c.services)){return $c}
    }
    return $null
}

function ConvertFrom-TcSecState {
    # Security Center productState: 3 bytes as hex. Byte 2 = scanner (10/11 on, 00/01 off, 20/21 snoozed, 30/31 expired);
    # byte 3 = definitions (00 up to date, 10 out of date). Same decoding the 7.0 health check used.
    param([int]$State)
    $hex='{0:X6}' -f $State
    $scan=$hex.Substring(2,2);$sig=$hex.Substring(4,2)
    $on=($scan -in @('10','11'))
    $mode=switch($scan){{$_ -in '10','11'}{'On'} {$_ -in '20','21'}{'Paused (snoozed)'} {$_ -in '30','31'}{'Expired'} default{'Off'}}
    [pscustomobject]@{Hex=$hex;On=$on;Mode=$mode;UpToDate=($sig -eq '00')}
}

function Get-TcSecSignature {
    # Signature of the program Security Center points at. Status: Valid, NotSigned, HashMismatch, Missing, Unknown.
    param([string]$Path)
    $r=[pscustomobject]@{Path='';Status='Unknown';Signer=''}
    if(-not $Path){return $r}
    $p=[Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
    if($p -match '^(.+?\.exe)\b'){$p=$Matches[1]}
    $r.Path=$p
    if(-not (Test-Path -LiteralPath $p)){$r.Status='Missing';return $r}
    try{
        $s=Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        $r.Status=[string]$s.Status
        if($s.SignerCertificate){$r.Signer=(([string]$s.SignerCertificate.Subject) -replace '^.*?CN=("?)([^,"]+)\1.*$','$2')}
    }catch{$r.Status='Unknown'}
    return $r
}

function Get-TcSecurityCenter {
    # Live: every product registered with Windows Security Center. Available=$false on Windows Server / no WMI.
    $res=[pscustomobject]@{Available=$false;Reason='';Products=@()}
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($t in $script:TcSecTypes){
        try{
            foreach($p in @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName $t[0] -ErrorAction Stop)){
                $res.Available=$true
                $st=ConvertFrom-TcSecState ([int](Get-TcSecProp $p 'productState' 0))
                $exe=[string](Get-TcSecProp $p 'pathToSignedReportingExe' '');if(-not $exe){$exe=[string](Get-TcSecProp $p 'pathToSignedProductExe' '')}
                $sig=Get-TcSecSignature $exe
                $name=[string](Get-TcSecProp $p 'displayName' '')
                $cat=Find-TcSecProduct $name
                $out.Add([pscustomobject]@{
                    Type=$t[1];Name=$name;Registered=$true;On=$st.On;Mode=$st.Mode
                    UpToDate=$(if($t[1] -eq 'Firewall'){$null}else{$st.UpToDate});State=$st.Hex
                    Updated=[string](Get-TcSecProp $p 'timestamp' '');Program=$sig.Path;Signature=$sig.Status;Signer=$sig.Signer
                    CatalogId=$(if($cat){[string]$cat.id}else{''});IsDefender=[bool]($cat -and (Get-TcSecProp $cat 'isDefender' $false))
                    AlongsideDefender=[bool]($cat -and (Get-TcSecProp $cat 'alongsideDefender' $false));Source='Windows Security Center'
                })
            }
            $res.Available=$true
        }catch{
            if(-not $res.Reason){$res.Reason=$(if([string]$_.Exception.Message -match '(?i)invalid namespace|not found|0x8004100E'){'Windows Security Center is not on this edition of Windows (for example Windows Server).'}else{'Windows Security Center could not be read: '+$_.Exception.Message})}
        }
    }
    if($res.Available){$res.Reason=''}
    $res.Products=$out.ToArray()
    return $res
}

function Get-TcSecInstalled {
    # Security software found from services and installed programs (live, or offline with -Software/-Services hive paths
    # and -Volume for folders). One row per catalogue product found.
    param([string]$SoftwareKey='HKLM:\SOFTWARE',[string]$ServicesKey='HKLM:\SYSTEM\CurrentControlSet\Services',[string]$Volume='',[switch]$Live)
    $found=@{}
    $note={param($c,[string]$what,[string]$value)
        $id=[string]$c.id
        if(-not $found.ContainsKey($id)){$found[$id]=[pscustomobject]@{CatalogId=$id;Name=[string]$c.name;Maker=[string]$c.maker;Programs=@();Services=@();Folders=@();Running=$false;ServiceDisabled=$false;IsDefender=[bool](Get-TcSecProp $c 'isDefender' $false);AlongsideDefender=[bool](Get-TcSecProp $c 'alongsideDefender' $false)}}
        $f=$found[$id];$f.$what=@($f.$what)+@($value)
    }
    foreach($k in @(($SoftwareKey+'\Microsoft\Windows\CurrentVersion\Uninstall'),($SoftwareKey+'\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'))){
        try{foreach($x in @(Get-ChildItem -LiteralPath $k -ErrorAction Stop)){
            $dn=[string](Get-TcSecProp (Get-ItemProperty -LiteralPath $x.PSPath -ErrorAction SilentlyContinue) 'DisplayName' '')
            if(-not $dn){continue}
            $c=Find-TcSecProduct $dn;if($c){& $note $c 'Programs' $dn}
        }}catch{}
    }
    try{foreach($x in @(Get-ChildItem -LiteralPath $ServicesKey -ErrorAction Stop)){
        $c=Find-TcSecProduct '' $x.PSChildName;if(-not $c){continue}
        $start=[int](Get-TcSecProp (Get-ItemProperty -LiteralPath $x.PSPath -ErrorAction SilentlyContinue) 'Start' 3)
        $mode=switch($start){0{'Boot'}1{'System'}2{'Automatic'}3{'Manual'}4{'Disabled'}default{[string]$start}}
        & $note $c 'Services' ($x.PSChildName+' ('+$mode+')')
        if($start -eq 4 -and $x.PSChildName -notmatch '(?i)^Sense$|^MDCoreSvc$'){$found[[string]$c.id].ServiceDisabled=$true}
    }}catch{}
    if($Live){
        try{foreach($s in @(Get-CimInstance Win32_Service -ErrorAction Stop)){$c=Find-TcSecProduct '' ([string]$s.Name);if($c -and $found.ContainsKey([string]$c.id) -and [string]$s.State -eq 'Running'){$found[[string]$c.id].Running=$true}}}catch{}
    }
    if($Volume){
        foreach($c in (Get-TcSecCatalog)){foreach($d in @(Get-TcSecProp $c 'folders' @())){$p=Join-Path $Volume ([string]$d);if(Test-Path -LiteralPath $p){& $note $c 'Folders' ([string]$d)}}}
    }
    return @($found.Values)
}

function Get-TcSecurityProducts {
    # Live inventory: Security Center products, plus security software that is installed but not registered.
    $sc=Get-TcSecurityCenter
    $inst=@(Get-TcSecInstalled -Live -Volume $env:SystemDrive)
    $prods=New-Object 'System.Collections.Generic.List[object]'
    foreach($p in @($sc.Products)){$prods.Add($p)}
    foreach($i in $inst){
        if(@($sc.Products | Where-Object {$_.CatalogId -eq $i.CatalogId}).Count){continue}
        if($i.IsDefender -and $sc.Available){continue}
        $prods.Add([pscustomobject]@{Type='Installed';Name=$i.Name;Registered=$false;On=$null;Mode=$(if($i.ServiceDisabled){'Service disabled'}elseif($i.Running){'Service running'}else{'Service not running'});UpToDate=$null;State='';Updated='';Program='';Signature='';Signer='';CatalogId=$i.CatalogId;IsDefender=$i.IsDefender;AlongsideDefender=$i.AlongsideDefender;Source=('Installed programs and services: '+((@($i.Programs)+@($i.Services)) -join '; '))})
    }
    return [pscustomobject]@{SecurityCenter=$sc.Available;Reason=$sc.Reason;Products=$prods.ToArray();Installed=$inst}
}

function Get-TcSecurityAssessment {
    # Plain checks from an inventory. Status: Good / Info / Warning / Problem. Key matches the health check rules.
    param($Inventory,[bool]$DefenderPassive=$false)
    $out=New-Object 'System.Collections.Generic.List[object]'
    $add={param([string]$Key,[string]$Title,[string]$Value,[string]$Status,[string]$Detail) $out.Add([pscustomobject]@{Key=$Key;Title=$Title;Value=$Value;Status=$Status;Detail=$Detail})}
    $p=@($Inventory.Products)
    $av=@($p | Where-Object {$_.Type -eq 'Antivirus'})
    $avOn=@($av | Where-Object {$_.On})
    if($Inventory.SecurityCenter){
        if(-not $avOn.Count){& $add 'AvNone' 'Antivirus switched on' $(if($av.Count){'None of '+$av.Count+' registered'}else{'None registered'}) 'Problem' 'Windows Security Center lists no antivirus that is switched on.'}
        elseif($avOn.Count -gt 1){
            $others=@($avOn | Where-Object {-not $_.IsDefender})
            $pairOk=(@($avOn | Where-Object {$_.IsDefender}).Count -le 1 -and $others.Count -eq 1 -and $others[0].AlongsideDefender)
            & $add $(if($pairOk){'AvPair'}else{'AvMulti'}) 'More than one antivirus switched on' ((@($avOn | ForEach-Object {$_.Name})) -join ' + ') $(if($pairOk){'Info'}else{'Warning'}) $(if($pairOk){'A combination the makers support.'}else{'Two real-time antivirus products can slow the computer and block each other.'})
        }
        else{& $add 'AvMain' 'Main antivirus' $avOn[0].Name 'Good' $(if($DefenderPassive -and -not $avOn[0].IsDefender){'Microsoft Defender is in passive mode, as expected with another antivirus.'}else{''})}
        $fw=@($p | Where-Object {$_.Type -eq 'Firewall'})
        if($fw.Count){& $add 'FwProducts' 'Firewall products registered' ((@($fw | ForEach-Object {$_.Name+' ('+$(if($_.On){'on'}else{'off'})+')'})) -join '; ') $(if(@($fw | Where-Object {$_.On}).Count){'Good'}else{'Warning'}) 'Besides Windows Firewall.'}
    }else{
        & $add 'SecNoCenter' 'Windows Security Center' 'Not available' 'Info' ([string]$Inventory.Reason+' Security software is listed from services and installed programs instead.')
        $inst=@($p | Where-Object {$_.Type -eq 'Installed'})
        if(-not @($inst | Where-Object {$_.Mode -ne 'Service disabled'}).Count){& $add 'AvNone' 'Antivirus found' 'None found' 'Problem' 'No known security software is installed with its service enabled.'}
    }
    foreach($x in @($p | Where-Object {$_.Registered})){
        if($x.Signature -eq 'Missing'){& $add ('SecStale:'+$x.Name) ('Program missing: '+$x.Name) $x.Program 'Warning' 'Windows still lists this product but its program is not on the disk (often left over from an uninstall).'}
        elseif($x.Signature -and $x.Signature -notin @('Valid','Unknown')){& $add ('SecUnsigned:'+$x.Name) ('Not validly signed: '+$x.Name) ($x.Signature+' - '+$x.Program) 'Problem' 'A product registered in Windows Security Center normally carries a valid signature from its maker.'}
    }
    foreach($x in @($p | Where-Object {-not $_.Registered -and $_.Type -eq 'Installed' -and -not $_.IsDefender})){
        if($Inventory.SecurityCenter){& $add ('SecNotRegistered:'+$x.Name) ('Installed but not registered: '+$x.Name) $x.Mode 'Warning' 'Windows does not count it as protection: it may be switched off, expired or not fully installed.'}
    }
    return $out.ToArray()
}

function ConvertFrom-TcSecEvent {
    # One event -> one history row, or $null. Log: Application, Defender, System.
    param([string]$Log,[int]$Id,[datetime]$Time,[string]$Message,[string]$Provider='')
    $row={param([string]$Product,[string]$Change,[string]$Kind,[string]$Detail) [pscustomobject]@{TimeLocal=$Time.ToString('yyyy-MM-dd HH:mm:ss');TimeUtc=$Time.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss');Product=$Product;Change=$Change;Kind=$Kind;Source=($Log+' log, event '+$Id);Detail=$Detail}}
    $m=[string]$Message
    switch($Log){
        'Application' {
            if($Provider -and $Provider -notmatch '(?i)^SecurityCenter$'){return $null}
            if($m -match '(?i)Updated (.+?) status successfully to (SECURITY_PRODUCT_STATE_[A-Z]+)'){
                $w=$script:TcSecStateWords[$Matches[2].ToUpperInvariant()];if(-not $w){$w=$Matches[2]}
                return (& $row $Matches[1].Trim() $w $(if($w -eq 'turned on'){'On'}else{'Off'}) 'Windows Security Center')
            }
            return $null
        }
        'Defender' {
            $name='Microsoft Defender'
            switch($Id){
                5000 {return (& $row $name 'real-time protection turned on' 'On' '')}
                5001 {return (& $row $name 'real-time protection turned off' 'Off' '')}
                5010 {return (& $row $name 'scanning for spyware and unwanted software turned off' 'Off' '')}
                5012 {return (& $row $name 'scanning for viruses turned off' 'Off' '')}
                5013 {return (& $row $name 'tamper protection blocked a change' 'Blocked' (($m -split "`r?`n" | Where-Object {$_ -match '(?i)value|feature'} | Select-Object -First 2) -join ' '))}
                5007 {
                    if($m -notmatch '(?i)Exclusions|DisableRealtime|DisableAntiSpyware|DisableBehavior|DisableIOAV|TamperProtection'){return $null}
                    $d=(($m -split "`r?`n" | Where-Object {$_ -match '(?i)(old|new) value'} | ForEach-Object {$_.Trim()}) -join ' | ')
                    # 7.2: exclusions traceCORE added with the examiner's approval are named as such (Reports\_exceptions log).
                    if($m -match '(?i)Exclusions' -and (Get-Command Get-TcExcFolder -ErrorAction SilentlyContinue)){try{$xl=Join-Path (Get-TcExcFolder) 'exceptions-log.csv';if(Test-Path -LiteralPath $xl){foreach($xr in @(Import-Csv -LiteralPath $xl)){if($xr.Product -eq 'Microsoft Defender' -and $xr.Item -and $m.IndexOf([string]$xr.Item,[StringComparison]::OrdinalIgnoreCase) -ge 0){$d=('traceCORE examiner exception ('+$xr.Action.ToLowerInvariant()+', '+$xr.TimeLocal+' by '+$xr.WindowsUser+'). '+$d);break}}}}catch{}}
                    return (& $row $name $(if($m -match '(?i)Exclusions'){'exclusion list changed'}else{'protection setting changed'}) 'Setting' $d.Substring(0,[Math]::Min(240,$d.Length)))
                }
            }
            return $null
        }
        'System' {
            if($Id -eq 7036 -and $m -match '(?i)^The (.+) service entered the (\w+) state'){$svc=$Matches[1];$st=$Matches[2];$c=Find-TcSecProduct $svc;if(-not $c){return $null};return (& $row ([string]$c.name) ('service '+$svc+' '+$(if($st -match '(?i)stop'){'stopped'}else{'started'})) $(if($st -match '(?i)stop'){'Off'}else{'On'}) '')}
            if($Id -eq 7040 -and $m -match '(?i)^The start type of the (.+) service was changed from (.+) to (.+?)\.?$'){$svc=$Matches[1];$from=$Matches[2].Trim();$to=$Matches[3].Trim();$c=Find-TcSecProduct $svc;if(-not $c){return $null};return (& $row ([string]$c.name) ('service '+$svc+' start type changed to '+$to) $(if($to -match '(?i)disabled'){'Off'}else{'Setting'}) ('from '+$from))}
            if($Id -eq 7045 -and $m -match '(?i)Service Name:\s*(.+)'){$svc=$Matches[1].Trim();$c=Find-TcSecProduct $svc $svc;if(-not $c){return $null};return (& $row ([string]$c.name) ('service '+$svc+' installed') 'Install' '')}
            return $null
        }
    }
    return $null
}

function Get-TcSecurityHistory {
    # History rows between Start and End (local time). EvtxDir: folder with Application.evtx, System.evtx and
    # Microsoft-Windows-Windows Defender%4Operational.evtx copies (offline); empty = the live logs.
    param([datetime]$Start,[datetime]$End,[string]$EvtxDir='',[int]$Max=5000)
    $rows=New-Object 'System.Collections.Generic.List[object]';$gaps=New-Object 'System.Collections.Generic.List[string]';$bounds=New-Object 'System.Collections.Generic.List[object]'
    $sources=@(
        @('Application','Application','Application.evtx',@{ProviderName='SecurityCenter'}),
        @('Defender','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Windows Defender%4Operational.evtx',@{Id=@(5000,5001,5007,5010,5012,5013)}),
        @('System','System','System.evtx',@{Id=@(7036,7040,7045,6005,6006,1074)})
    )
    foreach($s in $sources){
        $f=@{StartTime=$Start;EndTime=$End}
        foreach($k in $s[3].Keys){$f[$k]=$s[3][$k]}
        if($EvtxDir){$p=Join-Path $EvtxDir $s[2];if(-not (Test-Path -LiteralPath $p)){$gaps.Add($s[0]+' log copy not found');continue};$f['Path']=$p}else{$f['LogName']=$s[1]}
        try{
            foreach($e in @(Get-WinEvent -FilterHashtable $f -MaxEvents $Max -ErrorAction Stop)){
                if($s[0] -eq 'System' -and [int]$e.Id -in @(6005,6006,1074)){$bounds.Add([pscustomobject]@{Time=$e.TimeCreated;Boot=([int]$e.Id -eq 6005)});continue}
                $r=ConvertFrom-TcSecEvent $s[0] ([int]$e.Id) $e.TimeCreated ([string]$e.Message) ([string]$e.ProviderName)
                if($r){$rows.Add($r)}
            }
        }catch{
            if([string]$_.Exception.Message -notmatch '(?i)No events were found'){$gaps.Add($s[0]+' log: '+$_.Exception.Message)}
        }
    }
    $kept=@(Remove-TcSecRoutine $rows.ToArray() $bounds.ToArray())
    return [pscustomobject]@{Rows=@($kept | Sort-Object TimeLocal);Gaps=$gaps.ToArray()}
}

function Remove-TcSecRoutine {
    # Security services stop at every shut-down and start at every start-up. Those service lines are left out:
    # a stop within 5 minutes before a shut-down (1074, 6006) or a start within 10 minutes after start-up (6005).
    param($Rows,$Bounds)
    @(@($Rows) | Where-Object {
        $r=$_
        if([string]$r.Source -notmatch 'event 7036$'){return $true}
        $t=[datetime]$r.TimeLocal
        foreach($b in @($Bounds)){
            $bt=[datetime]$b.Time
            if($b.Boot -and $r.Kind -eq 'On' -and $t -ge $bt -and $t -le $bt.AddMinutes(10)){return $false}
            if(-not $b.Boot -and $r.Kind -eq 'Off' -and $t -le $bt.AddMinutes(5) -and $t -ge $bt.AddMinutes(-5)){return $false}
        }
        return $true
    })
}

function Get-TcSecHistoryNotes {
    # Off / paused / expired changes in the history (for a finding or a timeline flag).
    param($Rows)
    @(@($Rows) | Where-Object {$_.Kind -eq 'Off' -or ($_.Kind -eq 'Setting' -and $_.Change -match 'exclusion|Disabled')})
}

# ---------- incident trace stage ----------
$script:V72SecStep='Security software (Windows Security Center)'
function Invoke-V72Security {
    param([string]$Folder,$Meta)
    $out=Join-Path $Folder 'security-software-v7.2';[void](New-Item -Path $out -ItemType Directory -Force)
    $res=[pscustomobject]@{Status='Collected';Detail='';SecurityCenter=$false;Products=@();Checks=@();History=@();Timeline=@();Folder='security-software-v7.2'}
    $start=[datetime]::Parse($Meta.StartUtc).ToLocalTime();$end=[datetime]::Parse($Meta.EndUtc).ToLocalTime()
    if(Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue){Set-CaseStepPercent $script:V72SecStep 10 'Security software registered with Windows'}
    $inv=Get-TcSecurityProducts
    $passive=$false;try{$passive=([string](Get-MpComputerStatus -ErrorAction Stop).AMRunningMode -match 'Passive')}catch{}
    $res.SecurityCenter=[bool]$inv.SecurityCenter;$res.Products=@($inv.Products)
    $res.Checks=@(Get-TcSecurityAssessment $inv $passive)
    if(Get-Command Set-CaseStepPercent -ErrorAction SilentlyContinue){Set-CaseStepPercent $script:V72SecStep 50 'Security software switched on, off, paused or changed'}
    # From 30 days before the case period, so protection switched off just before it is included.
    $h=Get-TcSecurityHistory $start.AddDays(-30) $end
    $res.History=@($h.Rows)
    @($res.Products) | Export-Csv -LiteralPath (Join-Path $out 'security-products.csv') -NoTypeInformation -Encoding UTF8
    @($res.Checks) | Export-Csv -LiteralPath (Join-Path $out 'security-checks.csv') -NoTypeInformation -Encoding UTF8
    @($res.History) | Export-Csv -LiteralPath (Join-Path $out 'security-history.csv') -NoTypeInformation -Encoding UTF8
    $tl=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in @($res.History | Where-Object {[datetime]$_.TimeLocal -ge $start -and [datetime]$_.TimeLocal -lt $end})){
        $tl.Add([pscustomobject]@{Time=[datetime]$r.TimeLocal;Source='SECURITY SOFTWARE';What=($r.Product+' '+$r.Change);Detail=(($r.Source+' '+$r.Detail).Trim());Flag=$(if($r.Kind -eq 'Off'){'REVIEW'}else{''})})
    }
    $res.Timeline=$tl.ToArray()
    $res.Detail=('Registered with Windows Security Center: '+$(if($inv.SecurityCenter){@($inv.Products | Where-Object {$_.Registered}).Count}else{'not available'})+'; history rows: '+$res.History.Count+'. See security-software-v7.2\.')
    if($h.Gaps.Count){$res.Detail='Partial: '+(($h.Gaps | Select-Object -First 3) -join ' | ')}
    return $res
}
function Add-V72SecToModel {
    param($Model,$Sec)
    $Model | Add-Member NoteProperty Security $Sec -Force
    if($Sec.Detail -like 'Partial*' -or $Sec.Status -ne 'Collected'){$Model.Gaps=@(@('Security software review: '+$Sec.Detail)+@($Model.Gaps))}
    return $Model
}
function Add-V72SecPdfSection {
    param($D,$M,[string]$Subtitle)
    if(-not $M.PSObject.Properties['Security'] -or $null -eq $M.Security){return}
    $s=$M.Security
    Add-ReviewPdfPage $D 'Security software registered with Windows' $Subtitle
    Add-PdfParagraph $D $(if($s.SecurityCenter){'Every product Windows Security Center lists on this computer, as Windows reported it when the evidence was collected. "On" means Windows was told its protection is switched on.'}else{'Windows Security Center is not available on this computer; security software is listed from its services and installed programs.'}) 9.5
    Add-PdfHeading $D 'Products'
    foreach($p in @($s.Products)){Add-PdfParagraph $D ($p.Type+': '+$p.Name+' - '+$p.Mode+$(if($null -ne $p.UpToDate){', definitions '+$(if($p.UpToDate){'up to date'}else{'out of date'})}else{''})+$(if($p.Program){'; program '+$p.Program+' ('+$p.Signature+$(if($p.Signer){', '+$p.Signer}else{''})+')'}else{''})) 9}
    Add-PdfHeading $D 'Switched on, off, paused or changed (30 days before the case period to its end)'
    if(-not @($s.History).Count){Add-PdfParagraph $D 'No changes were recorded in the Application, System or Defender logs for this period.' 9}
    foreach($r in @($s.History | Select-Object -Last 60)){Add-PdfParagraph $D ($r.TimeLocal+'  '+$r.Product+' '+$r.Change+'  ('+$r.Source+')') 8.5}
}
