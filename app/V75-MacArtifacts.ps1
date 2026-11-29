# traceCORE 7.5 Phases D2 and E2 - macOS and Linux exchange packages (from tccollect) into the case timeline.
#   exchange\tcmac.py  reads the package (Python standard library): install.log, package receipts, launch items,
#                      downloads (quarantine events), Safari/Chrome/Firefox history, TCC permissions, zsh history and
#                      the filtered system log (SSH, screen sharing, sudo, screen unlock).
# The package stays read-only: databases are copied to a temporary folder and opened there. Every record keeps the
# limit of its source in its detail (for example: a quarantine record is not proof the file was opened).
# Needs V75-Exchange.ps1 (Invoke-TcxTool) and V74-Timeline.ps1 (New-TcTlRec).

function Get-TcPackageOs {
    # 'macos', 'linux', 'windows' for an exchange package folder; '' when the folder is not one.
    param([string]$Dir)
    $mf=Join-Path $Dir 'manifest.json';if(-not (Test-Path -LiteralPath $mf)){return ''}
    try{$m=[IO.File]::ReadAllText($mf) | ConvertFrom-Json;if([string]$m.Format -ne 'traceCORE exchange package'){return ''};return [string]$m.Source.Os}catch{return ''}
}
function Get-TcPackageDevice {param([string]$Dir) try{return [string](([IO.File]::ReadAllText((Join-Path $Dir 'manifest.json')) | ConvertFrom-Json).Source.Device)}catch{return ''}}
$script:TcIanaWin=@{'America/New_York'='Eastern Standard Time';'America/Detroit'='Eastern Standard Time';'America/Chicago'='Central Standard Time';'America/Denver'='Mountain Standard Time';'America/Phoenix'='US Mountain Standard Time';'America/Los_Angeles'='Pacific Standard Time';'America/Anchorage'='Alaskan Standard Time';'Pacific/Honolulu'='Hawaiian Standard Time';'Etc/UTC'='UTC';'UTC'='UTC';'Etc/GMT'='UTC';'Europe/London'='GMT Standard Time';'Europe/Berlin'='W. Europe Standard Time';'Europe/Paris'='Romance Standard Time';'Asia/Kolkata'='India Standard Time';'Asia/Tokyo'='Tokyo Standard Time';'Australia/Sydney'='AUS Eastern Standard Time'}
function Resolve-TcIanaZone {
    # An IANA zone name (from the examined computer) -> TimeZoneInfo, or $null. PowerShell 7 knows IANA names; Windows
    # PowerShell 5.1 needs the Windows name.
    param([string]$Name)
    if(-not $Name){return $null}
    try{return [TimeZoneInfo]::FindSystemTimeZoneById($Name)}catch{}
    if($script:TcIanaWin.ContainsKey($Name)){try{return [TimeZoneInfo]::FindSystemTimeZoneById($script:TcIanaWin[$Name])}catch{}}
    return $null
}
function ConvertFrom-TcMacPackage {param($Case,[string]$Run,[string]$Code) return (ConvertFrom-TcUnixPackage $Case $Run $Code 'tcmac.py' 'Mac')}
function ConvertFrom-TcUnixPackage {
    # -> one entry per part: Part, Records (timeline records); NotUnderstood. Tool: tcmac.py or tclinux.py.
    param($Case,[string]$Run,[string]$Code,[string]$Tool,[string]$Label)
    $tmp=Join-Path ([IO.Path]::GetTempPath()) ('tcunix-'+[guid]::NewGuid().ToString('N')+'.jsonl')
    $zones=@{}
    try{
        $s=Invoke-TcxTool -Tool $Tool -Arguments @('read',$Run,$tmp) -TimeoutSec 1800
        $by=[ordered]@{}
        foreach($line in [IO.File]::ReadLines($tmp)){
            if(-not $line.Trim()){continue};$x=$line | ConvertFrom-Json
            $d=[string]$x.Detail;if([string]$x.Limit){$d=$(if($d){$d+'; '}else{''})+[string]$x.Limit}
            if([string]$x.Utc){$u=[DateTime]::SpecifyKind([DateTime]::ParseExact([string]$x.Utc,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture),'Utc')}
            else{   # a local time of the examined computer: its own zone, or the case zone with a note
                $zn=[string]$x.Zone;if(-not $zones.ContainsKey($zn)){$zones[$zn]=Resolve-TcIanaZone $zn}
                $c=ConvertFrom-TcWaLocal ([DateTime]::ParseExact([string]$x.Local,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)) $zones[$zn] $Case
                if($null -eq $c.Utc){continue};$u=$c.Utc;if($c.Note){$d+=$c.Note}
            }
            $r=New-TcTlRec $Case $u ([string]$x.Kind) ([string]$x.Action) $d $Code ([string]$x.Ref+' | '+[string]$x.Utc+' | '+[string]$x.Action) ([string]$x.Precision) ([string]$x.Account) ([string]$x.Address)
            $r.RecordLabel=$Label
            $p=[string]$x.Part;if(-not $by.Contains($p)){$by[$p]=New-Object 'System.Collections.Generic.List[object]'};$by[$p].Add($r)
        }
        $out=New-Object 'System.Collections.Generic.List[object]'
        foreach($k in $by.Keys){$out.Add([pscustomobject]@{Part=$k;Records=$by[$k].ToArray()})}
        $nu=$s.NotUnderstood;if($null -ne $nu){foreach($pp in $nu.PSObject.Properties){if(-not $by.Contains($pp.Name)){$out.Add([pscustomobject]@{Part=$pp.Name;Records=@()})}}}
        return [pscustomobject]@{Parts=$out.ToArray();NotUnderstood=$nu}
    }finally{Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
}
function Add-TcMacParts {
    # Called by Add-TcTimelineRunParts for a macOS exchange package in the case's runs: one part per source.
    param($Case,[string]$Run,$Add)
    if((Get-TcPackageOs $Run) -ne 'macos'){return}
    $res=$null;$err=''
    try{$res=ConvertFrom-TcUnixPackage $Case $Run 'Mac package' 'tcmac.py' 'Mac'}catch{$err=$_.Exception.Message}
    if($null -eq $res){$e=$err;& $Add 'macOS package' ({throw $e}.GetNewClosure());return}
    foreach($p in $res.Parts){
        $partRecs=@($p.Records);   # not $recs: it would hide the caller's $Recs list (PowerShell names ignore case)
        $nu=0;if($null -ne $res.NotUnderstood -and $res.NotUnderstood.PSObject.Properties[[string]$p.Part]){$nu=[int]$res.NotUnderstood.([string]$p.Part)}
        $label='macOS: '+[string]$p.Part+$(if($nu){' ('+$nu+' entr'+$(if($nu -eq 1){'y'}else{'ies'})+' not understood)'}else{''})
        & $Add $label ({$partRecs}.GetNewClosure())
    }
}
function Add-TcLinuxParts {
    # 7.5 E2: called by Add-TcTimelineRunParts for a Linux exchange package (exchange\tclinux.py does the reading).
    param($Case,[string]$Run,$Add)
    if((Get-TcPackageOs $Run) -ne 'linux'){return}
    $res=$null;$err=''
    try{$res=ConvertFrom-TcUnixPackage $Case $Run 'Linux package' 'tclinux.py' 'Linux'}catch{$err=$_.Exception.Message}
    if($null -eq $res){$e=$err;& $Add 'Linux package' ({throw $e}.GetNewClosure());return}
    foreach($p in $res.Parts){
        $partRecs=@($p.Records)   # not $recs: it would hide the caller's $Recs list (PowerShell names ignore case)
        $nu=0;if($null -ne $res.NotUnderstood -and $res.NotUnderstood.PSObject.Properties[[string]$p.Part]){$nu=[int]$res.NotUnderstood.([string]$p.Part)}
        & $Add ('Linux: '+[string]$p.Part+$(if($nu){' ('+$nu+' entr'+$(if($nu -eq 1){'y'}else{'ies'})+' not understood)'}else{''})) ({$partRecs}.GetNewClosure())
    }
    if($null -ne $res.NotUnderstood){foreach($pp in $res.NotUnderstood.PSObject.Properties){if(-not (@($res.Parts) | Where-Object {[string]$_.Part -eq $pp.Name})){$cnt=[int]$pp.Value;& $Add ('Linux: '+$pp.Name+' ('+$cnt+' not read)') ({@()}.GetNewClosure())}}}
}
