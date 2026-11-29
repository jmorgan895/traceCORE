# traceCORE 7.5 Phase D2 - macOS exchange packages (from tccollect) into the case timeline.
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
function ConvertFrom-TcMacPackage {
    # -> one entry per part: Part, Records (timeline records), NotUnderstood
    param($Case,[string]$Run,[string]$Code)
    $tmp=Join-Path ([IO.Path]::GetTempPath()) ('tcmac-'+[guid]::NewGuid().ToString('N')+'.jsonl')
    try{
        $s=Invoke-TcxTool -Tool 'tcmac.py' -Arguments @('read',$Run,$tmp) -TimeoutSec 1800
        $by=[ordered]@{}
        foreach($line in [IO.File]::ReadLines($tmp)){
            if(-not $line.Trim()){continue};$x=$line | ConvertFrom-Json
            $u=[DateTime]::SpecifyKind([DateTime]::ParseExact([string]$x.Utc,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture),'Utc')
            $d=[string]$x.Detail;if([string]$x.Limit){$d=$(if($d){$d+'; '}else{''})+[string]$x.Limit}
            $r=New-TcTlRec $Case $u ([string]$x.Kind) ([string]$x.Action) $d $Code ([string]$x.Ref+' | '+[string]$x.Utc+' | '+[string]$x.Action) ([string]$x.Precision) ([string]$x.Account) ([string]$x.Address)
            $r.RecordLabel='Mac'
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
    try{$res=ConvertFrom-TcMacPackage $Case $Run 'Mac package'}catch{$err=$_.Exception.Message}
    if($null -eq $res){$e=$err;& $Add 'macOS package' ({throw $e}.GetNewClosure());return}
    foreach($p in $res.Parts){
        $partRecs=@($p.Records);   # not $recs: it would hide the caller's $Recs list (PowerShell names ignore case)
        $nu=0;if($null -ne $res.NotUnderstood -and $res.NotUnderstood.PSObject.Properties[[string]$p.Part]){$nu=[int]$res.NotUnderstood.([string]$p.Part)}
        $label='macOS: '+[string]$p.Part+$(if($nu){' ('+$nu+' entr'+$(if($nu -eq 1){'y'}else{'ies'})+' not understood)'}else{''})
        & $Add $label ({$partRecs}.GetNewClosure())
    }
}
