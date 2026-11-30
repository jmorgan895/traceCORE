#requires -Version 5.1
# traceCORE - definitions and the Updates screen.
# Definitions (Mail Intel) are public feeds downloaded into definitions\mailintel; they update automatically when
# traceCORE starts with internet and they are more than a day old. The program and its engines are checked against
# the newest GitHub release; installing them is done from the release ZIP until signed updates are in place.

Set-StrictMode -Version 2.0
$script:TcUpdHere=[IO.Path]::GetDirectoryName($PSCommandPath)
function Get-TcDefsDir {return (Join-Path $script:TcUpdHere 'definitions\mailintel')}
function Get-UiDefsStatus {
    $d=Get-TcDefsDir
    $j=Invoke-TcMailEngine -Arguments @('defs-status','--defs',$d) -TimeoutSec 30 | ConvertFrom-Json
    $age=-1;if([string]$j.Version){try{$age=[int]((Get-Date).ToUniversalTime()-[datetime]::Parse([string]$j.Updated).ToUniversalTime()).TotalDays}catch{}}
    $j | Add-Member -NotePropertyName AgeDays -NotePropertyValue $age -Force
    return $j
}
function Invoke-UiDefsUpdate {
    $d=Get-TcDefsDir;if(-not (Test-Path -LiteralPath $d)){[void](New-Item -ItemType Directory -Path $d -Force)}
    $j=Invoke-TcMailEngine -Arguments @('defs-update','--defs',$d) -TimeoutSec 600 | ConvertFrom-Json
    if(Get-Command Write-RarLog -ErrorAction SilentlyContinue){Write-RarLog 'Info' 'Definitions' ('Mail Intel definitions updated to '+[string]$j.Version) @{Errors=(@($j.Errors) -join '; ')}}
    return (Get-UiDefsStatus)
}
function Get-UiUpdStatus {
    $ver=$(if(Get-Command Get-TcAppVersion -ErrorAction SilentlyContinue){Get-TcAppVersion}else{'7.5.0'});$ed='Public'
    $e=Join-Path $script:TcUpdHere 'edition.json';if(Test-Path -LiteralPath $e){try{$x=[IO.File]::ReadAllText($e) | ConvertFrom-Json;if($x.PSObject.Properties['Version']){$ver=[string]$x.Version};$ed=[string]$x.Edition}catch{}}
    $defs=$null;try{$defs=Get-UiDefsStatus}catch{}
    $comps=@();try{$comps=@(Get-TcComponentStatus | ForEach-Object {[pscustomobject]@{Id=[string]$_.Id;Name=[string]$_.Name;Status=[string]$_.Status;Policy=[string]$_.Policy;Maker=[string]$_.Maker}})}catch{}
    $packs=@();try{if(Get-Command Get-TcRulePackInfo -ErrorAction SilentlyContinue){$packs=@(Get-TcRulePackInfo)}}catch{}
    return [pscustomobject]@{App=$ver;Edition=$ed;Definitions=$defs;Components=$comps;Packs=$packs}
}
function Invoke-UiUpdCheck {
    $repo=$(if((Get-UiUpdStatus).Edition -like 'Internal*'){'jmorgan895/tracecore-internal'}else{'jmorgan895/traceCORE'})
    $pub=Invoke-TcMailEngine -Arguments @('release-check','--repo','jmorgan895/traceCORE') -TimeoutSec 30 | ConvertFrom-Json
    return [pscustomobject]@{Public=$pub;Repo=$repo;Checked=(Get-Date).ToString('yyyy-MM-dd HH:mm')}
}
