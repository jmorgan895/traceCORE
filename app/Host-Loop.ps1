# traceCORE 7.5 Phase F1: the engine behind the native window on macOS and Linux. Runs UI-Bridge.ps1 under
# PowerShell 7 and answers one JSON line per request, in order:
#   in:  {"id":n,"cmd":"name","args":"{...}"}      out: {"id":n,"ok":true,"value":...} or {"id":n,"ok":false,"error":"..."}
# Only the commands UI-Bridge.ps1 lists can run (Invoke-UiCommand). Anything else on standard output is ignored by the window.
param([Parameter(Mandatory=$true)][string]$AppDir)
$ErrorActionPreference='Stop'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
. (Join-Path $AppDir 'UI-Bridge.ps1')
$ErrorActionPreference='Continue'
$in=[Console]::In
while($null -ne ($line=$in.ReadLine())){
    $id=0;$res=$null
    try{
        $m=$line | ConvertFrom-Json
        $id=[long]$m.id
        $res=Invoke-UiCommand ([string]$m.cmd) ([string]$m.args)
    }catch{$res=(ConvertTo-Json -InputObject ([pscustomobject]@{ok=$false;error='Bad request to the engine.'}) -Compress)}
    if(-not $res -or -not ([string]$res).StartsWith('{')){$res='{"ok":false,"error":"The engine gave no answer."}'}
    [Console]::Out.WriteLine('{"id":'+$id+','+([string]$res).Substring(1))
    [Console]::Out.Flush()
}
