$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
$app=(Resolve-Path $args[0]).Path
$work=Join-Path ([IO.Path]::GetTempPath()) ('tc-crash-'+[guid]::NewGuid())
[void](New-Item -ItemType Directory -Path $work)
$fail=0
function Check([bool]$Ok,[string]$What){if($Ok){"ok   $What"}else{"FAIL $What";$script:fail++}}
$children=@()
. (Join-Path $app 'V74-Custody.ps1')
function Get-TcCustodyWho {return 'Northwind synthetic technician'}
try{
 $exe=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
 foreach($stage in @('writing','flushed','committed','append')){
  $dir=Join-Path $work $stage;[void](New-Item -ItemType Directory -Path $dir)
  $dest=Join-Path $dir 'record.json';[IO.File]::WriteAllText($dest,'{"version":1}')
  $old=[IO.File]::ReadAllText($dest);$new='{"version":2,"text":"'+('x'*100000)+'"}'
  if($stage -eq 'append'){$dest=Join-Path $dir 'custody.jsonl';[void](Add-TcCustody $dir 'Initial synthetic entry');$old=[IO.File]::ReadAllText($dest);[void](Add-TcCustody $dir 'New synthetic entry' ('x'*100000));$new=@([IO.File]::ReadAllLines($dest))[-1];[IO.File]::WriteAllText($dest,$old)}
  $protected=Join-Path $dir 'protected.bin';[IO.File]::WriteAllBytes($protected,[byte[]](1,7,13,21));$protectedHash=(Get-FileHash -LiteralPath $protected -Algorithm SHA256).Hash
  $ready=Join-Path $dir 'ready';$config=Join-Path $work ($stage+'.json')
  [IO.File]::WriteAllText($config,([pscustomobject]@{App=$app;Dir=$dir;Dest=$dest;New=$new;Ready=$ready;Stage=$stage} | ConvertTo-Json -Depth 3))
  $body=@'
$ErrorActionPreference='Stop'
$c=Get-Content -LiteralPath $env:TC_CRASH_CONFIG -Raw | ConvertFrom-Json
. (Join-Path $c.App 'V75-CaseStore.ps1')
if($c.Stage -eq 'writing' -or $c.Stage -eq 'append'){
Add-Type -TypeDefinition @"
using System; using System.IO; using System.Threading;
public class InterruptedStream : FileStream {
 public static string Signal;
 public InterruptedStream(string path,FileMode mode) : base(path,mode,FileAccess.Write,FileShare.None) {}
 public override void Write(byte[] b,int offset,int count) {
  base.Write(b,offset,count/2);base.Flush(true);File.WriteAllText(Signal,"half written");Thread.Sleep(Timeout.Infinite);
 }
}
"@
[InterruptedStream]::Signal=$c.Ready
function New-Object {
 if($args[0] -eq 'IO.FileStream'){return (Microsoft.PowerShell.Utility\New-Object InterruptedStream -ArgumentList @([string]$args[1][0],[IO.FileMode]$args[1][1]))}
 return (Microsoft.PowerShell.Utility\New-Object @args)
}
}else{
 $script:RealMove=(Get-Command Move-TcStoreReplace).ScriptBlock
 function Move-TcStoreReplace {param($Src,$Dest)
  if($c.Stage -eq 'committed'){& $script:RealMove $Src $Dest}
  [IO.File]::WriteAllText($c.Ready,$c.Stage);Start-Sleep -Seconds 120
 }
}
if($c.Stage -eq 'append'){Add-TcStoreLine $c.Dest $c.New}else{Write-TcStoreText $c.Dest $c.New}
'@
  $psi=New-Object Diagnostics.ProcessStartInfo;$psi.FileName=$exe;$psi.UseShellExecute=$false;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
  $psi.EnvironmentVariables['TC_CRASH_CONFIG']=$config
  $psi.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
  $p=[Diagnostics.Process]::Start($psi);$children+=$p
  $until=[DateTime]::UtcNow.AddSeconds(30)
  while(-not (Test-Path -LiteralPath $ready) -and -not $p.HasExited -and [DateTime]::UtcNow -lt $until){Start-Sleep -Milliseconds 25}
  if(-not (Test-Path -LiteralPath $ready)){if(-not $p.HasExited){$p.Kill();$p.WaitForExit()};throw ('Did not reach '+$stage+': '+$p.StandardError.ReadToEnd())}
  $tmp=@(Get-ChildItem -LiteralPath $dir -Filter '*.tctmp')
  Check (-not $p.HasExited) ($stage+': interrupted process is live at the observed boundary')
  if($stage -eq 'writing'){Check ($tmp.Count -eq 1 -and $tmp[0].Length -gt 0 -and $tmp[0].Length -lt [Text.Encoding]::UTF8.GetByteCount($new)) 'writing: observed partial candidate while the prior complete version remains'}
  $p.Kill();$p.WaitForExit()
  $recover=@'
$ErrorActionPreference='Stop';$c=Get-Content -LiteralPath $env:TC_CRASH_CONFIG -Raw | ConvertFrom-Json
. (Join-Path $c.App 'V75-CaseStore.ps1')
. (Join-Path $c.App 'V74-Custody.ps1')
$a=Test-TcCaseStore $c.Dir;$b=Test-TcCaseStore $c.Dir
[pscustomobject]@{CustodyOk=(Read-TcCustody $c.Dir).Ok;Problems=$a.Problems;AgainChanges=$b.Changes;Text=[IO.File]::ReadAllText($c.Dest);Temps=@(Get-ChildItem -LiteralPath $c.Dir -Filter '*.tctmp').Count} | ConvertTo-Json -Compress
'@
  $ri=New-Object Diagnostics.ProcessStartInfo;$ri.FileName=$exe;$ri.UseShellExecute=$false;$ri.RedirectStandardOutput=$true;$ri.RedirectStandardError=$true;$ri.EnvironmentVariables['TC_CRASH_CONFIG']=$config
  $ri.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($recover))
  $rp=[Diagnostics.Process]::Start($ri);$text=$rp.StandardOutput.ReadToEnd();$err=$rp.StandardError.ReadToEnd();$rp.WaitForExit();if($rp.ExitCode){throw $err};$r=$text | ConvertFrom-Json
  $wanted=$(if($stage -eq 'committed'){$new}else{$old})
  Check (((Get-FileHash -LiteralPath $protected -Algorithm SHA256).Hash -eq $protectedHash) -and $r.CustodyOk -and $r.Problems -eq 0 -and $r.AgainChanges -eq 0 -and $r.Temps -eq 0 -and $r.Text -eq $wanted) ($stage+': separate-process recovery retains exactly the last complete state; repeated recovery is safe')
 }
}finally{
 foreach($p in $children){if(-not $p.HasExited){$p.Kill();$p.WaitForExit()}}
 Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
"$fail failure(s)";if($fail){exit 1}
