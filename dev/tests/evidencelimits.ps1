$ErrorActionPreference='Stop';Set-StrictMode -Version 2.0
# Real assessment functions with provider calls replaced by synthetic-only mocks. Never invokes live collection.
$app=(Resolve-Path $args[0]).Path;$work=Join-Path ([IO.Path]::GetTempPath()) ('tc-limits-'+[guid]::NewGuid().ToString('N'));[void](New-Item -ItemType Directory $work)
$fail=0;function Check([bool]$Ok,[string]$What){if($Ok){"ok   $What"}else{"FAIL $What";$script:fail++}}
$module=Import-Module (Join-Path $app 'addons/Modules/TamperEvidence.psm1') -Force -PassThru -DisableNameChecking
try{
 $results=& $module {
  param($root)
  $script:Te=[pscustomobject]@{Out=$root;Log=(Join-Path $root 'log.txt');Start=[datetime]'2025-06-01';End=[datetime]'2025-06-06';CollectionStart=$null;OwnRuns=@();Findings=(New-Object 'System.Collections.Generic.List[object]');Questions=@();AntiForensics=@()}
  $script:disabled=$false
  function Get-ItemProperty {param($Path,$ErrorAction) if($script:disabled){return [pscustomobject]@{EnablePrefetcher=0}};return $null}
  function Get-CimInstance {param($ClassName,$Filter,$ErrorAction) return @()}
  function Get-TeEvents {param($Log,$Ids,$From,$To) return @()}
  Get-TeQuestions
  $rows=@([pscustomobject]@{Ok=(@($script:Te.Questions | Where-Object {$_.Rating -ne 'UNDETERMINED'}).Count -eq 0);What='empty retained evidence leaves all tamper questions undetermined'})
  $q=@($script:Te.Questions | Where-Object {$_.Id -eq 'T2'})[0]
  $rows+=[pscustomobject]@{Ok=($q.Answer -like '*not established by an empty result*' -and $q.Answer -notlike 'Record numbers are continuous*');What='an empty review cannot assert continuous logs or normal settings'}
  Get-TeAntiForensics -Prefetch @([pscustomobject]@{Executable='CCleaner.exe';RunTimeLocal='2025-06-02 10:00'},[pscustomobject]@{Executable='wevtutil.exe';RunTimeLocal='2025-06-02 10:01'},[pscustomobject]@{Executable='notepad.exe';RunTimeLocal='2025-06-02 10:02'}) -UserAssist @([pscustomobject]@{Program='CCleaner.exe';User='Sam Example';LastRunLocal='2025-06-02 10:03'})
  $rows+=[pscustomobject]@{Ok=($script:Te.Findings.Count -eq 3 -and @($script:Te.Findings | Where-Object {$_.Rating -ne 'UNDETERMINED'}).Count -eq 0);What='tool-name execution records remain context without proving deletion or tampering'}
  $script:Te.Findings.Clear();$script:disabled=$true;Get-TeAntiForensics -Prefetch @() -UserAssist @();Get-TeQuestions
  $rows+=[pscustomobject]@{Ok=(@($script:Te.Questions | Where-Object {$_.Id -eq 'T4' -and $_.Rating -eq 'LIKELY'}).Count -eq 1);What='an independently observed disabled evidence setting remains a supported positive control'}
  $script:Te.Findings.Clear();Add-TeFinding 'Missing logs' ([datetime]'2025-06-02') 'Windows logging service stopped' 'LIKELY' 'Synthetic retained service event' 'Security 1100';Get-TeQuestions
  $rows+=[pscustomobject]@{Ok=(@($script:Te.Questions | Where-Object {$_.Id -eq 'T1' -and $_.Rating -eq 'UNDETERMINED'}).Count -eq 1 -and @($script:Te.Questions | Where-Object {$_.Id -eq 'T2' -and $_.Rating -eq 'LIKELY'}).Count -eq 1);What='a logging-service stop is retained as a continuity finding, not a log-clearing event'}
  Add-TeFinding 'Missing logs' ([datetime]'2025-06-02') 'Security log CLEARED' 'LIKELY' 'Synthetic retained clear event' 'Security 1102';Get-TeQuestions
  $rows+=[pscustomobject]@{Ok=(@($script:Te.Questions | Where-Object {$_.Id -eq 'T1' -and $_.Rating -eq 'LIKELY'}).Count -eq 1);What='an explicit retained log-clearing event still supports the clearing question'}
  return $rows
 } $work
 foreach($r in $results){Check $r.Ok $r.What}
}finally{Remove-Module $module;Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue}
"$fail failure(s)";exit $fail
