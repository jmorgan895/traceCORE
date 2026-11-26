#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('Hindsight','SQLiteDissect','CCL','SQLECmd','MFTECmd','SrumECmd')][string]$Tool,
    [Parameter(Mandatory=$true)][string]$EvidencePath,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [string]$SoftwareHive,
    [ValidateRange(1,120)][int]$TimeoutMinutes=20
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetDirectoryName($PSCommandPath)
. (Join-Path $root 'Bundle-Common.ps1')
$run=$null
try {
    Assert-BundleWindows
    [void](Test-BundleIntegrity $root)
    foreach($path in @($EvidencePath,$OutputDirectory)){
        if(-not(Test-BundleLocalPath $path)){throw 'Evidence/output must be local without redirected links.'}
    }
    $inputItem=Get-Item -LiteralPath $EvidencePath -Force -ErrorAction Stop;$source=$inputItem.FullName
    $dest=[IO.Path]::GetFullPath($OutputDirectory)
    if((Test-BundleWithin $source $root) -or (Test-BundleWithin $dest $root)){throw 'Use separate acquired evidence and output folders outside the tool bundle.'}
    if((Test-BundleWithin $dest $source) -or (Test-BundleWithin $source $dest)){throw 'Evidence and output roots must be separate, not nested.'}
    if($Tool -in @('Hindsight','CCL')){if(-not $inputItem.PSIsContainer){throw 'Hindsight requires an acquired profile directory; CCL requires an acquired cache directory.'}}
    elseif($inputItem.PSIsContainer){throw 'Choose one acquired evidence file for this adapter.'}
    if($SoftwareHive -and $Tool -ne 'SrumECmd'){throw 'SoftwareHive applies only to SrumECmd.'}
    if($SoftwareHive){
        if(-not(Test-BundleLocalPath $SoftwareHive) -or -not(Test-Path -LiteralPath $SoftwareHive -PathType Leaf)){throw 'Choose an acquired local SOFTWARE hive file.'}
        $SoftwareHive=(Get-Item -LiteralPath $SoftwareHive).FullName
        if((Test-BundleWithin $SoftwareHive $root) -or (Test-BundleWithin $SoftwareHive $dest)){throw 'SOFTWARE hive must be separate from bundle/output.'}
    }
    $run=Join-Path $dest ($Tool+'_'+(Get-Date -Format 'yyyyMMdd_HHmmss')+'_'+[guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -Path $run -ItemType Directory -Force)
    $work=Join-Path $run 'working';[void](New-Item $work -ItemType Directory)
    $resultDir=Join-Path $run 'tool-output';[void](New-Item $resultDir -ItemType Directory)
    Write-Host 'Preparing disposable analysis copies. Supply previously acquired evidence, not a running browser profile.'
    if($inputItem.PSIsContainer){
        $copyRoot=Join-Path $work 'input'
        $selection=New-BundleAnalysisCopy $source $copyRoot 20000 10737418240 ($Tool -eq 'Hindsight')
        $selection | ConvertTo-Json | Set-Content (Join-Path $run 'copy-scope.json') -Encoding UTF8
        $workingInput=$copyRoot
    }else{
        if($inputItem.Length -gt 10GB){throw 'This adapter working-copy cap is 10 GiB per primary file. Large-image analysis requires a separate workflow.'}
        $workingInput=Join-Path $work $inputItem.Name
        Copy-Item -LiteralPath $source -Destination $workingInput -ErrorAction Stop
        foreach($side in @('-wal','-shm','-journal')){
            $candidate=$source+$side
            if(Test-Path -LiteralPath $candidate -PathType Leaf){
                if(-not(Test-BundleLocalPath $candidate) -or (Get-Item $candidate).Length -gt 1GB){throw 'Unsafe or oversized database sidecar.'}
                Copy-Item -LiteralPath $candidate -Destination ($workingInput+$side) -ErrorAction Stop
            }
        }
    }
    if($SoftwareHive){$softwareCopy=Join-Path $work 'SOFTWARE';Copy-Item -LiteralPath $SoftwareHive -Destination $softwareCopy -ErrorAction Stop}
    $before=@(Get-ChildItem $work -File -Recurse -Force | ForEach-Object {[pscustomobject]@{Path=$_.FullName.Substring($work.Length+1);Bytes=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}})
    ConvertTo-Json -InputObject $before -Depth 5 | Set-Content (Join-Path $run 'working-before.json') -Encoding UTF8
    $definition=Get-BundleTool $root $Tool;$exe=Join-Path $root $definition.Executable
    $prefix=@($definition.PrefixArguments | ForEach-Object {Join-Path $root $_})
    switch($Tool){
        'Hindsight' {$argsList=@('-i',$workingInput,'-b','Edge','-f','jsonl','-o',(Join-Path $resultDir 'hindsight'),'-l',(Join-Path $run 'hindsight.log'),'--temp_dir',(Join-Path $work 'hindsight-temp'))}
        'SQLiteDissect' {$argsList=@($workingInput,'--carve','--carve-freelists','-e','csv','-d',$resultDir)}
        'CCL' {$argsList=@('-I','-B',(Join-Path $root 'adapters/ccl_cache.py'),'--input',$workingInput,'--output',(Join-Path $resultDir 'cache'))}
        'SQLECmd' {$argsList=@('-f',$workingInput,'--csv',$resultDir,'--json',$resultDir,'--maps',(Join-Path $root 'tools/SQLECmd/Maps'),'--temp',(Join-Path $work 'sqle-temp'),'--noblob')}
        'MFTECmd' {$argsList=@('-f',$workingInput,'--csv',$resultDir)}
        'SrumECmd' {$argsList=@('-f',$workingInput,'--csv',$resultDir);if($SoftwareHive){$argsList+=@('-r',$softwareCopy)}}
    }
    Write-Host ('Running '+$Tool+' on analysis copies only ...')
    $native=Invoke-BundleProcess $exe ($prefix+$argsList) $run (Join-Path $run 'stdout.txt') (Join-Path $run 'stderr.txt') ($TimeoutMinutes*60) $root
    $outputs=@(Get-ChildItem $resultDir -File -Recurse -Force | ForEach-Object {[pscustomobject]@{Path=$_.FullName.Substring($run.Length+1);Bytes=$_.Length;SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}})
    $status=if($native.TimedOut){'Incomplete - timeout'}elseif($native.ExitCode -ne 0){'Failed or partial - inspect output'}elseif($outputs.Count -eq 0){'No structured output - review required'}else{'Process completed - forensic results require review'}
    $summary=[pscustomobject]@{Tool=$Tool;Source=$source;SoftwareHive=$SoftwareHive;WorkingInput=$workingInput;Status=$status;Native=$native;OutputFiles=$outputs;Meaning='Standalone adapter output, not yet merged into the existing scanner report. No clean/compromise verdict inferred; inputs must be acquired evidence copies.'}
    ConvertTo-Json -InputObject $summary -Depth 12 | Set-Content (Join-Path $run 'run.json') -Encoding UTF8
    Write-Host ('Saved '+$status+': '+$run)
    if($native.TimedOut -or $native.ExitCode -ne 0 -or $outputs.Count -eq 0){exit 2}
}catch{
    if($run -and (Test-Path $run)){($_.Exception.ToString()+"`r`n"+$_.ScriptStackTrace) | Set-Content (Join-Path $run 'adapter-error.txt') -Encoding UTF8}
    Write-Error $_ -ErrorAction Continue;exit 1
}
