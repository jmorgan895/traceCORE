# traceCORE 7.5 Phase H3b - matter inputs for fraud work: original emails, document versions, payments.
#
# Each is a matter input like a sign-in log or a statement (V72-Case.ps1 Add-RcSource): the file is copied into the
# matter, hashed first, and read from the copy by mail\tcinputs.py (standard library Python, the drive's own).
#   EmailOriginal  .eml / .msg  headers, Message-ID, servers passed, SPF/DKIM/DMARC, attachments' name, size, SHA-256
#                               (attachments are decoded in memory to hash them, never saved or opened). Times in UTC.
#   DocVersion     .docx .xlsx .pptx .doc .xls .ppt .pdf   author, last saved by, created/saved/printed, revision,
#                               program, the file's SHA-256 (links it to the same file attached to an email). UTC.
#   Payment        .csv         bank exports, QuickBooks Online audit log: each row with its references (wire,
#                               trace, confirmation, check numbers) kept as "Ref <value>" so leads can link them.
#                  .pdf/picture read like any dated document (OCR, Windows), references picked from the text.
# What the reader found but could not place in a record (notes, attachment list) goes to sources\<code>.facts.json.
Set-StrictMode -Version 2.0

$script:TcInHere=$(if($PSScriptRoot){$PSScriptRoot}else{[IO.Path]::GetDirectoryName($PSCommandPath)})
$script:TcInTypes=@{EmailOriginal='email';DocVersion='doc';Payment='pay'}
$script:TcInExt=@{EmailOriginal=@('.eml','.msg');DocVersion=@('.docx','.xlsx','.pptx','.docm','.xlsm','.doc','.xls','.ppt','.pdf');Payment=@('.csv','.txt')}
$script:TcInRefText='(?i)\b(?:ref(?:erence)?|confirmation|conf|trace|imad|omad|wire|fed ?ref|transaction id)\s*(?:no\.?|number|#|id)?\s*[:#]?\s*([A-Z0-9][A-Z0-9\-]{5,40})'

function Get-TcInPython {
    if(Get-Command Get-TcPython -ErrorAction SilentlyContinue){try{return (Get-TcPython)}catch{}}
    if($env:TC_PYTHON -and (Test-Path -LiteralPath $env:TC_PYTHON)){return $env:TC_PYTHON}
    foreach($p in @((Join-Path $script:TcInHere 'tools\Forensic-Bundle\runtimes\python\python.exe'),'/usr/bin/python3','/usr/local/bin/python3','/opt/homebrew/bin/python3')){if(Test-Path -LiteralPath $p){return $p}}
    throw 'The Python that ships with traceCORE was not found; it reads email originals, document versions and payments.'
}
function Test-TcInReadable {
    # true when this input type reads this file with tcinputs.py (otherwise the classic reader is used)
    param([string]$Type,[string]$Path)
    if(-not $script:TcInTypes.ContainsKey($Type)){return $false}
    return ($script:TcInExt[$Type] -contains [IO.Path]::GetExtension($Path).ToLowerInvariant())
}
function Test-TcInType {param([string]$Type) return $script:TcInTypes.ContainsKey($Type)}
function Invoke-TcInputsRead {
    # runs mail\tcinputs.py on one file; returns its JSON as an object
    param([string]$Type,[string]$Path,[string]$Name='')
    $py=Get-TcInPython;$script=Join-Path $script:TcInHere ('mail'+[IO.Path]::DirectorySeparatorChar+'tcinputs.py')
    $info=New-Object Diagnostics.ProcessStartInfo;$info.FileName=$py
    $all=@('-I','-B',$script,$script:TcInTypes[$Type],'--in',$Path);if($Name){$all+=@('--name',$Name)}
    $info.Arguments=(($all | ForEach-Object {'"'+([string]$_).Replace('"','\"')+'"'}) -join ' ')
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8;$info.EnvironmentVariables['PYTHONIOENCODING']='utf-8';$info.EnvironmentVariables['PYTHONDONTWRITEBYTECODE']='1'
    $p=[Diagnostics.Process]::Start($info)
    try{$eT=$p.StandardError.ReadToEndAsync();$oT=$p.StandardOutput.ReadToEndAsync()
        if(-not $p.WaitForExit(120000)){try{$p.Kill()}catch{};throw 'Reading the file did not finish within 2 minutes.'}
        $out=$oT.Result;$err=$eT.Result}finally{$p.Dispose()}
    if(-not $out){throw ('The file could not be read: '+((($err -split "`n") | Where-Object {$_.Trim()} | Select-Object -Last 2) -join ' '))}
    $o=$out | ConvertFrom-Json
    if($o.PSObject.Properties['Error']){throw [string]$o.Error}
    return $o
}
function Get-TcInRefs {
    # payment references written in free text ("Wire ref 20261103-0091", "conf 20261104-0017")
    param([string]$Text)
    $out=@();foreach($m in [regex]::Matches([string]$Text,$script:TcInRefText)){$v=$m.Groups[1].Value;if($v -match '\d' -and $out -notcontains $v){$out+=$v}};return $out
}
function ConvertFrom-TcInputs {
    # tcinputs.py result -> the plain values Import-RcSource turns into records (one per reader record)
    param($Result)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($r in @($Result.Records)){
        $out.Add([pscustomobject]@{Time=[string]$r.Time;Precision=[string]$r.Precision;Account=[string]$r.Account;Address=[string]$r.Address;Action=[string]$r.Action;Detail=[string]$r.Detail;Ref=[string]$r.Ref})
    }
    return $out.ToArray()
}
function Save-TcInFacts {
    param([string]$CasePath,[string]$Code,$Result)
    $p=Join-Path (Join-Path $CasePath 'sources') ((Get-RcSlug $Code)+'.facts.json')
    $o=[pscustomobject]@{Engine=[string]$Result.Engine;Format=[string]$Result.Format;Name=[string]$Result.Name;Sha256=[string]$Result.Sha256;Bytes=[long]$Result.Bytes;Facts=$Result.Facts;Notes=@($Result.Notes);Read=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}
    [IO.File]::WriteAllText($p,(ConvertTo-Json -InputObject $o -Depth 6),(New-Object Text.UTF8Encoding $false))
}
function Get-TcInFacts {
    param([string]$CasePath,[string]$Code)
    $p=Join-Path (Join-Path $CasePath 'sources') ((Get-RcSlug $Code)+'.facts.json');if(-not (Test-Path -LiteralPath $p)){return $null}
    try{return ([IO.File]::ReadAllText($p) | ConvertFrom-Json)}catch{return $null}
}
function Format-TcInFound {
    # one line for the window: what the reader found in a matter input
    param([string]$Type,$Fx,[int]$Records)
    if($null -eq $Fx){return ([string]$Records+' records')}
    $f=$Fx.Facts
    switch($Type){
        'EmailOriginal' {$a=@($f.Attachments);return ('Message-ID '+[string]$f.MessageId+' from '+[string]$f.From+$(if([string]$f.ReplyTo -and [string]$f.ReplyTo -ne [string]$f.From){', reply to '+[string]$f.ReplyTo}else{''})+'; '+[string]$f.Hops+' servers; SPF '+$(if($f.Spf){[string]$f.Spf}else{'none'})+', DKIM '+$(if($f.Dkim){[string]$f.Dkim}else{'none'})+', DMARC '+$(if($f.Dmarc){[string]$f.Dmarc}else{'none'})+'; '+$a.Count+' attachment'+$(if($a.Count -ne 1){'s'}else{''})+$(if($a.Count){' ('+(@($a | ForEach-Object {[string]$_.Name}) -join ', ')+')'}else{''}))}
        'DocVersion' {return ([string]$f.Kind+$(if([string]$f.Author){' by '+[string]$f.Author}else{''})+$(if([string]$f.LastSavedBy){', last saved by '+[string]$f.LastSavedBy}else{''})+$(if([string]$f.Modified){' at '+[string]$f.Modified+' UTC'}else{''})+$(if([string]$f.Program){'; '+[string]$f.Program}else{''})+'; SHA-256 '+([string]$Fx.Sha256).Substring(0,12)+'...')}
        'Payment' {$r=@($f.References);return ([string]$Records+' rows'+$(if($r.Count){' with references '+((@($r) | Select-Object -First 6) -join ', ')+$(if($r.Count -gt 6){' and '+($r.Count-6)+' more'}else{''})}else{', no references found'})+' ('+[string]$Fx.Format+')')}
    }
    return ([string]$Records+' records')
}
