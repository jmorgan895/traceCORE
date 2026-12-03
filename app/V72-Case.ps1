# traceCORE - cases and the shared record model (stage 1 of the evidence timeline workflow).
# A case folder holds everything for one matter: settings (case.json), the sources register (sources.json),
# copies of every imported file, labels for known IPs/numbers, every record (imported or collected) in ONE model,
# and later the drafted rows, the review log and published versions. Every record carries its source code and
# a reference into the original, so any line of a timeline can be traced back to the file it came from.
# Needs V7-Evidence.ps1 (readers, OCR, parsing) dot-sourced first.

$script:RcVersion=$(if(Get-Command Get-TcAppVersion -ErrorAction SilentlyContinue){Get-TcAppVersion -Short}else{'7.5'})
$script:RcRecordColumns=@('RecordId','Side','Kind','RecordLabel','Start','End','Precision','Account','Address','Action','Detail','Person','Written','Approximate','Computer','SourceCode','SourceRef','Checked','Hash','Utc','UtcEnd','RecordedZone','RecordedTime','Hold')
$script:RcLabelColumns=@('Value','Type','Label','Trust','Definition','Note')
$script:RcSourceTypes=[ordered]@{
    SignIn    =@{Side='Outside';Kind='Sign-in';   Label='Bank';       Help='Sign-in log from a bank, vendor or Microsoft 365'}
    Call      =@{Side='Outside';Kind='Call';      Label='Phone';      Help='Phone carrier call and text records'}
    Document  =@{Side='Outside';Kind='Document';  Label='Bank email'; Help='Dated facts from an organization''s email, letter or notice (treated as a record)'}
    Statement =@{Side='Statement';Kind='Statement';Label='Account';   Help='What a person wrote or said (checked against the records)'}
    Known     =@{Side='Known';  Kind='Known';     Label='List';       Help='List of known IP addresses, phone numbers or accounts (becomes labels)'}
    Event     =@{Side='Outside';Kind='Event';     Label='Record';     Help='Other dated records'}
    # 7.5 H3b (V75-Inputs.ps1)
    Payment   =@{Side='Outside';Kind='Payment';   Label='Payment';    Help='Payments and transactions: bank exports, confirmations, recall requests, QuickBooks audit log'}
    EmailOriginal=@{Side='Outside';Kind='Email';  Label='Email';      Help='Original emails (.eml, .msg): headers, servers passed, attachments'' fingerprints'}
    DocVersion=@{Side='Outside';Kind='Document version';Label='Document';Help='Word, Excel, PowerPoint and PDF files: author, saved by, dates, program, fingerprint'}
}
if(Test-Path -LiteralPath (Join-Path $PSScriptRoot 'V75-Inputs.ps1')){. (Join-Path $PSScriptRoot 'V75-Inputs.ps1')}

# ---------- small helpers ----------
function Get-RcProp {param($Obj,[string]$Name,$Default=$null) if($null -ne $Obj -and $Obj.PSObject.Properties[$Name] -and $null -ne $Obj.$Name){$Obj.$Name}else{$Default}}
function Get-RcSlug {param([string]$Text) $s=($Text -replace '[^A-Za-z0-9]+','-').Trim('-');if(-not $s){$s='Case'};if($s.Length -gt 60){$s=$s.Substring(0,60).Trim('-')};$s}
function Get-RcHash {param([string]$Text) $sha=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','')}finally{$sha.Dispose()}}
function Write-RcJson {param($Obj,[string]$Path) [IO.File]::WriteAllText($Path,($Obj | ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding $false))}
function Read-RcJson {param([string]$Path) Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json}
function Save-RcCsv {
    param($Rows,[string]$Path,[string[]]$Columns)
    $r=@(@($Rows) | Where-Object {$null -ne $_})
    if($r.Count){$r | Select-Object $Columns | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8}
    else{[IO.File]::WriteAllText($Path,('"'+($Columns -join '","')+'"'+"`r`n"),(New-Object Text.UTF8Encoding $true))}
}
function Get-RcTz {
    param($Case)
    $id=[string](Get-RcProp $Case 'TimeZone' '')
    if($id){foreach($try in @($id,@{'Eastern Standard Time'='America/New_York';'Central Standard Time'='America/Chicago';'Mountain Standard Time'='America/Denver';'Pacific Standard Time'='America/Los_Angeles';'UTC'='Etc/UTC'}[$id])){if($try){try{return [TimeZoneInfo]::FindSystemTimeZoneById($try)}catch{}}}}
    return [TimeZoneInfo]::Local
}
function Resolve-RcZone {
    # 7.2: a zone name as used for sources and reports -> TimeZoneInfo, or $null when it is not known.
    # Case/Local = the case time zone; This computer = this PC; Eastern, Central ... ; UTC; UTC+hh:mm; Windows or IANA ids.
    param($Case,[string]$Name)
    if(-not $Name -or $Name -match '^(?i)(unknown|not known yet)$'){return $null}
    if($Name -match '^(?i)(case|local)$' -or $Name -match '^(?i)case zone'){return (Get-RcTz $Case)}
    if($Name -match '^(?i)this computer'){return [TimeZoneInfo]::Local}
    if($Name -match '^(?i)(utc|gmt)$'){return [TimeZoneInfo]::Utc}
    if($Name -match '^UTC([+-])(\d{1,2}):?(\d{2})$'){$off=New-TimeSpan -Hours ([int]$Matches[2]) -Minutes ([int]$Matches[3]);if($Matches[1] -eq '-'){$off=-$off};return [TimeZoneInfo]::CreateCustomTimeZone($Name,$off,$Name,$Name)}
    $words=@{Eastern=@('Eastern Standard Time','America/New_York');Central=@('Central Standard Time','America/Chicago');Mountain=@('Mountain Standard Time','America/Denver');Arizona=@('US Mountain Standard Time','America/Phoenix');Pacific=@('Pacific Standard Time','America/Los_Angeles');Alaska=@('Alaskan Standard Time','America/Anchorage');Hawaii=@('Hawaiian Standard Time','Pacific/Honolulu')}
    $ids=if($words.ContainsKey($Name)){$words[$Name]}else{@($Name)}
    foreach($id in $ids){try{return [TimeZoneInfo]::FindSystemTimeZoneById($id)}catch{}}
    return $null
}
function Get-RcZoneWord {
    # TimeZoneInfo -> the word printed in reports (Eastern, Central, Mountain, Arizona, Pacific, UTC, or the zone's own name).
    param($Tz)
    if($null -eq $Tz){return 'unknown zone'}
    $id=[string]$Tz.Id
    if($id -match '^(Eastern Standard Time|America/(New_York|Detroit|Indiana/.+|Kentucky/.+))$'){return 'Eastern'}
    if($id -match '^(Central Standard Time|America/Chicago)$'){return 'Central'}
    if($id -match '^(Mountain Standard Time|America/Denver)$'){return 'Mountain'}
    if($id -match '^(US Mountain Standard Time|America/Phoenix)$'){return 'Arizona'}
    if($id -match '^(Pacific Standard Time|America/Los_Angeles)$'){return 'Pacific'}
    if($id -match '^(UTC|Etc/UTC|Etc/GMT|Etc/Universal|Coordinated Universal Time)$'){return 'UTC'}
    if($Tz.StandardName){return [string]$Tz.StandardName};return $id
}
function Repair-RcText {
    # Text written as UTF-8 but read back as code page 437 (an em dash shows as three odd characters): turn it back.
    param([string]$T)
    if(-not $T -or $T -notmatch '[\u0393\u2554\u2557\u2551][\u00c7\u00e4\u00ec\u00c4\u00f9\u00f6\u00a3\u00fb\u00d1\u00f4\u00e8\u00ea\u00a5\u00e2\u00ef\u00ee\u2551\u2591-\u2593]'){return $T}
    try{$enc=[Text.Encoding]::GetEncoding(437)}catch{try{[Text.Encoding]::RegisterProvider([Text.CodePagesEncodingProvider]::Instance);$enc=[Text.Encoding]::GetEncoding(437)}catch{return $T}}
    try{$f=[Text.Encoding]::UTF8.GetString($enc.GetBytes($T));if($f -notmatch [char]0xFFFD){return $f}}catch{}
    return $T
}
function Format-RcTime {param($T) if($null -eq $T){''}else{([datetime]$T).ToString('yyyy-MM-dd HH:mm:ss')}}
function ConvertTo-RcCaseTime {
    # Any moment (DateTimeOffset, UTC or local DateTime) -> wall-clock time in the case time zone.
    param($T,$Tz)
    if($T -is [DateTimeOffset]){return [TimeZoneInfo]::ConvertTime($T,$Tz).DateTime}
    $d=[datetime]$T
    if($d.Kind -eq 'Utc'){return [TimeZoneInfo]::ConvertTimeFromUtc($d,$Tz)}
    if($d.Kind -eq 'Local'){return [TimeZoneInfo]::ConvertTime($d,$Tz)}
    return $d
}

# ---------- case ----------
function New-RcCase {
    # Creates Cases\<slug>\ with its folders and case.json. Returns the case object (with .Path).
    param([string]$Root,[string]$Name,[string]$Matter='',[string]$Organization='',[string[]]$Accounts=@(),[string[]]$Computers=@(),[string[]]$People=@(),
          [string]$PeriodStart='',[string]$PeriodEnd='',[string]$TimeZone='',[string]$Status='Draft for internal review',[string[]]$StillToObtain=@())
    if(-not $Name){throw 'A case needs a name.'}
    $dir=Join-Path (Join-Path $(if($env:RAR_DATA){$env:RAR_DATA}else{$Root}) 'Cases') (Get-RcSlug $Name)
    if(Test-Path -LiteralPath (Join-Path $dir 'case.json')){throw ('A case called '+$Name+' already exists: '+$dir)}
    foreach($d in @('','sources','ocr','collected','published')){[void](New-Item -ItemType Directory -Force -Path (Join-Path $dir $d))}
    if(-not $TimeZone){$TimeZone=[TimeZoneInfo]::Local.Id}
    $case=[pscustomobject]@{
        Tool='traceCORE';Version=$script:RcVersion;Name=$Name;Matter=$(if($Matter){$Matter}else{$Name});Organization=$Organization
        Subject=[pscustomobject]@{Accounts=@($Accounts);Computers=@($Computers);People=@($People)}
        PeriodStart=$PeriodStart;PeriodEnd=$PeriodEnd;TimeZone=$TimeZone;Status=$Status;StillToObtain=@($StillToObtain)
        MatchMinutes=30;MatchMinutesApprox=60;AutoCorrectMaxMinutes=75
        Created=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');CreatedBy=$(try{[Security.Principal.WindowsIdentity]::GetCurrent().Name}catch{[Environment]::UserName})
    }
    Write-RcJson $case (Join-Path $dir 'case.json')
    Write-RcJson @() (Join-Path $dir 'sources.json')
    Save-RcCsv @() (Join-Path $dir 'labels.csv') $script:RcLabelColumns
    Save-RcCsv @() (Join-Path $dir 'records.csv') $script:RcRecordColumns
    Add-RcLog $dir 'case' ('Case created: '+$Name)
    $case | Add-Member -NotePropertyName Path -NotePropertyValue $dir -Force
    return $case
}
function Get-RcCase {
    param([string]$Path)
    $p=if(Test-Path -LiteralPath (Join-Path $Path 'case.json')){$Path}else{Split-Path $Path -Parent}
    $c=Read-RcJson (Join-Path $p 'case.json')
    $c | Add-Member -NotePropertyName Path -NotePropertyValue $p -Force
    return $c
}
function Save-RcCase {
    param($Case)
    $copy=$Case | Select-Object * -ExcludeProperty Path
    Write-RcJson $copy (Join-Path $Case.Path 'case.json')
}
function Add-RcLog {
    # Case activity log (imports, collections, merges). The examiner's row edits go to review-log.csv in stage 4.
    param([string]$CaseDir,[string]$What,[string]$Text)
    if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' ('Case '+$What) $Text}
    $p=Join-Path $CaseDir 'case-log.csv'
    $row=[pscustomobject]@{Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');User=$(try{[Security.Principal.WindowsIdentity]::GetCurrent().Name}catch{[Environment]::UserName});What=$What;Detail=$Text}
    if(Test-Path -LiteralPath $p){$row | Export-Csv -LiteralPath $p -NoTypeInformation -Encoding UTF8 -Append}else{$row | Export-Csv -LiteralPath $p -NoTypeInformation -Encoding UTF8}
}
function Get-RcSources {
    # 7.3: unrolls the list itself (Windows PowerShell 5.1 hands a JSON array back as ONE object when piped).
    param($Case)
    $j=Read-RcJson (Join-Path $Case.Path 'sources.json');$out=New-Object 'System.Collections.Generic.List[object]'
    foreach($x in @($j)){if($x -is [array]){foreach($y in $x){if($null -ne $y){$out.Add($y)}}}elseif($null -ne $x){$out.Add($x)}}
    return $out.ToArray()
}

# ---------- sources ----------
function Add-RcSource {
    # Registers and copies an outside file. Code: a short source code shown in the SOURCE column (B02, AT&T call log, S01 ...).
    param($Case,[string]$File,[string]$Code,[string]$Type,[string]$Description,[string]$Zone='Local',[string]$Precision='minute',
          [string]$RecordLabel='',[string]$Person='',[string]$Written='',[string]$ProvidedBy='',[string]$ProvidedOn='',[string]$Engine='Auto',[string]$Account='')
    if(-not (Test-Path -LiteralPath $File -PathType Leaf)){throw ('File not found: '+$File)}
    if(-not $script:RcSourceTypes.Contains($Type)){throw ('Unknown source type '+$Type+'. Use: '+(@($script:RcSourceTypes.Keys) -join ', '))}
    if(-not $Code){throw 'Each source needs a code (for example B02 or AT&T call log).'}
    # 7.5 H3b: email originals and document versions carry their own zones; the reader writes UTC
    if($Type -in @('EmailOriginal','DocVersion')){
        if((Get-Command Test-TcInReadable -ErrorAction SilentlyContinue) -and -not (Test-TcInReadable $Type $File)){throw $(if($Type -eq 'EmailOriginal'){'Add the original email as .eml or .msg (saved from the mailbox), not a forward, a PDF or a screenshot.'}else{'Document versions reads .docx, .xlsx, .pptx, .doc, .xls, .ppt and .pdf files.'})}
        $Zone='UTC'
    }
    $list=New-Object 'System.Collections.Generic.List[object]';foreach($s in (Get-RcSources $Case)){$list.Add($s)}
    $codes=@($list | ForEach-Object {[string]$_.Code})
    if($codes -contains $Code){throw ('Source code '+$Code+' is already used in this case.')}
    $name=(Get-RcSlug $Code)+'_'+[IO.Path]::GetFileName($File)
    $dest=Join-Path (Join-Path $Case.Path 'sources') $name
    Copy-Item -LiteralPath $File -Destination $dest
    $src=[pscustomobject]@{Code=$Code;Type=$Type;Description=$Description;RecordLabel=$(if($RecordLabel){$RecordLabel}else{$script:RcSourceTypes[$Type].Label})
        File=$name;OriginalPath=$File;SHA256=(Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash;Bytes=(Get-Item -LiteralPath $dest).Length
        Zone=$Zone;Precision=$Precision;Person=$Person;Written=$Written;ProvidedBy=$ProvidedBy;ProvidedOn=$ProvidedOn;Engine=$Engine;Account=$Account
        Added=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Imported='';Records=0;NeedsChecking=0}
    $list.Add($src)
    Write-RcJson $list.ToArray() (Join-Path $Case.Path 'sources.json')
    Add-RcLog $Case.Path 'source' ('Added '+$Code+' ('+$Type+'): '+$name+' SHA-256 '+$src.SHA256)
    return $src
}
function Set-RcSource {
    param($Case,$Source)
    $all=@(Get-RcSources $Case | ForEach-Object {if($_.Code -eq $Source.Code){$Source}else{$_}})
    Write-RcJson $all (Join-Path $Case.Path 'sources.json')
}
function Get-RcRecordId {
    # Identity = source + position in the original (sheet/page/line, or log record number); content hash kept separately,
    # so a corrected row keeps its ID and a changed row can be detected on re-import.
    param([string]$SourceCode,[string]$SourceRef,[int]$Ordinal=0)
    (Get-RcSlug $SourceCode)+'-'+(Get-RcHash ($SourceCode+'|'+$SourceRef+'|'+$Ordinal)).Substring(0,10).ToLowerInvariant()
}
function Complete-RcRecord {
    param($Rec)
    $Rec.Hash=(Get-RcHash ((@($Rec.Kind,$Rec.Start,$Rec.End,$Rec.Account,$Rec.Address,$Rec.Action,$Rec.Detail,$Rec.Person) | ForEach-Object {[string]$_}) -join '|')).Substring(0,16).ToLowerInvariant()
    $Rec
}
function New-RcRecord {
    $o=[ordered]@{};foreach($c in $script:RcRecordColumns){$o[$c]=''};[pscustomobject]$o
}
function Import-RcSource {
    # Reads a registered source into sources\<code>.records.csv (normalized, case time zone). Re-importing replaces that file;
    # rows already checked by the examiner keep "Checked=yes" when their content did not change.
    param($Case,[string]$Code)
    $src=@(Get-RcSources $Case | Where-Object {$_.Code -eq $Code});if(-not $src.Count){throw ('No source '+$Code)};$src=$src[0]
    $path=Join-Path (Join-Path $Case.Path 'sources') $src.File
    $tz=Get-RcTz $Case
    if(-not $script:Ev){$script:Ev=[pscustomobject]@{Root=(Split-Path (Split-Path $Case.Path -Parent) -Parent);Log=(Join-Path $Case.Path 'case-import.log');Progress=$null;OcrDir=(Join-Path $Case.Path 'ocr');PageDir=(Join-Path $Case.Path 'ocr');WinRtReady=$false;AsTaskOp=$null;AsTaskAct=$null;TessReady=$false;TessFailed=$false;Tess=$null}}
    $script:EvTargetTz=$tz
    $ext=[IO.Path]::GetExtension($path).ToLowerInvariant();$engine=''
    $rows=@()
    # 7.5 H3b: email originals, document versions and payment CSVs are read by tcinputs.py
    $inRead=((Get-Command Test-TcInReadable -ErrorAction SilentlyContinue) -and (Test-TcInReadable ([string]$src.Type) $path))
    if($inRead){
        $res=Invoke-TcInputsRead ([string]$src.Type) $path ([string]$src.File -replace '^[^_]*_','')
        Save-TcInFacts $Case.Path ([string]$src.Code) $res
        $old=@{};$op=Join-Path (Join-Path $Case.Path 'sources') ((Get-RcSlug $src.Code)+'.records.csv')
        if(Test-Path -LiteralPath $op){foreach($o in @(Import-Csv -LiteralPath $op)){$old[$o.RecordId]=$o}}
        $type=$script:RcSourceTypes[$src.Type];$out=New-Object 'System.Collections.Generic.List[object]';$seen=@{}
        $szt=Resolve-RcZone $Case ([string](Get-RcProp $src 'Zone' 'Case'))
        foreach($e in @(ConvertFrom-TcInputs $res)){
            $r=New-RcRecord;$ref=[string]$e.Ref;$ord=0;while($seen.ContainsKey($ref+'#'+$ord)){$ord++};$seen[$ref+'#'+$ord]=1
            $r.RecordId=Get-RcRecordId $src.Code $ref $ord;$r.Side=$type.Side;$r.Kind=$type.Kind;$r.RecordLabel=$src.RecordLabel
            # the reader writes times in the source's zone (UTC for email and documents); records keep the case's zone
            $st=[string]$e.Time;if($st -and $null -ne $szt -and [string]$e.Precision -ne 'date only'){try{$dd=[datetime]::SpecifyKind([datetime]::ParseExact($st,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture),'Unspecified');if(-not $szt.IsInvalidTime($dd)){$st=([TimeZoneInfo]::ConvertTimeFromUtc([TimeZoneInfo]::ConvertTimeToUtc($dd,$szt),$tz)).ToString('yyyy-MM-dd HH:mm:ss')}}catch{}}
            $r.Start=$st;$r.Precision=$(if($e.Precision -eq 'second' -and [string]$src.Precision -and [string]$src.Precision -ne 'minute'){[string]$src.Precision}else{[string]$e.Precision})
            $r.Account=$(if($e.Account){[string]$e.Account}else{[string](Get-RcProp $src 'Account' '')});$r.Address=[string]$e.Address;$r.Action=[string]$e.Action;$r.Detail=[string]$e.Detail
            $r.Person=[string]$src.Person;$r.Written=[string]$src.Written;$r.SourceCode=$src.Code;$r.SourceRef=$ref
            [void](Complete-RcRecord $r)
            $r.Checked=$(if($old.ContainsKey($r.RecordId) -and $old[$r.RecordId].Checked -ne 'yes' -and $old[$r.RecordId].Hash -eq $r.Hash){[string]$old[$r.RecordId].Checked}else{'yes'})
            $out.Add($r)
        }
        Save-RcCsv $out.ToArray() $op $script:RcRecordColumns
        $src.Imported=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');$src.Records=$out.Count;$src.NeedsChecking=0
        Set-RcSource $Case $src
        Add-RcLog $Case.Path 'import' ($src.Code+': '+$out.Count+' records ('+[string]$res.Format+', '+[string]$res.Engine+')'+$(if(@($res.Notes).Count){'; '+(@($res.Notes) -join ' ')}else{''}))
        return $out.ToArray()
    }
    switch -Regex ($ext){
        '^\.xlsx$' {$rows=@(Read-EvXlsx $path);$engine='xlsx'}
        '^\.(csv|tsv|txt)$' {$rows=@(Read-EvDelimited $path);$engine='text'}
        '^\.pdf$' {foreach($pg in @(Convert-EvPdfToImages $path (Join-Path $Case.Path 'ocr'))){$rows+=@(Read-EvImageRows $pg.Png ([string]$src.Engine) ('page '+$pg.Page))};$engine='ocr'}
        '^\.(png|jpe?g|bmp|tiff?|gif)$' {$p=Get-EvPreparedImage $path (Join-Path $Case.Path 'ocr');$rows=@(Read-EvImageRows $p ([string]$src.Engine));$engine='ocr'}
        default {throw ('File type '+$ext+' is not supported. Save it as CSV, Excel, PDF or a picture.')}
    }
    $kindForParser=switch($src.Type){'SignIn'{'SignIn'}'Call'{'Call'}'Statement'{'Statement'}'Known'{'Known'}default{'Event'}}
    $ev=@(ConvertTo-EvRecords $rows $kindForParser ([string]$src.Zone) $src.File $engine ([string]$src.Person))
    $old=@{};$op=Join-Path (Join-Path $Case.Path 'sources') ((Get-RcSlug $src.Code)+'.records.csv')
    if(Test-Path -LiteralPath $op){foreach($o in @(Import-Csv -LiteralPath $op)){$old[$o.RecordId]=$o}}
    $type=$script:RcSourceTypes[$src.Type];$out=New-Object 'System.Collections.Generic.List[object]';$seen=@{}
    foreach($e in $ev){
        $r=New-RcRecord
        $ref=[string]$e.SourceRef;$ord=0;while($seen.ContainsKey($ref+'#'+$ord)){$ord++};$seen[$ref+'#'+$ord]=1
        $r.RecordId=Get-RcRecordId $src.Code $ref $ord
        $r.Side=$type.Side;$r.Kind=$(if($src.Type -eq 'Call' -and $e.Kind -in 'Text','Data'){$e.Kind}else{$type.Kind});$r.RecordLabel=$src.RecordLabel
        $r.Start=[string]$e.Time;$r.Precision=[string]$src.Precision
        $r.Account=$(if($e.User){[string]$e.User}else{[string](Get-RcProp $src 'Account' '')});$r.Address=$(if($e.IP){$e.IP}else{[string]$e.Number})
        $r.Action=$(if($src.Type -eq 'Call'){(@($e.Direction,$(if($r.Kind -eq 'Text'){'text'}else{'call'})) | Where-Object {$_}) -join ' '}else{[string]$e.Action})
        $r.Detail=$(if($src.Type -eq 'Call'){(@($(if($e.Duration){[string]$e.Duration+' min'}else{''}),[string]$e.Location) | Where-Object {$_}) -join '; '}elseif($src.Type -eq 'Statement'){[string]$e.Detail}else{(@([string]$e.Location,[string]$e.Detail) | Where-Object {$_}) -join '; '})
        if($src.Type -eq 'Call' -and $e.Duration -and $r.Start){$m=0;if([int]::TryParse(([string]$e.Duration -replace '[^\d]',''),[ref]$m) -and $m -gt 0){$r.End=([datetime]::ParseExact($r.Start,'yyyy-MM-dd HH:mm:ss',$null)).AddMinutes($m).ToString('yyyy-MM-dd HH:mm:ss')}}
        $r.Person=$(if($e.Person){[string]$e.Person}else{[string]$src.Person});$r.Written=[string]$src.Written;$r.Approximate=[string]$e.Approximate
        if($src.Type -eq 'Statement'){
            # A statements list can hold several accounts; a per-row source ("Sam's daily log (email 11/05 4:22 PM)") is kept as Written.
            $parts=@(([string]$e.Action) -split ' \| ');if($parts.Count -ge 3 -and $parts[0] -ne $r.Person -and $parts[0] -ne $r.Detail){$r.Written=$(if($src.Person -and $r.Person -eq $src.Person -and $src.Written){$parts[0]+'; '+$src.Written}else{$parts[0]})}
            $r.Action=''
            if(-not $r.Detail){$r.Detail=[string]$e.Detail}
        }
        if($r.Start -and $r.Start.EndsWith(' 00:00:00') -and ([string]$e.Check) -match 'No time found'){$r.Precision='date only'}
        elseif($r.Approximate -match '^(yes|y|true|1|about|approx)'){$r.Precision='about'}
        if($src.Type -eq 'Payment' -and (Get-Command Get-TcInRefs -ErrorAction SilentlyContinue)){$rf=@(Get-TcInRefs ([string]$r.Action+' '+[string]$r.Detail));if($rf.Count){$r.Detail=((@([string]$r.Detail)+@($rf | ForEach-Object {'Ref '+$_})) | Where-Object {$_}) -join '; '}}
        $r.SourceCode=$src.Code;$r.SourceRef=$ref
        [void](Complete-RcRecord $r)
        $chk=[string]$e.Check
        $r.Checked=$(if($old.ContainsKey($r.RecordId) -and $old[$r.RecordId].Checked -eq 'yes' -and $old[$r.RecordId].Hash -eq $r.Hash){'yes'}elseif($engine -eq 'ocr' -or ($chk -and $chk -ne 'Read by OCR - compare with the picture')){'needs checking: '+$(if($chk){$chk}else{'read by OCR'})}else{'yes'})
        $out.Add($r)
    }
    # a document's own date is an event too ("Example Bank email, 11/05/2026 1:46 PM")
    if($src.Type -eq 'Document' -and [string]$src.Written -match '(\d{1,2})/(\d{1,2})/(\d{4})\s+(\d{1,2}):(\d\d)\s*([AP]M)'){
        $h=[int]$Matches[4];if($Matches[6] -eq 'PM' -and $h -ne 12){$h+=12};if($Matches[6] -eq 'AM' -and $h -eq 12){$h=0}
        $r=New-RcRecord;$r.Side='Outside';$r.Kind='Document';$r.RecordLabel=$src.RecordLabel
        $r.Start=(New-Object datetime ([int]$Matches[3]),([int]$Matches[1]),([int]$Matches[2]),$h,([int]$Matches[5]),0).ToString('yyyy-MM-dd HH:mm:ss');$r.Precision='minute'
        $r.Action=[string]$src.Description;$r.Person=[string]$src.Person;$r.Written=[string]$src.Written;$r.SourceCode=$src.Code;$r.SourceRef='the document itself';$r.RecordId=Get-RcRecordId $src.Code 'document itself';$r.Checked='yes'
        [void](Complete-RcRecord $r);$out.Add($r)
    }
    Save-RcCsv $out.ToArray() $op $script:RcRecordColumns
    if($src.Type -eq 'Known'){Add-RcLabelsFromRecords $Case $out.ToArray()}
    $src.Imported=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');$src.Records=$out.Count;$src.NeedsChecking=@($out | Where-Object {$_.Checked -ne 'yes'}).Count
    Set-RcSource $Case $src
    Add-RcLog $Case.Path 'import' ($src.Code+': '+$out.Count+' records, '+$src.NeedsChecking+' need checking')
    return $out.ToArray()
}

# ---------- labels ----------
function Get-RcLabels {param($Case) $p=Join-Path $Case.Path 'labels.csv';if(Test-Path -LiteralPath $p){@(Import-Csv -LiteralPath $p | Where-Object {$_.Value})}else{@()}}
function Set-RcLabel {
    # Adds or updates one label. Trust: Trusted | Ours | Attacker | Suspicious | Unknown. Definition: the sentence used in "How to read this timeline".
    param($Case,[string]$Value,[string]$Type='',[string]$Label='',[string]$Trust='Unknown',[string]$Definition='',[string]$Note='')
    if(-not $Type){$Type=if(Get-EvIP $Value){'IP'}elseif(Get-EvPhone $Value){'Phone'}elseif($Value -match '@'){'Email'}else{'Other'}}
    $norm={param($v,$t) if($t -eq 'Phone'){Format-EvPhone (Get-EvPhone $v)}else{([string]$v).Trim()}}
    $key=& $norm $Value $Type
    $rows=New-Object 'System.Collections.Generic.List[object]';$done=$false
    foreach($l in (Get-RcLabels $Case)){if((& $norm $l.Value $l.Type) -eq $key){$rows.Add([pscustomobject]@{Value=$key;Type=$Type;Label=$Label;Trust=$Trust;Definition=$Definition;Note=$Note});$done=$true}else{$rows.Add($l)}}
    if(-not $done){$rows.Add([pscustomobject]@{Value=$key;Type=$Type;Label=$Label;Trust=$Trust;Definition=$Definition;Note=$Note})}
    Save-RcCsv $rows.ToArray() (Join-Path $Case.Path 'labels.csv') $script:RcLabelColumns
}
function Add-RcLabelsFromRecords {
    param($Case,$Records)
    foreach($r in @($Records)){if($r.Address -and -not @(Get-RcLabels $Case | Where-Object {$_.Value -eq $r.Address}).Count){Set-RcLabel $Case $r.Address '' $r.Action 'Unknown' '' ('from '+$r.SourceCode)}}
}

# ---------- records from this tool's own collections (Side = Computer) ----------
function Add-RcCollected {
    # Registers a collection run in collected\<computer>_<time>\ and writes its normalized records there.
    param($Case,[string]$Computer,[string]$RunName,[string]$Description,$Records,[string]$Origin='')
    $dir=Join-Path (Join-Path $Case.Path 'collected') ((Get-RcSlug $Computer)+'_'+(Get-RcSlug $RunName))
    [void](New-Item -ItemType Directory -Force -Path $dir)
    $old=@{};$rp=Join-Path $dir 'records.csv';if(Test-Path -LiteralPath $rp){foreach($o in @(Import-Csv -LiteralPath $rp)){$old[$o.RecordId]=$o}}
    $recs=@(@($Records) | Where-Object {$_})
    # Collection always covers the whole case period (plus the day after the end, for late records).
    $ps=[string](Get-RcProp $Case 'PeriodStart' '');$pe=[string](Get-RcProp $Case 'PeriodEnd' '')
    # 7.4: what live response saw at collection is kept whatever the period ("are they still here?").
    $keep=@('Program running','Connection open','Signed in at collection','Clock check')
    if($ps){$recs=@($recs | Where-Object {[string]$_.Start -ge $ps -or $keep -contains [string]$_.Kind})}
    if($pe){$cut=([datetime]::ParseExact($pe,'yyyy-MM-dd',$null)).AddDays(2).ToString('yyyy-MM-dd');$recs=@($recs | Where-Object {[string]$_.Start -lt $cut -or $keep -contains [string]$_.Kind})}
    foreach($r in $recs){if(-not $r.Computer){$r.Computer=$Computer};[void](Complete-RcRecord $r);if(-not $r.Checked){$r.Checked='yes'}}
    Save-RcCsv $recs $rp $script:RcRecordColumns
    $info=[pscustomobject]@{Computer=$Computer;Run=$RunName;Description=$Description;Origin=$Origin;Records=$recs.Count;Added=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')}
    Write-RcJson $info (Join-Path $dir 'collection.json')
    Add-RcLog $Case.Path 'collected' ($Computer+' '+$RunName+': '+$recs.Count+' records ('+$Description+')')
    return $recs
}
function ConvertFrom-RcCaseReviewEvents {
    # The incident trace's events.csv -> sign-ins and unlocks by real accounts, remote sessions, installs, services, malware.
    param($Case,[string]$EventsCsv,[string]$Code)
    $tz=Get-RcTz $Case;$out=New-Object 'System.Collections.Generic.List[object]'
    $types=@{'2'='Signed in at the keyboard';'7'='Windows unlocked';'10'='Remote Desktop sign-in';'11'='Signed in with saved credentials (cached)'}
    foreach($e in @(Import-Csv -LiteralPath $EventsCsv)){
        $kind='';$action='';$acct=[string]$e.User
        if($e.EventId -eq '4624' -and $types.ContainsKey([string]$e.LogonType) -and $acct -and $acct -notmatch '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|DWM-\d+|UMFD-\d+|ANONYMOUS LOGON)$' -and $acct -notmatch '\$$'){
            if([string]$e.LogonType -eq '11' -and [string]$e.Address -eq '127.0.0.1'){continue}
            $kind=$(if($e.LogonType -eq '10'){'Remote sign-in'}elseif($e.LogonType -eq '7'){'Unlock'}else{'Sign-in'});$action=$types[[string]$e.LogonType]
        }
        elseif($e.EventId -in '4800','4801','4647'){$kind=$(if($e.EventId -eq '4800'){'Lock'}elseif($e.EventId -eq '4801'){'Unlock'}else{'Sign-out'});$action=@{'4800'='Windows locked';'4801'='Windows unlocked';'4647'='Signed out'}[[string]$e.EventId]}
        elseif($e.Source -eq 'RDP-sessions' -and $e.EventId -in '21','22','24','25'){$kind='Remote session';$action=@{'21'='Remote Desktop session signed in';'22'='Remote Desktop shell started';'24'='Remote Desktop session disconnected';'25'='Remote Desktop session reconnected'}[[string]$e.EventId]}
        elseif($e.EventId -in '11707','11724'){$kind='Install';$action=$(if($e.EventId -eq '11707'){'Software installed'}else{'Software removed'})}
        elseif($e.EventId -eq '7045'){$kind='Service install';$action='New service installed'}
        elseif($e.EventId -eq '4625' -and $acct -notmatch '\$$'){$kind='Failed sign-in';$action=('Sign-in failed'+$(if([string]$e.LogonType -eq '10'){' (Remote Desktop)'}elseif([string]$e.LogonType -eq '3'){' (network)'}else{''}))}
        else{continue}
        $t=[DateTimeOffset]::MinValue;if(-not [DateTimeOffset]::TryParse([string]$e.TimeLocal,[ref]$t)){continue}
        $r=New-RcRecord;$r.Side='Computer';$r.Kind=$kind;$r.RecordLabel='Laptop';$r.Start=Format-RcTime (ConvertTo-RcCaseTime $t $tz);$r.Precision='second'
        $r.Account=$acct;$r.Address=$(if($e.Address -and $e.Address -ne '-' -and $e.Address -ne '127.0.0.1'){[string]$e.Address}else{''});$r.Action=$action
        $msg=[string]$e.Message;if($msg.Length -gt 200){$msg=$msg.Substring(0,200)}
        $r.Detail=$(if($kind -in 'Install','Service install'){$msg}else{''})
        $r.SourceCode=$Code;$r.SourceRef=([string]$e.Log+' '+$e.EventId+' #'+$e.RecordId)
        $r.RecordId=Get-RcRecordId $Code ([string]$e.Log+'#'+$e.RecordId)
        $out.Add($r)
    }
    return $out.ToArray()
}
function ConvertFrom-RcSrumSlots {
    # SRUM per-slot rows -> spans. Consecutive slots for the same app and activity (gap <= one slot) become one span;
    # the precision is the slot length, shown as +/- in the timeline. Activities: InFocus (on screen), UserInput (clicked or typed),
    # KeyboardInput (typed), AudioIn, AudioOut. Network-only slots are skipped.
    param($Case,[string]$Csv,[string]$Code,[string[]]$Apps=@(),[string]$StartCol='SlotStartLocal',[string]$EndCol='SlotEndLocal',[string]$ActivityCol='Activity',[string]$AppCol='App',[string]$FixedApp='')
    $words=@{InFocus='on screen';FOCUS='on screen';UserInput='clicked or typed in';INPUT='clicked or typed in';KeyboardInput='typing in';AudioOut='playing sound';AudioIn='using the microphone'}
    $raw=@(Import-Csv -LiteralPath $Csv)
    if($raw.Count -and -not $raw[0].PSObject.Properties[$ActivityCol]){foreach($alt in 'Activity','Kind'){if($raw[0].PSObject.Properties[$alt]){$ActivityCol=$alt;break}}}
    $rows=@($raw | Where-Object {$words.ContainsKey([string]$_.$ActivityCol)})
    if($Apps.Count){$rows=@($rows | Where-Object {$a=$(if($FixedApp){$FixedApp}else{[string]$_.$AppCol});@($Apps | Where-Object {$a -like $_}).Count})}
    $groups=$rows | Group-Object {($(if($FixedApp){$FixedApp}else{[string]$_.$AppCol}))+'|'+[string]$_.$ActivityCol}
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($g in $groups){
        $app,$act=$g.Name -split '\|',2
        $slots=@($g.Group | ForEach-Object {[pscustomobject]@{S=[datetime]::ParseExact([string]$_.$StartCol,'yyyy-MM-dd HH:mm:ss',$null);E=[datetime]::ParseExact([string]$_.$EndCol,'yyyy-MM-dd HH:mm:ss',$null)}} | Sort-Object S,E -Unique)
        $cur=$null
        $flush={param($c) $r=New-RcRecord;$r.Side='Computer';$r.Kind='App use';$r.RecordLabel='Laptop';$r.Start=Format-RcTime $c.S;$r.End=Format-RcTime $c.E;$r.Precision=('+/- '+[Math]::Round($c.Slot)+' s');$r.Action=($app+' '+$words[$act]);$r.Detail=$act;$r.SourceCode=$Code;$r.SourceRef=('SRUM '+$act+' '+$app+' '+(Format-RcTime $c.S));$r.RecordId=Get-RcRecordId $Code $r.SourceRef;$out.Add($r)}
        foreach($s in $slots){
            $len=($s.E-$s.S).TotalSeconds
            if($cur -and $s.S -le $cur.E.AddSeconds([Math]::Max($len,$cur.Slot)+1)){if($s.E -gt $cur.E){$cur.E=$s.E};if($len -gt $cur.Slot){$cur.Slot=$len}}
            else{if($cur){& $flush $cur};$cur=[pscustomobject]@{S=$s.S;E=$s.E;Slot=$len}}
        }
        if($cur){& $flush $cur}
    }
    return $out.ToArray()
}
function ConvertFrom-RcPrefetch {
    param($Case,[string]$Csv,[string]$Code)
    $out=New-Object 'System.Collections.Generic.List[object]';$seen=@{}
    foreach($p in @(Import-Csv -LiteralPath $Csv)){
        $k=[string]$p.RunTimeUTC+'|'+$p.Executable;if($seen.ContainsKey($k)){continue};$seen[$k]=1
        $tz=Get-RcTz $Case;$t=[datetime]::SpecifyKind([datetime]::ParseExact([string]$p.RunTimeUTC,'yyyy-MM-dd HH:mm:ss',$null),'Utc')
        $r=New-RcRecord;$r.Side='Computer';$r.Kind='Program run';$r.RecordLabel='Laptop';$r.Start=Format-RcTime (ConvertTo-RcCaseTime $t $tz);$r.Precision='second'
        $r.Action=([string]$p.Executable+' started');$r.SourceCode=$Code;$r.SourceRef=('Prefetch '+$p.PrefetchFile+' '+$p.RunTimeUTC);$r.RecordId=Get-RcRecordId $Code $r.SourceRef
        $out.Add($r)
    }
    return $out.ToArray()
}


# ---------- stage 2: the computer events a timeline needs, from the incident trace's own outputs ----------
# Key events are always drafted into the timeline; other computer records only when they fall within the
# matching window (30 min) of an outside or statement row. Everything stays in records.csv either way.
function ConvertFrom-RcSecurityHistory {
    # 7.2: security-software-v7.2\security-history.csv -> antivirus, anti-spyware, firewall and security services
    # switched on, off, paused, expired, changed or installed (Security Center, Defender and System logs).
    param($Case,[string]$Csv,[string]$Code)
    $out=New-Object 'System.Collections.Generic.List[object]';$tz=Get-RcTz $Case
    foreach($p in @(Import-Csv -LiteralPath $Csv)){
        if(-not $p.TimeUtc){continue}
        $t=[datetime]::SpecifyKind([datetime]::ParseExact([string]$p.TimeUtc,'yyyy-MM-dd HH:mm:ss',$null),'Utc')
        $r=New-RcRecord;$r.Side='Computer';$r.Kind='Security software';$r.RecordLabel='Laptop';$r.Start=Format-RcTime (ConvertTo-RcCaseTime $t $tz);$r.Precision='second'
        $r.Action=([string]$p.Product+' '+[string]$p.Change+$(if([string]$p.Source -match '^Application'){' (Windows Security Center)'}elseif([string]$p.Source -match '^Defender'){' (Defender log)'}else{' (System log)'}))
        $r.SourceCode=$Code;$r.SourceRef=([string]$p.Source+' '+[string]$p.TimeUtc+' '+[string]$p.Product+' '+[string]$p.Change);$r.RecordId=Get-RcRecordId $Code $r.SourceRef
        $out.Add($r)
    }
    return $out.ToArray()
}

function ConvertFrom-RcDeletedFiles {
    # 7.2: deleted-files-v7.2\deleted-files.csv -> files deleted in the period (exact time from the change journal or
    # Recycle Bin; "Other" files and folders are left out), update-activity.csv -> routine update bursts.
    param($Case,[string]$Dir,[string]$Code)
    $out=New-Object 'System.Collections.Generic.List[object]';$tz=Get-RcTz $Case;$ci=[Globalization.CultureInfo]::InvariantCulture
    $f=Join-Path $Dir 'deleted-files.csv'
    if(Test-Path -LiteralPath $f){
        foreach($p in @(Import-Csv -LiteralPath $f)){
            if(-not $p.DeletedUtc -or $p.Category -eq 'Other' -or [string]$p.Folder -eq 'True'){continue}
            $t=[datetime]::SpecifyKind([datetime]::ParseExact([string]$p.DeletedUtc,'yyyy-MM-dd HH:mm:ss',$ci),'Utc')
            $r=New-RcRecord;$r.Side='Computer';$r.Kind='File deleted';$r.RecordLabel='Laptop';$r.Start=Format-RcTime (ConvertTo-RcCaseTime $t $tz);$r.Precision='second'
            $r.Action=[string]$p.Path;$r.Detail=([string]$p.Category+'; '+$(if($p.Recovered -eq 'yes'){'recovered from '+$(switch -Regex ([string]$p.Method){'^Free clusters'{'free clusters'}'^Data held'{'the file record'}'^Recycle Bin'{'the Recycle Bin'}'^Shadow copy of (.+)$'{'a shadow copy of '+$Matches[1]}default{[string]$p.Method}})+', SHA-256 '+([string]$p.SHA256).Substring(0,[Math]::Min(12,([string]$p.SHA256).Length))}else{'not recovered'}))
            $r.SourceCode=$Code;$r.SourceRef=('deleted-files.csv '+[string]$p.When+' '+[string]$p.DeletedUtc+' '+[string]$p.Path);$r.RecordId=Get-RcRecordId $Code $r.SourceRef
            $out.Add($r)
        }
    }
    $u=Join-Path $Dir 'update-activity.csv'
    if(Test-Path -LiteralPath $u){
        foreach($p in @(Import-Csv -LiteralPath $u)){
            if(-not $p.FromUtc){continue}
            $t=[datetime]::SpecifyKind([datetime]::ParseExact([string]$p.FromUtc,'yyyy-MM-dd HH:mm:ss',$ci),'Utc')
            $r=New-RcRecord;$r.Side='Computer';$r.Kind='System update';$r.RecordLabel='Laptop';$r.Start=Format-RcTime (ConvertTo-RcCaseTime $t $tz);$r.Precision='minute'
            if($p.ToLocal -and $p.FromLocal -and $p.ToLocal -ne $p.FromLocal){try{$d=([datetime]::ParseExact([string]$p.ToLocal,'yyyy-MM-dd HH:mm:ss',$ci))-([datetime]::ParseExact([string]$p.FromLocal,'yyyy-MM-dd HH:mm:ss',$ci));$r.End=Format-RcTime ((ConvertTo-RcCaseTime $t $tz).Add($d))}catch{}}
            $r.Action=([string]$p.Kind+': '+('{0:N0}' -f [int]$p.Files)+' files removed or replaced');$r.SourceCode=$Code;$r.SourceRef=('update-activity.csv '+[string]$p.Kind+' '+[string]$p.FromUtc);$r.RecordId=Get-RcRecordId $Code $r.SourceRef
            $out.Add($r)
        }
    }
    return $out.ToArray()
}

$script:RcKeyKinds=@('Sign-in','Unlock','Lock','Sign-out','Remote sign-in','Remote session','Install','Service install','Lid open','Lid closed','Network join','Asleep','Start-up','Shut down','RSA app log','Browser history boundary','Browser history cleared','Security software','File deleted','System update')
function Test-RcKeyRecord {
    param($Rec)
    if($script:RcKeyKinds -contains [string]$Rec.Kind){return $true}
    if([string]$Rec.Kind -eq 'App use' -and [string]$Rec.Action -match '(?i)\bRSA\b|SecurID'){return $true}
    return $false
}
function Get-RcNetworkMap {
    # Network name (Windows network profile or Wi-Fi name) -> public address, from the incident trace's learned table.
    param([string]$Csv)
    $m=@{};if($Csv -and (Test-Path -LiteralPath $Csv)){foreach($r in @(Import-Csv -LiteralPath $Csv)){if($r.NetworkName -and $r.PublicIP -match '^\d+\.\d+\.\d+\.\d+$'){$m[[string]$r.NetworkName]=[string]$r.PublicIP}}}
    $m
}
function ConvertFrom-RcComputerTimeline {
    # bank-correlation-v4\computer-timeline.csv -> lid, sleep/wake, start-up/shut-down, network joins, Wi-Fi, browser history cleared.
    param($Case,[string]$Csv,[string]$Code,[hashtable]$NetMap=@{})
    $out=New-Object 'System.Collections.Generic.List[object]';$n=0
    foreach($e in @(Import-Csv -LiteralPath $Csv)){
        $n++;$src=[string]$e.Source;$det=[string]$e.Detail;$kind='';$action='';$addr='';$extra=''
        switch -Regex ($src){
            'Kernel-Power 50[67]$' {
                $reason=if($det -match 'Reason:\s*(.+?)\.?\s*$'){$Matches[1]}else{''}
                $closing=$src -match '506$'
                if($reason -eq 'Lid'){$kind=$(if($closing){'Lid closed'}else{'Lid open'});$action=$(if($closing){'Lid closed (Modern Standby)'}else{'Lid opened; Windows resumes'})}
                else{$kind='Standby';$action=$(if($closing){'Entered Modern Standby'}else{'Left Modern Standby'});$extra=('reason: '+$reason)}
            }
            'Kernel-Power 42$' {$kind='Sleep';$action='Went to sleep'}
            '(EventLog 6005|Kernel-General 12)$' {$kind='Start-up';$action='Windows started'}
            '(EventLog 6006|Kernel-General 13)$' {$kind='Shut down';$action='Windows shut down'}
            'EventLog 6008$' {$kind='Shut down';$action='Unexpected shutdown recorded'}
            'User32 1074$' {$kind='Shut down';$action='Restart or shut down requested';$extra=$det}
            'NetworkProfile 1000[01]$' {
                if($det -match '^Identifying'){continue}
                $kind=$(if($src -match '10000$'){'Network join'}else{'Network left'});$action=$(if($kind -eq 'Network join'){'Joined network "'+$det+'"'}else{'Left network "'+$det+'"'})
                if($NetMap.ContainsKey($det)){$addr=$NetMap[$det]}
            }
            'WLAN-AutoConfig 800[13]$' {
                $ssid=if($det -match 'SSID=([^ ]*)'){$Matches[1]}else{''}
                $kind=$(if($src -match '8001$'){'Wi-Fi connected'}else{'Wi-Fi disconnected'});$action=($kind+' "'+$ssid+'"')
                if($NetMap.ContainsKey($ssid)){$addr=$NetMap[$ssid]}
            }
            default {if([string]$e.State -in @('HISTORY-CLEARED','HISTORY-BOUNDARY')){$kind='Browser history boundary';$action='Earliest retained browser entry; deletion is not established';$extra=$det}else{continue}}
        }
        if(-not $kind){continue}
        $r=New-RcRecord;$r.Side='Computer';$r.Kind=$kind;$r.RecordLabel='Laptop';$r.Start=([string]$e.TimeLocal);$r.Precision='second'
        $r.Address=$addr;$r.Action=$action;$r.Detail=$extra;$r.SourceCode=$Code;$r.SourceRef=($src+' line '+($n+1))
        $r.RecordId=Get-RcRecordId $Code ($src+'|'+$e.TimeLocal+'|'+$det)
        $out.Add($r)
    }
    return $out.ToArray()
}
function ConvertFrom-RcSleepIntervals {
    param($Case,[string]$Csv,[string]$Code)
    $out=New-Object 'System.Collections.Generic.List[object]'
    foreach($e in @(Import-Csv -LiteralPath $Csv)){
        $r=New-RcRecord;$r.Side='Computer';$r.Kind='Asleep';$r.RecordLabel='Laptop';$r.Start=[string]$e.SleepLocal;$r.End=[string]$e.WakeLocal;$r.Precision='second'
        $h=0.0;[void][double]::TryParse([string]$e.Hours,[Globalization.NumberStyles]::Float,[Globalization.CultureInfo]::InvariantCulture,[ref]$h)
        $r.Action='Asleep or hibernating (no activity possible)';$r.Detail=('{0:0.0} hours' -f $h);$r.SourceCode=$Code;$r.SourceRef=('sleep interval '+$e.SleepLocal)
        $r.RecordId=Get-RcRecordId $Code $r.SourceRef;$out.Add($r)
    }
    return $out.ToArray()
}
function ConvertFrom-RcBrowserVisits {
    param($Case,[string]$Csv,[string]$Code)
    $out=New-Object 'System.Collections.Generic.List[object]';$n=0
    foreach($e in @(Import-Csv -LiteralPath $Csv)){
        $n++;$t=[string](Get-RcProp $e 'VisitLocal' (Get-RcProp $e 'TimeLocal' ''));if(-not $t){continue}
        $url=[string]$e.Url;$site=if($url -match '^[a-z]+://([^/:?#]+)'){$Matches[1] -replace '^www\.',''}else{''}
        $r=New-RcRecord;$r.Side='Computer';$r.Kind='Browser';$r.RecordLabel='Laptop';$r.Start=$t;$r.Precision='second';$r.Account=[string]$e.User
        $r.Action=$(if($e.Title){Repair-RcText ([string]$e.Title)}else{$site});$r.Detail=$(if($url.Length -gt 300){$url.Substring(0,300)}else{$url});$r.SourceCode=$Code
        $r.SourceRef=([string]$e.Browser+' History '+$t);$r.RecordId=Get-RcRecordId $Code ([string]$e.Browser+'|'+$t+'|'+$url)
        $out.Add($r)
    }
    return $out.ToArray()
}
function ConvertFrom-RcRsaLogs {
    # RSA Authenticator's own log files (times in UTC). "GetNotifications" is written each time the app is brought up and checks in;
    # "LoadAuthenticators" when it loads the token list (app opened).
    param($Case,[string[]]$Files,[string]$Code)
    $tz=Get-RcTz $Case;$out=New-Object 'System.Collections.Generic.List[object]';$seen=@{}
    foreach($f in $Files){
        $ln=0
        foreach($line in [IO.File]::ReadLines($f)){
            $ln++
            if($line -notmatch '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.\d+ \S+ \[\w\] \[(NotificationQueue\.GetNotifications|MfaAuthenticatorsViewModel\.LoadAuthenticators)\] Enter'){continue}
            $what=$Matches[2];$u=[datetime]::SpecifyKind([datetime]::ParseExact($Matches[1],'yyyy-MM-dd HH:mm:ss',$null),'Utc')
            $t=Format-RcTime (ConvertTo-RcCaseTime $u $tz);$k=$t+'|'+$what;if($seen.ContainsKey($k)){continue};$seen[$k]=1
            $r=New-RcRecord;$r.Side='Computer';$r.Kind='RSA app log';$r.RecordLabel='Laptop';$r.Start=$t;$r.Precision='second'
            $r.Action=$(if($what -like 'Notification*'){'RSA app log entry (app checks in)'}else{'RSA app loads its token list'});$r.SourceCode=$Code
            $r.SourceRef=([IO.Path]::GetFileName($f)+' line '+$ln);$r.RecordId=Get-RcRecordId $Code ([IO.Path]::GetFileName($f)+'|'+$ln)
            $out.Add($r)
        }
    }
    return $out.ToArray()
}
function ConvertFrom-RcRemoteSessions {
    param($Case,[string]$Csv,[string]$Code)
    $out=New-Object 'System.Collections.Generic.List[object]';$n=0
    foreach($e in @(Import-Csv -LiteralPath $Csv)){
        $n++;if(-not $e.TimeLocal){continue}
        $r=New-RcRecord;$r.Side='Computer';$r.Kind='Remote session';$r.RecordLabel='Laptop';$r.Start=[string]$e.TimeLocal;$r.Precision='second';$r.Account=[string]$e.Operator
        $d=[string]$e.Detail;if($d.Length -gt 200){$d=$d.Substring(0,200)}
        $r.Action=([string]$e.Tool+': '+[string]$e.Record);$r.Detail=$d;$r.SourceCode=$Code;$r.SourceRef=('remote-control sessions line '+($n+1));$r.RecordId=Get-RcRecordId $Code ($e.TimeLocal+'|'+$e.Tool+'|'+$e.Record+'|'+$n)
        $out.Add($r)
    }
    return $out.ToArray()
}
function Import-RcCaseReviewRun {
    # 7.2: a packed run (Evidence-*.zip next to it) is unpacked to a temporary folder on the tool drive, read, then removed.
    # One call per collection run: finds every output the incident trace wrote and adds its records to the case.
    # Run: the IncidentTrace_<computer>_<time> folder (RemoteAccess_ before 7.2). Extra: more folders to search for RSA logs (an earlier run).
    param($Case,[string]$Run,[string]$Computer='',[string[]]$ExtraRsaLogDirs=@())
    if(-not (Get-Command Open-TcRunForReading -ErrorAction SilentlyContinue)){. (Join-Path $PSScriptRoot 'V72-Pack.ps1')}
    $origin=$Run;$opened=Open-TcRunForReading $Run;$Run=$opened.Path
    try{
    $meta=Join-Path $Run 'metadata.json';if(-not $Computer){$Computer=if(Test-Path -LiteralPath $meta){[string](Get-RcProp (Read-RcJson $meta) 'ComputerName' '')}else{''}};if(-not $Computer){$Computer=(Split-Path $Run -Leaf) -replace '^(?:IncidentTrace|RemoteAccess)_([^_]+)_.*$','$1'}
    $runName=(Split-Path $Run -Leaf) -replace '^(IncidentTrace|RemoteAccess)_[^_]+_',''
    # Imported packages can have the same device/minute leaf in different cases. Namespace their
    # normalized collection folder by immutable PackageId, retaining the original source path.
    $packageManifest=Join-Path $Run 'manifest.json'
    if(Test-Path -LiteralPath $packageManifest){$pm=Read-RcJson $packageManifest;if([string](Get-RcProp $pm 'Format' '') -eq 'traceCORE exchange package' -and @('macos','linux') -contains [string](Get-RcProp (Get-RcProp $pm 'Source' $null) 'Os' '')){$pidText=[string](Get-RcProp $pm 'PackageId' '');if(-not $pidText){throw 'The package has no identity.'};$runName='package-'+(Get-RcHash $pidText).ToLowerInvariant()}}
    $bc=Join-Path $Run 'bank-correlation-v4';$rsa=Join-Path $Run 'rsa-authenticator-v4.5'
    $parts=New-Object 'System.Collections.Generic.List[object]';$recs=New-Object 'System.Collections.Generic.List[object]'
    $add={param([string]$What,[scriptblock]$Do) try{$x=@(& $Do);foreach($y in $x){$recs.Add($y)};$parts.Add([pscustomobject]@{Part=$What;Records=$x.Count})}catch{$parts.Add([pscustomobject]@{Part=$What;Records=('failed: '+$_.Exception.Message)})}}
    $net=Get-RcNetworkMap (Join-Path $bc 'network-to-location.csv')
    if(Test-Path -LiteralPath (Join-Path $Run 'events.csv')){& $add 'Sign-ins, unlocks, remote sessions, installs (event logs)' {ConvertFrom-RcCaseReviewEvents $Case (Join-Path $Run 'events.csv') 'Laptop event logs'}}
    if(Test-Path -LiteralPath (Join-Path $bc 'computer-timeline.csv')){& $add 'Lid, sleep, start-up, network joins (System and network logs)' {ConvertFrom-RcComputerTimeline $Case (Join-Path $bc 'computer-timeline.csv') 'Laptop System and network logs' $net}}
    if(Test-Path -LiteralPath (Join-Path $bc 'sleep-hibernate-intervals.csv')){& $add 'Sleep and hibernation periods' {ConvertFrom-RcSleepIntervals $Case (Join-Path $bc 'sleep-hibernate-intervals.csv') 'Laptop System log'}}
    $bv=Join-Path $bc 'browser\all-visits-in-window.csv';if(Test-Path -LiteralPath $bv){& $add 'Browser history' {ConvertFrom-RcBrowserVisits $Case $bv 'Laptop browser history'}}
    $srum=Join-Path $rsa 'srum-app-activity-all-apps.csv';if(Test-Path -LiteralPath $srum){& $add 'App use with margin (SRUM)' {ConvertFrom-RcSrumSlots $Case $srum 'Laptop SRUM'}}
    $logs=@();foreach($d in @((Join-Path $rsa 'rsa-logs')) + $ExtraRsaLogDirs){if(Test-Path -LiteralPath $d){$logs+=@(Get-ChildItem -LiteralPath $d -File -Filter '*SecurIDOneClient.exe*.log' | ForEach-Object {$_.FullName})}}
    if($logs.Count){& $add 'RSA app log' {ConvertFrom-RcRsaLogs $Case $logs 'Laptop RSA app log'}}
    $rc=Join-Path $rsa 'remote-control-sessions-all-tools.csv';if(Test-Path -LiteralPath $rc){& $add 'Remote-control tools' {ConvertFrom-RcRemoteSessions $Case $rc 'Laptop incident trace'}}
    $pf=Join-Path $rsa 'prefetch-all-program-runs.csv';if(Test-Path -LiteralPath $pf){& $add 'Programs started (Prefetch)' {ConvertFrom-RcPrefetch $Case $pf 'Laptop Prefetch'}}
    $dd=Join-Path $Run 'deleted-files-v7.2';if(Test-Path -LiteralPath (Join-Path $dd 'deleted-files.csv')){& $add 'Files deleted in the period; update activity' {ConvertFrom-RcDeletedFiles $Case $dd 'Laptop deleted files'}}
    $sh=Join-Path $Run 'security-software-v7.2\security-history.csv';if(Test-Path -LiteralPath $sh){& $add 'Security software switched on, off or changed' {ConvertFrom-RcSecurityHistory $Case $sh 'Laptop security software log'}}
    if(Get-Command Add-TcTimelineRunParts -ErrorAction SilentlyContinue){Add-TcTimelineRunParts $Case $Run $recs $parts}
    if($runName -like 'package-*'){
        $collections=Join-Path $Case.Path 'collected';$target=Join-Path $collections ((Get-RcSlug $Computer)+'_'+(Get-RcSlug $runName))
        $tail=($origin -replace '\\','/');if($tail -match '(/cases/[^/]+/runs/[^/]+)$'){$tail=$Matches[1]}
        if(Test-Path -LiteralPath $target){
            $previous=Read-RcJson (Join-Path $target 'collection.json');$previousOrigin=[string](Get-RcProp $previous 'Origin' '')
            $relative=($previousOrigin -replace '\\','/');if($relative -match '(/cases/[^/]+/runs/[^/]+)$'){$previousOrigin=Join-Path $Case.Path ($Matches[1].TrimStart('/'))}
            $previousManifest=Join-Path $previousOrigin 'manifest.json'
            if(-not (Test-Path -LiteralPath $previousManifest) -or (Get-FileHash -LiteralPath $previousManifest -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $packageManifest -Algorithm SHA256).Hash){throw 'TCIDENTITY: A package identity was reused for different or unavailable source bytes. The prior normalized collection was retained.'}
        }

        foreach($oldDir in @(Get-ChildItem -LiteralPath $collections -Directory -ErrorAction SilentlyContinue)){
            if($oldDir.FullName -eq $target){continue}
            $info=Read-RcJson (Join-Path $oldDir.FullName 'collection.json');if($null -eq $info){continue}
            $oldOrigin=([string](Get-RcProp $info 'Origin' '') -replace '\\','/');if($oldOrigin -match '(/cases/[^/]+/runs/[^/]+)$'){$oldOrigin=$Matches[1]}
            if([string]::Equals($oldOrigin,$tail,[StringComparison]::Ordinal)){
                if(Test-Path -LiteralPath $target){throw 'Both legacy and current normalized package collections exist. Review them before rebuilding.'}
                Move-Item -LiteralPath $oldDir.FullName -Destination $target
            }
        }
    }
    $kept=@(Add-RcCollected $Case $Computer $runName ('Incident trace run '+(Split-Path $Run -Leaf)) $recs.ToArray() $origin)
    return [pscustomobject]@{Computer=$Computer;Run=$runName;Parts=$parts.ToArray();Records=$kept.Count;Key=@($kept | Where-Object {Test-RcKeyRecord $_}).Count}
    }finally{Close-TcRunForReading $opened}
}

function Set-RcRecordTimes {
    # 7.2: every record keeps its moment in UTC and the time exactly as its source showed it (RecordedTime in
    # RecordedZone). Start/End stay in the case time zone; reports convert from these, the evidence is never changed.
    # Records from a source whose time zone is not known are held (left out of the comparison) until it is set.
    param($Case,$Records)
    $ctz=Get-RcTz $Case;$cword=Get-RcZoneWord $ctz
    $src=@{};foreach($s in (Get-RcSources $Case)){$src[[string]$s.Code]=$s}
    $zc=@{};$held=0
    foreach($r in @($Records)){
        foreach($k in 'Utc','UtcEnd','RecordedZone','RecordedTime','Hold','Approximate'){if(-not $r.PSObject.Properties[$k]){$r | Add-Member -NotePropertyName $k -NotePropertyValue ''}}
        $r.Approximate=(([string]$r.Approximate) -replace '(; )?approx: clock-change hour[^;]*','');$r.Hold='';$s=$null;$zn='Case'
        if($src.ContainsKey([string]$r.SourceCode)){$s=$src[[string]$r.SourceCode];$zn=[string](Get-RcProp $s 'Zone' '')}
        if(-not $zc.ContainsKey($zn)){$zc[$zn]=Resolve-RcZone $Case $zn}
        $ztz=$zc[$zn]
        if($s -and $null -eq $ztz){$r.Hold=('Set the time zone for source '+$s.Code);$r.RecordedZone='not known';$r.Utc='';$r.UtcEnd='';$r.RecordedTime=[string]$r.Start;$held++;continue}
        if($null -eq $ztz){$ztz=$ctz}
        $r.RecordedZone=$(if($s){Get-RcZoneWord $ztz}else{$cword})
        $r.Utc='';$r.UtcEnd='';$r.RecordedTime=[string]$r.Start
        if(-not $r.Start -or [string]$r.Precision -eq 'date only'){continue}
        # 7.4: clock changes are never guessed silently. A time that did not exist (clocks went forward) is held;
        # a time that happened twice (clocks went back) keeps the standard-time reading and says so in Approximate.
        $gap=$false
        foreach($p in @(@('Start','Utc',$true),@('End','UtcEnd',$false))){
            $v=[string]$r.($p[0]);if(-not $v){continue}
            try{
                $d=[datetime]::ParseExact($v,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
                $du=[datetime]::SpecifyKind($d,'Unspecified')
                if($ctz.IsInvalidTime($du)){$gap=$true;$r.Hold=($p[0]+' time '+$v+' did not happen in '+$cword+' time (clocks went forward); check the source');$r.Utc='';$r.UtcEnd='';break}
                if($p[2] -and $ctz.IsAmbiguousTime($du)){
                    $alt=@($ctz.GetAmbiguousTimeOffsets($du) | ForEach-Object {(New-Object DateTimeOffset($du,$_)).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss')} | Sort-Object)
                    $note=('approx: clock-change hour, either '+($alt -join ' or ')+' UTC');$r.Approximate=$(if([string]$r.Approximate){[string]$r.Approximate+'; '+$note}else{$note})
                }
                $u=[TimeZoneInfo]::ConvertTimeToUtc($du,$ctz)
                $r.($p[1])=$u.ToString('yyyy-MM-dd HH:mm:ss')
                if($p[2]){$r.RecordedTime=([TimeZoneInfo]::ConvertTimeFromUtc($u,$ztz)).ToString('yyyy-MM-dd HH:mm:ss')}
            }catch{}
        }
        if($gap){$held++}
    }
    return $held
}
function Set-RcSourceZone {
    # Sets "times in this file are" for a source and re-reads it; held records are released once the zone is known.
    param($Case,[string]$Code,[string]$Zone)
    if($Zone -and $Zone -notmatch '^(?i)(unknown|not known yet)$' -and $null -eq (Resolve-RcZone $Case $Zone)){throw ('Unknown time zone: '+$Zone)}
    if($Zone -match '^(?i)not known yet$'){$Zone='Unknown'}
    $s=@(Get-RcSources $Case | Where-Object {$_.Code -eq $Code});if(-not $s.Count){throw ('No source '+$Code)}
    $s=$s[0];$old=[string]$s.Zone;$s.Zone=$Zone;Set-RcSource $Case $s
    Add-RcLog $Case.Path 'source' ($Code+' time zone: '+$(if($old){$old}else{'(none)'})+' -> '+$Zone)
    $n=@(Import-RcSource $Case $Code).Count
    [void](Update-RcRecords $Case)
    return $n
}
function Get-RcHeldSources {
    # Sources whose time zone is not set: their records are held out of the comparison and the draft.
    param($Case)
    @(Get-RcSources $Case | Where-Object {$null -eq (Resolve-RcZone $Case ([string](Get-RcProp $_ 'Zone' '')))})
}

# ---------- one table of everything ----------
function Update-RcRecords {
    # Rebuilds records.csv from every source's records and every collection, sorted by time. Returns counts per source.
    param($Case)
    # 7.4: compiled merge for large matters (same rules); falls back to the PowerShell merge below if it cannot load.
    if(-not $env:TC_NO_FASTMERGE -and (Get-Command Invoke-TcFastMerge -ErrorAction SilentlyContinue)){try{return (Invoke-TcFastMerge $Case)}catch{Add-RcLog $Case.Path 'merge' ('compiled merge not available: '+$_.Exception.Message)}}
    $all=New-Object 'System.Collections.Generic.List[object]';$counts=New-Object 'System.Collections.Generic.List[object]'
    foreach($f in @(Get-ChildItem -LiteralPath (Join-Path $Case.Path 'sources') -Filter '*.records.csv' -File)){$r=@(Import-Csv -LiteralPath $f.FullName);foreach($x in $r){$all.Add($x)};$counts.Add([pscustomobject]@{From=('source '+$f.Name.Replace('.records.csv',''));Records=$r.Count;NeedsChecking=@($r | Where-Object {$_.Checked -ne 'yes'}).Count})}
    foreach($d in @(Get-ChildItem -LiteralPath (Join-Path $Case.Path 'collected') -Directory)){$p=Join-Path $d.FullName 'records.csv';if(Test-Path -LiteralPath $p){$r=@(Import-Csv -LiteralPath $p);foreach($x in $r){$all.Add($x)};$counts.Add([pscustomobject]@{From=('collected '+$d.Name);Records=$r.Count;NeedsChecking=0})}}
    $dup=@($all | Group-Object RecordId | Where-Object {$_.Count -gt 1})
    if($dup.Count){Add-RcLog $Case.Path 'merge' ([string]$dup.Count+' duplicate record IDs; first kept')}
    $uniq=@($all | Group-Object RecordId | ForEach-Object {$_.Group[0]} | Sort-Object Start,SourceCode,RecordId)
    $held=Set-RcRecordTimes $Case $uniq
    if($held){Add-RcLog $Case.Path 'merge' ([string]$held+' records held: their source has no time zone set')}
    Save-RcCsv $uniq (Join-Path $Case.Path 'records.csv') $script:RcRecordColumns
    Add-RcLog $Case.Path 'merge' ('records.csv rebuilt: '+$uniq.Count+' records')
    return $counts.ToArray()
}
