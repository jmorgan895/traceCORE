# traceCORE - evidence import: third-party logs into readable, checkable rows.
# Reads sign-in logs (bank, vendor, Microsoft 365), phone carrier call/text logs, lists of known IP addresses
# and phone numbers, and written statements, from CSV, TXT, Excel (.xlsx), PDF or screenshots (PNG/JPG/BMP/TIF/GIF).
# Screenshots and PDF pages go through OCR: Windows' built-in OCR (Windows.Media.Ocr) and, when bundled,
# Tesseract 5 (addons\Tools\Tesseract). Every row keeps where it came from (file, sheet/page, line) and why it
# may need checking, so a person confirms the text before it is used on a timeline.

$script:Ev=$null
$script:EvMonths=@{jan=1;feb=2;mar=3;apr=4;may=5;jun=6;jul=7;aug=8;sep=9;sept=9;oct=10;nov=11;dec=12;january=1;february=2;march=3;april=4;june=6;july=7;august=8;september=9;october=10;november=11;december=12}
$script:EvZones=@{UTC='UTC';GMT='UTC';Z='UTC';ET='Eastern';EST='Eastern';EDT='Eastern';CT='Central';CST='Central';CDT='Central';MT='Mountain';MST='Mountain';MDT='Mountain';PT='Pacific';PST='Pacific';PDT='Pacific'}
$script:EvColumns=[ordered]@{
    Id='';Include='yes';Kind='';Time='';TimeAsRead='';SourceTimeZone='';Direction='';Number='';IP='';User='';Action='';Location='';Duration='';Person='';Detail='';Approximate=''
    Check='';Confidence='';Engine='';SourceFile='';SourceRef='';Image='';Box=''
}
$script:EvTargetTz=$null
function Get-EvProp {param($Obj,[string]$Name,$Default=$null) if($null -ne $Obj -and $Obj.PSObject.Properties[$Name] -and $null -ne $Obj.$Name){$Obj.$Name}else{$Default}}
function Write-EvLog {param([string]$Text) if((Get-Variable -Name RarLog -Scope Global -ErrorAction SilentlyContinue) -and $global:RarLog){Write-RarLog 'Info' 'Detail' $Text};if($script:Ev -and $script:Ev.Log){try{[IO.File]::AppendAllText($script:Ev.Log,((Get-Date).ToString('yyyy-MM-dd HH:mm:ss')+' '+$Text+[Environment]::NewLine),[Text.Encoding]::UTF8)}catch{}}}
function Set-EvProgress {
    param([double]$Pct,[string]$Text)
    if(-not $script:Ev -or -not $script:Ev.Progress){return}
    $o=[pscustomobject]@{Percent=[Math]::Round($Pct,1);Text=$Text;Time=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');Done=$false;Report='';Error=''}
    try{[IO.File]::WriteAllText($script:Ev.Progress+'.tmp',($o|ConvertTo-Json),[Text.Encoding]::UTF8);Move-Item -LiteralPath ($script:Ev.Progress+'.tmp') -Destination $script:Ev.Progress -Force}catch{}
    Write-EvLog ('['+[Math]::Round($Pct)+'%] '+$Text)
}
function New-EvRecord {
    $o=[ordered]@{};foreach($k in $script:EvColumns.Keys){$o[$k]=$script:EvColumns[$k]};[pscustomobject]$o
}

# ---------- values: phone, IP, time ----------
function Get-EvPhone {
    # Returns a normalized phone number (10 digits for North America, otherwise digits with +) or ''.
    param([string]$Text)
    $t=$Text -replace '(?<=\d)[Oo](?=\d)','0' -replace '(?<=\d)[lI|](?=\d)','1'
    $m=[regex]::Match($t,'(?<![\d.])(?:\+?1[\s.\-]?)?\(?(\d{3})\)?[\s.\-]?(\d{3})[\s.\-]?(\d{4})(?![\d.])')
    if($m.Success){return ($m.Groups[1].Value+$m.Groups[2].Value+$m.Groups[3].Value)}
    $m=[regex]::Match($t,'\+(\d[\d\s\-]{8,16}\d)')
    if($m.Success){return ('+'+($m.Groups[1].Value -replace '\D',''))}
    $m=[regex]::Match($t,'(?<![\d.])(\d{5,6})(?![\d.:/])')
    if($m.Success -and $Text -match '(?i)short ?code|sms|text'){return $m.Groups[1].Value}
    return ''
}
function Format-EvPhone {param([string]$P) if($P -match '^\d{10}$'){$P.Substring(0,3)+'-'+$P.Substring(3,3)+'-'+$P.Substring(6)}else{$P}}
function Get-EvIP {
    param([string]$Text)
    $t=$Text -replace '(?<=\d)[Oo](?=[\d.])','0' -replace '(?<=[\d.])[Oo](?=\d)','0' -replace '(?<=\d),(?=\d{1,3}\.)','.' -replace '(?<=[\d.])[lI|](?=[\d.])','1' -replace '(?<=[\d.])[Ss](?=\d)','5'
    foreach($m in [regex]::Matches($t,'(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])')){
        $ok=$true;for($g=1;$g -le 4;$g++){if([int]$m.Groups[$g].Value -gt 255){$ok=$false}}
        if($ok){return $m.Value}
    }
    $m=[regex]::Match($t,'(?i)(?<![0-9a-f:])((?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4})?)(?![0-9a-f:])')
    if($m.Success -and $m.Value -match ':.*:'){$ip=$null;if([Net.IPAddress]::TryParse($m.Value,[ref]$ip)){return $m.Value.ToLowerInvariant()}}
    return ''
}
function Get-EvDateTime {
    # Finds a date and/or time in text. Returns Date (datetime or $null), TimeOfDay (timespan or $null), Zone ('' or name), Matched (text).
    param([string]$Text)
    $t=$Text -replace '(?<=\d)[Oo](?=\d)','0' -replace '(?<=\d)[Oo](?=\s?[ap]m)','0' -replace '(?<=\d)[lI](?=\d)','1'
    $date=$null;$tod=$null;$zone='';$parts=@()
    $iso=[regex]::Match($t,'(?<!\d)(20\d{2}|19\d{2})-(\d{1,2})-(\d{1,2})(?:[T ](\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?')
    if($iso.Success){
        try{$date=New-Object DateTime ([int]$iso.Groups[1].Value),([int]$iso.Groups[2].Value),([int]$iso.Groups[3].Value)}catch{}
        if($iso.Groups[4].Success){$tod=New-TimeSpan -Hours ([int]$iso.Groups[4].Value) -Minutes ([int]$iso.Groups[5].Value) -Seconds $(if($iso.Groups[6].Success){[int]$iso.Groups[6].Value}else{0})}
        if($iso.Groups[7].Success){$zone=$(if($iso.Groups[7].Value -eq 'Z'){'UTC'}else{'UTC'+$iso.Groups[7].Value})}
        $parts+=$iso.Value
    }
    if(-not $date){
        $us=[regex]::Match($t,'(?<![\d.])(\d{1,2})/(\d{1,2})/(\d{4}|\d{2})(?!\d)')
        if($us.Success){$y=[int]$us.Groups[3].Value;if($y -lt 100){$y+=2000};try{$date=New-Object DateTime $y,([int]$us.Groups[1].Value),([int]$us.Groups[2].Value);$parts+=$us.Value}catch{}}
    }
    if(-not $date){
        $mn=[regex]::Match($t,'(?i)\b(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})')
        if($mn.Success){try{$date=New-Object DateTime ([int]$mn.Groups[3].Value),([int]$script:EvMonths[$mn.Groups[1].Value.ToLowerInvariant()]),([int]$mn.Groups[2].Value);$parts+=$mn.Value}catch{}}
        else{
            $dm=[regex]::Match($t,'(?i)\b(\d{1,2})\s+(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?,?\s+(\d{4})')
            if($dm.Success){try{$date=New-Object DateTime ([int]$dm.Groups[3].Value),([int]$script:EvMonths[$dm.Groups[2].Value.ToLowerInvariant()]),([int]$dm.Groups[1].Value);$parts+=$dm.Value}catch{}}
        }
    }
    if($null -eq $tod){
        $tm=[regex]::Match($t,'(?i)(?<![\d:])(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([ap])\.?\s?m\.?(?![a-z])')
        if($tm.Success){
            $h=[int]$tm.Groups[1].Value;$ap=$tm.Groups[4].Value.ToLowerInvariant()
            if($h -le 12){if($ap -eq 'p' -and $h -lt 12){$h+=12};if($ap -eq 'a' -and $h -eq 12){$h=0};$tod=New-TimeSpan -Hours $h -Minutes ([int]$tm.Groups[2].Value) -Seconds $(if($tm.Groups[3].Success){[int]$tm.Groups[3].Value}else{0});$parts+=$tm.Value}
        }else{
            $t24=[regex]::Match($t,'(?<![\d:./])([01]?\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?(?![\d:])')
            if($t24.Success){$tod=New-TimeSpan -Hours ([int]$t24.Groups[1].Value) -Minutes ([int]$t24.Groups[2].Value) -Seconds $(if($t24.Groups[3].Success){[int]$t24.Groups[3].Value}else{0});$parts+=$t24.Value}
        }
    }
    if(-not $zone){$z=[regex]::Match($t,'\b(UTC|GMT|E[SD]?T|C[SD]?T|M[SD]?T|P[SD]?T)\b');if($z.Success){$zone=$script:EvZones[$z.Groups[1].Value]}}
    [pscustomobject]@{Date=$date;TimeOfDay=$tod;Zone=$zone;Matched=($parts -join ' ')}
}
function Get-EvTimeZone {
    param([string]$Name)
    $map=@{Eastern=@('Eastern Standard Time','America/New_York');Central=@('Central Standard Time','America/Chicago');Mountain=@('Mountain Standard Time','America/Denver');Arizona=@('US Mountain Standard Time','America/Phoenix');Pacific=@('Pacific Standard Time','America/Los_Angeles');UTC=@('UTC','Etc/UTC')}
    if(-not $Name -or $Name -eq 'Local'){return [TimeZoneInfo]::Local}
    if($Name -like 'UTC[+-]*'){return $null}
    foreach($id in @($map[$Name])){if($id){try{return [TimeZoneInfo]::FindSystemTimeZoneById($id)}catch{}}}
    return [TimeZoneInfo]::Local
}
function ConvertTo-EvLocal {
    # Converts a wall-clock time in the source's time zone to the target zone: the case's zone when a case
    # is open ($script:EvTargetTz, set by V72-Case), otherwise this computer's local time.
    param([datetime]$T,[string]$Zone)
    $target=if($script:EvTargetTz){$script:EvTargetTz}else{[TimeZoneInfo]::Local}
    # 'Unknown': kept exactly as the file shows it; the case holds those records until a zone is set (7.2).
    if(-not $Zone -or $Zone -eq 'Local' -or $Zone -eq 'Case' -or $Zone -eq 'Unknown'){return $T}
    if($Zone -match '^UTC([+-])(\d{2}):?(\d{2})$'){$off=New-TimeSpan -Hours ([int]$Matches[2]) -Minutes ([int]$Matches[3]);if($Matches[1] -eq '-'){$off=-$off};return [TimeZoneInfo]::ConvertTime(([DateTimeOffset]::new([datetime]::SpecifyKind($T,'Unspecified'),$off)),$target).DateTime}
    $tz=Get-EvTimeZone $Zone
    $u=[TimeZoneInfo]::ConvertTimeToUtc([datetime]::SpecifyKind($T,'Unspecified'),$tz)
    return [TimeZoneInfo]::ConvertTimeFromUtc($u,$target)
}

# ---------- readers ----------
function Read-EvXlsx {
    # Native .xlsx reader (no Excel needed): returns one row object per sheet row: Sheet, Row, Cells[].
    param([string]$Path)
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $zip=[IO.Compression.ZipFile]::OpenRead($Path)
    try{
        $get={param([string]$n) $e=$zip.GetEntry($n);if(-not $e){return $null};$r=New-Object IO.StreamReader($e.Open());try{[xml]$r.ReadToEnd()}finally{$r.Close()}}
        $ss=@();$sx=& $get 'xl/sharedStrings.xml'
        if($sx){foreach($si in @($sx.SelectNodes("//*[local-name()='si']"))){$ss+=(@($si.SelectNodes(".//*[local-name()='t']") | ForEach-Object {$_.InnerText}) -join '')}}
        $styles=& $get 'xl/styles.xml';$dateStyles=@{}
        if($styles){
            $custom=@{};foreach($nf in @($styles.SelectNodes("//*[local-name()='numFmt']"))){$custom[[int]$nf.GetAttribute('numFmtId')]=$nf.GetAttribute('formatCode')}
            $i=0;foreach($xf in @($styles.SelectNodes("//*[local-name()='cellXfs']/*[local-name()='xf']"))){$id=[int]$xf.GetAttribute('numFmtId');if(($id -ge 14 -and $id -le 22) -or ($custom.ContainsKey($id) -and $custom[$id] -match '(?i)[dmy].*[dmy]|h:mm')){$dateStyles[$i]=$true};$i++}
        }
        $wb=& $get 'xl/workbook.xml';$rels=& $get 'xl/_rels/workbook.xml.rels'
        $relMap=@{};foreach($r in @($rels.SelectNodes("//*[local-name()='Relationship']"))){$relMap[$r.GetAttribute('Id')]=$r.GetAttribute('Target')}
        $out=New-Object 'System.Collections.Generic.List[object]'
        foreach($s in @($wb.SelectNodes("//*[local-name()='sheet']"))){
            $rid=$s.GetAttribute('id','http://schemas.openxmlformats.org/officeDocument/2006/relationships');$target=[string]$relMap[$rid];if(-not $target){continue}
            $target=$target.TrimStart('/');if($target -notlike 'xl/*'){$target='xl/'+$target}
            $sheet=& $get $target;if(-not $sheet){continue}
            foreach($row in @($sheet.SelectNodes("//*[local-name()='sheetData']/*[local-name()='row']"))){
                $cells=New-Object 'System.Collections.Generic.List[string]'
                foreach($c in @($row.SelectNodes("*[local-name()='c']"))){
                    $ref=$c.GetAttribute('r');$col=0;foreach($ch in ($ref -replace '\d','').ToCharArray()){$col=$col*26+([int][char]$ch-64)}
                    while($cells.Count -lt $col-1){$cells.Add('')}
                    $t=$c.GetAttribute('t');$vn=$c.SelectSingleNode("*[local-name()='v']");$v=if($vn){$vn.InnerText}else{''}
                    if($t -eq 's' -and $v -ne ''){$v=$ss[[int]$v]}
                    elseif($t -eq 'inlineStr'){$v=(@($c.SelectNodes(".//*[local-name()='t']") | ForEach-Object {$_.InnerText}) -join '')}
                    elseif($t -ne 'str' -and $t -ne 'b' -and $v -ne '' -and $dateStyles.ContainsKey([int]('0'+$c.GetAttribute('s')))){
                        $d=0.0;if([double]::TryParse($v,[Globalization.NumberStyles]::Float,[Globalization.CultureInfo]::InvariantCulture,[ref]$d)){$v=[datetime]::FromOADate($d).ToString('yyyy-MM-dd HH:mm:ss')}
                    }
                    $cells.Add([string]$v)
                }
                $out.Add([pscustomobject]@{Sheet=$s.GetAttribute('name');Ref=('row '+$row.GetAttribute('r'));Cells=$cells.ToArray();Text=(($cells.ToArray() | Where-Object {$_ -ne ''}) -join ' | ');Confidence=100;Image='';Box=''})
            }
        }
        return $out.ToArray()
    }finally{$zip.Dispose()}
}
function Read-EvDelimited {
    param([string]$Path)
    $lines=@([IO.File]::ReadAllLines($Path))
    $sample=($lines | Select-Object -First 20) -join "`n"
    $delim=if(($sample.Split("`t").Count) -gt ($sample.Split(',').Count)){"`t"}elseif(($sample.Split(';').Count) -gt ($sample.Split(',').Count)*1.5){';'}else{','}
    $out=New-Object 'System.Collections.Generic.List[object]';$n=0
    foreach($l in $lines){
        $n++;if(-not $l.Trim()){continue}
        $cells=@()
        if($delim -eq ','){try{$cells=@((ConvertFrom-Csv -InputObject $l -Header (1..60 | ForEach-Object {'c'+$_})).PSObject.Properties | Where-Object {$null -ne $_.Value} | ForEach-Object {[string]$_.Value})}catch{$cells=@($l.Split(','))}}
        else{$cells=@($l.Split($delim))}
        $out.Add([pscustomobject]@{Sheet='';Ref=('line '+$n);Cells=$cells;Text=(($cells | Where-Object {$_ -ne ''}) -join ' | ');Confidence=100;Image='';Box=''})
    }
    return $out.ToArray()
}

# ---------- OCR ----------
function Initialize-EvWinRt {
    if($script:Ev.WinRtReady){return $true}
    try{
        Add-Type -AssemblyName System.Runtime.WindowsRuntime
        $null=[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
        $null=[Windows.Media.Ocr.OcrEngine,Windows.Foundation,ContentType=WindowsRuntime]
        $null=[Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics,ContentType=WindowsRuntime]
        $null=[Windows.Data.Pdf.PdfDocument,Windows.Data.Pdf,ContentType=WindowsRuntime]
        $null=[Windows.Storage.Streams.InMemoryRandomAccessStream,Windows.Storage.Streams,ContentType=WindowsRuntime]
        $script:Ev.AsTaskOp=@([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'})[0]
        $script:Ev.AsTaskAct=@([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction'})[0]
        $script:Ev.WinRtReady=$true
        return $true
    }catch{Write-EvLog ('Windows OCR not available: '+$_.Exception.Message);return $false}
}
function Wait-EvOp {param($Op,[type]$ResultType) $t=$script:Ev.AsTaskOp.MakeGenericMethod($ResultType).Invoke($null,@($Op));[void]$t.Wait(-1);$t.Result}
function Wait-EvAct {param($Act) $t=$script:Ev.AsTaskAct.Invoke($null,@($Act));[void]$t.Wait(-1)}
function Convert-EvPdfToImages {
    # Renders each PDF page to PNG (3x size) with Windows' built-in PDF renderer.
    param([string]$Path,[string]$OutDir)
    if(-not (Initialize-EvWinRt)){throw 'Windows PDF rendering is not available on this computer.'}
    $file=Wait-EvOp ([Windows.Storage.StorageFile]::GetFileFromPathAsync($Path)) ([Windows.Storage.StorageFile])
    $doc=Wait-EvOp ([Windows.Data.Pdf.PdfDocument]::LoadFromFileAsync($file)) ([Windows.Data.Pdf.PdfDocument])
    $list=@()
    for($i=0;$i -lt $doc.PageCount;$i++){
        $page=$doc.GetPage($i)
        $opt=New-Object Windows.Data.Pdf.PdfPageRenderOptions;$opt.DestinationWidth=[uint32]([Math]::Min(4800,$page.Size.Width*3))
        $ms=New-Object Windows.Storage.Streams.InMemoryRandomAccessStream
        Wait-EvAct ($page.RenderToStreamAsync($ms,$opt))
        $png=Join-Path $OutDir (([IO.Path]::GetFileNameWithoutExtension($Path) -replace '[^\w\-]+','_')+'_p'+($i+1)+'.png')
        $rs=[System.IO.WindowsRuntimeStreamExtensions]::AsStreamForRead($ms.GetInputStreamAt(0))
        $fs=[IO.File]::Create($png);try{$rs.CopyTo($fs)}finally{$fs.Close();$rs.Close()}
        $page.Dispose();$list+=[pscustomobject]@{Page=($i+1);Png=$png}
    }
    return $list
}
function Get-EvPreparedImage {
    # Copies the image to the work folder as PNG, enlarged 2x when small (OCR reads small screen text better when enlarged).
    param([string]$Path,[string]$OutDir)
    Add-Type -AssemblyName System.Drawing
    $img=[Drawing.Image]::FromFile($Path)
    try{
        $scale=if($img.Width -lt 2200){2.0}else{1.0}
        $w=[int]($img.Width*$scale);$h=[int]($img.Height*$scale)
        $bmp=New-Object Drawing.Bitmap $w,$h
        $g=[Drawing.Graphics]::FromImage($bmp);$g.InterpolationMode='HighQualityBicubic';$g.Clear([Drawing.Color]::White);$g.DrawImage($img,0,0,$w,$h);$g.Dispose()
        $out=Join-Path $OutDir (([IO.Path]::GetFileNameWithoutExtension($Path) -replace '[^\w\-]+','_')+'_ocr.png')
        $bmp.Save($out,[Drawing.Imaging.ImageFormat]::Png);$bmp.Dispose()
        return $out
    }finally{$img.Dispose()}
}
function Invoke-EvWindowsOcr {
    param([string]$Png)
    if(-not (Initialize-EvWinRt)){throw 'Windows OCR is not available (needs Windows 10 or 11).'}
    $file=Wait-EvOp ([Windows.Storage.StorageFile]::GetFileFromPathAsync($Png)) ([Windows.Storage.StorageFile])
    $stream=Wait-EvOp ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
    try{
        $dec=Wait-EvOp ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        $bmp=Wait-EvOp ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        $eng=[Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
        if(-not $eng){$eng=[Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage((New-Object Windows.Globalization.Language 'en-US'))}
        if(-not $eng){throw 'No OCR language is installed in Windows (Settings > Time & language > Language).'}
        $res=Wait-EvOp ($eng.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult])
        $words=New-Object 'System.Collections.Generic.List[object]'
        foreach($ln in @($res.Lines)){foreach($w in @($ln.Words)){$r=$w.BoundingRect;$words.Add([pscustomobject]@{Text=[string]$w.Text;X=[double]$r.X;Y=[double]$r.Y;W=[double]$r.Width;H=[double]$r.Height;Conf=90})}}
        return $words.ToArray()
    }finally{try{$stream.Dispose()}catch{}}
}
function Initialize-EvTesseract {
    if($script:Ev.TessReady){return $true}
    if($script:Ev.TessFailed){return $false}
    try{
        $base=Join-Path $script:Ev.Root 'addons\Tools\Tesseract'
        $dll=Join-Path $base 'Tesseract.dll'
        if(-not (Test-Path -LiteralPath $dll)){throw 'Tesseract is not on this drive (addons\Tools\Tesseract).'}
        $man=Get-Content -LiteralPath (Join-Path $script:Ev.Root 'addons\tools.manifest.json') -Raw | ConvertFrom-Json
        foreach($f in @(Get-ChildItem -LiteralPath $base -Recurse -File | Where-Object {$_.Extension -in '.dll','.traineddata'})){
            $rel=$f.FullName.Substring((Join-Path $script:Ev.Root 'addons').Length+1)
            $e=@(@($man.files) | Where-Object {$_.path -eq $rel})
            if(-not $e.Count -or (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -ne ([string]$e[0].sha256).ToUpperInvariant()){throw ('Fingerprint check failed for '+$rel+'; Tesseract not used.')}
        }
        if(-not ('EvNative' -as [type])){Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public static class EvNative{[DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)]public static extern IntPtr LoadLibraryW(string p);}'}
        foreach($n in @('vcruntime140.dll','vcruntime140_1.dll','msvcp140.dll','leptonica-1.82.0.dll','tesseract50.dll')){
            $p=Join-Path $base ('x64\'+$n)
            if([EvNative]::LoadLibraryW($p) -eq [IntPtr]::Zero){throw ('Could not load '+$n+' (Windows error '+[Runtime.InteropServices.Marshal]::GetLastWin32Error()+')')}
        }
        Add-Type -Path $dll
        $script:Ev.Tess=New-Object Tesseract.TesseractEngine((Join-Path $base 'tessdata'),'eng',[Tesseract.EngineMode]::LstmOnly)
        $script:Ev.TessReady=$true
        return $true
    }catch{$script:Ev.TessFailed=$true;Write-EvLog ('Tesseract not available: '+$_.Exception.Message);return $false}
}
function Invoke-EvTesseractOcr {
    param([string]$Png)
    if(-not (Initialize-EvTesseract)){throw 'Tesseract is not available.'}
    $pix=[Tesseract.Pix]::LoadFromFile($Png)
    try{
        $page=$script:Ev.Tess.Process($pix,[Tesseract.PageSegMode]::SparseText)
        try{
            $words=New-Object 'System.Collections.Generic.List[object]'
            $it=$page.GetIterator();$it.Begin()
            do{
                $txt=$it.GetText([Tesseract.PageIteratorLevel]::Word)
                if($txt -and $txt.Trim()){
                    $rect=New-Object Tesseract.Rect
                    if($it.TryGetBoundingBox([Tesseract.PageIteratorLevel]::Word,[ref]$rect)){$words.Add([pscustomobject]@{Text=$txt.Trim();X=[double]$rect.X1;Y=[double]$rect.Y1;W=[double]$rect.Width;H=[double]$rect.Height;Conf=[double]$it.GetConfidence([Tesseract.PageIteratorLevel]::Word)})}
                }
            }while($it.Next([Tesseract.PageIteratorLevel]::Word))
            $it.Dispose()
            return $words.ToArray()
        }finally{$page.Dispose()}
    }finally{$pix.Dispose()}
}
function ConvertFrom-EvWords {
    # Rebuilds table rows from OCR words: words whose vertical centres line up form one row; big horizontal gaps split cells.
    param($Words,[string]$Image)
    $ws=@(@($Words) | Where-Object {$_ -and $_.Text} | Sort-Object {$_.Y+$_.H/2})
    if(-not $ws.Count){return @()}
    $medH=@($ws | ForEach-Object {$_.H} | Sort-Object)[[int][Math]::Floor($ws.Count/2)];if($medH -le 0){$medH=10}
    $rows=New-Object 'System.Collections.Generic.List[object]';$cur=New-Object 'System.Collections.Generic.List[object]';$cy=$null
    foreach($w in $ws){
        $c=$w.Y+$w.H/2
        if($null -ne $cy -and [Math]::Abs($c-$cy) -gt 0.55*$medH){$rows.Add($cur.ToArray());$cur=New-Object 'System.Collections.Generic.List[object]'}
        $cur.Add($w);$cy=if($cur.Count -eq 1){$c}else{($cy*($cur.Count-1)+$c)/$cur.Count}
    }
    if($cur.Count){$rows.Add($cur.ToArray())}
    $out=New-Object 'System.Collections.Generic.List[object]';$n=0
    foreach($r in $rows){
        $n++;$sorted=@($r | Sort-Object X)
        $cells=New-Object 'System.Collections.Generic.List[string]';$cell='';$prevEnd=$null
        foreach($w in $sorted){
            if($null -ne $prevEnd -and ($w.X-$prevEnd) -gt 1.6*$medH){$cells.Add($cell.Trim());$cell=''}
            $cell+=' '+$w.Text;$prevEnd=$w.X+$w.W
        }
        $cells.Add($cell.Trim())
        $x0=($sorted | Measure-Object X -Minimum).Minimum;$y0=($sorted | Measure-Object Y -Minimum).Minimum
        $x1=($sorted | ForEach-Object {$_.X+$_.W} | Measure-Object -Maximum).Maximum;$y1=($sorted | ForEach-Object {$_.Y+$_.H} | Measure-Object -Maximum).Maximum
        $conf=[Math]::Round(($sorted | Measure-Object Conf -Average).Average,0)
        $out.Add([pscustomobject]@{Sheet='';Ref=('line '+$n);Cells=$cells.ToArray();Text=($cells.ToArray() -join ' | ');Confidence=$conf;Image=$Image;Box=('{0:0},{1:0},{2:0},{3:0}' -f $x0,$y0,($x1-$x0),($y1-$y0))})
    }
    return $out.ToArray()
}
function Read-EvImageRows {
    # OCR with the chosen engine; 'Auto' uses Windows OCR and Tesseract and keeps the reading with more dates, times, numbers and IPs.
    param([string]$Png,[string]$Engine='Auto',[string]$Ref='')
    $cands=@()
    if($Engine -in 'Auto','Windows'){try{$cands+=[pscustomobject]@{Engine='ocr-windows';Rows=@(ConvertFrom-EvWords (Invoke-EvWindowsOcr $Png) $Png)}}catch{Write-EvLog ('Windows OCR failed on '+$Png+': '+$_.Exception.Message)}}
    if($Engine -in 'Auto','Tesseract'){try{$cands+=[pscustomobject]@{Engine='ocr-tesseract';Rows=@(ConvertFrom-EvWords (Invoke-EvTesseractOcr $Png) $Png)}}catch{Write-EvLog ('Tesseract failed on '+$Png+': '+$_.Exception.Message)}}
    if(-not $cands.Count){throw 'No OCR engine could read this image. Type the rows in by hand on the "Check what was read" tab, or provide the data as CSV/Excel.'}
    $best=$null;$bestScore=-1
    foreach($c in $cands){
        $score=0;foreach($r in $c.Rows){$dt=Get-EvDateTime $r.Text;if($dt.Date){$score+=2};if($null -ne $dt.TimeOfDay){$score+=3};if(Get-EvIP $r.Text){$score+=3};if(Get-EvPhone $r.Text){$score+=3}}
        Write-EvLog ($c.Engine+' score '+$score+' rows '+$c.Rows.Count+' for '+$Png)
        if($score -gt $bestScore){$best=$c;$bestScore=$score}
    }
    foreach($r in $best.Rows){$r | Add-Member -NotePropertyName Engine -NotePropertyValue $best.Engine -Force;if($Ref){$r.Ref=$Ref+', '+$r.Ref}}
    $txt=Join-Path $script:Ev.OcrDir (([IO.Path]::GetFileNameWithoutExtension($Png))+'.txt')
    [IO.File]::WriteAllText($txt,((@($best.Rows | ForEach-Object {$_.Text})) -join [Environment]::NewLine),[Text.Encoding]::UTF8)
    return $best.Rows
}

# ---------- rows to records ----------
function Get-EvHeaderMap {
    # Finds a header row among the first 15 and maps columns by name.
    param($Rows)
    $words=[ordered]@{
        DateTime='^(date ?/ ?time|date and time|timestamp|datetime|time ?stamp|when|event time|login time|sign-?in time|time \(.*\))$'
        Date='^(date|day|call date|login date|sign-?in date)$'
        Time='^(time|call time|start time|hour)$'
        Direction='^(incoming ?/ ?outgoing|direction|in ?/ ?out|call type|call direction)$'
        Number='^(contact|number|phone|phone number|to|from|called|caller|other party|destination|origin|calling number|called number|other number)$'
        Duration='^(minutes|mins?|duration|length|call length|min\.?)$'
        IP='^(ip|ip address|client ip|source ip|ip addr|remote ip|address)$'
        User='^(user|username|user name|login|login id|account|email|user id|userid|upn)$'
        Action='^(function|activity|action|event|description|status|result|operation|type|event type|login type|details?)$'
        Location='^(location|city|geo|geography|network|isp|country|region|state)$'
        Person='^(person|name|who|speaker)$'
        Statement='^(statement|notes?|what happened|comment|account of events)$'
        Approximate='^(approximate|approx\.?|estimated)$'
    }
    for($i=0;$i -lt [Math]::Min(15,@($Rows).Count);$i++){
        $cells=@($Rows[$i].Cells);$map=@{};$hits=0
        for($c=0;$c -lt $cells.Count;$c++){
            $v=([string]$cells[$c]).Trim().ToLowerInvariant() -replace '\s+',' '
            foreach($k in $words.Keys){if($v -match $words[$k] -and -not $map.ContainsKey($k)){$map[$k]=$c;$hits++;break}}
        }
        if($hits -ge 2 -and ($map.ContainsKey('DateTime') -or $map.ContainsKey('Date') -or $map.ContainsKey('Time') -or $map.ContainsKey('IP') -or $map.ContainsKey('Number'))){return [pscustomobject]@{Index=$i;Map=$map}}
    }
    return $null
}
function ConvertTo-EvRecords {
    # Turns rows into records of the chosen kind. Kind: SignIn | Call | Known | Statement | Event | Auto
    param($Rows,[string]$Kind,[string]$Zone,[string]$SourceFile,[string]$Engine,[string]$Person='')
    $Rows=@(@($Rows) | Where-Object {$_})
    $sheets=@($Rows | ForEach-Object {[string]$_.Sheet} | Select-Object -Unique)
    if($sheets.Count -gt 1){
        # Each sheet (or OCR page) has its own header row.
        $all=New-Object 'System.Collections.Generic.List[object]'
        foreach($sh in $sheets){foreach($x in @(ConvertTo-EvRecords @($Rows | Where-Object {[string]$_.Sheet -eq $sh}) $Kind $Zone $SourceFile $Engine $Person)){$all.Add($x)}}
        return $all.ToArray()
    }
    $hdr=Get-EvHeaderMap $Rows
    $out=New-Object 'System.Collections.Generic.List[object]'
    $lastDate=$null;$meta=@{}
    $start=0;if($hdr){$start=$hdr.Index+1}
    for($i=0;$i -lt $Rows.Count;$i++){
        $r=$Rows[$i];$text=[string]$r.Text
        if($hdr -and $i -le $hdr.Index){if($text -match '(?i)phone number:\s*([\d.\-() ]+)'){$meta['Owner']=Get-EvPhone $Matches[1]};continue}
        if(-not $text.Trim() -or $text -match '^\s*[|\s]*$'){continue}
        $cell={param([string]$k) if($hdr -and $hdr.Map.ContainsKey($k) -and $hdr.Map[$k] -lt @($r.Cells).Count){[string]@($r.Cells)[$hdr.Map[$k]]}else{''}}
        # date / time
        $dtText=(& $cell 'DateTime');if(-not $dtText){$dtText=((& $cell 'Date')+' '+(& $cell 'Time')).Trim()}
        $dt=if($dtText){Get-EvDateTime $dtText}else{Get-EvDateTime $text}
        if((-not $dt.Date) -and $null -eq $dt.TimeOfDay -and $dtText){$dt=Get-EvDateTime $text}
        $rec=New-EvRecord;$checks=New-Object 'System.Collections.Generic.List[string]'
        if($dt.Date -and $null -eq $dt.TimeOfDay){
            # A date on its own (for example a day heading in a screenshot) sets the date for the rows below it.
            $lastDate=$dt.Date
            if($Kind -ne 'Known' -and -not (Get-EvIP $text) -and -not (Get-EvPhone $text) -and $text.Length -lt 40){continue}
        }
        $time=$null
        if($dt.Date){$lastDate=$dt.Date}
        if($null -ne $dt.TimeOfDay){
            if($dt.Date){$time=$dt.Date.Add($dt.TimeOfDay)}elseif($lastDate){$time=$lastDate.Add($dt.TimeOfDay);$checks.Add('Date taken from the line above')}else{$checks.Add('No date found')}
        }elseif($dt.Date){$time=$dt.Date;$checks.Add('No time found (date only)')}
        $z=if($dt.Zone){$dt.Zone}else{$Zone}
        if($time){$rec.Time=(ConvertTo-EvLocal $time $z).ToString('yyyy-MM-dd HH:mm:ss')}
        $rec.TimeAsRead=$(if($dt.Matched){$dt.Matched}else{$dtText});$rec.SourceTimeZone=$z
        # common fields
        $ip=(Get-EvIP (& $cell 'IP'));if(-not $ip){$ip=Get-EvIP $text}
        $num=(Get-EvPhone (& $cell 'Number'));if(-not $num -and $Kind -in 'Call','Known','Auto','Event','Statement'){$num=Get-EvPhone ($text -replace [regex]::Escape([string]$dt.Matched),' ')}
        $rec.IP=$ip;$rec.Number=(Format-EvPhone $num)
        $u=(& $cell 'User');if(-not $u){$m=[regex]::Match($text,'[\w.+\-]+@[\w\-]+\.[\w.\-]+');if($m.Success){$u=$m.Value}};$rec.User=$u
        $dir=(& $cell 'Direction')+' '+$text
        $rec.Direction=$(if($dir -match '(?i)\bmissed\b'){'Missed'}elseif($dir -match '(?i)\b(incoming|in|received|inbound|from)\b'){'Incoming'}elseif($dir -match '(?i)\b(outgoing|out|dialed|outbound|placed|to)\b'){'Outgoing'}else{''})
        $dur=(& $cell 'Duration');if(-not $dur){$m=[regex]::Match($text,'(?i)\b(\d{1,3})\s*(min|mins|minutes)\b|\b(\d{1,2}:\d{2}:\d{2})\b(?=.*$)');if($m.Success -and $m.Groups[1].Success){$dur=$m.Groups[1].Value}}
        $rec.Duration=$dur
        $rec.Location=(& $cell 'Location')
        $act=(& $cell 'Action');$st=(& $cell 'Statement')
        if(-not $act){
            $rest=$text;foreach($p in @($dt.Matched -split ' ' | Where-Object {$_})){$rest=$rest.Replace($p,' ')}
            foreach($v in @($ip,$u)){if($v){$rest=$rest.Replace($v,' ')}}
            if($ip){$rest=[regex]::Replace($rest,'(?<![\w.])[\dOolI|Ss]{1,3}(\.[\dOolI|Ss]{1,3}){3}(?![\w.])',' ')}
            if($num){$rest=[regex]::Replace($rest,'(?:\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}',' ')}
            $rest=($rest -replace '\s*\|\s*',' | ' -replace '(\s*\|\s*)+',' | ' -replace '\s{2,}',' ').Trim(' ','|')
            $act=$rest
        }
        $rec.Action=$act
        $rec.Person=$(if((& $cell 'Person')){(& $cell 'Person')}else{$Person})
        $rec.Approximate=(& $cell 'Approximate')
        $rec.Detail=$(if($st){$st}else{''})
        # kind
        $k=$Kind
        if($k -eq 'Auto'){$k=if($ip){'SignIn'}elseif($num){'Call'}else{'Event'}}
        if($k -eq 'Call' -and ($text -match '(?i)\b(text|sms|mms)\b')){$k='Text'}
        if($k -eq 'Call' -and ($text -match '(?i)mobiledata|tethered|usage \(mb\)')){$k='Data'}
        $rec.Kind=$k
        if($k -eq 'Statement' -and -not $rec.Detail){$rec.Detail=$act;$rec.Action=''}
        # checks
        if($k -eq 'SignIn' -and -not $ip){$checks.Add('No IP address found')}
        if($ip -and $text.IndexOf($ip) -lt 0){$checks.Add('IP address corrected from the OCR text - confirm it')}
        if($k -in 'Call','Text' -and -not $num){$checks.Add('No phone number found')}
        if($k -eq 'Known' -and -not $ip -and -not $num -and -not $u){$checks.Add('No IP, phone number or email found')}
        if(-not $time -and $k -notin 'Known'){$checks.Add('No date/time found')}
        $conf=[int](Get-EvProp $r 'Confidence' 100)
        if($conf -lt 70){$checks.Add('Low OCR confidence ('+$conf+')')}
        if($Engine -like 'ocr*' -and $checks.Count -eq 0){$checks.Add('Read by OCR - compare with the picture')}
        if($k -eq 'Known'){$rec.Time=''}
        $rec.Check=($checks.ToArray() -join '; ');$rec.Confidence=[string]$conf;$rec.Engine=$(if(Get-EvProp $r 'Engine' ''){$r.Engine}else{$Engine})
        $rec.SourceFile=$SourceFile;$rec.SourceRef=(@($r.Sheet,$r.Ref) | Where-Object {$_}) -join ' '
        $rec.Image=[string](Get-EvProp $r 'Image' '');$rec.Box=[string](Get-EvProp $r 'Box' '')
        if($k -in 'Call','Text','Data' -and $meta.ContainsKey('Owner') -and $meta['Owner']){$rec.Location=(@($rec.Location,('line '+(Format-EvPhone $meta['Owner']))) | Where-Object {$_}) -join '; '}
        # Skip rows that carry nothing usable (titles, totals, page footers).
        if(-not $time -and -not $ip -and -not $num -and -not $u -and $k -ne 'Statement'){continue}
        if($k -eq 'Statement' -and -not $time -and -not $rec.Detail){continue}
        $out.Add($rec)
    }
    return $out.ToArray()
}

# ---------- known values ----------
function Read-EvKnown {
    param([string]$Path)
    if(-not $Path -or -not (Test-Path -LiteralPath $Path)){return @()}
    @(Import-Csv -LiteralPath $Path | Where-Object {$_.Value -and ([string]$_.Value) -notmatch '^\s*#'} | ForEach-Object {
        $v=([string]$_.Value).Trim();$t=[string](Get-EvProp $_ 'Type' '')
        if(-not $t){$t=if(Get-EvIP $v){'IP'}elseif(Get-EvPhone $v){'Phone'}elseif($v -match '@'){'Email'}else{'Other'}}
        [pscustomobject]@{Value=$v;Type=$t;Label=[string](Get-EvProp $_ 'Label' '');Trust=[string](Get-EvProp $_ 'Trust' 'Unknown');Note=[string](Get-EvProp $_ 'Note' '');Norm=$(if($t -eq 'Phone'){Get-EvPhone $v}else{$v.ToLowerInvariant()})}
    })
}
function Test-EvIpInCidr {
    param([string]$Ip,[string]$Cidr)
    if($Cidr -notmatch '^(\d+\.\d+\.\d+\.\d+)/(\d{1,2})$'){return $false}
    $bits=[int]$Matches[2];$net=$Matches[1]
    $toInt={param($a) $b=([Net.IPAddress]::Parse($a)).GetAddressBytes();[uint32](([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3])}
    try{$mask=if($bits -eq 0){[uint32]0}else{[uint32]([uint32]::MaxValue -shl (32-$bits))};return (((& $toInt $Ip) -band $mask) -eq ((& $toInt $net) -band $mask))}catch{return $false}
}
function Find-EvKnown {
    # Returns the known-values entry for an IP, phone number or email, or $null.
    param($Known,[string]$Value,[string]$Type)
    if(-not $Value){return $null}
    if($Type -eq 'Phone'){$n=Get-EvPhone $Value;foreach($k in $Known){if($k.Type -eq 'Phone' -and $k.Norm -and $k.Norm -eq $n){return $k}};return $null}
    $v=$Value.ToLowerInvariant()
    foreach($k in $Known){if($k.Norm -eq $v){return $k}}
    if($Type -eq 'IP'){foreach($k in $Known){if($k.Value -match '/' -and (Test-EvIpInCidr $Value $k.Value)){return $k}}}
    return $null
}
