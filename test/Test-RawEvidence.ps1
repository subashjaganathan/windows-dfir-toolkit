<#
.SYNOPSIS
    Deleted_Files.ps1, Raw_Artifacts.ps1 and Disk_Image.ps1 against an NTFS image with known deleted
    files and against this computer. Needs no administrator rights and changes nothing outside its own folder.
    Exit code = number of failed assertions.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'
$Root = "$(Resolve-Path (Join-Path $PSScriptRoot '..'))"
$fail = 0
function Assert($name, [bool]$cond, $detail = '') {
    if ($cond) { Write-Host "  [PASS] $name" -ForegroundColor Green } else { Write-Host "  [FAIL] $name $detail" -ForegroundColor Red; $script:fail++ }
}
function Read-Json($dir, $filter) { Get-ChildItem $dir -Filter $filter | Where-Object Name -notlike '*.hash.json' | Select-Object -First 1 | ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json } }
function Get-Sha($p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
$work = Join-Path ([IO.Path]::GetTempPath()) ('dfir_raw_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $work | Out-Null
$old = $env:DFIR_OUTPUT, $env:DFIR_RECOVER, $env:DFIR_RAW_MAXGB
try {
    $img = "$work\ntfs.img"
    $in = New-Object IO.Compression.GZipStream([IO.File]::OpenRead("$PSScriptRoot\fixtures\deleted_ntfs.img.gz"), [IO.Compression.CompressionMode]::Decompress)
    $o = [IO.File]::Create($img); $in.CopyTo($o); $o.Dispose(); $in.Dispose()
    $before = Get-Sha $img

    $env:DFIR_OUTPUT = "$work\del"
    & "$Root\Scripts\FileSystem_Advanced\Deleted_Files.ps1" -ImagePath $img *> $null
    $j = Read-Json "$work\del" 'Deleted_Files_*.json'
    foreach ($e in @(
        @('\Users\victim\Downloads\small.ps1', '09F0E28464421735710B509F495C742BB312B4A4D5C78A4867BE16B0EECB1447'),
        @('\Users\victim\Downloads\tool.exe', '63CDBA399B84E13B34A2200DF14AA6AB4F8E5C157A4FA77B0499075D14E6C037'),
        @('\Users\gone\stolen.zip', '77E6FED8BD647EF2B6C3E6C62EF7E937A72A1E722CB4BBF553BC109CABF9BA48'))) {
        $f = $j.Files | Where-Object Path -eq $e[0]
        Assert "deleted file recovered, content identical: $($e[0])" ($f.State -eq 'whole' -and $f.SHA256 -eq $e[1] -and (Get-Sha (Join-Path $j.OutputDirectory $f.SavedAs)) -eq $e[1]) "($($f.State) $($f.Note))"
    }
    $h = $j.Files | Where-Object Path -eq '\half.pdf'
    Assert 'partly overwritten file says so' ($h.State -eq 'part' -and $h.Note -match '^\d+% now belongs') "($($h.State))"
    $z = $j.Files | Where-Object Path -eq '\erased.dll'
    Assert 'an erased file is not called recovered' ($z.State -eq 'overwritten' -and -not $z.SavedAs) "($($z.State))"
    Assert 'files that still exist are not listed' (-not ($j.Files | Where-Object Path -match 'keep|filler'))
    Assert 'the image was not changed' ((Get-Sha $img) -eq $before)
    Assert 'nothing recovered can be started by a double-click' (-not (Get-ChildItem $j.OutputDirectory -Recurse -File | Where-Object { $_.Extension -notin '.deleted', '.csv' }))

    # A change journal with a deleted folder, a file in it whose entry was given away, and damaged bytes between
    function New-UsnRecord([uint64]$Id, [uint64]$Parent, [uint32]$Reason, [uint32]$Attr, [string]$Name) {
        $nb = [Text.Encoding]::Unicode.GetBytes($Name); $len = [int][Math]::Ceiling((60 + $nb.Length) / 8) * 8; $r = New-Object byte[] $len
        $put = { param($o, $v) $x = [BitConverter]::GetBytes($v); [Array]::Copy($x, 0, $r, $o, $x.Length) }
        & $put 0 ([uint32]$len); & $put 4 ([uint16]2); & $put 8 $Id; & $put 16 $Parent; & $put 32 ([DateTime]'2026-03-04T05:06:07Z').ToFileTimeUtc()
        & $put 40 $Reason; & $put 52 $Attr; & $put 56 ([uint16]$nb.Length); & $put 58 ([uint16]60); [Array]::Copy($nb, 0, $r, 60, $nb.Length); , $r
    }
    $s7 = [uint64]7 * [uint64]281474976710656; $j2 = New-Object IO.MemoryStream
    $junk = New-Object byte[] 4096; (New-Object Random 3).NextBytes($junk)
    foreach ($x in $junk, (New-UsnRecord ($s7 + 9001) ($s7 + 9000) 0x200 0x20 'secret plan.docx'), (New-Object byte[] 64), (New-UsnRecord ($s7 + 9000) ([uint64]5 * [uint64]281474976710656 + 5) 0x200 0x10 'loot'), (New-UsnRecord ($s7 + 9002) 5 0x100 0x20 'only made.txt'), $junk) { $j2.Write($x, 0, $x.Length) }
    [IO.File]::WriteAllBytes("$work\usn.bin", $j2.ToArray()); [void](New-Item -ItemType Directory "$work\jr")
    [void][DfirRawNtfs]::ExtractSystemFile($img, 0, "$work\mft.bin")
    $jd = New-Object HawkRaw.Deleted; $jd.Journal = "$work\usn.bin"; $jd.Run($img, "$work\mft.bin", "$work\jr", 1MB, 0, 0)
    $nm = @($jd.Files | Where-Object State -eq 'name only')
    Assert 'a file whose entry is gone is listed from the journal, folder included' ($nm.Count -eq 1 -and $nm[0].Path -eq '\loot\secret plan.docx' -and $nm[0].ChangedUtc -like '2026-03-04T05:06:07*') "($($nm.Count) $($nm.Path) $($nm.ChangedUtc))"

    # Damaged disks end in a note, never in a crash or an endless run
    $rnd = New-Object Random 7; $bytes = [IO.File]::ReadAllBytes($img); $bad = 0
    foreach ($k in 1..6) {
        $b = $bytes.Clone(); foreach ($n in 1..600) { $b[$rnd.Next(512, $(if ($n % 2) { 200000 } else { $b.Length }))] = [byte]$rnd.Next(256) }
        [IO.File]::WriteAllBytes("$work\bad.img", $b); $env:DFIR_OUTPUT = "$work\bad$k"
        try { & "$Root\Scripts\FileSystem_Advanced\Deleted_Files.ps1" -ImagePath "$work\bad.img" *> $null; if (-not (Read-Json "$work\bad$k" 'Deleted_Files_*.json').Volumes) { $bad++ } } catch { $bad++ }
    }
    Assert 'damaged disks do not stop the script' ($bad -eq 0) "($bad)"

    & "$Root\Tools\Disk_Image.ps1" -Source $img -OutputPath "$work\image" *> $null
    $d = Get-Content (Get-ChildItem "$work\image" -Filter *.dd.json).FullName -Raw | ConvertFrom-Json
    Assert 'disk image is identical and checked' ($d.SHA256 -eq $before -and $d.Verification -eq 'image matches' -and (Get-Sha $d.Image) -eq $before)

    # Original files: a small tree with the traps that a real disk has
    $src = "$work\disk"; New-Item -ItemType Directory -Force "$src\Users\a b\Recent\deep\er", "$src\Users\c\Recent", "$work\outside" | Out-Null
    'one' | Out-File "$src\Users\a b\Recent\one.lnk"; 'two' | Out-File -LiteralPath "$src\Users\a b\Recent\deep\er\two [1].txt"; 'three' | Out-File "$src\Users\c\Recent\three.lnk"; 'secret' | Out-File "$work\outside\never.txt"
    [IO.File]::WriteAllBytes("$src\Users\c\Recent\big.bin", (New-Object byte[] 3MB))
    [IO.File]::SetLastWriteTimeUtc("$src\Users\a b\Recent\one.lnk", [DateTime]'2026-01-02T03:04:05Z')
    cmd /c mklink /j "$src\Users\c\Recent\junction" "$work\outside" | Out-Null
    $long = "$src\Users\c\Recent\" + ('x' * 90) + '\' + ('y' * 90); [void][IO.Directory]::CreateDirectory("\\?\$long"); [IO.File]::WriteAllText("\\?\$long\far.txt", 'far')
    $c = New-Object HawkRaw.Copier("\\?\$src", "$work\copy", 'C:')
    $r = @($c.Copy('Users\*\Recent\**', 100, 2MB, 100MB, '.evidence'))
    Assert 'files of every user copied, also in deep folders' (@($r | Where-Object SavedAs).Count -eq 4) "($(@($r | Where-Object SavedAs).Count))"
    Assert 'content and time are kept' ((Get-Sha "$work\copy\C\Users\a b\Recent\one.lnk.evidence") -eq (Get-Sha "$src\Users\a b\Recent\one.lnk") -and (Get-Item "$work\copy\C\Users\a b\Recent\one.lnk.evidence").LastWriteTimeUtc -eq ([DateTime]'2026-01-02T03:04:05Z').ToUniversalTime())
    Assert 'links to other folders are not followed' (-not (Get-ChildItem "$work\copy" -Recurse -Filter 'never*'))
    Assert 'a file over the limit is named with the reason' (($r | Where-Object Source -like '*big.bin').Error -like '*limit per file*')
    Assert 'saved paths stay short enough to be hashed' (-not (Get-ChildItem "$work\copy" -Recurse -File | Where-Object { $_.FullName.Length -gt 259 }))
    [IO.Directory]::Delete("$src\Users\c\Recent\junction")

    $env:DFIR_OUTPUT = "$work\raw"; $env:DFIR_RAW_MAXGB = '0.2'
    & "$Root\Scripts\FileSystem_Advanced\Raw_Artifacts.ps1" *> $null
    $a = Read-Json "$work\raw" 'Raw_Artifacts_*.json'
    Assert 'this computer: original files copied' ($a.FilesCopied -gt 5 -and @(Get-ChildItem "$work\raw" -Directory).Count -eq 1) "($($a.FilesCopied))"
    Assert 'this computer: limit respected' ($a.SizeMB -le 205) "($($a.SizeMB) MB)"
    $list = @(Import-Csv "$work\raw\$($a.FileList)" -Delimiter "`t")
    Assert 'every file that was not copied has a reason' ($list.Count -gt 5 -and -not ($list | Where-Object { -not $_.SavedAs -and -not $_.Error }))
    Assert 'no mail store or saved password copied' (-not ($list | Where-Object { $_.SavedAs -match '\.(ost|pst)$|Login Data|\\config\\(SAM|SECURITY)|\\Protect\\|\\Credentials\\|\\Vault\\|\.credentials\.json$|\\\.codex\\auth\.json$|\.claude\.json$' }))
} catch { Assert 'the test ran to its end' $false "$_" }
finally {
    $env:DFIR_OUTPUT, $env:DFIR_RECOVER, $env:DFIR_RAW_MAXGB = $old
    cmd /c rmdir /s /q "\\?\$work" 2>$null
}
Write-Host ("=== raw evidence: {0} ===" -f $(if ($fail) { "$fail FAILED" } else { 'ALL PASS' })) -ForegroundColor $(if ($fail) { 'Red' } else { 'Green' })
exit $fail
