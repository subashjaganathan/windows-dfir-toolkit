<#
.SYNOPSIS
    Works through a small path list in a folder of its own and checks the result of every line, the
    copies, the encrypted file, collecting again and the result page. Needs no administrator rights.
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
$names = 'DFIR_OUTPUT', 'DFIR_PATH_LIST', 'DFIR_PRIORITY', 'DFIR_RAW_MAXGB', 'DFIR_RAW_FILEMB', 'DFIR_SECRETS_PASSWORD', 'DFIR_PATHS_AGAIN'
$old = @{}; foreach ($n in $names) { $old[$n] = [Environment]::GetEnvironmentVariable($n); [Environment]::SetEnvironmentVariable($n, $null) }
$work = Join-Path ([IO.Path]::GetTempPath()) ('dfir_pl_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$work = (New-Item -ItemType Directory -Force $work).FullName
try { Add-Type -Namespace HawkTest -Name Short -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern int GetLongPathName(string s, System.Text.StringBuilder l, int n);'
    $sb = New-Object Text.StringBuilder 600; if ([HawkTest.Short]::GetLongPathName($work, $sb, 600)) { $work = "$sb" } } catch {}
function Run([string]$name, [hashtable]$env2 = @{}) {
    $env:DFIR_OUTPUT = "$work\$name"; $env:DFIR_PATH_LIST = "$work\list.tsv"; $env:DFIR_RAW_MAXGB = '0.3'; $env:DFIR_RAW_FILEMB = '1'; $env:DFIR_PRIORITY = '1'
    foreach ($k in $env2.Keys) { [Environment]::SetEnvironmentVariable($k, $env2[$k]) }
    & "$Root\Scripts\FileSystem_Advanced\Raw_Artifacts.ps1" *> "$work\$name.log"
    foreach ($k in $env2.Keys) { [Environment]::SetEnvironmentVariable($k, $null) }
    $f = Get-ChildItem "$work\$name" -Filter 'Path_List_*.json' | Where-Object Name -notlike '*.hash.json' | Select-Object -First 1
    if ($f) { [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json }
}
function Get-List([string]$name) { Import-Csv (Get-ChildItem "$work\$name" -Filter 'Raw_Artifacts_Files_*.tsv').FullName -Delimiter "`t" }
try {
    $d = "$work\d"; foreach ($x in 'app\sub', 'app\AppData\Local\Microsoft\Credentials', 'big', 'empty', 'keys', 'late') { New-Item -ItemType Directory -Force "$d\$x" | Out-Null }
    'one' | Set-Content "$d\app\one.txt"; 'two' | Set-Content "$d\app\sub\two words.log"; 'k' | Set-Content "$d\app\sub\server.pfx"; 'k' | Set-Content "$d\app\sub\Login Data-journal"
    'k' | Set-Content "$d\app\AppData\Local\Microsoft\Credentials\LABKEY1"
    'hash' | Set-Content "$d\keys\store.bin"; [IO.File]::WriteAllBytes("$d\big\big.bin", (New-Object byte[] 3MB)); 'n' | Set-Content "$d\big\note.txt"; 'l' | Set-Content "$d\late\l.txt"
    $day = [DateTime]::new(2020, 2, 3, 4, 5, 6, [DateTimeKind]::Utc)
    [IO.File]::SetCreationTimeUtc("$d\app\one.txt", $day.AddDays(-1)); [IO.File]::SetLastWriteTimeUtc("$d\app\one.txt", $day)
    $rest = "C:" + $d.Substring(2)
    $row = { param($i, $p, $h, $f, $path) (@($i, $p, $h, $f, '-', $path, "test $i", '-') -join "`t") }
    @("#id`tpriority`thow`tflags`tcovered_by`tpath`twhat`tattack"
        (& $row 'T01' 1 copy F "$rest\app\"); (& $row 'T02' 1 copy '-' "$rest\app\one.txt"); (& $row 'T03' 1 copy FS "$rest\keys\")
        (& $row 'T04' 1 copy F "$rest\big\"); (& $row 'T05' 1 copy F "$rest\empty\"); (& $row 'T06' 1 copy '-' "$rest\none\*.txt")
        (& $row 'T07' 3 copy F "$rest\late\"); (& $row 'T08' 0 never '-' '\\.\PhysicalMemory')) | Set-Content "$work\list.tsv" -Encoding UTF8

    @((& $row 'T01' 1 copy F "$rest\big\"); (& $row 'T02' 1 copy F "$rest\late\")) | Set-Content "$work\list2.tsv" -Encoding UTF8

    $a = Run 'a'; $s = @{}; foreach ($p in $a.Paths) { $s[$p.Id] = $p }
    Assert 'every line has exactly one result' (@($a.Paths | Where-Object Id -like 'T*').Count -eq 8 -and -not ($a.Paths | Where-Object { -not $_.Status }))
    $got = ($a.Paths | Where-Object Id -like 'T*' | Sort-Object Id | ForEach-Object Status) -join ' '
    Assert 'the results are right' ($got -eq 'Collected Collected LeftOut Partly Empty NotHere NotAsked Never') "($got)"
    Assert 'what is not collected has a reason' (-not ($a.Paths | Where-Object { $_.Status -in 'Partly', 'Failed', 'LeftOut', 'TooLarge', 'NotAsked', 'Never' -and -not $_.Reason }))
    $l = @(Get-List 'a'); $one = @($l | Where-Object Source -like '*\d\app\one.txt')
    Assert 'a file on two lines is copied once' ($one.Count -eq 1 -and $one[0].SavedAs)
    Assert 'the list has the real SHA-256' ($one[0].SHA256 -eq (Get-FileHash "$d\app\one.txt").Hash)
    $copy = Get-Item -LiteralPath $(if ([IO.Path]::IsPathRooted($one[0].SavedAs)) { $one[0].SavedAs } else { (Join-Path (Get-ChildItem "$work\a" -Directory -Filter 'RawFiles_*').FullName $one[0].SavedAs) })
    Assert 'the copy keeps the original times' ($copy.LastWriteTimeUtc -eq $day -and $copy.CreationTimeUtc -eq $day.AddDays(-1)) "($($copy.LastWriteTimeUtc.ToString('o')))"
    $names2 = @(Get-ChildItem "$work\a" -Recurse -File | ForEach-Object Name)
    Assert 'files with passwords or keys are only listed' (-not ($names2 -match 'store\.bin|server\.pfx|Login Data|LABKEY1') -and @($l | Where-Object { $_.Source -match 'store\.bin|server\.pfx|Login Data|LABKEY1' -and -not $_.SavedAs }).Count -eq 4)
    Assert 'a file over the limit is named with the reason' (($l | Where-Object Source -like '*big.bin').Error -like '*limit per file*')

    $secret = 'only for this test'
    $null = Run 'b' @{ DFIR_SECRETS_PASSWORD = $secret }
    $box = Get-ChildItem "$work\b" -Filter 'Sensitive_Files_*.tar.enc' | Select-Object -First 1
    $env:DFIR_SECRETS_PASSWORD = $secret; & "$Root\Tools\Open-SensitiveFiles.ps1" $box.FullName -OutFile "$work\open.tar" *> $null
    $list = @(& "$env:SystemRoot\System32\tar.exe" -tf "$work\open.tar" 2>$null)
    Assert 'sealed: opens with the password' (@($list -match 'store\.bin$').Count -eq 1 -and @($list -match 'server\.pfx$').Count -eq 1) "($($list.Count) entries)"
    $env:DFIR_SECRETS_PASSWORD = 'another password'; $bad = $false; try { & "$Root\Tools\Open-SensitiveFiles.ps1" $box.FullName -OutFile "$work\bad.tar" *> $null } catch { $bad = $true }
    Assert 'sealed: another password is refused and leaves nothing' ($bad -and -not (Test-Path "$work\bad.tar"))
    $env:DFIR_SECRETS_PASSWORD = $null
    $ossl = @("$env:ProgramFiles\Git\usr\bin\openssl.exe", "$env:ProgramFiles\Git\mingw64\bin\openssl.exe" | Where-Object { Test-Path $_ }) | Select-Object -First 1
    if ($ossl) {
        & $ossl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -k $secret -in $box.FullName -out "$work\ossl.tar" 2>$null
        Assert 'sealed: OpenSSL opens it too, with the same content' ((Test-Path "$work\ossl.tar") -and (Get-FileHash "$work\ossl.tar").Hash -eq (Get-FileHash "$work\open.tar").Hash)
    }
    Assert 'sealed: the password is nowhere in the evidence' (-not (Get-ChildItem "$work\b" -Recurse -File | Where-Object Length -lt 5MB | Select-String -SimpleMatch $secret -List -ErrorAction SilentlyContinue) -and -not (Select-String -LiteralPath "$work\b.log" -SimpleMatch $secret -Quiet))

    $again = (Get-ChildItem "$work\a" -Filter 'Path_List_*.json' | Where-Object Name -notlike '*.hash.json').FullName
    $c = Run 'c' @{ DFIR_PATHS_AGAIN = $again; DFIR_RAW_FILEMB = '10' }
    $why = @($c.Paths | ForEach-Object { "$($_.Id) $($_.Status) $($_.Reason)" }) -join ' | '
    Assert 'collecting again takes the line with a gap and closes it' (($c.Paths | Where-Object Id -eq 'T04').Status -eq 'Collected' -and @($c.Paths | Where-Object { $_.Id -ne 'T04' -and $_.Status -notin 'NotAsked', 'Never' }).Count -eq 0) "($why)"

    Assert 'collecting again does not copy twice what is unchanged' (@(Get-List 'c' | Where-Object { $_.SavedAs -and $_.Source -like '*\big\note.txt' }).Count -eq 0 -and ($c.Paths | Where-Object Id -eq 'T04').Reason -like '*the first collection*')

    # Little room: large files must not push the small ones out.
    foreach ($i in 1..12) { [IO.File]::WriteAllBytes("$d\big\a$i.bin", (New-Object byte[] 2MB)) }
    $s2 = Run 'e' @{ DFIR_RAW_MAXGB = '0.02'; DFIR_RAW_FILEMB = '10'; DFIR_PATH_LIST = "$work\list2.tsv" }
    Assert 'little room: the small files are still saved' (($s2.Paths | Where-Object Id -eq 'T01').Status -eq 'Partly' -and ($s2.Paths | Where-Object Id -eq 'T02').Status -eq 'Collected') "($(@($s2.Paths | ForEach-Object { "$($_.Id) $($_.Status)" }) -join ', '))"

    $env:DFIR_PATH_LIST = "$work\list.tsv"; $env:DFIR_RAW_MAXGB = '0.3'; $env:DFIR_RAW_FILEMB = '1'; $env:DFIR_CASE = 'PL'; $env:DFIR_INV = 't'
    & "$Root\Run_IR_Collection.ps1" -OutputPath "$work\r" -Profile Triage -Phase Raw_Artifacts *> "$work\r.log"
    $page = "$work\r\COLLECTION_PATHS_PL.html"; $html = if (Test-Path $page) { [IO.File]::ReadAllText($page) } else { '' }
    Assert 'the result page has every line' (@(1..8 | Where-Object { $html -notmatch "T0$_<" }).Count -eq 0) "($($html.Length) characters)"
    Assert 'the collection report links to it' ([IO.File]::ReadAllText("$work\r\COLLECTION_REPORT_PL.html").Contains('COLLECTION_PATHS_PL.html'))
} catch { Assert 'the test ran to its end' $false "$_ $($_.ScriptStackTrace)" }
finally {
    $env:DFIR_CASE = $env:DFIR_INV = $null; foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n, $old[$n]) }
    cmd /c rmdir /s /q "\\?\$work" 2>$null
}
exit $fail
