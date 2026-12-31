<#
.SYNOPSIS
    Checks the readers for Amcache, ShimCache, jump lists, SRUM, $MFT and the change journal on
    files with known content, then damaged copies of them, then the whole chain up to the report.
    Exit code = number of failed checks.
#>
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$fail = 0
function Assert($name, [bool]$ok, $detail = '') { if ($ok) { Write-Host "  [PASS] $name" -ForegroundColor Green } else { Write-Host "  [FAIL] $name $detail" -ForegroundColor Red; $script:fail++ } }
Add-Type -Path (Join-Path $PSScriptRoot 'fixtures\MakeEvidence.cs')
Add-Type -Path (Join-Path $Root 'Scripts\Infrastructure\DFIR_Parsers.cs') -ReferencedAssemblies System, System.Core
$case = Join-Path ([IO.Path]::GetTempPath()) ('dfir_hist_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$hives = Join-Path $case 'RegistryHives_TESTHOST_1'; $ntfs = Join-Path $case 'MFT_USN_TESTHOST_1'; $app = Join-Path $case 'AppUsage_History_TESTHOST_1'; $work = Join-Path $case 'work'
New-Item -ItemType Directory $hives, $ntfs, $app, $work | Out-Null
$now = [DateTime]::UtcNow; $T = $now.AddDays(-2)
$bad = 'c:\users\meena\appdata\roaming\officesync\officesync.exe'; $sha = 'ab' * 20
try {
    # registry files
    $k = [MakeEvidence]::NewHive("$hives\Amcache.hve")
    $s = $k.CreateSubKey('Root\InventoryApplicationFile\officesync.exe|1a2b'); $s.SetValue('LowerCaseLongPath', $bad); $s.SetValue('FileId', "0000$sha"); $s.SetValue('Publisher', ''); $s.Close()
    1..600 | ForEach-Object { $s = $k.CreateSubKey("Root\InventoryApplicationFile\app$_.exe|$_"); $s.SetValue('LowerCaseLongPath', "c:\program files\app$_\app$_.exe"); $s.SetValue('Publisher', 'maker'); $s.Close() }
    $k.Close()
    $k = [MakeEvidence]::NewHive("$hives\SYSTEM")
    $s = $k.CreateSubKey('Select'); $s.SetValue('Current', 2, 'DWord'); $s.Close()
    $s = $k.CreateSubKey('ControlSet002\Control\Session Manager\AppCompatCache')
    $shim = [MakeEvidence]::Shim([string[]](@('C:\Users\meena\AppData\Roaming\OfficeSync\officesync.exe') + (1..200 | ForEach-Object { "C:\Program Files\Example application number $_\program.exe" })), $T)
    $s.SetValue('AppCompatCache', $shim, 'Binary'); $s.Close(); $k.Close()
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()

    # network use: two hours, one program
    [MakeEvidence]::Srum("$app\SRUDB.dat", $work, '\Device\HarddiskVolume3\Users\meena\AppData\Roaming\OfficeSync\officesync.exe', 'S-1-5-21-900-1-2-1001', [DateTime[]]@($T.Date.AddHours(4), $T.Date.AddHours(5)), 300MB)

    # file table: folders 5 (root) > 30 Users > 31 meena > 32 Downloads
    $m = New-Object IO.MemoryStream
    function Rec($no, $name, $parent, $folder, $gone, $made, $nameMade, $url) { while ($m.Length / 1024 -lt $no) { $m.Write((New-Object byte[] 1024), 0, 1024) }; $m.Write([MakeEvidence]::MftRecord($no, $name, $parent, $folder, $gone, $made, $nameMade, $url), 0, 1024) }
    Rec 5 '.' 5 $true $false $T $T $null; Rec 30 'Users' 5 $true $false $T $T $null; Rec 31 'meena' 30 $true $false $T $T $null; Rec 32 'Downloads' 31 $true $false $T $T $null; Rec 33 'Windows' 5 $true $false $T $T $null
    Rec 40 'invoice.exe' 32 $false $false $T $T 'https://files.example/invoice.exe'
    Rec 41 'gone.ps1' 32 $false $true $T $T $null
    Rec 42 'old.exe' 32 $false $false $now.AddDays(-300) $now.AddDays(-300) $null
    Rec 43 'system.exe' 33 $false $false $T $T $null
    Rec 44 'holiday.jpg' 32 $false $false $T $T $null
    Rec 45 'backdated.exe' 32 $false $false ([DateTime]::SpecifyKind([DateTime]'2019-03-01', 'Utc')) $T $null
    50..59 | ForEach-Object { Rec $_ "share$_" 5 $true $false $T $T $null }
    [IO.File]::WriteAllBytes("$ntfs\C_Windows_MFT", $m.ToArray())

    # change journal: 400 files of 5 kinds in 10 folders get a new ending in a few minutes, each folder gets a note
    $j = New-Object IO.MemoryStream; function Usn($f, $p, $n, $r, $t) { $b = [MakeEvidence]::Usn($f, $p, $n, $r, $t); $j.Write($b, 0, $b.Length) }
    $kinds = '.xlsx', '.docx', '.pdf', '.jpg', '.pptx'; $at = $T
    Usn 900 32 'procdump64.exe' 0x80000100L $T.AddMinutes(-9)
    for ($i = 0; $i -lt 400; $i++) { $n = "file$i$($kinds[$i % 5])"; $at = $at.AddMilliseconds(700); Usn (1000 + $i) (50 + $i % 10) $n 0x1000L $at; Usn (1000 + $i) (50 + $i % 10) "$n.nila" 0x80002000L $at }
    50..59 | ForEach-Object { Usn (2000 + $_) $_ 'READ_ME.txt' 0x100L $at }
    # an editor that saves by renaming, and one batch job: neither is encryption
    for ($i = 0; $i -lt 30; $i++) { Usn (3000 + $i) 32 "note$i.txt" 0x1000L $at; Usn (3000 + $i) 32 "note$i.txt.saved" 0x80002000L $at }
    $j.Write((New-Object byte[] 4096), 0, 4096); Usn 901 32 'procdump64.exe' 0x80000200L $at.AddMinutes(1)
    [IO.File]::WriteAllBytes("$ntfs\C_Windows_UsnJrnl_J", $j.ToArray())

    # jump list reader on its own: the live collector finds the files in the profiles
    $jump = "$work\a.automaticDestinations-ms"; [IO.File]::WriteAllBytes($jump, [MakeEvidence]::Jump('C:\Users\meena\Documents\Salaries 2026.xlsx', $T, 7, 'acct-ws07'))
    $e = @([HawkParse.JumpList]::Parse($jump))
    Assert 'jump list: file, time, count, computer' ($e.Count -eq 1 -and $e[0].Path -eq 'C:\Users\meena\Documents\Salaries 2026.xlsx' -and $e[0].Count -eq 7 -and $e[0].FromComputer -eq 'acct-ws07' -and [Math]::Abs(([DateTime]::Parse($e[0].LastOpened).ToUniversalTime() - $T).TotalSeconds) -lt 1)

    [pscustomobject]@{ ChainOfCustody = [pscustomobject]@{ Hostname = 'TESTHOST'; CaseNumber = 'T-1'; CollectedAt = $now.ToString('o') }; ArtifactType = 'SystemInformation'; System = [pscustomobject]@{ Hostname = 'TESTHOST' } } | ConvertTo-Json -Depth 4 | Out-File "$case\SystemInformation_TESTHOST_20260101_000000.json" -Encoding UTF8
    $before = (Get-FileHash "$app\SRUDB.dat").Hash
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Scripts\Execution\Program_History.ps1') -EvidencePath $case *> "$work\out.txt"
    $o = Get-ChildItem $case -Filter 'Program_History_TESTHOST_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
    Assert 'collector wrote its evidence' ($null -ne $o) (Get-Content "$work\out.txt" -Raw)
    $d = Get-Content $o.FullName -Raw | ConvertFrom-Json
    Assert 'every source read' (@($d.Sources | Where-Object { -not $_.Read }).Count -eq 0) ($d.Sources | Out-String)
    $a = @($d.Amcache | Where-Object { $_.Path -eq $bad })
    Assert 'Amcache: all 601 programs, path and SHA-1' (@($d.Amcache).Count -eq 601 -and $a.Count -eq 1 -and $a[0].Sha1 -eq $sha) @($d.Amcache).Count
    Assert 'ShimCache: long value, control set 2, newest first' (@($d.ShimCache).Count -eq 201 -and $d.ShimCache[0].Path -like '*officesync.exe' -and $d.ShimCache[0].Order -eq 1) @($d.ShimCache).Count
    $n = @($d.NetworkUse)
    Assert 'SRUM: program, user, bytes, day' ($n.Count -eq 1 -and $n[0].BytesSent -eq 600MB -and $n[0].BytesSentBusiestDay -eq 600MB -and $n[0].BusiestDay -eq $T.ToString('yyyy-MM-dd') -and $n[0].User -eq 'S-1-5-21-900-1-2-1001' -and $n[0].Program -like 'C:\Users\meena\*') ($n | Out-String)
    Assert 'SRUM: the collected copy is unchanged and no working copy is left' ((Get-FileHash "$app\SRUDB.dat").Hash -eq $before -and -not (Get-ChildItem $case -Directory -Filter '_srum_*'))
    $p = @($d.ProgramFiles)
    Assert 'file table: new and deleted program files only' ((@($p.Path | ForEach-Object { Split-Path $_ -Leaf } | Sort-Object) -join ',') -eq 'backdated.exe,gone.ps1,invoice.exe') ($p.Path -join ',')
    Assert 'file table: full path, download address, deleted mark, changed time' (@($p | Where-Object { $_.Path -eq 'C:\Users\meena\Downloads\invoice.exe' -and $_.DownloadedFrom -eq 'https://files.example/invoice.exe' -and -not $_.TimesDisagree }).Count -eq 1 -and @($p | Where-Object { $_.Path -like '*gone.ps1' -and $_.Deleted }).Count -eq 1 -and @($p | Where-Object { $_.Path -like '*backdated.exe' -and $_.TimesDisagree }).Count -eq 1)
    Assert 'journal: tool created and deleted, across an empty stretch' ((@($d.FileChanges | Where-Object { $_.Path -like '*procdump64.exe' } | ForEach-Object { $_.What }) -join ',') -eq 'created,deleted') ($d.FileChanges | Out-String)
    $r = @($d.MassRenames)
    function List($Name) { $f = Get-ChildItem $case -Recurse -Filter $Name | Select-Object -First 1; if ($f) { $z = New-Object IO.StreamReader (New-Object IO.Compression.GZipStream ([IO.File]::OpenRead($f.FullName)), ([IO.Compression.CompressionMode]::Decompress)); $z.ReadToEnd() -split "`n" | Where-Object { $_ }; $z.Dispose() } }
    $body = @(List '*_files.body.gz'); $chg = @(List '*_changes.tsv.gz'); $keys = @(List 'registry_keys.tsv.gz')
    Assert 'times of all files: a bodyfile with new and deleted files' (@($body | Where-Object { @($_ -split '\|').Count -ne 11 }).Count -eq 0 -and @($body | Where-Object { $_ -match 'Downloads\\invoice\.exe\|' }).Count -ge 1 -and @($body | Where-Object { $_ -match 'gone\.ps1 \(deleted\)\|' }).Count -ge 1) "$($body.Count) lines: $($body | Select-Object -First 3)"
    Assert 'every file change is listed, with its time' ($chg.Count -gt 400 -and @($chg | Select-Object -Skip 1 | Where-Object { $_ -notmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d' }).Count -eq 0 -and @($chg | Where-Object { $_ -match 'procdump64\.exe' }).Count -ge 2) "$($chg.Count): $($chg | Select-Object -First 3)"
    Assert 'every registry key is listed, with its time' ($keys.Count -gt 600 -and @($keys | Select-Object -Skip 1 | Where-Object { $_ -notmatch '^\d{4}-\d\d-\d\dT[\d:.]+Z?\t.' }).Count -eq 0) "$($keys.Count): $($keys | Select-Object -First 3)"
    Assert 'journal: one mass rename, counts and note' ($r.Count -eq 1 -and $r[0].Extension -eq '.nila' -and $r[0].Files -eq 400 -and $r[0].KindsOfFile -eq 5 -and $r[0].Folders -eq 10 -and $r[0].NoteName -eq 'READ_ME.txt' -and $r[0].NoteFolders -eq 10) ($r | Out-String)

    # the same facts must reach the findings, the report and the timeline
    $env:DFIR_OUTPUT = $case
    foreach ($s in 'Correlation_Engine', 'Generate_IR_Report', 'Timeline_Builder') { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root "Scripts\Reporting\$s.ps1") *> "$work\$s.txt" }
    $env:DFIR_OUTPUT = $null
    $c = Get-Content (Get-ChildItem $case -Filter 'Correlation_Findings_*.json' | Where-Object { $_.Name -notlike '*.hash.json' }).FullName -Raw | ConvertFrom-Json
    Assert 'findings: encryption and large upload' ((@($c.Findings.RuleId | Sort-Object) -join ',') -eq 'C11,C12') (@($c.Findings.Title) -join ' | ')
    $html = Get-ChildItem $case -Recurse -Filter '*.html' | Sort-Object Length | Select-Object -Last 1
    $h = [IO.File]::ReadAllText($html.FullName)
    Assert 'report: history section with the facts' ($h.Contains('12b - Program and File History') -and $h.Contains('https://files.example/invoice.exe') -and $h.Contains('.nila') -and $h.Contains('600.0 MB'))
    $csv = Get-ChildItem $case -Recurse -Filter '*.csv' | Where-Object { $_.FullName -match 'Timeline' } | Select-Object -First 1
    $rows = @(Import-Csv $csv.FullName)
    Assert 'timeline: history rows with the right kind of time' (@($rows | Where-Object { $_.Source -eq 'FileTable' -and $_.TimeType -eq 'File time' }).Count -eq 3 -and @($rows | Where-Object { $_.Source -eq 'Amcache' -and $_.TimeType -eq 'Key last changed' }).Count -eq 1 -and @($rows | Where-Object { $_.Source -eq 'ChangeJournal' -and $_.TimeType -eq 'Event time' }).Count -eq 2) ($rows | Group-Object Source, TimeType | Out-String)

    # damaged files: an error message is fine, a crash or a hang is not
    $rand = New-Object Random 7; $sw = [Diagnostics.Stopwatch]::StartNew(); $odd = @()
    $ok = [InvalidOperationException], [IO.InvalidDataException], [IO.EndOfStreamException], [ArgumentException], [IndexOutOfRangeException], [OverflowException]
    $f = "$work\dmg"
    foreach ($src in "$hives\Amcache.hve", "$hives\SYSTEM", $jump, "$ntfs\C_Windows_MFT", "$ntfs\C_Windows_UsnJrnl_J") {
        $good = [IO.File]::ReadAllBytes($src)
        foreach ($i in 1..25) {
            $b = $good.Clone(); if ($i % 5 -eq 0) { [Array]::Resize([ref]$b, $rand.Next(1, $b.Length)) }
            foreach ($z in 1..60) { $b[$rand.Next($(if ($z % 3) { [Math]::Min(6000, $b.Length) } else { $b.Length }))] = [byte]$rand.Next(256) }
            [IO.File]::WriteAllBytes($f, $b)
            try {
                switch -Wildcard ($src) {
                    '*Amcache.hve' { $x = New-Object HawkParse.Hive $f; $q = $x.Find('Root\InventoryApplicationFile'); if ($q -ge 0) { foreach ($s in $x.SubKeys($q)) { $null = $x.Values($s) } } }
                    '*SYSTEM'      { $x = New-Object HawkParse.Hive $f; $q = $x.Find('ControlSet002\Control\Session Manager\AppCompatCache'); if ($q -ge 0) { $v = $x.Values($q)['AppCompatCache']; if ($v -is [byte[]]) { $null = [HawkParse.ShimCache]::Parse($v) } } }
                    '*Dest*'       { $null = [HawkParse.JumpList]::Parse($f) }
                    '*_MFT'        { $x = New-Object HawkParse.Ntfs; $x.ReadMft($f, $T.AddDays(-9), 100) }
                    '*_J'          { $x = New-Object HawkParse.Ntfs; $x.ReadJournal($f, $T.AddDays(-9), 100) }
                }
            } catch { $b0 = $_.Exception.GetBaseException(); if (-not ($ok | Where-Object { $b0 -is $_ })) { $odd += "$(Split-Path $src -Leaf): $($b0.GetType().Name)" } }
        }
    }
    Assert "125 damaged files: no crash, no hang ($([int]$sw.Elapsed.TotalSeconds)s)" (-not $odd.Count -and $sw.Elapsed.TotalSeconds -lt 60) (($odd | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; ')
} catch { Assert 'test ran to the end' $false "$_ $($_.ScriptStackTrace)" }
finally { Remove-Item $case -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host "  program history: $(if ($fail) { "$fail FAILED" } else { 'all checks passed' })" -ForegroundColor $(if ($fail) { 'Red' } else { 'Green' })
exit $fail
