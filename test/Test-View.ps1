<#
.SYNOPSIS
    Checks the page to look at a collection (OPEN-RESULT.html): the builder on a small collection with known content, the page itself,
    the check of a used USB kit, and a real run with -NoViewer. When Python is there, both builders have to agree.
    Exit code = number of failed checks.
#>
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$fail = 0
function Assert($name, [bool]$ok, $detail = '') { if ($ok) { Write-Host "  [PASS] $name" -ForegroundColor Green } else { Write-Host "  [FAIL] $name $detail" -ForegroundColor Red; $script:fail++ } }
$Work = Join-Path ([IO.Path]::GetTempPath()) ('dfir_view_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$Case = Join-Path $Work 'C1_TESTPC_20261218T140000Z'
$Utf8 = New-Object Text.UTF8Encoding $false
function Put([string]$Name, $Doc) { [IO.File]::WriteAllText((Join-Path $Case $Name), (ConvertTo-Json $Doc -Depth 8), $Utf8) }
function Hashes([string]$Dir) { Get-ChildItem -LiteralPath $Dir -Recurse -File | Where-Object { $_.FullName -notmatch 'Hawk_View|OPEN-RESULT' } | Get-FileHash | ForEach-Object { "$($_.Path) $($_.Hash)" } }
function Unpack([string]$Dir, [string]$Name) {
    $t = [IO.File]::ReadAllText("$Dir\Hawk_View\$Name.hawk"); if ($t -notmatch '^HAWK_PART\("(\w+)","([A-Za-z0-9+/=]*)"\);\s*$') { throw "$Name has another form" }
    $z = New-Object IO.Compression.GZipStream (New-Object IO.MemoryStream (, [Convert]::FromBase64String($Matches[2]))), ([IO.Compression.CompressionMode]::Decompress)
    , (ConvertFrom-Json (New-Object IO.StreamReader $z, $Utf8).ReadToEnd())
}
function Index([string]$Dir) { $t = [IO.File]::ReadAllText("$Dir\Hawk_View\index.hawk"); ConvertFrom-Json ($t -replace '^HAWK_INDEX\(' -replace '\);\s*$') }
function All-Rows([string]$Dir, [string]$Start, [int]$Parts) { $o = New-Object Collections.ArrayList; for ($n = 1; $n -le $Parts; $n++) { foreach ($row in (Unpack $Dir "$Start$n")) { [void]$o.Add($row) } }; , $o }
function Lines([string]$Dir) { , (All-Rows $Dir 't' @((Index $Dir).timeline.parts).Count) }

try {
    New-Item -ItemType Directory "$Case\EventLogs_Raw_TESTPC_1\Other_channels", "$Case\EventTimes_TESTPC_1", "$Case\RawFiles_1\C\Users\meena\AppData\Roaming\Microsoft\Windows\Recent", "$Case\RawFiles_1\C\ProgramData\AnyDesk" -Force | Out-Null
    $Now = [DateTime]::UtcNow; $Iso = { param($t) $t.ToString('yyyy-MM-ddTHH:mm:ssZ') }; $T = $Now.AddDays(-2)
    $Own = @{ Hostname = 'TESTPC'; CaseNumber = 'C1'; CollectedAt = (& $Iso $Now); Investigator = 'Test'; IsAdmin = $true }
    Put 'Collection_Report_TESTPC_20261218_140000.json' @{ ChainOfCustody = $Own; FinishedAt = (& $Iso $Now); Mode = 'Full'; Items = @(@{ Group = 'Programs'; Name = 'Running programs'; Status = 'Collected'; Files = 1; SizeBytes = 2048; Reasons = @() }) }
    $Rows = @(@{ PID = 400; ParentPID = 4; ProcessName = 'explorer'; ExecutablePath = 'C:\Windows\explorer.exe'; CommandLine = 'explorer.exe'; Owner = 'PC\meena'; StartTime = (& $Iso $T); SHA256 = 'ab' * 32 },
        @{ PID = 700; ParentPID = 400; ProcessName = 'officesync'; ExecutablePath = 'C:\Users\meena\officesync.exe'; CommandLine = 'officesync.exe </script><b>x'; Owner = 'PC\meena'; StartTime = (& $Iso $T.AddMinutes(5)); SHA256 = 'cd' * 32 })
    Put 'Running_Processes_TESTPC_20261218_140000.json' @{ ChainOfCustody = $Own; ArtifactType = 'RunningProcesses'; Data = $Rows }
    Put 'Network_Connections_TESTPC_20261218_140000.json' @{ ChainOfCustody = $Own; ArtifactType = 'NetworkConnections'; Data = @(@{ PID = 700; ProcessName = 'officesync'; LocalAddress = '10.20.0.57'; LocalPort = 50871; RemoteAddress = '203.0.113.50'; RemotePort = 443; Protocol = 'TCP'; State = 5; CreationTime = (& $Iso $T.AddMinutes(6)) }) }
    # A list of files as the collector writes it: a normal one, a deleted one, and a second entry that is no second file
    $U = [int64]($T - [DateTime]'1970-01-01').TotalSeconds; $S = New-Object Text.StringBuilder
    foreach ($n in 'C:/Users/meena/officesync.exe', 'C:/Users/meena/plan.pdf (deleted)', 'C:/Windows/notepad.exe ($FILE_NAME)', 'C:/Windows/notepad.exe ($FILE_NAME) (deleted)', 'C:/Windows/notepad.exe') { [void]$S.Append("0|$n|5|r/rrwxrwxrwx|0|0|900|$U|$U|$U|$U`n") }
    $f = [IO.File]::Create("$Case\EventTimes_TESTPC_1\C_files.body.gz"); $z = New-Object IO.Compression.GZipStream $f, ([IO.Compression.CompressionMode]::Compress); $b = $Utf8.GetBytes($S.ToString()); $z.Write($b, 0, $b.Length); $z.Dispose(); $f.Dispose()
    # Two event logs whose names differ by one sign, and a text log in UTF-16 without a mark
    foreach ($n in 'Test-Server%4Operational', 'TestServer%4Operational') { & wevtutil.exe epl System "$Case\EventLogs_Raw_TESTPC_1\Other_channels\$n.evtx" '/q:*[System[TimeCreated[timediff(@SystemTime) <= 172800000]]]' }
    $Real = @(Get-WinEvent -Path "$Case\EventLogs_Raw_TESTPC_1\Other_channels\TestServer%4Operational.evtx" -ErrorAction SilentlyContinue).Count
    [IO.File]::WriteAllText("$Case\RawFiles_1\C\ProgramData\AnyDesk\connection_trace.txt", "Incoming    $($T.ToString('yyyy-MM-dd')), 13:53    User    816738130`r`n", (New-Object Text.UnicodeEncoding $false, $false))
    $Lnk = "$Case\RawFiles_1\C\Users\meena\AppData\Roaming\Microsoft\Windows\Recent\salary.lnk"
    $Shell = New-Object -ComObject WScript.Shell; $l = $Shell.CreateShortcut($Lnk); $l.TargetPath = "$env:SystemRoot\System32\notepad.exe"; $l.Arguments = 'C:\Users\meena\salary.xlsx'; $l.Save()

    $Before = Hashes $Case
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\Build-Viewer.ps1" $Case | Out-Null
    Assert 'the page is built' ($LASTEXITCODE -eq 0 -and (Test-Path "$Case\OPEN-RESULT.html"))
    Assert 'the evidence is unchanged' (-not (Compare-Object $Before (Hashes $Case)))
    Assert 'the page is the one of the toolkit' ((Get-FileHash "$Case\OPEN-RESULT.html").Hash -eq (Get-FileHash "$Root\Tools\hawk_view.html").Hash)
    Assert 'nothing else lies in its folder' (-not (Get-ChildItem "$Case\Hawk_View" -Recurse | Where-Object Name -notmatch '^(index|p|t\d+|a\d+_\d+)\.hawk$'))
    $I = Index $Case; $L = Lines $Case
    Assert 'it says which computer and case' ($I.about.host -eq 'TESTPC' -and $I.about.case -eq 'C1' -and $I.running -eq 2)
    Assert 'the timeline is complete and in order' ($L.Count -eq $I.timeline.rows -and -not (Compare-Object @($L | ForEach-Object { $_[0] }) @($L | ForEach-Object { $_[0] } | Sort-Object) -SyncWindow 0))
    $Files = @($I.timeline.files); $Kinds = @($I.timeline.kinds)
    $Of = { param($w) @($L | Where-Object { $Files[$_[3]] -like $w }).Count }
    Assert "both event logs with similar names are there ($Real events)" ($Real -gt 0 -and (& $Of '*TestServer*evtx') -eq $Real -and (& $Of '*Test-Server*evtx') -eq $Real) "$(& $Of '*TestServer*evtx') and $(& $Of '*Test-Server*evtx')"
    $Any = @($L | Where-Object { $Files[$_[3]] -like '*connection_trace*' })
    Assert 'a UTF-16 text log is readable' ($Any.Count -eq 1 -and $Any[0][6] -like 'Incoming*816738130*' -and $Any[0][6] -notmatch "`0")
    Assert 'a shortcut says what it opens and when it was used' (@($L | Where-Object { $Files[$_[3]] -like '*salary.lnk' -and $_[6] -match 'notepad' }).Count -ge 1)
    $Table = { param($w) $t = $I.tables | Where-Object { "$($_.name) $($_.path)" -match $w } | Select-Object -First 1; if ($t) { , (All-Rows $Case "$($t.id)_" $t.parts) } }
    $Disk = & $Table 'files\.body|All_Files|C_files'; $Text = ConvertTo-Json $Disk -Depth 4 -Compress
    Assert 'the list of files holds three files, one of them deleted' ($Disk.Count -eq 3 -and $Text -match 'plan\.pdf') "$($Disk.Count)"
    $P = Unpack $Case 'p'
    Assert 'programs and their connection' (@($P.programs).Count -eq 2 -and @($P.sockets).Count -eq 1 -and (ConvertTo-Json $P -Depth 5) -match '203\.0\.113\.50')

    # The page: nothing can be sent anywhere, and nothing of the evidence becomes part of it
    $Page = [IO.File]::ReadAllText("$Root\Tools\hawk_view.html", $Utf8)
    Assert 'one link, to the developer, that says nothing about the case' ([regex]::Matches($Page, '<a id="by" href="https://subashjaganathan\.github\.io/" target="_blank" rel="noopener noreferrer">').Count -eq 1)
    foreach ($w in 'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'http://', 'https://') { Assert "the page does without $w" (-not $Page.Replace('https://subashjaganathan.github.io/', '').Contains($w)) }
    $Rule = [regex]::Match($Page, 'Content-Security-Policy" content="([^"]+)"').Groups[1].Value; $Sha = [Security.Cryptography.SHA256]::Create()
    foreach ($tag in 'script', 'style') {
        $h = [Convert]::ToBase64String($Sha.ComputeHash($Utf8.GetBytes([regex]::Match($Page, "(?s)<$tag>(.*?)</$tag>").Groups[1].Value)))
        Assert "only its own $tag may run" ($Rule.Contains("'sha256-$h'")) "put 'sha256-$h' into the policy of hawk_view.html"
    }
    Assert 'markup in the evidence stays packed' (-not (Get-ChildItem "$Case\Hawk_View" -File | Where-Object { [IO.File]::ReadAllText($_.FullName) -match '</script' }))

    # Building again, and folders with other content
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\Build-Viewer.ps1" $Case -OutputPath "$Work\else" -Days 1 | Out-Null
    Assert 'another folder and fewer days' ($LASTEXITCODE -eq 0 -and (Index "$Work\else").timeline.rows -lt $I.timeline.rows)
    Set-Content "$Work\else\Hawk_View\mine.txt" 'x'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\Build-Viewer.ps1" $Case -OutputPath "$Work\else" | Out-Null
    Assert 'a folder with something else in it is left alone' ($LASTEXITCODE -eq 1 -and (Test-Path "$Work\else\Hawk_View\mine.txt"))
    New-Item -ItemType Directory "$Work\empty" | Out-Null
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\Build-Viewer.ps1" "$Work\empty" | Out-Null
    Assert 'a folder without a collection is refused' ($LASTEXITCODE -eq 1 -and -not (Test-Path "$Work\empty\Hawk_View"))

    # Python reads the same collection by the same format
    $Py = 'py', 'python' | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue | Where-Object Source -notmatch 'WindowsApps' } | Select-Object -First 1
    if ($Py) {
        $ErrorActionPreference = 'Continue'
        & $Py -IB "$Root\Tools\hawk_core.py" view $Case -o "$Work\py" *> "$Work\py.log"
        $J = Index "$Work\py"
        Assert 'both builders list the same programs' ((ConvertTo-Json @((Unpack "$Work\py" 'p').programs | ForEach-Object { $_[0] } | Sort-Object) -Compress) -eq (ConvertTo-Json @($P.programs | ForEach-Object { $_[0] } | Sort-Object) -Compress))
        $M = Lines "$Work\py"; $JF = @($J.timeline.files)
        Assert 'both builders find the same events' (@($M | Where-Object { $JF[$_[3]] -like '*.evtx' }).Count -eq 2 * $Real) "$(@($M | Where-Object { $JF[$_[3]] -like '*.evtx' }).Count)"
    } else { Write-Host '  [SKIP] no Python: the second builder is not compared' }

    # A run without the page
    $Out = Join-Path $Work 'run'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\Run_IR_Collection.ps1" -OutputPath $Out -Phase Persistence -NoViewer *> "$Work\run.log"
    Assert 'a collection with -NoViewer makes no page' ((Get-ChildItem $Out -Recurse -Filter 'Collection_Report_*.json').Count -gt 0 -and -not (Get-ChildItem $Out -Recurse -Filter 'OPEN-RESULT.html')) (Get-Content "$Work\run.log" -Tail 3)
} catch { Assert "the test ran to its end: $_ $($_.InvocationInfo.PositionMessage)" $false }
finally { Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host $(if ($fail) { "Viewer: $fail FAILED" } else { 'Viewer: ALL PASS' })
exit $fail
