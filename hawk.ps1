<#
.SYNOPSIS
    Explain, question and compare finished collections. Offline unless you add --ai.

.DESCRIPTION
    .\hawk.ps1 summary EVIDENCE_DIR             plain-language result and next steps
    .\hawk.ps1 ask "How did they get in?" EVIDENCE_DIR
    .\hawk.ps1 compare OLD_DIR NEW_DIR          what changed between two collections
    .\hawk.ps1 logs E:\evtx -o RESULTS_DIR      check .evtx files from any tool against community attack rules
    .\hawk.ps1 view EVIDENCE_DIR                make OPEN-RESULT.html, the page to look at everything collected
    .\hawk.ps1 platform CASES_DIR -o all.html   one page for all machines
    .\hawk.ps1 ui CASES_DIR                     easy web page, this computer only
    .\hawk.ps1 case CASE_DIR                    read every file of a case: collections, copied files, other logs
    .\hawk.ps1 search CASE_DIR WORDS            look through all records; --around R12, --user, --match, --csv
    .\hawk.ps1 tree CASE_DIR COMPUTER           programs, each below the one that started it
    .\hawk.ps1 mark CASE_DIR R12 --note "..."   keep a record, with a comment, also for the result
    .\hawk.ps1 indicators CASE_DIR --add FILE    compare the case with addresses, names and hashes
    .\hawk.ps1 known CASE_DIR --add FILE         known good files that searches can leave out
    .\hawk.ps1 review CASE_DIR                  approve or reject findings
    .\hawk.ps1 result CASE_DIR -o result.docx   one result from approved findings
    .\hawk.ps1 report CASE_DIR -o REPORT_DIR    final report and report for the team, Word and web page
    .\hawk.ps1 mcp --root CASES_DIR             server for AI assistants: they read, and suggest findings

    summary, ask, compare, view and logs also work without Python. The rest needs Python 3.6 or newer.
    Run it on your own computer, not on the machine you are investigating.
#>
# No param() block on purpose: options such as --ai and -o must reach the program unchanged.
$ErrorActionPreference = 'Stop'
$a = @($args | ForEach-Object { "$_" })
$core = Join-Path $PSScriptRoot 'Tools\hawk_core.py'
# Windows evidence: the builder made for Windows reads event logs many times faster than Python.
if ($a.Count -ge 2 -and $a[0] -eq 'view' -and (Test-Path -LiteralPath $a[1] -PathType Container) -and -not (Test-Path (Join-Path $a[1] 'COLLECTION_MANIFEST_*'))) {
    $v = @{ Path = $a[1] }; $i = 2
    while ($i + 1 -lt $a.Count) { switch ($a[$i]) { { $_ -in '-o', '--output' } { $v.OutputPath = $a[$i + 1] } '--days' { $v.Days = [int]$a[$i + 1] } default { Write-Host "[!] Unknown option: $_"; exit 2 } }; $i += 2 }
    & (Join-Path $PSScriptRoot 'Build-Viewer.ps1') @v; exit $LASTEXITCODE
}
foreach ($name in 'py.exe', 'python.exe', 'python3.exe') {
    $exe = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $exe) { continue }
    $ErrorActionPreference = 'Continue'
    & $exe.Source -I -c 'import sys; sys.exit(sys.version_info < (3, 6))' *> $null
    $usable = $LASTEXITCODE -eq 0
    if ($usable) {
        # Windows PowerShell does not escape quotes inside arguments for programs.
        if ($PSVersionTable.PSVersion.Major -lt 7) { $a = @($a | ForEach-Object { ($_ -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1' }) }
        & $exe.Source -I $core @a
        exit $LASTEXITCODE
    }
}
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Scripts\Infrastructure\Hawk_Analyst.psm1') -Force
try {
    if ($a.Count -eq 2 -and $a[0] -eq 'summary') { Get-HawkSummary $a[1] }
    elseif ($a.Count -eq 3 -and $a[0] -eq 'ask') { Get-HawkAnswer $a[1] $a[2] }
    elseif ($a.Count -eq 3 -and $a[0] -eq 'compare') { Compare-HawkCase $a[1] $a[2] }
    elseif ($a.Count -in 2, 4 -and $a[0] -eq 'logs' -and ($a.Count -eq 2 -or $a[2] -eq '-o')) {
        $env:DFIR_OUTPUT = [IO.Path]::GetFullPath($(if ($a.Count -eq 4) { Join-Path $PWD.Path '' | ForEach-Object { [IO.Path]::Combine($_, $a[3]) } } else { Join-Path $PWD.Path 'hawk-logs' }))
        & (Join-Path $PSScriptRoot 'Scripts\ThreatHunting\Log_Rules.ps1') -LogPath $a[1]
    }
    else {
        Write-Host 'Without Python these work: summary DIR, ask "QUESTION" DIR, compare OLD NEW, view DIR, logs PATH [-o DIR].'
        Write-Host 'For note, memory, platform, case, search, tree, mark, indicators, known, review, result, ui, mcp, --word and --ai, install Python 3.6 or newer from python.org.'
        exit 2
    }
} catch { Write-Host "[!] $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
