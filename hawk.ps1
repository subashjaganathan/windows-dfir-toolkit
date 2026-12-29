<#
.SYNOPSIS
    Explain, question and compare finished collections. Offline unless you add --ai.

.DESCRIPTION
    .\hawk.ps1 summary EVIDENCE_DIR             plain-language result and next steps
    .\hawk.ps1 ask "How did they get in?" EVIDENCE_DIR
    .\hawk.ps1 compare OLD_DIR NEW_DIR          what changed between two collections
    .\hawk.ps1 logs E:\evtx -o RESULTS_DIR      check .evtx files from any tool against community attack rules
    .\hawk.ps1 platform CASES_DIR -o all.html   one page for all machines
    .\hawk.ps1 ui CASES_DIR                     easy web page, this computer only
    .\hawk.ps1 mcp --root CASES_DIR             read-only server for AI assistants

    summary, ask, compare and logs also work without Python. The rest needs Python 3.6 or newer.
    Run it on your own computer, not on the machine you are investigating.
#>
# No param() block on purpose: options such as --ai and -o must reach the program unchanged.
$ErrorActionPreference = 'Stop'
$a = @($args | ForEach-Object { "$_" })
$core = Join-Path $PSScriptRoot 'Tools\hawk_core.py'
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
        Write-Host 'Without Python these work: summary DIR, ask "QUESTION" DIR, compare OLD NEW, logs PATH [-o DIR].'
        Write-Host 'For note, memory, platform, ui, mcp, --word and --ai, install Python 3.6 or newer from python.org.'
        exit 2
    }
} catch { Write-Host "[!] $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
