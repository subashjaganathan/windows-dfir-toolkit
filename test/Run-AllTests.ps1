<#
.SYNOPSIS
    One-command test runner for the Windows DFIR Toolkit (used by CI and locally).

.DESCRIPTION
    A dependency-free safety net for a collection-script toolkit. No admin, no
    network, no evidence collected - it validates that the toolkit is internally
    consistent and free of syntax errors before it ever touches a target host.

    Gates:
      1. Parse-lint            - every .ps1 (collection scripts + orchestrator)
                                 parses cleanly under the PowerShell tokenizer.
      2. Orchestrator integrity - every script path referenced by
                                 Run_IR_Collection.ps1's execution plan exists on
                                 disk (a dangling reference = a phase that reports
                                 "NOT FOUND" in the field). Orphan scripts (present
                                 but never wired into the runner) are reported.
      3. PSScriptAnalyzer      - Error-severity static analysis, if the module is
                                 available. Skipped (not failed) when absent.
      4. Functional smoke test - runs one read-only collector (System_Info) into a
                                 temp dir and asserts it emits valid JSON with a
                                 ChainOfCustody block. Catches runtime/schema
                                 regressions the static gates cannot.
      5. Evidence quality      - runs representative phases for real and audits the
                                 output with test\Test-OutputQuality.ps1: SILENT data
                                 loss (fields empty in every record, truncation,
                                 \/Date()\/, flattened objects, leaked ETS metadata)
                                 that produces no error and passes every other gate.
      6. Correlation engine    - test\Test-Correlation.ps1: each cross-artifact rule
                                 fires on its chain, benign look-alikes do not.

      7. Hawk analyst          - test\Test-Hawk.ps1: summary, questions, comparison,
                                 masking, MCP, report escaping, evidence verification.

    Exit code = number of failed gates (0 = all green).

.EXAMPLE
    .\test\Run-AllTests.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$Root        = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ScriptsRoot = Join-Path $Root 'Scripts'
$Orchestrator = Join-Path $Root 'Run_IR_Collection.ps1'
$fails = 0

function Section($t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }

# ---------------------------------------------------------------------------
# 1/3  Parse-lint : every .ps1 must tokenize with zero parse errors.
# ---------------------------------------------------------------------------
Section '1/7 PowerShell parse-lint'
$psFiles = @(Get-ChildItem $Root -Recurse -Include *.ps1, *.psm1 | Where-Object { $_.FullName -notmatch '\\\.git\\' })
$badParse = 0
foreach ($f in $psFiles) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count) {
        $rel = $f.FullName.Substring($Root.Length).TrimStart('\')
        Write-Host ("  [FAIL] {0}: {1} (line {2})" -f $rel, $errors[0].Message, $errors[0].Extent.StartLineNumber) -ForegroundColor Red
        $badParse++
    }
}
if ($badParse) { $fails++; Write-Host "  $badParse file(s) failed to parse" -ForegroundColor Red }
else { Write-Host ("  [PASS] {0} scripts parse cleanly" -f $psFiles.Count) -ForegroundColor Green }

# ---------------------------------------------------------------------------
# 2/3  Orchestrator integrity : referenced scripts exist; report orphans.
# ---------------------------------------------------------------------------
Section '2/7 Orchestrator integrity'
if (-not (Test-Path $Orchestrator)) {
    Write-Host "  [FAIL] Run_IR_Collection.ps1 not found" -ForegroundColor Red; $fails++
} elseif (-not (Test-Path $ScriptsRoot)) {
    Write-Host "  [FAIL] Scripts\ folder not found" -ForegroundColor Red; $fails++
} else {
    # Valid top-level categories = the actual Scripts\ subfolders. We only treat a
    # "Category\Name" literal as a script reference when Category is a real folder,
    # which keeps unrelated strings out of the reference set.
    $categories = @(Get-ChildItem $ScriptsRoot -Directory | Select-Object -ExpandProperty Name)
    $catSet = @{}; foreach ($c in $categories) { $catSet[$c.ToLower()] = $true }

    # AST-extract every string literal in the orchestrator, then classify it as a
    # script reference by shape. This is robust against hashtable/Join-Path layout
    # changes (no regex over the source text).
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Orchestrator, [ref]$tokens, [ref]$errors)
    $strs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)

    $referenced = New-Object System.Collections.Generic.HashSet[string]
    foreach ($s in $strs) {
        $v = $s.Value
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        $rel = $null
        if ($v -match '^Scripts[\\/].+\.ps1$') {
            # Direct "Scripts\Category\Name.ps1" reference (correlation/report/etc.)
            $rel = ($v -replace '^Scripts[\\/]', '') -replace '\.ps1$', ''
        } elseif ($v -match '^[A-Za-z0-9_]+[\\/][A-Za-z0-9_]+$') {
            # "Category\Name" execution-plan entry
            $cat = ($v -split '[\\/]')[0]
            if ($catSet.ContainsKey($cat.ToLower())) { $rel = $v }
        }
        if ($rel) { [void]$referenced.Add(($rel -replace '/', '\')) }
    }

    $missing = @()
    foreach ($r in $referenced) {
        $path = Join-Path $ScriptsRoot ($r + '.ps1')
        if (-not (Test-Path $path)) { $missing += $r }
    }

    # -Profile Triage: every phase it names must be a real one, or it is dropped unnoticed.
    $plan = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$ExecutionPlan' }, $true)
    $phaseNames = @($plan.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true).KeyValuePairs | ForEach-Object { $_.Item1.Value })
    $triage = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$TriagePhases' }, $true)
    $triageNames = @($triage.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
    $unknown = @($triageNames | Where-Object { $phaseNames -notcontains $_ })
    if (-not $triageNames.Count -or $unknown.Count) {
        $fails++
        Write-Host ("  [FAIL] triage profile names unknown phase(s): {0}" -f ($unknown -join ', ')) -ForegroundColor Red
    } else {
        Write-Host ("  [PASS] triage profile: {0} phases, all in the execution plan" -f $triageNames.Count) -ForegroundColor Green
    }

    # Orphans: scripts on disk that the orchestrator never references (informational).
    $onDisk = @(Get-ChildItem $ScriptsRoot -Recurse -Filter *.ps1 | ForEach-Object {
        ($_.FullName.Substring($ScriptsRoot.Length).TrimStart('\')) -replace '\.ps1$', ''
    })
    $orphans = @($onDisk | Where-Object { -not $referenced.Contains($_) } | Sort-Object)

    if ($missing.Count) {
        $fails++
        Write-Host ("  [FAIL] {0} referenced script(s) missing from disk:" -f $missing.Count) -ForegroundColor Red
        foreach ($m in ($missing | Sort-Object)) { Write-Host "         Scripts\$m.ps1" -ForegroundColor Red }
    } else {
        Write-Host ("  [PASS] all {0} orchestrator-referenced scripts exist" -f $referenced.Count) -ForegroundColor Green
    }
    if ($orphans.Count) {
        Write-Host ("  [INFO] {0} script(s) present but not wired into the runner:" -f $orphans.Count) -ForegroundColor Yellow
        foreach ($o in $orphans) { Write-Host "         Scripts\$o.ps1" -ForegroundColor DarkYellow }
    }
}

# ---------------------------------------------------------------------------
# 3/4  PSScriptAnalyzer (Error severity) : optional, skipped if unavailable.
# ---------------------------------------------------------------------------
Section '3/7 PSScriptAnalyzer (Error severity)'
if (Get-Module -ListAvailable -Name PSScriptAnalyzer) {
    Import-Module PSScriptAnalyzer -ErrorAction SilentlyContinue
    $pssaErrors = @(Invoke-ScriptAnalyzer -Path $Root -Recurse -Severity Error -ErrorAction SilentlyContinue |
                    Where-Object { $_.ScriptPath -notmatch '\\\.git\\' })
    if ($pssaErrors.Count) {
        $fails++
        Write-Host ("  [FAIL] {0} Error-severity finding(s):" -f $pssaErrors.Count) -ForegroundColor Red
        foreach ($e in $pssaErrors) {
            $rel = $e.ScriptPath.Substring($Root.Length).TrimStart('\')
            Write-Host ("         {0}:{1} {2}" -f $rel, $e.Line, $e.RuleName) -ForegroundColor Red
        }
    } else {
        Write-Host "  [PASS] no Error-severity findings" -ForegroundColor Green
    }
} else {
    Write-Host "  [SKIP] PSScriptAnalyzer not installed" -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# 4/4  Functional smoke test : run one read-only collector end-to-end and assert
#      it emits valid JSON carrying a ChainOfCustody block. This catches runtime
#      and schema regressions the static gates cannot - e.g. a producer schema
#      drifting away from what the reporting scripts read. No admin/network needed.
# ---------------------------------------------------------------------------
Section '4/7 Functional smoke test (read-only collector -> valid evidence JSON)'
$smokeScript = Join-Path $ScriptsRoot 'System\System_Info.ps1'
if (-not (Test-Path $smokeScript)) {
    Write-Host "  [SKIP] System_Info.ps1 not found" -ForegroundColor Yellow
} else {
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("dfir_smoke_" + [guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $prevOut = $env:DFIR_OUTPUT; $prevCase = $env:DFIR_CASE
    $env:DFIR_OUTPUT = $tmp; $env:DFIR_CASE = 'CI-SMOKE'
    try {
        & $smokeScript *> $null
        $json = @(Get-ChildItem $tmp -Filter 'System_Info_*.json' -ErrorAction SilentlyContinue |
                  Where-Object { $_.Name -notlike '*hash*' })
        if (-not $json) {
            $fails++; Write-Host "  [FAIL] System_Info produced no JSON output" -ForegroundColor Red
        } else {
            $obj = $null
            try { $obj = Get-Content $json[0].FullName -Raw | ConvertFrom-Json } catch {}
            if ($obj -and $obj.ChainOfCustody -and $obj.ChainOfCustody.ToolVersion) {
                Write-Host ("  [PASS] valid evidence JSON with ChainOfCustody (ToolVersion={0})" -f $obj.ChainOfCustody.ToolVersion) -ForegroundColor Green
            } else {
                $fails++; Write-Host "  [FAIL] evidence JSON invalid or missing ChainOfCustody.ToolVersion" -ForegroundColor Red
            }
        }
        # Windows' own Get-NetIPConfiguration ends with an error on some computers with virtual switches.
        # The system information, with the adapters, must be there all the same.
        Get-ChildItem $tmp | Remove-Item -Force
        function global:Get-NetIPConfiguration { [CmdletBinding()] param($InterfaceIndex) throw 'Exception setting "NetAdapter"' }
        try { & $smokeScript *> $null } finally { Remove-Item function:global:Get-NetIPConfiguration }
        $json = @(Get-ChildItem $tmp -Filter 'System_Info_*.json' | Where-Object { $_.Name -notlike '*hash*' })
        if ($json -and (Get-Content $json[0].FullName -Raw) -match '"MACAddress":\s*"[0-9A-Fa-f]{2}[:-]') {
            Write-Host "  [PASS] system information and adapters survive an error of Get-NetIPConfiguration" -ForegroundColor Green
        } else { $fails++; Write-Host "  [FAIL] system information is lost when Get-NetIPConfiguration ends with an error" -ForegroundColor Red }
    } catch {
        $fails++; Write-Host "  [FAIL] System_Info threw: $_" -ForegroundColor Red
    } finally {
        $env:DFIR_OUTPUT = $prevOut; $env:DFIR_CASE = $prevCase
        try { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue } catch {}
    }
}

# ---------------------------------------------------------------------------
# 5/5  Evidence quality : real phases -> Test-OutputQuality. The v1.1 bugs (empty
#      command lines / connection owners, truncated Security events, stale MOTW,
#      21-46 MB of serialized provider metadata) all "succeeded" silently.
# ---------------------------------------------------------------------------
Section '5/7 Evidence quality (real phases -> output audit)'
$qTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("dfir_quality_" + [guid]::NewGuid().ToString('N').Substring(0,8))
$prevOut = $env:DFIR_OUTPUT
try {
    foreach ($ph in 'Execution', 'Network', 'System', 'FileSystem', 'LateralMovement', 'USB_Devices', 'EventLogs', 'Forensic_Paths') {
        $env:DFIR_OUTPUT = $null
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Orchestrator -OutputPath $qTmp -Phase $ph -Skip 'Collect_Prefetch' *> $null
        Write-Host ("  ran phase {0,-16} (exit {1})" -f $ph, $LASTEXITCODE) -ForegroundColor DarkGray
    }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Test-OutputQuality.ps1') -EvidencePath $qTmp -Quiet
    if ($LASTEXITCODE -ne 0) { $fails++; Write-Host "  [FAIL] evidence quality ($LASTEXITCODE check(s))" -ForegroundColor Red }
    else { Write-Host '  [PASS] evidence quality: no silent data loss detected' -ForegroundColor Green }
} catch {
    # A crash is a failure too. Without this the summary below would say that all is well.
    $fails++; Write-Host "  [FAIL] the test itself stopped: $_ ($($_.InvocationInfo.ScriptLineNumber))" -ForegroundColor Red
} finally {
    $env:DFIR_OUTPUT = $prevOut
    Remove-Item $qTmp -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# 6/6  Correlation engine : every rule fires on its attack chain and stays quiet
#      on the benign look-alike.
# ---------------------------------------------------------------------------
Section '6/7 Correlation engine (attack chains vs benign look-alikes)'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Test-Correlation.ps1')
if ($LASTEXITCODE -ne 0) { $fails++; Write-Host "  [FAIL] correlation engine ($LASTEXITCODE assertion(s))" -ForegroundColor Red }
else { Write-Host '  [PASS] correlation engine' -ForegroundColor Green }

# ---------------------------------------------------------------------------
Section 'Program history and activity traces (planted evidence, damaged files)'
foreach ($t in 'Test-ProgramHistory.ps1', 'Test-ActivityTraces.ps1', 'Test-RawEvidence.ps1', 'Test-PathList.ps1', 'Test-SuspectFiles.ps1', 'Test-Window.ps1', 'Test-View.ps1', 'Test-ThreatScore.ps1', 'Test-LogRules.ps1', 'Test-TextPreviews.ps1', 'Test-HiddenAccounts.ps1', 'Test-FalseAlarms.ps1', 'Test-CollectionReport.ps1') {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $t)
    if ($LASTEXITCODE -ne 0) { $fails++; Write-Host "  [FAIL] $t ($LASTEXITCODE assertion(s))" -ForegroundColor Red }
    else { Write-Host "  [PASS] $t" -ForegroundColor Green }
}

Section 'Event texts are cut safely'
# A text whose line breaks were joined is shorter than the original. Cutting it at the original
# length threw, and the whole list of events was lost.
$bad = @(Get-ChildItem (Join-Path (Split-Path $PSScriptRoot -Parent) 'Scripts') -Recurse -Filter *.ps1 | Select-String -Pattern '-(split|replace).*\)\.Substring\(0,\s*\[Math\]::Min\(\d+,\s*\$\w+\.Message\.Length')
$cut = "a`r`nb`r`nc" -replace '\r?\n', ' ' -replace '(?s)^(.{4}).+$', '$1'
if ($bad.Count -or $cut -ne 'a b ') { $fails++; $bad | ForEach-Object { Write-Host "  [FAIL] $_" -ForegroundColor Red } } else { Write-Host '  [PASS] no unsafe cut left' -ForegroundColor Green }

Section 'A collection never stops to ask'
$ask = @(@(Get-ChildItem (Join-Path (Split-Path $PSScriptRoot -Parent) 'Scripts') -Recurse -Include *.ps1, *.psm1) + (Get-Item (Join-Path (Split-Path $PSScriptRoot -Parent) 'Run_IR_Collection.ps1')) |
    Select-String -Pattern 'Read-Host|PromptForChoice|\[Console\]::Read|Get-Credential|^\s*pause\s*$' |
    # The one exception: before anything is collected, and only when -SealSensitive asks for it.
    Where-Object { -not ($_.Filename -eq 'Run_IR_Collection.ps1' -and $_.Line -match '^\s*\$(One|Two) = .*Read-Host "[^"]+" -AsSecureString') })
if ($ask.Count) { $fails++; $ask | ForEach-Object { Write-Host "  [FAIL] $_" -ForegroundColor Red } } else { Write-Host '  [PASS] no prompt in any collector' -ForegroundColor Green }
$sealOut = Join-Path ([IO.Path]::GetTempPath()) ('dfir_seal_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$p = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path (Split-Path $PSScriptRoot -Parent) 'Run_IR_Collection.ps1')`" -OutputPath `"$sealOut`" -Phase Live_State -SealSensitive"
$null = $p.Handle; $ended = $p.WaitForExit(60000); if (-not $ended) { $p.Kill() }
if ($ended -and $p.ExitCode -eq 1 -and -not (Test-Path "$sealOut\COLLECTION_REPORT*")) { Write-Host '  [PASS] -SealSensitive with nobody there ends at once' -ForegroundColor Green } else { $fails++; Write-Host "  [FAIL] -SealSensitive with nobody there (ended: $ended, code $($p.ExitCode))" -ForegroundColor Red }

Section 'USB kit (made, attacked, checked)'
$linuxKit = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'linux-dfir-toolkit'
if (Test-Path -LiteralPath (Join-Path $linuxKit 'collect.sh')) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Test-UsbKit.ps1') -LinuxToolkit $linuxKit
    if ($LASTEXITCODE -ne 0) { $fails++; Write-Host '  [FAIL] USB kit' -ForegroundColor Red } else { Write-Host '  [PASS] USB kit' -ForegroundColor Green }
} else { Write-Host '  [SKIP] USB kit: needs linux-dfir-toolkit in the folder beside this one' -ForegroundColor Yellow }

Section '7/7 Hawk analyst (summary, questions, compare, masking, MCP, report safety)'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Test-Hawk.ps1')
if ($LASTEXITCODE -ne 0) { $fails++; Write-Host "  [FAIL] hawk analyst ($LASTEXITCODE assertion(s))" -ForegroundColor Red }
else { Write-Host '  [PASS] hawk analyst' -ForegroundColor Green }

# ---------------------------------------------------------------------------
Write-Host ("`n=== RESULT: {0} ===" -f $(if ($fails) { "$fails gate(s) FAILED" } else { 'ALL GREEN' })) -ForegroundColor $(if ($fails) { 'Red' } else { 'Green' })
exit $fails
