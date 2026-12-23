<#
.SYNOPSIS
    Summary, questions, comparison, case identity, HTML safety and integrity checks on
    made-up evidence. Exit code = number of failed assertions.

    With Python present it also proves that the PowerShell analyst and hawk_core.py agree,
    and that nothing private is in the text that --ai would send.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("dfir_hawk_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
$fail = 0
function Assert($name, [bool]$ok, $detail = '') {
    if ($ok) { Write-Host "  [PASS] $name" -ForegroundColor Green } else { Write-Host "  [FAIL] $name $detail" -ForegroundColor Red; $script:fail++ }
}
function Put($dir, $type, $obj, $computer = 'REPORT-IOC-PC') {
    New-Item -ItemType Directory -Force $dir | Out-Null
    $o = [ordered]@{ ChainOfCustody = [ordered]@{ CaseNumber = 'CASE-77'; Hostname = $computer; CollectedAt = $(if ($type -eq 'RiskFindings') { '2026-12-09T10:00:00Z' } else { '2026-12-01T10:00:00Z' }); ToolVersion = '1.2' }; ArtifactType = $type }
    foreach ($k in $obj.Keys) { $o[$k] = $obj[$k] }
    [pscustomobject]$o | ConvertTo-Json -Depth 8 | Out-File "$dir\${type}_${computer}_20260101_000000.json" -Encoding UTF8
}
function Run([string]$script, [string[]]$more) { (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script @more 2>&1 | Out-String) }
$old = "$tmp\old"; $new = "$tmp\new"; $saved = @{}
foreach ($v in 'DFIR_OUTPUT', 'DFIR_CASE', 'DFIR_INV', 'ANTHROPIC_API_KEY') { $saved[$v] = [Environment]::GetEnvironmentVariable($v); Set-Item "env:$v" $null }
try {
    $evil = '<img src=x onerror=alert(1)>'
    foreach ($d in $old, $new) {
        Put $d 'WindowsServices' @{ Data = @([ordered]@{ ServiceName = "svc$evil"; DisplayName = $evil; State = 'Running'; BinaryPath = 'C:\Users\alice.kumar\x.exe'; SignatureStatus = 'NotSigned' }) }
        Put $d 'Backup_VSS_Deep' @{ VSSDeletionCommands = @([ordered]@{ TimeCreated = '2026-12-01T09:00:00Z'; CommandLine = 'backup removal'; SubjectUser = 'alice.kumar' }) }
        Put $d 'RiskFindings' @{ Findings = @(
            [ordered]@{ Category = 'Persistence'; Finding = '2 scheduled task(s) of alice.kumar'; Severity = 'MEDIUM'; Recommendation = 'Review tasks'; MITRE = 'T1053.005'; Class = 'Threat' },
            [ordered]@{ Category = 'Credential Access'; Finding = 'LSASS not protected'; Severity = 'MEDIUM'; Recommendation = 'Enable RunAsPPL'; MITRE = 'T1003.001'; Class = 'Posture' },
            [ordered]@{ Category = 'Correlated (C2)'; Finding = 'duplicate'; Severity = 'HIGH'; MITRE = 'T1071'; Class = 'Threat' }) }
    }
    Put $new 'CorrelationFindings' @{ RulesEvaluated = @('C2'); Findings = @([ordered]@{ RuleId = 'C2'; Title = 'Unsigned program talks to 203.0.113.50'; Severity = 'CRITICAL'; Summary = 'password=Hunter2-Pass from 10.20.30.40'; MITRE = @('T1071', 'T1562.001'); FirstSeenUtc = '2026-12-01T09:00:00Z'; Evidence = @([ordered]@{ Artifact = 'Net'; Detail = 'pid 300' }) }) }
    Put $new 'ForensicPaths' @{ Limits = @('Registry traces cover signed-in users only.'); Findings = @([ordered]@{ RuleId = 'FP-LOGONSCRIPT'; Severity = 'HIGH'; Title = 'A hidden logon script runs'; Detail = ''; MITRE = @('T1037.001'); Category = 'Forensic paths'; Recommendation = 'Check the script.' }) }

    Import-Module (Join-Path $Root 'Scripts\Infrastructure\Hawk_Analyst.psm1') -Force
    $native = @{ s1 = Get-HawkSummary $old; s2 = Get-HawkSummary $new; c = Compare-HawkCase $old $new }
    $questions = 'What starts after a restart?', 'What should I do next?', 'Is it serious?', 'Which NIST controls?', 'When did it begin?', 'Tell me about lsass', 'Is there ransomware?', 'zzz unknown'
    foreach ($q in $questions) { $native["q:$q"] = Get-HawkAnswer $q $new }
    Assert 'summary names the attack' ($native.s2 -match 'strong signs of an attack') $native.s2
    Assert 'the date is that of the collection, not of the analysis' ($native.c -match '2026-12-01T10' -and $native.c -notmatch '2026-12-09')
    Assert 'duplicate correlated finding is counted once' ($native.s2 -notmatch 'duplicate')
    Assert 'comparison shows the new finding' ($native.c -match 'Unsigned program talks')

    $py = foreach ($n in 'py.exe', 'python.exe') { $e = Get-Command $n -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($e) { & $e.Source -I -c 'import sys; sys.exit(sys.version_info < (3, 6))' *> $null; if ($LASTEXITCODE -eq 0) { $e.Source; break } } }
    if ($py) {
        $env:PYTHONIOENCODING = 'utf-8'; $core = Join-Path $Root 'Tools\hawk_core.py'
        $same = { param($name, $mine, [string[]]$argv)
            $theirs = ((& $py -I $core @argv) -join "`n").Trim()
            $x = $mine.Trim() -split "`n"; $y = $theirs -split "`r?`n"
            $diff = for ($i = 0; $i -lt [Math]::Max($x.Count, $y.Count); $i++) { if ("$($x[$i])".TrimEnd() -cne "$($y[$i])".TrimEnd()) { "line $i`n    PowerShell: $($x[$i])`n    Python    : $($y[$i])"; break } }
            Assert "PowerShell and Python agree: $name" (-not $diff) $diff }
        & $same 'summary (old)' $native.s1 'summary', $old
        & $same 'summary (new)' $native.s2 'summary', $new
        & $same 'compare' $native.c 'compare', $old, $new
        foreach ($q in $questions) { & $same "ask: $q" $native["q:$q"] 'ask', $q, $new }
        $sent = Run (Join-Path $Root 'hawk.ps1') 'summary', $new, '--ai-preview'
        Assert 'AI preview is produced' ($sent -match 'USER-1')
        foreach ($s in 'alice.kumar', 'REPORT-IOC-PC', '10.20.30.40', 'Hunter2-Pass') { Assert "AI preview hides $s" (-not $sent.Contains($s)) }
        $rpc = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"case_summary","arguments":{"path":"new"}}}'
        $mcp = ($rpc | & $py -I $core mcp --root $tmp) -join "`n"
        Assert 'MCP server answers with masked data' ($mcp -match 'next_steps' -and -not $mcp.Contains('REPORT-IOC-PC')) $mcp
    } else { Write-Host '  [SKIP] Python not found: agreement, AI preview and MCP not tested' -ForegroundColor Yellow }

    # Reports: right computer, evidence kept when its name contains "report"/"ioc", HTML escaped.
    $env:DFIR_OUTPUT = $new
    $null = Run (Join-Path $Root 'Scripts\Reporting\Generate_IR_Report.ps1')
    $report = Get-ChildItem $new -Recurse -Filter 'IR_Report_*.html' | Select-Object -First 1
    $html = if ($report) { [IO.File]::ReadAllText($report.FullName) } else { '' }
    Assert 'report names the investigated computer' ($report.Name -match 'REPORT-IOC-PC' -and $html.Contains('CASE-77'))
    Assert 'evidence is loaded whatever the computer is called' ($html.Contains('onerror=alert(1)'))
    Assert 'evidence cannot add code to the report' (-not $html.Contains('<img src=x'))
    Assert 'deleted backups are scored as critical' ($html -match 'delete backups or switch off recovery')
    Assert 'risk findings are saved' (@(Get-ChildItem $new -Filter 'Risk_Findings_REPORT-IOC-PC_*.json').Count -eq 1)

    # Every field the report and timeline read must be written by the collector of that artifact.
    # A wrong name gives no error, only missing evidence.
    $made = @{}
    foreach ($f in Get-ChildItem (Join-Path $Root 'Scripts') -Recurse -Filter *.ps1 | Where-Object { $_.Name -ne 'Timeline_Builder.ps1' -and $_.Name -ne 'Generate_IR_Report.ps1' }) {
        $src = [IO.File]::ReadAllText($f.FullName)
        foreach ($m in [regex]::Matches($src, 'ArtifactType\s*=\s*["''](\w+)["'']')) { $made[$m.Groups[1].Value] += $src }
    }
    $written = { param($type, $field) $made[$type] -match "\b$field\b\s*=|['""]$field['""]|,\s*$field\b" }
    $skip = 'ToString', 'Substring', 'Length', 'Count', 'Value', 'PSObject', 'IsSuspicious'
    $lost = @()
    $tl = [IO.File]::ReadAllText((Join-Path $Root 'Scripts\Reporting\Timeline_Builder.ps1')) -replace "`r", ''
    foreach ($m in [regex]::Matches($tl, '(?s)\n {12}"(\w+)" \{(.*?)\n {12}\}')) {
        $type = $m.Groups[1].Value
        if (-not $made[$type]) { $lost += "timeline: nothing writes $type"; continue }
        foreach ($x in [regex]::Matches($m.Groups[2].Value, '\$(?:Data|[A-Z]\w?)\.(\w+)')) { $n = $x.Groups[1].Value; if ($n -notin $skip -and -not (& $written $type $n)) { $lost += "timeline: $type.$n" } }
    }
    $rp = [IO.File]::ReadAllText((Join-Path $Root 'Scripts\Reporting\Generate_IR_Report.ps1'))
    foreach ($m in [regex]::Matches($rp, '\$(\w+)\s*=\s*\$Evidence\["(\w+)"\]')) {
        $type = $m.Groups[2].Value; if (-not $made[$type]) { continue }
        foreach ($x in [regex]::Matches($rp, '\$' + $m.Groups[1].Value + '\.(\w+)(?:\.(\w+))?')) { foreach ($g in 1, 2) { $n = $x.Groups[$g].Value; if ($n -and $n -notin $skip -and -not (& $written $type $n)) { $lost += "report: $type.$n" } } }
    }
    Assert 'report and timeline read only fields that collectors write' (-not $lost) (($lost | Sort-Object -Unique) -join '; ')

    # Integrity: a changed COPY must fail even while the untouched original still exists.
    $orig = "$tmp\orig"; $copy = "$tmp\copy"; New-Item -ItemType Directory $orig, $copy | Out-Null
    Set-Content "$orig\a.txt" 'evidence'
    [pscustomobject]@{ EvidenceFiles = @([pscustomobject]@{ RelativePath = 'a.txt'; FullPath = "$orig\a.txt"; SHA256 = (Get-FileHash "$orig\a.txt").Hash }) } | ConvertTo-Json -Depth 4 | Out-File "$copy\Evidence_Manifest_1.json" -Encoding UTF8
    Set-Content "$copy\a.txt" 'changed'
    $null = Run (Join-Path $Root 'Scripts\Reporting\Verify-Evidence.ps1') '-BasePath', $copy
    $v = Get-ChildItem $copy -Filter 'Evidence_Verification_*.json' | Select-Object -First 1
    Set-Content "$copy\a.txt" 'evidence'
    $good = Run (Join-Path $Root 'Analyze-Evidence.ps1') '-EvidencePath', $copy
    Assert 'intact evidence is not reported as tampered' ($good -match 'RESULT: VERIFIED' -and $good -notmatch 'verification FAILED') $good
    Assert 'a changed copy fails verification' ([bool]$v -and [IO.File]::ReadAllText($v.FullName) -match 'MISMATCH')
} finally {
    foreach ($v in $saved.Keys) { [Environment]::SetEnvironmentVariable($v, $saved[$v]) }
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
exit $fail
