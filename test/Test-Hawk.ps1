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
    $questions = 'What starts after a restart?', 'What should I do next?', 'Is it serious?', 'Which NIST controls?', 'When did it begin?', 'Tell me about lsass', 'Is there ransomware?', 'zzz unknown', 'What was done to the backups, and when?', 'Which account was made?', 'What left the network, and where did it connect to?', 'Why is the entropy high?', 'Which machine is clean?', 'What does LSASS mean?', 'Which program comes back?'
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
        $caseDir = Join-Path $tmp 'whole-case'
        $null = New-Item -ItemType Directory $caseDir
        Set-Content (Join-Path $caseDir 'firewall.log') 'Dec  1 09:00:00 fw01 ALLOW TCP 10.20.30.40:44120 -> 203.0.113.50:443 bytes=2147483000' -Encoding ascii
        $read = (& $py -I $core case $caseDir --no-rules) -join "`n"
        Assert 'a case is read and the large transfer is found' ($read -match '2 GB went from 10\.20\.30\.40' -and $read -match '(FLOW-\d+)') $read
        $id = [regex]::Match($read, 'FLOW-\d+').Value
        $none = (& $py -I $core result $caseDir) -join "`n"
        $null = & $py -I $core review $caseDir --approve $id --by 'Test Analyst'
        $one = (& $py -I $core result $caseDir) -join "`n"
        Assert 'only an approved finding is in the case result' ($none -match 'Nothing has been approved yet' -and $one.Contains($id) -and $one -match 'Test Analyst') $one
        $out = Join-Path $tmp 'reports'
        $null = & $py -I $core report $caseDir --approve --by 'Test Analyst' -o $out
        $final = [IO.File]::ReadAllText("$out\Final-Report.html"); $hidden = [IO.File]::ReadAllText("$out\Team-Report-Names-Hidden.html")
        Assert 'the final report is approved and names its source' ($final.Contains('Approved by Test Analyst on') -and $final.Contains('firewall.log, line 1')) 'Final-Report.html'
        Assert 'the version without names shows none' (-not $hidden.Contains('10.20.30.40') -and -not $hidden.Contains('Test Analyst') -and $hidden.Contains('203.0.113.50')) 'Team-Report-Names-Hidden.html'
        Assert 'eight files are written' (@(Get-ChildItem $out -File).Count -eq 8) $out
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

    # --- Every user: a Run key planted for a SECOND user is found when another account collects ---
    # The second user's settings are stood in for by a temporary key (loading a real saved file
    # needs an administrator: Test-ElevatedCollection.ps1 does that).
    $plant = "HawkTest_" + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $rk = "HKCU:\Software\$plant\Software\Microsoft\Windows\CurrentVersion\Run"
    $two = "$tmp\two"; New-Item -ItemType Directory $two | Out-Null
    try {
        New-Item $rk -Force | Out-Null
        Set-ItemProperty $rk 'PlantedEntry' '%APPDATA%\planted\evil.exe' -Type ExpandString
        $env:DFIR_OUTPUT = $two
        $cmd = "`$Global:DFIR_UserHives = @([pscustomobject]@{Sid='S-1-5-21-1-2-3-1002';User='second.user';Profile='D:\Profiles\second.user';SignedIn=`$false;Readable=`$true;Reason='';Root='Registry::HKEY_CURRENT_USER\Software\$plant';Classes='';Mounts=@();WorkDir=''},[pscustomobject]@{Sid='S-1-5-21-1-2-3-1003';User='locked.user';Profile='D:\Profiles\locked.user';SignedIn=`$false;Readable=`$false;Reason='administrator rights needed';Root='';Classes='';Mounts=@();WorkDir=''}); & '$(Join-Path $Root 'Scripts\Persistence\Registry_RunKeys.ps1')'"
        $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $cmd 2>&1 | Out-String
        $r = Get-ChildItem $two -Filter 'Registry_RunKeys_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
        $rj = if ($r) { Get-Content $r.FullName -Raw | ConvertFrom-Json }
        $hit = @($rj.Data | Where-Object { $_.ValueName -eq 'PlantedEntry' })
        Assert 'autostart entry of a second user is found' ($hit.Count -eq 1 -and $hit[0].User -eq 'second.user')
        Assert 'its %APPDATA% is the folder of that user, not of the collector' ($hit[0].Command -eq 'D:\Profiles\second.user\AppData\Roaming\planted\evil.exe') "($($hit[0].Command))"
        Assert 'the time the key last changed is recorded' ([bool]$hit[0].KeyLastChangedUtc -and ([datetime]::UtcNow - ([datetime]$hit[0].KeyLastChangedUtc).ToUniversalTime()).TotalMinutes -lt 10) "($($hit[0].KeyLastChangedUtc))"
        Assert 'a user that could not be read is named in the evidence' (@($rj.UsersChecked | Where-Object { $_.User -eq 'locked.user' -and -not $_.Checked -and $_.Note }).Count -eq 1)
    } finally { Remove-Item "HKCU:\Software\$plant" -Recurse -Force -ErrorAction SilentlyContinue; $env:DFIR_OUTPUT = $null }

    # --- Program path of a protected process ---
    Import-Module (Join-Path $Root 'Scripts\Infrastructure\DFIR_Common.psm1') -Force
    Assert 'lsass path is found even with LSA protection' ((Get-DfirProcessImage (Get-Process lsass).Id) -eq "$env:SystemRoot\System32\lsass.exe") (Get-DfirProcessImage (Get-Process lsass).Id)
    Assert 'own path matches, unknown process gives nothing' ((Get-DfirProcessImage $PID) -eq (Get-Process -Id $PID).MainModule.FileName -and -not (Get-DfirProcessImage 999999))

    # --- The tool does not report itself, and ordinary PowerShell is not called suspicious ---
    Import-Module (Join-Path $Root 'Scripts\Infrastructure\DFIR_Common.psm1') -Force
    $own = [IO.File]::ReadAllText((Join-Path $Root 'Scripts\EventLogs\PowerShell_EventLog.ps1')).Substring(900, 2500)
    Assert 'a piece of this toolkit is recognised' (Test-DfirOwnScript $own)
    Assert 'toolkit text with anything added is not' (-not (Test-DfirOwnScript ($own.Insert(1200, "`nStart-Process x.exe`n"))) -and -not (Test-DfirOwnScript 'Invoke-Expression $x'))
    $src = [IO.File]::ReadAllText((Join-Path $Root 'Scripts\EventLogs\PowerShell_EventLog.ps1'))
    $rx = & ([scriptblock]::Create([regex]::Match($src, '(?s)\$SuspiciousPS = .*?\r?\n(?=\$MaxSB)').Value + '; $SuspiciousPS'))
    $bad = 'IEX $a', 'powershell -enc SQBFAFgAIAAkAGEA', 'powershell -e SQBFAFgAIAAkAGEAIAAkAGIA', 'powershell -ep bypass -w hidden', '(New-Object Net.WebClient).DownloadString("http://files.example")', '[Reflection.Assembly]::Load($b)'
    $fine = 'Out-File x.txt -Encoding utf8', 'Get-Volume -IncludeHidden', 'Get-ChildItem -ErrorAction Stop', 'if ($a -eq 1) { $hidden = 2 }', 'Get-Content x | Where-Object { $_ -ne 3 }'
    Assert 'suspicious PowerShell is still marked' (-not @($bad | Where-Object { $_ -notmatch $rx }).Count) (@($bad | Where-Object { $_ -notmatch $rx }) -join ' ; ')
    Assert 'ordinary PowerShell is not' (-not @($fine | Where-Object { $_ -match $rx }).Count) (@($fine | Where-Object { $_ -match $rx }) -join ' ; ')

    # --- Report: missing evidence, indicators, custody wording; timeline: what a time means ---
    $sha = 'AB' * 32
    $few = "$tmp\few"
    Put $few 'RunningProcesses' @{ ProcessCount = 1; Data = @([ordered]@{ PID = 50; ProcessName = 'upd'; ExecutablePath = 'C:\Users\bo\AppData\Roaming\upd.exe'; SignatureStatus = 'NotSigned'; SHA256 = $sha; StartTime = '2026-12-01T08:00:00Z' }) }
    Put $few 'NetworkConnections' @{ ConnectionCount = 3; Data = @(
        [ordered]@{ PID = 50; ProcessName = 'upd'; RemoteAddress = '203.0.113.50'; RemotePort = 443; State = 'Established' }
        [ordered]@{ PID = 60; ProcessName = 'mail'; RemoteAddress = '10.20.0.5'; RemotePort = 443; State = 'Established' }
        [ordered]@{ PID = 61; ProcessName = 'browser'; RemoteAddress = '8.8.8.8'; RemotePort = 443; State = 'Established' }) }
    Put $few 'RegistryRunKeys' @{ EntryCount = 2; Data = @(
        [ordered]@{ RegistryPath = 'HKU\S-1-5-21-1\Software\Run'; User = 'bo'; ValueName = 'upd'; Command = 'C:\Users\bo\AppData\Roaming\upd.exe'; KeyLastChangedUtc = '2026-12-01T08:00:05Z' }
        [ordered]@{ RegistryPath = 'HKLM:\Software\Run'; ValueName = 'ok'; Command = 'C:\Program Files\ok.exe' }) }
    Put $few 'CorrelationFindings' @{ Findings = @(
        [ordered]@{ RuleId = 'C3'; Title = 'upd.exe is running AND persisted (Run key)'; Severity = 'HIGH'; Confidence = 'High'; Summary = 'user-writable path'; FirstSeenUtc = '2026-12-01T08:00:00Z'; Evidence = @([ordered]@{ Artifact = 'RunningProcesses'; Detail = 'pid 50 c:\users\bo\appdata\roaming\upd.exe' }, [ordered]@{ Artifact = 'Run key'; Detail = 'HKU\S-1-5-21-1\Software\Run\upd -> C:\Users\bo\AppData\Roaming\upd.exe' }) }
        [ordered]@{ RuleId = 'C5'; Title = '9 failed logons from 198.51.100.23 followed by a SUCCESSFUL logon'; Severity = 'CRITICAL'; Confidence = 'High'; Summary = 'then from 10.20.0.9'; FirstSeenUtc = '2026-12-01T09:00:00Z'; Evidence = @([ordered]@{ Artifact = 'Zone.Identifier'; Detail = 'from https://files.example/upd.exe' }) }) }
    Put $few 'Logon_Sessions_Deep' @{ LogonCount = 1; FailedLogonCount = 0; BruteForceIPCount = 1; BruteForceIPs = @([ordered]@{ SourceIP = ''; FailCount = 9 }) }
    Put $few 'LateralMovement' @{ PSExecArtifacts = [ordered]@{ PSEXESVCService = [pscustomobject]@{}; PSEXEPipeExists = $false; PAExecService = [pscustomobject]@{} } }
    $env:DFIR_OUTPUT = $few
    $null = Run (Join-Path $Root 'Scripts\Reporting\Generate_IR_Report.ps1')
    $null = Run (Join-Path $Root 'Scripts\Reporting\Timeline_Builder.ps1')
    $html = [IO.File]::ReadAllText((Get-ChildItem $few -Recurse -Filter 'IR_Report_*.html' | Select-Object -First 1).FullName)
    $text = [IO.File]::ReadAllText((Get-ChildItem $few -Recurse -Filter 'IR_Summary_*.txt' | Select-Object -First 1).FullName)
    $ioc  = @(Import-Csv (Get-ChildItem $few -Recurse -Filter 'IOC_*.csv' | Select-Object -First 1).FullName)
    $obs  = @(Import-Csv (Get-ChildItem $few -Recurse -Filter 'Observed_*.csv' | Select-Object -First 1).FullName)
    foreach ($want in '203.0.113.50', '198.51.100.23', 'files.example', $sha) {
        if ($want -eq '203.0.113.50') { continue }   # not named in a finding here: must be observed only
        Assert "indicator named in a finding is on the list: $($want.Substring(0, [Math]::Min(20, $want.Length)))" (@($ioc | Where-Object { $_.Value -eq $want -and $_.Reason -and $_.Confidence -and $_.Assessment }).Count -eq 1)
    }
    Assert 'no blank, internal or merely observed value on the indicator list' (@($ioc | Where-Object { -not $_.Value -or $_.Value -match '^10\.|^8\.8\.|^203\.' }).Count -eq 0) (($ioc | ForEach-Object Value) -join ', ')
    Assert 'observed values are kept apart and marked as not assessed' (@($obs | Where-Object { $_.Value -eq '8.8.8.8' -and $_.Assessment -eq 'Not assessed' }).Count -eq 1)
    Assert 'missing evidence reads "Not collected", never 0 or a good setting' ($text -match 'Windows Services\s+: Not collected' -and $text -match 'UAC\s+: Not collected' -and $text -match 'WDigest\s+: Not collected' -and $text -match 'Patches\s+: Not collected' -and $html -notmatch 'Disabled \(Secure\)' -and $html -notmatch "badge-green'>0")
    Assert 'no made-up LSASS finding when the setting was not read' ($html -notmatch 'LSASS not running as Protected')
    Assert 'posture is not graded without the settings behind it' ($text -match 'SECURITY POSTURE: NOT ASSESSED' -and $html -notmatch '>(GOOD|STRONG)')
    $at = { param($s) $html.IndexOf($s) }
    Assert 'the report opens with what happened, in order, and what to do' ((& $at 'What Happened</h2>') -gt 0 -and (& $at 'What Happened</h2>') -lt (& $at 'In order of time (UTC)') -and (& $at 'In order of time (UTC)') -lt (& $at 'What to do next') -and (& $at 'What to do next') -lt (& $at 'What is not known') -and (& $at 'What is not known') -lt (& $at 'Key Figures</h2>'))
    Assert 'the time order starts with the earliest finding' ($html -match '(?s)In order of time.{0,400}2026-12-01 08:00')
    Assert 'coverage stands beside the verdict' ($html -match 'Evidence Coverage' -and $text -match 'COVERAGE\s+: Based on')
    Assert 'custody text claims no more than the tool can know' (($html + $text) -notmatch '(?i)forensically sound|certify|court-ready|Standards Applied' -and $html -match 'Collected by' -and $html -match 'What the collection itself changes')
    $tl = @(Import-Csv (Get-ChildItem $few -Recurse -Filter 'Timeline_*.csv' | Select-Object -First 1).FullName)
    $u = @($tl | Where-Object { $_.Source -eq 'RegistryRunKeys' -and $_.Description -match 'upd' })[0]; $k = @($tl | Where-Object { $_.Source -eq 'RegistryRunKeys' -and $_.Description -match 'ok\.exe' })[0]
    Assert 'run key: real change time, meaning of the time, severity of the finding, owner' ($u.DateTimeUTC -eq '2026-12-01 08:00:05' -and $u.TimeType -eq 'Key last changed' -and $u.Severity -eq 'HIGH' -and $u.User -eq 'bo') "($($u.DateTimeUTC) $($u.TimeType) $($u.Severity))"
    Assert 'an empty PsExec check is not an event' (-not @($tl | Where-Object { $_.Source -eq 'PSExec' }).Count)
    Assert 'no own time: marked as seen at collection' ($k.TimeType -eq 'Seen at collection' -and $k.Severity -eq 'INFO') "($($k.TimeType) $($k.Severity))"
    $env:DFIR_OUTPUT = $null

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
} catch {
    # A crash is a failure too. Without this the summary below would say that all is well.
    $fail++; Write-Host "  [FAIL] the test itself stopped: $_ ($($_.InvocationInfo.ScriptLineNumber))" -ForegroundColor Red
} finally {
    foreach ($v in $saved.Keys) { [Environment]::SetEnvironmentVariable($v, $saved[$v]) }
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
exit $fail
