#Requires -Version 5.1
<#
.SYNOPSIS
    Plain-language analysis of a Windows collection in PowerShell only (no Python, no network).

.DESCRIPTION
    Gives the same summary, answers and comparison as Tools\hawk_core.py for Windows evidence:
    test\Test-Hawk.ps1 checks that both agree. AI advice, the web page, the all-machines page
    and the MCP server are in hawk_core.py only.
#>

$ToolsDir = Join-Path $PSScriptRoot '..\..\Tools'
$script:Know = [IO.File]::ReadAllText((Join-Path $ToolsDir 'hawk_knowledge.json')) | ConvertFrom-Json
$Sev = 'info','low','medium','high','critical'
$Tactics = [ordered]@{}; foreach ($t in $Know.tactics) { $Tactics[$t.id] = $t }

function Get-Known($Table, [string]$Name) { $p = $Table.PSObject.Properties[$Name]; if ($p) { $p.Value } }

# Evidence is untrusted: drop control characters so it cannot drive a terminal.
function Get-Clean($Value, [int]$Limit = 600) {
    $s = "$Value" -replace "`r", ' ' -replace '[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]', ' '
    if ($s.Length -gt $Limit) { $s.Substring(0, $Limit) + ' [shortened]' } else { $s }
}
function Get-Rank($F) { [array]::IndexOf($Sev, $F.severity) }

function Get-Techniques($Value) {
    $out = @()
    foreach ($m in [regex]::Matches((@($Value) -join ' '), '\bT\d{4}(?:\.\d{3})?\b')) {
        $id = $m.Value
        for ($i = 0; $i -lt 5; $i++) { $new = Get-Known $Know.revoked $id; if (-not $new) { break }; $id = $new }
        if (-not (Get-Known $Know.techniques $id) -and (Get-Known $Know.techniques $id.Split('.')[0])) { $id = $id.Split('.')[0] }
        if ($out -notcontains $id) { $out += $id }
    }
    , $out
}

function Get-Tactic($Tech, [string]$Category) {
    $options = @(foreach ($t in $Tech) { $k = Get-Known $Know.techniques $t; if ($k) { $k[1] } })
    $named = Get-Known $Know.category $Category.Trim().ToLowerInvariant()
    if ($named -and ($options -contains $named -or -not $options.Count)) { return $named }
    # The first technique names what was seen; later ones add detail.
    foreach ($t in $Tech) {
        $k = Get-Known $Know.techniques $t; $own = @(if ($k) { $k[1] })
        foreach ($p in 'persistence', 'credential-access') { if ($own -contains $p) { return $p } }
        if ($own.Count) { return $own[0] }
    }
    $named
}

function Read-HawkCase {
    <# Reads the newest file of each artifact type in a Windows evidence folder. #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw "Not a folder: $Path" }
    $case = @{ host = ''; case = ''; at = ''; sources = @(); findings = [Collections.Generic.List[object]]::new(); inventory = @{}; notes = @() }
    $latest = [ordered]@{}
    # Ordinal order, like the Python version: the newest time stamp comes last.
    $names = [string[]]@(Get-ChildItem -LiteralPath $Path -Filter *.json -File | Where-Object {
        $_.Name -notmatch '\.hash\.json$|^AI_' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | ForEach-Object { $_.Name })
    [Array]::Sort($names, [StringComparer]::Ordinal)
    foreach ($n in $names) {
        try {
            $file = Join-Path $Path $n
            if ((Get-Item -LiteralPath $file).Length -gt 200MB) { throw 'file is larger than 200 MB' }
            $doc = [IO.File]::ReadAllText($file) | ConvertFrom-Json -ErrorAction Stop
            if ($doc.ArtifactType) { $latest["$($doc.ArtifactType)"] = $doc }
        } catch { $case.notes += "$(Get-Clean $n 120) could not be read ($(Get-Clean $_.Exception.Message 120))" }
    }
    if (-not $latest.Count) { throw "No Windows DFIR Toolkit evidence found in $Path" }
    # Defender being off is described in two files. Keep the one with the time.
    $defenderOnce = @($latest['RiskFindings'].Findings | Where-Object { $_ -and "$($_.Category)" -eq 'Defender' }).Count -gt 0
    foreach ($kind in $latest.Keys) {
        $doc = $latest[$kind]; $coc = $doc.ChainOfCustody
        if (-not $case.host) { $case.host = Get-Clean $(if ($coc.Hostname) { $coc.Hostname } else { $doc.Hostname }) 120 }
        if (-not $case.case) { $case.case = Get-Clean $coc.CaseNumber 80 }
        # Reports carry the time of the analysis, which can be days after the collection.
        $made = 'RiskFindings', 'CorrelationFindings', 'IOC_Matches', 'IOC_ThreatIntel', 'ForensicTimeline', 'LogRuleFindings'
        $at = if ($kind -notin $made -or -not @($latest.Keys | Where-Object { $_ -notin $made }).Count) { "$($coc.CollectedAt)" } else { '' }
        if ([string]::CompareOrdinal($at, $case.at) -gt 0) { $case.at = $at }
        $case.sources += Get-Clean $kind 60
        $i = 0
        foreach ($f in @($doc.Findings)) {
            $i++
            if ($f -isnot [Management.Automation.PSCustomObject] -or -not $f.Severity) { continue }
            # These also appear in RiskFindings; keep the detailed copy once.
            if ($kind -eq 'RiskFindings' -and "$($f.Category)" -match '^(Correlated|Forensic paths|Activity traces|Local accounts|Anti-forensics|Log rule)') { continue }
            if ($defenderOnce -and $kind -eq 'AntiForensics' -and "$($f.Category)" -eq 'DefenderTamper') { continue }
            $title = @($f.Title, $f.Finding, $f.Description | Where-Object { $_ })[0]
            if (-not $title) { continue }
            $detail = "$(@($f.Summary, $f.Detail | Where-Object { $_ })[0])"
            foreach ($e in @($f.Evidence)) { if ($e -is [Management.Automation.PSCustomObject]) { $detail += " | $($e.Artifact): $($e.Detail)" } }
            $s = "$($f.Severity)".ToLowerInvariant(); if ($Sev -notcontains $s) { $s = 'info' }
            $tech = Get-Techniques $f.MITRE
            $id = if ($f.RuleId) { Get-Clean $f.RuleId 80 } else { '{0}-{1:d3}' -f $kind.Substring(0, [Math]::Min(12, $kind.Length)), $i }
            $row = @{ id = $id; title = Get-Clean $title 300; severity = $s; suspicious = $s -in 'medium', 'high', 'critical'
                posture = "$($f.Class)" -eq 'Posture'; source = Get-Clean $kind 80; detail = Get-Clean $detail 1200; techniques = $tech
                tactic = Get-Tactic $tech "$($f.Category)"; time = Get-Clean $f.FirstSeenUtc 40; steps = @(Get-Clean $f.Recommendation 300 | Where-Object { $_ }) }
            $case.findings.Add($row)
        }
        foreach ($l in @($doc.Limits)) { if ($l -is [string]) { $case.notes += Get-Clean $l 400 } }
        $spec = Get-Known $Know.inventory $kind
        if ($spec) {
            if (-not $case.inventory[$spec[2]]) { $case.inventory[$spec[2]] = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
            foreach ($r in @($doc.($spec[0][0]))) {
                if ($r -isnot [Management.Automation.PSCustomObject]) { continue }
                $vals = foreach ($k in $spec[1]) { if ($null -ne $r.$k -and "$($r.$k)" -ne '') { "$($r.$k)" } }
                [void]$case.inventory[$spec[2]].Add((Get-Clean (@($vals) -join ' | ') 400))
            }
        }
    }
    $seen = @{}
    foreach ($f in $case.findings) { $base = $f.id; $seen[$base]++; if ($seen[$base] -gt 1) { $f.id = "$base-$($seen[$base])" } }
    if ($latest.Count -eq 1 -and $latest.Contains('LogRuleFindings')) {
        $case.tool = 'Log check'
        $case.notes += 'Only log files were read. Everything else about this computer is unknown.'
    } elseif (-not $latest.Contains('RiskFindings')) {
        $case.notes += 'The collected files of this computer were not analysed yet, so most of its findings are missing. Run Analyze-Evidence.ps1 of the Windows toolkit on its folder, then read the case again.'
    }
    $case
}

function Get-Suspicious($Case) {
    # A stable order: threats before hardening gaps, worst first (Sort-Object alone is not stable in 5.1).
    foreach ($p in $false, $true) { foreach ($r in 4..0) { foreach ($f in $Case.findings) {
        if ($f.suspicious -and $f.posture -eq $p -and (Get-Rank $f) -eq $r) { $f } } } }
}

function Get-StepsFor($F) {
    $out = @($F.steps)
    foreach ($t in $F.techniques) { foreach ($k in $t, $t.Split('.')[0]) { $s = Get-Known $Know.technique_steps $k; if ($s) { $out += $s; break } } }
    if ($F.tactic) { $out += $Tactics[$F.tactic].steps }
    $seen = @(); foreach ($s in $out) { if ($s -and $seen -cnotcontains $s) { $seen += $s } }
    if ($seen.Count) { $seen | Select-Object -First 3 } else { 'Check with the owner whether this is expected.' }
}

function Get-Nist($Case) {
    $rows = [ordered]@{}
    foreach ($f in Get-Suspicious $Case) {
        if (-not $f.tactic) { continue }
        foreach ($kind in 'csf', 'controls') { foreach ($i in $Tactics[$f.tactic].$kind) {
            if (-not $rows.Contains($i)) { $rows[$i] = @{ id = $i; kind = $kind; name = Get-Known $Know.$kind $i; findings = 0 } }
            $rows[$i].findings++ } }
    }
    @($rows.Values) | Sort-Object @{ E = { $_.kind -ne 'csf' } }, @{ E = { -$_.findings } }, @{ E = { $_.id } }
}

function Get-Stamp($Value) {
    if ("$Value" -match '^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d)') { "$($Matches[1]) $($Matches[2])" } else { '' }
}

# Dated findings in the order they happened.
function Get-CaseEvents($Case) {
    $i = 0
    $rows = @(foreach ($f in Get-Suspicious $Case) {
        $t = Get-Stamp $f.time
        if ($t -and -not $f.posture) { $i++; [pscustomobject]@{ time = $t; level = $f.severity; id = $f.id; title = $f.title; n = $i
            detail = $f.detail.Substring(0, [Math]::Min(300, $f.detail.Length)) } }
    })
    @($rows | Sort-Object time, n | Select-Object -First 15)
}

# Questions a reader will ask that this evidence does not settle.
function Get-Unknown([string]$Level, $TacticIds, $Events) {
    if ($Level -notin 'high', 'critical') { return }
    'How it started is not proven. ' + $(if ($Events.Count) { "The earliest dated sign is: $($Events[0].title) ($($Events[0].time) UTC)." }
        else { 'None of the findings has an event time.' })
    if ($TacticIds -notcontains 'collection' -and $TacticIds -notcontains 'exfiltration') {
        'No sign of data theft was found in what was collected. That does not rule it out: check firewall and cloud logs.'
    }
    'Whether other machines are affected cannot be answered from this machine alone.'
}

function Get-Analysis($Case) {
    $sus = @(Get-Suspicious $Case)
    $threats = @($sus | Where-Object { -not $_.posture }); $posture = @($sus | Where-Object { $_.posture })
    $worst = 0; foreach ($f in $threats) { $worst = [Math]::Max($worst, (Get-Rank $f)) }
    $groups = @(foreach ($t in @($Tactics.Keys) + '') {
        $fs = @($threats | Where-Object { "$($_.tactic)" -eq $t })
        if ($fs.Count) {
            $w = 0; foreach ($f in $fs) { $w = [Math]::Max($w, (Get-Rank $f)) }
            @{ tactic = $t; could_be = $(if ($t) { $Tactics[$t].could_be } else { '' }); label = $(if ($t) { $Tactics[$t].label } else { 'Other' }); plain = $(if ($t) { $Tactics[$t].plain } else { 'needs a closer look' })
               count = $fs.Count; worst = $Sev[$w]; examples = @($fs | Select-Object -First 3 | ForEach-Object { $_.title }) }
        } })
    $strong = @($groups | Where-Object { $_.worst -in 'high', 'critical' }).Count
    $serious = @($threats | Where-Object { (Get-Rank $_) -ge 3 })
    $head = if ($worst -eq 4 -and $strong -ge 2) { 'This machine shows strong signs of an attack in several stages. Treat it as compromised until proven otherwise.' }
        elseif ($worst -ge 3 -and $strong -ge 2) { "$($serious.Count) serious findings need checking now. Together they could be an attack, or unusual but normal activity." }
        elseif ($worst -ge 3) { 'At least one serious finding needs checking now.' }
        elseif ($worst -eq 2) { 'Some things look unusual. They may be harmless, but someone should check them.' }
        else { 'No clear sign of an attack was found. That does not prove the machine is clean.' }
    $sure = if ($strong -ge 2) { 'Medium: different kinds of evidence point the same way.' }
        elseif ($threats.Count) { 'Low: this rests on single findings, which can have innocent explanations.' } else { 'Limited to what was collected.' }
    $todo = @(); $today = if ($worst -ge 3) { 99 } else { 0 }      # how many of the steps are urgent
    if ($worst -ge 3) {
        $todo += if ($worst -eq 4) { 'Disconnect the machine from the network, but do not switch it off or clean it yet.' }
            else { 'Ask the owner about the items below. If nobody can explain them, disconnect the machine from the network, but do not switch it off.' }
        foreach ($f in $serious | Select-Object -First 3) { $todo += "Check $($f.id): $($f.title.Substring(0, [Math]::Min(110, $f.title.Length)))" }
    }
    foreach ($f in $threats | Select-Object -First 12) { if ((Get-Rank $f) -lt 3) { $today = [Math]::Min($today, $todo.Count) }; foreach ($s in Get-StepsFor $f | Select-Object -First 2) {
        if ($todo -cnotcontains $s -and -not ($todo.Count -and $s.StartsWith('Disconnect the machine'))) { $todo += $s } } }
    if (-not $todo.Count) { $todo = @('Keep this result as a baseline and compare it with the next one.') }
    $todo = @($todo | Select-Object -First $(if ($posture.Count) { 9 } else { 10 }))
    $plan = @(for ($i = 0; $i -lt $todo.Count; $i++) { if ($i -lt $today) { 'Today' } else { 'This week' } })
    if ($posture.Count) { $plan += 'Later'; $todo += "Later, fix the $($posture.Count) security setting(s) that were weak: they are not proof of an attack." }
    $events = @(Get-CaseEvents $Case)
    @{ plan = $plan; events = $events; unknown = @(Get-Unknown $Sev[$worst] @($groups | ForEach-Object { $_.tactic }) $events); host = $Case.host; tool = $Case.tool; level = $Sev[$worst]; headline = $head; confidence = $sure; groups = $groups; next_steps = $todo
       counts = @(foreach ($r in 4..0) { $c = @($sus | Where-Object { (Get-Rank $_) -eq $r }).Count; if ($c) { "$c $($Sev[$r])" } }) -join ', '
       total = $Case.findings.Count; sources = $Case.sources.Count; limits = @($Case.notes | Select-Object -First 10); nist = @(Get-Nist $Case) }
}

function Get-HawkSummary {
    <# Plain-language result and next steps for one evidence folder, as text. #>
    param([Parameter(Mandatory)][string]$Path)
    $a = Get-Analysis (Read-HawkCase $Path); $line = '=' * 70
    $out = @($line, "  $(if ($a.tool) { $a.tool } else { 'Windows DFIR Toolkit' }): $(if ($a.host) { $a.host } else { 'unknown' })", $line,
        "  Overall   : $($a.level.ToUpperInvariant())", "  Summary   : $($a.headline)", "  How sure  : $($a.confidence)",
        "  Findings  : $(if ($a.counts) { $a.counts } else { 'none suspicious' }) (from $($a.sources) checks, $($a.total) records)", '')
    if ($a.groups.Count) {
        $out += '  What was found'
        foreach ($g in $a.groups) { $out += "   - $($g.label) ($($g.plain); worst: $($g.worst), $($g.count) finding(s))"; foreach ($e in $g.examples) { $out += "       $e" }; if ($g.could_be) { $out += "       Could also be: $($g.could_be)" } }
        $out += ''
    }
    if ($a.events.Count) {
        $out += '  In order of time (UTC)'
        foreach ($e in $a.events) { $out += '   {0}  {1,-8}  {2}' -f $e.time, $e.level, $e.title }
        $out += ''
    }
    $out += '  What to do next'; $i = 0; foreach ($s in $a.next_steps) { $out += "   $($i + 1). [$($a.plan[$i])] $s"; $i++ }
    if ($a.unknown.Count) { $out += '', '  What is not known'; foreach ($n in $a.unknown) { $out += "   - $n" } }
    if ($a.nist.Count) {
        $out += '', '  Related NIST outcomes (guidance, not a compliance result)'
        foreach ($r in $a.nist | Select-Object -First 8) { $out += '   {0,-9} {1} ({2})' -f $r.id, $r.name, $r.findings }
    }
    if ($a.limits.Count) { $out += '', '  What could not be checked'; foreach ($n in $a.limits) { $out += "   - $n" } }
    ($out + $line) -join "`n"
}

function Get-HawkBriefing {
    <# The same analysis as data, for the HTML report. #>
    param([Parameter(Mandatory)][string]$Path)
    Get-Analysis (Read-HawkCase $Path)
}

function Get-HawkAnswer {
    <# Answers a question from the findings with fixed rules. Says so when it cannot. #>
    param([Parameter(Mandatory)][string]$Question, [Parameter(Mandatory)][string]$Path)
    $case = Read-HawkCase $Path; $q = $Question.ToLowerInvariant(); $name = if ($case.host) { $case.host } else { 'Windows DFIR Toolkit' }
    $pool = @(Get-Suspicious $case); $lines = @(); $picked = @(); $topic = ''
    if ($q -match 'what (should|do|can|must) (i|we)|next step|\bfix\b|clean up|remediat|respond') {
        $lines += "Next steps for ${name}:"; $i = 0; foreach ($s in (Get-Analysis $case).next_steps) { $i++; $lines += "  $i. $s" }
        return $lines -join "`n"
    }
    if ($q -match 'nist|csf|control|complian|\bgrc\b|audit' -and $q -notmatch 'command.and.control') {
        $lines += "NIST areas related to the findings on ${name}:"
        foreach ($r in @(Get-Nist $case) | Select-Object -First 14) { $lines += '  {0,-9} {1} ({2} finding(s))' -f $r.id, $r.name, $r.findings }
        return ($lines + 'This is guidance for follow-up, not a compliance result.') -join "`n"
    }
    $lines += @($Know.glossary | Where-Object { $q -match $_[0] } | ForEach-Object { $_[1] })
    $topics = @($Know.topics | Where-Object { $q -match $_.ask })
    if ($topics.Count -gt 1 -or $lines.Count) { $topics = @($topics | Where-Object { -not $_.alone }) }
    $words = @([regex]::Matches($q, '[\w.\-\\/:]{3,}') | ForEach-Object { $_.Value.Trim('.') } | Where-Object { $Know.stop -cnotcontains $_ })
    $inOrder = $q -match '\bwhen\b|timeline|\bfirst\b|\border\b|\bbeg[ia]n'; $n = 0
    if (-not $topics.Count -and $q -match '\bclean\b|harmless|\bsafe\b|malicious|serious|worst|critical|\bbad\b|summary|happen|compromis|hacked') {
        $a = Get-Analysis $case; $lines += "${name}: $($a.headline) ($($a.confidence))"
        if ($q -match '\bclean\b|harmless|\bsafe\b') { return $lines -join "`n" }
        $picked = $pool; $topic = 'most serious findings'
    } elseif ($topics.Count) {
        $topic = @($topics | Select-Object -First 3 | ForEach-Object { $_.name }) -join ' and '
        $hits = @(foreach ($f in $pool) { $n++; $title = $f.title.ToLowerInvariant(); $text = "$title $($f.detail)".ToLowerInvariant(); $score = 0
            foreach ($t in $topics) {
                $score += if ($title -match $t.find) { 6 } elseif ($text -match $t.find) { 2 } else { 0 }
                if ($f.tactic -and @($t.tactics) -contains $f.tactic) { $score += 2 }
            }
            foreach ($w in $words) { if ($text.Contains($w)) { $score++ } }
            [pscustomobject]@{ S = -$score; R = -(Get-Rank $f); N = $n; F = $f } })
        $best = -($hits | Measure-Object S -Minimum).Minimum
        $picked = @($hits | Where-Object { -$_.S -ge 2 -and -$_.S * 2 -ge $best } | Sort-Object S, R, N | ForEach-Object { $_.F })
    } elseif ($inOrder) { $picked = @($pool | Where-Object { $_.time }); $topic = 'findings in time order' }
    elseif (-not $lines.Count) {
        $hits = foreach ($f in $case.findings) { $n++; $score = 0; $text = "$($f.title) $($f.detail)".ToLowerInvariant()
            foreach ($w in $words) { if ($text.Contains($w)) { $score++ } }
            if ($score) { [pscustomobject]@{ S = -$score; R = -(Get-Rank $f); N = $n; F = $f } } }
        if ($hits) { $picked = @($hits | Sort-Object S, R, N | ForEach-Object { $_.F }); $topic = 'records that mention your words' }
    }
    if ($inOrder -and $picked.Count) {
        $n = 0; $few = if ($topics.Count) { 20 } else { $picked.Count }
        $picked = @($picked | Select-Object -First $few | ForEach-Object { $n++; [pscustomobject]@{ T = $(if ($_.time) { $_.time } else { '9' }); N = $n; F = $_ } } | Sort-Object T, N | ForEach-Object { $_.F })
    }
    if (-not $picked.Count) {
        if ($lines.Count) { return $lines -join "`n" }
        return "Nothing in the findings answers this$(if ($topic) { " (looked for: $topic)" }). That means it was not seen, not that it did not happen."
    }
    $lines += "From the evidence ($topic):"
    foreach ($f in $picked | Select-Object -First 10) { $lines += "  [$($f.severity)] $($f.title)  ($($f.id), $name$(if ($f.time) { ", $($f.time)" }))" }
    if ($picked.Count -gt 10) { $lines += "  ...and $($picked.Count - 10) more." }
    ($lines + 'These are leads from the collected evidence. Confirm them before you act.') -join "`n"
}

function Compare-HawkCase {
    <# What is new, gone or worse between two collections, as text. #>
    param([Parameter(Mandatory)][string]$Old, [Parameter(Mandatory)][string]$New)
    $o = Read-HawkCase $Old; $n = Read-HawkCase $New
    $index = { param($c) $d = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        foreach ($f in $c.findings) { if ($f.suspicious) { $d["$($f.source)|$(($f.title -replace '\d+', '#').ToLowerInvariant())"] = $f } }; $d }
    $a = & $index $o; $b = & $index $n
    $sort = { param($l) foreach ($r in 4..0) { foreach ($f in $l) { if ((Get-Rank $f) -eq $r) { $f } } } }
    $date = { param($c) if ($c.at) { $c.at } else { 'no date' } }
    $out = @("Compared $($o.host) ($(& $date $o)) with $($n.host) ($(& $date $n))")
    if ($o.host -ne $n.host) { $out += 'Warning: these are two different machines or files.' }
    foreach ($part in @(
        @('New findings', @(& $sort @(foreach ($k in $b.Keys) { if (-not $a.Contains($k)) { $b[$k] } }))),
        @('More serious than before', @(foreach ($k in $b.Keys) { if ($a.Contains($k) -and (Get-Rank $b[$k]) -gt (Get-Rank $a[$k])) { $b[$k] } })),
        @('No longer seen', @(& $sort @(foreach ($k in $a.Keys) { if (-not $b.Contains($k)) { $a[$k] } }))))) {
        $out += "`n$($part[0]): $($part[1].Count)"
        foreach ($f in $part[1] | Select-Object -First 25) { $out += "  [$($f.severity)] $($f.title)" }
        if ($part[1].Count -gt 25) { $out += "  ...and $($part[1].Count - 25) more" }
    }
    $labels = [string[]]@($o.inventory.Keys | Where-Object { $n.inventory[$_] }); [Array]::Sort($labels, [StringComparer]::Ordinal)
    foreach ($label in $labels) {
        $add = [string[]]@($n.inventory[$label] | Where-Object { -not $o.inventory[$label].Contains($_) }); [Array]::Sort($add, [StringComparer]::Ordinal)
        $gone = [string[]]@($o.inventory[$label] | Where-Object { -not $n.inventory[$label].Contains($_) }); [Array]::Sort($gone, [StringComparer]::Ordinal)
        if (-not ($add.Count + $gone.Count)) { continue }
        $out += "`n${label}: $($add.Count) added, $($gone.Count) removed"
        $out += @($add | Select-Object -First 15 | ForEach-Object { "  + $_" }) + @($gone | Select-Object -First 15 | ForEach-Object { "  - $_" })
        if ($add.Count -gt 15 -or $gone.Count -gt 15) { $out += '  (first 15 of each shown; use --json for all)' }
    }
    $missing = [string[]]@($o.sources | Where-Object { $n.sources -cnotcontains $_ }); [Array]::Sort($missing, [StringComparer]::Ordinal)
    if ($missing.Count) { $out += "`nNot collected this time, so changes there are unknown: $($missing -join ', ')" }
    $out -join "`n"
}

Export-ModuleMember -Function Get-HawkSummary, Get-HawkBriefing, Get-HawkAnswer, Compare-HawkCase
