#Requires -Version 5.1
<#
.SYNOPSIS
    Checks Windows event logs against about 2,800 community (Sigma) attack rules, offline.

.DESCRIPTION
    Reads the event logs this run has copied. When there are none, it reads the logs of this
    machine. With -LogPath it reads .evtx files that any other tool collected (KAPE,
    Velociraptor, a mounted disk) and writes one result per computer.

    A matching rule is a lead to check, not proof: the level of the rule is lowered by one step
    in the findings, and the original level is kept beside it.

.PARAMETER LogPath
    An .evtx file or a folder with .evtx files.

.PARAMETER EvidencePath
    A finished collection to read (used by Analyze-Evidence.ps1).

.PARAMETER Level
    Lowest rule level to use: low (default), medium, high or critical.

.EXAMPLE
    .\Scripts\ThreatHunting\Log_Rules.ps1 -LogPath E:\Case7\evtx

.IR_PHASE
    Threat Hunting / Investigation

.MITRE_ATTCK
    Each rule carries its own techniques

.FORENSIC_SAFETY
    Read-only

.AUTHOR
    Subash J
#>
param([string]$LogPath = '', [string]$EvidencePath = '', [ValidateSet('low','medium','high','critical')][string]$Level = 'low')
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'

$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.5' }

$Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$BasePath  = if ($EvidencePath) { $EvidencePath } elseif ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { 'C:\IR_Collection' }
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$CaseInfo  = if ($EvidencePath) { Get-DfirCaseInfo $BasePath } else { $null }
$Hostname  = if ($CaseInfo) { $CaseInfo.SafeHost } else { $env:COMPUTERNAME }
$CaseNum   = if ($CaseInfo) { $CaseInfo.CaseNumber } elseif ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
$LogFile   = "$BasePath\Log_Rules_Execution.log"
function Write-Log { param([string]$M,[string]$L='INFO') Add-Content -LiteralPath $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Log rules started | Case: $CaseNum"

$RuleFile = Join-Path $PSScriptRoot '..\..\Tools\hawk_rules.json.gz'
if (-not (Test-Path -LiteralPath $RuleFile)) { Write-Error 'Tools\hawk_rules.json.gz is missing. Copy the whole toolkit folder again.'; return }
if (-not ('HawkLogs.Hunt' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot '..\Infrastructure\DFIR_LogRules.cs') -ReferencedAssemblies System, System.Core, System.Xml, System.Web.Extensions -ErrorAction Stop
}

# Which logs: named by the user, copied by this run, or those of this machine.
$Source = 'copied logs'
if ($LogPath) {
    $Source = "$LogPath"
    if (-not (Test-Path -LiteralPath $LogPath)) { Write-Error "Not found: $LogPath"; return }
    $Files = @(Get-ChildItem -LiteralPath $LogPath -Filter *.evtx -File -Recurse -ErrorAction SilentlyContinue)
} else {
    $Copy = Get-ChildItem -LiteralPath $BasePath -Directory -Filter 'EventLogs_Raw_*' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
    $Files = if ($Copy) { @(Get-ChildItem -LiteralPath $Copy.FullName -Filter *.evtx -File) } else { @() }
    if (-not $Files.Count -and -not $EvidencePath) {
        $Source = 'live logs of this machine'
        $Files = @(Get-ChildItem "$env:SystemRoot\System32\winevt\Logs" -Filter *.evtx -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 69632 })
    }
}
if (-not $Files.Count) { Write-Host '[!] No event log files to check.' -ForegroundColor Yellow; Write-Log 'No event log files' 'WARN'; return }

Write-Host "[*] Checking $($Files.Count) event log file(s) against community attack rules..." -ForegroundColor Cyan
try { $Rules = New-Object HawkLogs.RuleSet ([IO.Path]::GetFullPath($RuleFile)), $Level }
catch { throw "The rules file $RuleFile is missing or damaged. Copy the toolkit again. ($($_.Exception.GetBaseException().Message))" }
[void](Test-DfirOwnScript ('x' * 200))                      # fills $Global:DFIR_OwnText
$Hunt = New-Object HawkLogs.Hunt $Rules, "$Global:DFIR_OwnText"
$Hunt.Run([string[]]$Files.FullName, [Math]::Min(4, [Math]::Max(1, [int]($env:NUMBER_OF_PROCESSORS / 2))))
$Problems = @($Hunt.Problems)
foreach ($P in $Problems) { Write-Log $P 'WARN' }
if (-not $Hunt.Files.Count) {
    Write-Host '[!] None of the event logs could be read. Run as administrator.' -ForegroundColor Yellow
    Write-Log 'No log could be read' 'WARN'; return
}

$Order = 'critical','high','medium','low','informational'
$Down  = @{ critical = 'HIGH'; high = 'MEDIUM'; medium = 'LOW'; low = 'INFO'; informational = 'INFO' }
function ConvertTo-Finding($H, [string]$HostName) {
    $R = $H.Rule
    $Seen = if ($H.Count -gt 1) { "Seen $($H.Count) times" } else { 'Seen once' }
    [PSCustomObject]@{
        RuleId = 'SIGMA-' + $R.Id.Substring(0, 8); SigmaId = $R.Id; Title = $R.Title; Severity = $Down[$R.Level]; RuleLevel = $R.Level; Category = 'Log rule'
        Count = $H.Count; Computer = $H.Computer; FirstSeenUtc = $H.First; LastSeenUtc = $H.Last; MITRE = @($R.Techniques)
        Summary = "$Seen on $(if ($H.Computer) { $H.Computer } else { $HostName }). $(if ($R.FalsePositives) { "Could also be: $($R.FalsePositives.TrimEnd('.'))." })"
        Evidence = @($H.Examples | ForEach-Object { [PSCustomObject]@{ Artifact = $_.Log; Detail = "$($_.Time) $($_.Detail)" } })
        RuleAuthor = $R.Author
    }
}
function Get-Cluster($Rows) {
    # One finding when three or more serious rules, for different techniques and in different kinds of events,
    # first matched within one hour. (One long script alone can match many rules.)
    $S = @($Rows | Where-Object { $_.RuleLevel -in 'high','critical' -and $_.FirstSeenUtc } | Sort-Object { $_.FirstSeenUtc.Substring(0, 19) }, Title)
    $Best = @()
    for ($i = 0; $i -lt $S.Count; $i++) {
        $T = [DateTime]::ParseExact($S[$i].FirstSeenUtc.Substring(0, 19), 's', [Globalization.CultureInfo]::InvariantCulture)
        $Near = @($S[$i..($S.Count - 1)] | Where-Object { ([DateTime]::ParseExact($_.FirstSeenUtc.Substring(0, 19), 's', [Globalization.CultureInfo]::InvariantCulture) - $T).TotalHours -le 1 })
        if ($Near.Count -ge 3 -and $Near.Count -gt $Best.Count -and @($Near.MITRE | ForEach-Object { "$_".Split('.')[0] } | Where-Object { $_ } | Sort-Object -Unique).Count -ge 3 -and
            @($Near | ForEach-Object { "$(@($_.Evidence)[0].Artifact)" -replace ', record.*' } | Sort-Object -Unique).Count -ge 2) { $Best = $Near }
    }
    if (-not $Best.Count) { return }
    $Tech = @($Best.MITRE | Where-Object { $_ } | Sort-Object -Unique)
    [PSCustomObject]@{
        RuleId = 'HAWK-LOG-1'; SigmaId = ''; Title = 'Several different attack rules matched within one hour'; Severity = 'HIGH'; RuleLevel = 'critical'; Category = 'Log rule'
        Count = $Best.Count; Computer = $Best[0].Computer; FirstSeenUtc = $Best[0].FirstSeenUtc; LastSeenUtc = $Best[-1].FirstSeenUtc; MITRE = $Tech
        Summary = "$($Best.Count) serious rules for $($Tech.Count) techniques. One match can be normal work; this many together rarely is. A security test looks the same."
        Evidence = @($Best | Select-Object -First 12 | ForEach-Object { [PSCustomObject]@{ Artifact = 'log rule'; Detail = "$($_.FirstSeenUtc) $($_.Title)" } })
        RuleAuthor = 'Hawk project'
    }
}
function Save-Result([string]$Folder, [string]$HostName, $Hits, [long]$Events) {
    $Rows = @($Hits | Sort-Object { $Order.IndexOf($_.Rule.Level) }, First, { $_.Rule.Title } | ForEach-Object { ConvertTo-Finding $_ $HostName })
    $Rows = @(Get-Cluster $Rows) + $Rows
    $Safe = $HostName -replace '[^\w.\-]', '_'
    $File = Join-Path $Folder "Log_Rules_${Safe}_${Timestamp}.json"
    $Json = [PSCustomObject]@{
        ChainOfCustody = [PSCustomObject]@{ CaseNumber=$CaseNum; Hostname=$HostName; CollectedAt=([DateTime]::UtcNow).ToString('o'); ToolVersion=$Global:DFIR_ToolVersion }
        ArtifactType = 'LogRuleFindings'
        Limits = @("Community log rules: $($Rules.Count) rules were checked on $Events events$(if ($Hunt.FirstEvent) { " from $($Hunt.FirstEvent.Substring(0, 10)) to $($Hunt.LastEvent.Substring(0, 10))" }). A match is a lead to check, not proof.")
        Rules = [PSCustomObject]@{ source=$Rules.Source; license=$Rules.License; commit=$Rules.Commit; date=$Rules.Date; Count=$Rules.Count; LowestLevel=$Level }
        LogSource = $Source; EventsRead = $Events; FirstEventUtc = $Hunt.FirstEvent; LastEventUtc = $Hunt.LastEvent
        Files = @($Hunt.Files | Sort-Object); Problems = $Problems; OwnScriptBlocksSkipped = $Hunt.OwnBlocks
        Findings = $Rows
    } | ConvertTo-Json -Depth 6
    # Same content, but the attacker commands quoted here no longer make an antivirus delete the file.
    foreach ($C in '(', '/', "'", '<', '>', '&', '|', '$', ';', '=') { $Json = $Json.Replace($C, '\u{0:x4}' -f [int][char]$C) }
    $Json | Out-File -LiteralPath $File -Encoding UTF8
    if (-not (Test-Path -LiteralPath $File)) { Write-Error "$File is gone right after saving. The antivirus of this machine probably removed it."; return }
    [PSCustomObject]@{ FileName=$File; Hash=(Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash; Generated=([DateTime]::UtcNow).ToString('o') } |
        ConvertTo-Json | Out-File -LiteralPath "$File.hash.json" -Encoding UTF8
    foreach ($R in ($Rows | Where-Object { $_.RuleLevel -in 'critical','high' } | Select-Object -First 12)) { Write-Host "    [$($R.RuleLevel)] $($R.Title) ($($R.Count))" -ForegroundColor Yellow }
    Write-Host "[+] ${HostName}: $Events events read, $($Rows.Count) rule(s) matched" -ForegroundColor Green
    Write-Host "[+] Output: $File" -ForegroundColor Green
}

if ($LogPath) {
    # One folder per computer, so each opens as its own case.
    foreach ($Name in @($Hunt.Events.Keys | Sort-Object)) {
        $Shown = if ($Name) { $Name } else { 'unknown' }
        $Dir = Join-Path $BasePath "Log_Rules_$Timestamp\$($Shown -replace '[^\w.\-]', '_')"
        while (Test-Path -LiteralPath $Dir) { $Dir += '_' }      # two names may become one after cleaning
        New-Item -ItemType Directory -Path $Dir -Force | Out-Null
        Save-Result $Dir $Shown @($Hunt.Hits | Where-Object { $_.Computer -eq $Name }) $Hunt.Events[$Name]
    }
} else {
    $All = 0; foreach ($V in $Hunt.Events.Values) { $All += $V }
    Save-Result $BasePath $Hostname @($Hunt.Hits) $All
}
Write-Log "Completed: $($Hunt.Files.Count) file(s), $($Rules.Count) rules"
