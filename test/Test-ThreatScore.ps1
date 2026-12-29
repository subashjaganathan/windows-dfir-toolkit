# The threat score on made-up machines: quiet ones must stay low, attacked ones must not.
$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot -Parent
$T = Join-Path ([IO.Path]::GetTempPath()) "hawkscore_$([Guid]::NewGuid().ToString('N').Substring(0,8))"
$script:Fail = 0
function Is([string]$Name, $Want, $Got) { if ("$Want" -eq "$Got") { "  [PASS] $Name" } else { "  [FAIL] ${Name}: expected '$Want', got '$Got'"; $script:Fail++ } }
$Coc = @{ CaseNumber = 'SCORE'; Hostname = 'PC1'; CollectedAt = '2026-12-01T10:00:00Z'; ToolVersion = '1.2' }
$Base = @(
    @{ ArtifactType = 'RunningProcesses'; Data = @() }, @{ ArtifactType = 'NetworkConnections'; Data = @() }
    @{ ArtifactType = 'SecurityEventLog'; Data = @() }, @{ ArtifactType = 'RegistryRunKeys'; Data = @() })
$Off   = @{ ArtifactType = 'AntiForensics'; HighFindings = 1; MediumFindings = 1; LogClearing = @(); Findings = @(
    @{ Category = 'DefenderTamper'; Severity = 'HIGH'; Title = 'Defender real-time protection disabled' }
    @{ Category = 'DefenderTamper'; Severity = 'MEDIUM'; Title = 'Defender setting disabled: DisableRealtimeMonitoring' }) }
function DefHist($On) { @{ ArtifactType = 'Defender_Scan_History'; TotalDetections = 0; CriticalDetections = 0; DefenderDisabledEvents = 1; ThreatHistory = @(); CurrentStatus = @{ RealTimeProtectionEnabled = $On }
    DefenderEvents = @(@{ EventID = 5001; TimeCreated = '2026-12-01T09:00:00Z'; Message = 'disabled' }) } }
function Corr([object[]]$F) { @{ ArtifactType = 'CorrelationFindings'; Findings = @($F | ForEach-Object { @{ RuleId = $_[0]; Severity = $_[1]; Title = "$($_[0]) $($_[1])"; Summary = 's'; MITRE = @('T1071'); Evidence = @() } }) } }
$Weak = @(1..9 | ForEach-Object { , @('C3', 'MEDIUM') })
# name, evidence, wanted level, wanted score, wanted number of findings about Defender
$Cases = @(
    , @('quiet', @(), 'LOW', 0, 0)
    , @('weak', @(Corr $Weak), 'MEDIUM', 20, 0)
    , @('defender off', @($Off, (DefHist $false)), 'HIGH', 30, 1)
    , @('defender on again', @((DefHist $true)), 'MEDIUM', 10, 1)
    , @('off, one odd program, weak signs', @($Off, (DefHist $false), (Corr (@(, @('C2', 'HIGH')) + $Weak))), 'HIGH', 59, 1)
    , @('three strong signs', @(Corr @(@('C1', 'HIGH'), @('C2', 'HIGH'), @('C10', 'HIGH'))), 'HIGH', 59, 0)
    , @('attack', @($Off, (DefHist $false), (Corr @(@('C5', 'CRITICAL'), @('C12', 'CRITICAL')))), 'CRITICAL', 90, 1))
try {
    $Jobs = foreach ($C in $Cases) {
        $D = Join-Path $T ($C[0] -replace '\W', '_'); [void](New-Item -ItemType Directory $D)
        foreach ($E in $Base + $C[1]) { $E.ChainOfCustody = $Coc; [IO.File]::WriteAllText("$D\$($E.ArtifactType)_PC1_20261201_100000.json", ($E | ConvertTo-Json -Depth 8)) }
        $env:DFIR_OUTPUT = $D
        $P = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$D\out.txt" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$Root\Scripts\Reporting\Generate_IR_Report.ps1`""
        [PSCustomObject]@{ C = $C; D = $D; P = $P }
    }
    foreach ($J in $Jobs) {
        [void]$J.P.WaitForExit(120000)
        $Line = @(Select-String -LiteralPath "$($J.D)\out.txt" -Pattern 'Risk Level\s*: (.+?) \(Score: (\d+)/100').Matches
        Is "$($J.C[0]): level" $J.C[2] $(if ($Line) { $Line[0].Groups[1].Value })
        $S = $(if ($Line) { [int]$Line[0].Groups[2].Value } else { -1 })
        Is "$($J.C[0]): score" $J.C[3] $S
        $Said = @(Select-String -InputObject ((& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\hawk.ps1" summary $J.D 2>$null) -join "`n") -Pattern 'Overall\s*: (\w+)').Matches
        Is "$($J.C[0]): the summary says the same level" ($J.C[2] -replace '^LOW$', 'INFO') $(if ($Said) { $Said[0].Groups[1].Value })
        $R = [IO.File]::ReadAllText((Get-ChildItem $J.D -Filter 'Risk_Findings_*.json')[0].FullName) | ConvertFrom-Json
        Is "$($J.C[0]): Defender counted once" $J.C[4] @($R.Findings | Where-Object { $_ -and "$($_.Finding)" -match 'Defender|switched off' }).Count
    }
} finally { Remove-Item Env:DFIR_OUTPUT -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $T -Recurse -Force }
if ($Fail) { "Threat score: $Fail FAILED"; exit 1 } else { 'Threat score: ALL PASS'; exit 0 }
