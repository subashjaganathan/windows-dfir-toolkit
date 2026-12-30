<#
.SYNOPSIS
    Hidden user accounts: found in the account list, rated by strength, shown in the report and
    in the summary. Makes no account: the check runs on made-up lists.
#>
$ErrorActionPreference = 'Stop'; $script:Fail = 0
function Is([string]$Name, $Want, $Got) { if ("$Want" -eq "$Got") { "  [PASS] $Name" } else { "  [FAIL] ${Name}: expected '$Want', got '$Got'"; $script:Fail++ } }
$Root = Split-Path $PSScriptRoot -Parent; $Src = "$Root\Scripts\Privilege\Local_Users_Groups.ps1"
$Ast = [Management.Automation.Language.Parser]::ParseFile($Src, [ref]$null, [ref]$null)
foreach ($f in $Ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-HiddenAccountFinding' }, $true)) { . ([scriptblock]::Create($f.Extent.Text)) }
function U($Name, $Rid, $On = $true) { [PSCustomObject]@{ UserName = $Name; Enabled = $On; SID = "S-1-5-21-1-1-1-$Rid"; PasswordLastSet = '2026-12-29T23:57:00.0000000+05:30'; LastLogon = $null } }
$Users = @((U 'Administrator' 500 $false), (U 'DefaultAccount' 503 $false), (U 'WDAGUtilityAccount' 504 $false), (U 'meena' 1001), (U 'HomeGroupUser$' 1002)
    (U 'AtomicOperator$' 1003), (U '$' 1004), (U 'Administrator ' 1005), (U 'vpnservice' 1006), (U 'helper' 1007), (U 'old$' 1008 $false))
$F = @(Get-HiddenAccountFinding $Users @('atomicoperator$', 'vpnservice', 'helper', 'gone') @('S-1-5-21-1-1-1-500', 'S-1-5-21-1-1-1-1001', 'S-1-5-21-1-1-1-1007'))
function Level($n) { "$(@($F | Where-Object { $_.Title -ceq "Hidden user account: '$n'" }).Severity)" }
foreach ($c in @(@('AtomicOperator$', 'HIGH'), @('$', 'HIGH'), @('Administrator ', 'HIGH'), @('helper', 'HIGH'), @('old$', 'HIGH'), @('vpnservice', 'MEDIUM'), @('HomeGroupUser$', ''), @('meena', ''), @('Administrator', ''), @('DefaultAccount', ''), @('WDAGUtilityAccount', ''))) { Is "'$($c[0])'" $c[1] (Level $c[0]) }
Is 'number of findings' 6 $F.Count
Is 'time is UTC' '2026-12-29T18:27:00' "$($F[0].FirstSeenUtc)".Substring(0, 19)
Is 'HomeGroupUser$ as administrator' 'HIGH' "$(@(Get-HiddenAccountFinding @(U 'HomeGroupUser$' 1002) @() @('S-1-5-21-1-1-1-1002')).Severity)"
Is 'no users at all' 0 @(Get-HiddenAccountFinding $null @() @()).Count
$T = Join-Path ([IO.Path]::GetTempPath()) "hawkacc_$([Guid]::NewGuid().ToString('N').Substring(0,8))"
try {
    # The real collector on this computer
    [void](New-Item -ItemType Directory "$T\real", "$T\made"); $env:DFIR_OUTPUT = "$T\real"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Src *> "$T\real.txt"
    $J = [IO.File]::ReadAllText((Get-ChildItem "$T\real" -Filter 'Local_Users_*.json' | Where-Object Name -notlike '*.hash.json')[0].FullName) | ConvertFrom-Json
    Is 'real run lists every local account' @(Get-LocalUser).Count @($J.Users).Count
    Is 'real run agrees with the check' @(Get-LocalUser | Where-Object { $_.Name -match '\$$|^\s|\s$' -and $_.Name -ne 'HomeGroupUser$' }).Count @($J.Findings | Where-Object { $_ -and $_.Detail -match 'its name' }).Count
    # Report and summary
    $Coc = @{ CaseNumber = 'ACC'; Hostname = 'PC1'; CollectedAt = '2026-12-30T10:00:00Z'; ToolVersion = '1.4' }
    foreach ($e in @{ ArtifactType = 'RunningProcesses'; Data = @() }, @{ ArtifactType = 'SecurityEventLog'; Data = @() }, @{ ArtifactType = 'LocalUsersAndGroups'; Users = $Users; Groups = @(); Findings = @($F[0]) }) { $e.ChainOfCustody = $Coc; [IO.File]::WriteAllText("$T\made\$($e.ArtifactType)_PC1_20261230_100000.json", ($e | ConvertTo-Json -Depth 8)) }
    $env:DFIR_OUTPUT = "$T\made"; & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\Scripts\Reporting\Generate_IR_Report.ps1" *> "$T\made.txt"
    Is 'report names it' $true ([bool](Get-ChildItem "$T\made" -Recurse -Filter *.html | Select-String -SimpleMatch 'Hidden user account' -Quiet))
    $S = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\hawk.ps1" summary "$T\made" 2>$null) -join "`n"
    Is 'summary level' 'HIGH' ([regex]::Match($S, 'Overall\s*: (\w+)').Groups[1].Value)
    Is 'summary counts it once' 1 ([regex]::Match($S, 'Findings\s*:.*?(\d+) high').Groups[1].Value)
} finally { Remove-Item Env:DFIR_OUTPUT -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $T -Recurse -Force -ErrorAction SilentlyContinue }
if ($script:Fail) { "Hidden accounts: $script:Fail FAILED"; exit 1 } else { 'Hidden accounts: ALL PASS'; exit 0 }
