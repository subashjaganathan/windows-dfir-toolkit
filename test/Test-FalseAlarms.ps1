<#
.SYNOPSIS
    Findings that a clean machine must not get, and the real ones beside them that must stay.
#>
$ErrorActionPreference = 'Stop'; $script:Fail = 0
function Is([string]$Name, $Want, $Got) { if ("$Want" -eq "$Got") { "  [PASS] $Name" } else { "  [FAIL] ${Name}: expected '$Want', got '$Got'"; $script:Fail++ } }
$Root = Split-Path $PSScriptRoot -Parent
function Get-Tree([string]$File) { [Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$null) }

# The check for abused Windows programs, taken from the script itself, on made-up command lines. Nothing is run.
$Tree = Get-Tree "$Root\Scripts\ThreatHunting\ThreatHunting.ps1"
foreach ($n in 'LOLBASBins', 'LOLBASAbuse') { . ([scriptblock]::Create($Tree.Find({ param($x) $x -is [Management.Automation.Language.AssignmentStatementAst] -and "$($x.Left)" -eq "`$$n" }, $true).Extent.Text)) }
$Loop = $Tree.Find({ param($x) $x -is [Management.Automation.Language.ForEachStatementAst] -and "$($x.Variable)" -eq '$rec' }, $true).Extent.Text
function Test-Command([string]$Exe, [string]$Line) {
    $ExecRecords = @([PSCustomObject]@{ Time = Get-Date; Image = "C:\Windows\System32\$Exe.exe"; CommandLine = $Line; Source = 'test' })
    $LOLBASHits = [Collections.Generic.List[PSCustomObject]]::new()
    . ([scriptblock]::Create($Loop)); $LOLBASHits.Count
}
foreach ($c in @(
    , @(0, 'certutil', '"C:\Windows\System32\certutil.exe" -verifyCTL AuthRootWU')
    , @(0, 'cscript', 'cscript  //nologo "C:\Windows\System32\winrm.vbs" get winrm/config')
    , @(1, 'certutil', 'certutil -verifyctl https://example.test/list')
    , @(1, 'certutil', 'certutil -verifyctl \\server.test\share\list')
    , @(1, 'certutil', 'certutil -decode in.txt out.txt')
    , @(1, 'cscript', 'cscript //nologo "C:\Users\Public\winrm.vbs" get winrm/config')
    , @(1, 'cscript', 'cscript //nologo "C:\Windows\System32\winrm.vbs" get winrm/config other.vbs')
    , @(1, 'cscript', 'cscript //nologo "C:\Windows\System32\winrm.vbs" enumerate winrm/config/listener')
    , @(1, 'wscript', 'wscript.exe C:\Users\Public\a.vbs'))) { Is $c[2] $c[0] (Test-Command $c[1] $c[2]) }

# Scripts of signed software: only word for word, and only with a valid signature
$PSLogScript = @(Get-ChildItem "$Root\Scripts" -Recurse -Filter *.ps1 | Where-Object { Select-String -LiteralPath $_.FullName -SimpleMatch 'function Get-ScriptSigner' -Quiet })[0].FullName
$SignedText = @{}
. ([scriptblock]::Create((Get-Tree $PSLogScript).Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq 'Get-ScriptSigner' }, $true).Extent.Text))
$Signed = Get-ChildItem "$PSHOME\Modules" -Recurse -Include *.psm1, *.ps1 | Where-Object { $_.Length -gt 2000 -and (Get-AuthenticodeSignature $_.FullName).Status -eq 'Valid' } | Select-Object -First 1
$Text = [IO.File]::ReadAllText($Signed.FullName); $Part = $Text.Substring(300, 600)
Is 'signed script, its own text' True ((Get-ScriptSigner $Signed.FullName $Part) -match 'Microsoft')
Is 'signed script named, other text' '' (Get-ScriptSigner $Signed.FullName ($Part + ' added'))
Is 'too short to tell' '' (Get-ScriptSigner $Signed.FullName $Part.Substring(0, 50))
$T = Join-Path ([IO.Path]::GetTempPath()) "hawkfa_$([Guid]::NewGuid().ToString('N').Substring(0,8))"; [void](New-Item -ItemType Directory $T)
try {
    [IO.File]::WriteAllText("$T\a.ps1", "# changed`r`n" + $Text)
    Is 'changed copy: the signature no longer counts' '' (Get-ScriptSigner "$T\a.ps1" $Part)
    Is 'file is gone' '' (Get-ScriptSigner "$T\none.ps1" $Part)

    # The report counts scripts, not how often they were loaded
    $Coc = @{ CaseNumber = 'FA'; Hostname = 'PC1'; CollectedAt = '2026-12-30T10:00:00Z'; ToolVersion = '1.5' }
    $Blocks = foreach ($i in 1..9) { @{ TimeCreated = "2026-12-30T09:00:0$i.0000000Z"; ScriptText = "made-up script $($i % 2)"; IsSuspicious = $true; RecordID = $i; UserSID = 'S-1' } }
    foreach ($e in @{ ArtifactType = 'RunningProcesses'; Data = @() }, @{ ArtifactType = 'PowerShellEventLog'; SuspiciousCount = 9; ScriptBlockEvents = $Blocks; LoggingConfig = @{} }) {
        $e.ChainOfCustody = $Coc; [IO.File]::WriteAllText("$T\$($e.ArtifactType)_PC1_20261230_100000.json", ($e | ConvertTo-Json -Depth 6))
    }
    $env:DFIR_OUTPUT = $T; & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\Scripts\Reporting\Generate_IR_Report.ps1" *> "$T\out.txt"
    $R = [IO.File]::ReadAllText(@(Get-ChildItem $T -Filter 'Risk_Findings_*.json' | Where-Object Name -notlike '*.hash.json')[0].FullName) | ConvertFrom-Json
    Is 'nine loads of two scripts' '2 different suspicious PowerShell script block(s) logged, 9 time(s) in all' (@($R.Findings | Where-Object { $_.Finding -match 'PowerShell' }).Finding)
} finally { Remove-Item Env:DFIR_OUTPUT -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $T -Recurse -Force -ErrorAction SilentlyContinue }
if ($script:Fail) { "False alarms: $script:Fail FAILED"; exit 1 } else { 'False alarms: ALL PASS'; exit 0 }
