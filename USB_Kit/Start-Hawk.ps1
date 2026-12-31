<#
.SYNOPSIS
    Starts a collection from the USB kit (START-WINDOWS.cmd) or from the toolkit folder (START-COLLECTION.cmd).
    Opens a window. With -Text, or where no window is possible, it asks in the console instead.
    1. Checks every file of the kit.  2. Finds the evidence drive.  3. Collects.  4. Checks the kit again.
.NOTES
    Exit codes: 0 done, 2 done with some failed parts, 3-4 from the toolkit, 10 kit was changed,
    11 no safe place for the evidence, 12 wrong input, 13 the kit was changed during the collection.
#>
param(
    [string]$Case = '', [string]$Investigator = '',
    [ValidateSet('', 'quick', 'full', 'memory', 'again', 'everything')][string]$Mode = '',
    [string]$Evidence = '',
    [switch]$Unattended,      # never ask anything
    [switch]$NoAdmin,         # do not ask for administrator rights (a lot of evidence will be missing)
    [switch]$Text,            # ask in the console, no window
    [switch]$NoViewer,        # do not make OPEN-RESULT.html here (build it later on your own computer)
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
# Only programs and modules that belong to Windows.
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem;$env:SystemRoot\System32\WindowsPowerShell\v1.0"
$env:PSModulePath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules"
$Root = (Split-Path $PSScriptRoot -Parent).TrimEnd('\')
$IsKit = Test-Path -LiteralPath "$PSScriptRoot\Windows"      # otherwise this is the USB_Kit folder of the toolkit itself
$Toolkit = if ($IsKit) { "$PSScriptRoot\Windows" } else { $Root }
$OwnPlace = if ($IsKit) { "$Root\Evidence" } else { "$([IO.Path]::GetPathRoot($Root))IR_Collection" }
$PowerShell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
. "$PSScriptRoot\Kit_Check.ps1"
. "$PSScriptRoot\Hawk_Window.ps1"
$Window = -not ($Unattended -or $Text -or $CheckOnly -or $Case -or $Mode) -and (Test-HawkWindow)

function Stop-Kit([int]$Code, [string]$Text) {
    Write-Host "`n[!] $Text" -ForegroundColor Red
    if ($Window) { [void](Show-HawkMessage $Text) } elseif (-not $Unattended) { [void](Read-Host 'Press Enter to close') }
    exit $Code
}

Write-Host "`n  HAWK $(if ($IsKit) { 'USB KIT' } else { 'COLLECTION' }) - Windows`n" -ForegroundColor Cyan
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin -and -not $NoAdmin -and -not $CheckOnly) {
    foreach ($V in $Case, $Investigator, $Evidence) { if ($V -match '"') { Stop-Kit 12 'Quotation marks are not allowed.' } }
    $A = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($Case)         { $A += " -Case `"$Case`"" }
    if ($Investigator) { $A += " -Investigator `"$Investigator`"" }
    if ($Mode)         { $A += " -Mode $Mode" }
    if ($Evidence)     { $A += " -Evidence `"$($Evidence.TrimEnd('\'))`"" }
    if ($Unattended)   { $A += ' -Unattended' }
    if ($Text)         { $A += ' -Text' }
    if ($NoViewer)     { $A += ' -NoViewer' }
    Write-Host '  Windows will ask for permission. Click Yes, then continue in the new window.'
    # The new console only keeps the window alive, so it starts minimized. This one can close.
    if ($Window) { try { Start-Process $PowerShell -Verb RunAs -ArgumentList $A -WindowStyle Minimized; exit 0 } catch { Stop-Kit 12 'Administrator rights were not given. Nothing was collected. Start again and choose Yes.' } }
    try { $P = Start-Process $PowerShell -Verb RunAs -ArgumentList $A -PassThru -Wait; exit $P.ExitCode }
    catch { Stop-Kit 12 'Administrator rights were not given. Nothing was collected. Start again, or add -NoAdmin for a partial collection.' }
}

Write-Host '[1/4] Checking the kit...'
$K = if ($IsKit) { Test-Kit $Root } else { [PSCustomObject]@{ KitId = ''; Checked = 0; Ok = $true } }
if (-not $K.Ok) {
    Show-KitResult $K
    Stop-Kit 10 'This kit is not as it was made. Nothing was run. Use another kit and check this one on your own PC.'
}
$Id = ''
if ($IsKit) {
    $Id = $K.KitId.Substring(0, 16).ToUpperInvariant() -replace '(.{4})(?=.)', '$1-'
    Write-Host "      $($K.Checked) files are unchanged. Kit ID: $Id" -ForegroundColor Green
    Write-Host '      Compare the ID with the one on your label. If it differs, stop.'
} else { Write-Host '      This is the toolkit folder, not a USB kit, so there is no list to compare with.' }
if ($CheckOnly) { exit 0 }
if ($Window) {
    Write-Host '      Continue in the Hawk window. Leave this one open: closing it ends the collection.'
    try { exit @(Show-HawkWindow -Engine $PSCommandPath -OwnPlace $OwnPlace -Toolkit $Toolkit -KitId $Id -IsAdmin $IsAdmin -Evidence $Evidence -Investigator $Investigator)[-1] }
    catch {
        # The same questions as text, in a console of normal size.
        Write-Host "      The window does not work here: $_" -ForegroundColor Yellow
        $A = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Text$(if ($NoAdmin) { ' -NoAdmin' })"
        try { $P = Start-Process $PowerShell -ArgumentList $A -PassThru -Wait; exit $P.ExitCode } catch { $Window = $false }
    }
}

Write-Host '[2/4] Looking for a place for the evidence...'
$SysRoot = [IO.Path]::GetPathRoot("$env:SystemRoot").TrimEnd('\')
$Marker = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -ne 'Network' -and $_.Name.TrimEnd('\') -ne $SysRoot -and (Test-Path -LiteralPath "$($_.Name)HAWK-EVIDENCE.txt") })
if ($Evidence) { $Base = $Evidence }
elseif ($Marker.Count -eq 1) { $Base = "$($Marker[0].Name)Evidence" }
elseif ($Marker.Count -gt 1) { Stop-Kit 11 "More than one evidence drive is connected ($(($Marker | ForEach-Object Name) -join ', ')). Keep one." }
else { $Base = $OwnPlace }
$Base = [IO.Path]::GetFullPath($Base).TrimEnd('\')
if ($Base -like '\\*') { Stop-Kit 11 'Save to a drive, not to the network.' }
if ([IO.Path]::GetPathRoot($Base).TrimEnd('\') -eq $SysRoot) { Stop-Kit 11 "The evidence would be written to $SysRoot, the disk you are examining. That can destroy deleted files. Connect an evidence drive." }
try {
    [void][IO.Directory]::CreateDirectory($Base)
    $Probe = "$Base\.write-test"; [IO.File]::WriteAllText($Probe, 'x'); [IO.File]::Delete($Probe)
} catch { Stop-Kit 11 "Cannot write to $Base. If the kit is write-protected (good), connect a second drive prepared as evidence drive." }
$Drive = New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($Base))
$FreeGB = [math]::Round($Drive.AvailableFreeSpace / 1GB, 1)
$RamGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
Write-Host "      $Base ($($Drive.DriveFormat), $FreeGB GB free)" -ForegroundColor Green
if ($IsKit -and $Base -like "$Root\*") { Write-Host '      Tools and evidence share one drive. Two drives are safer: the tools can then stay write-protected.' -ForegroundColor Yellow }

if (-not $Unattended -and -not $Mode) {
    Write-Host '      1 = quick first look   2 = full   3 = full with a copy of the memory (slow, best for malware)'
    Write-Host '      4 = collect again what is missing from the last collection of this computer'
    Write-Host '      5 = everything: 3, plus large places such as mail stores and downloads (very slow)'
    do { $Pick = Read-Host '      Choose 1, 2, 3, 4 or 5' } until ($Pick -match '^[12345]$')
    $Mode = @('quick', 'full', 'memory', 'again', 'everything')[[int]$Pick - 1]
}
$Old = $null; $NeedMemory = $Mode -in 'memory', 'everything'
if ($Mode -eq 'again') {
    Import-Module "$Toolkit\Scripts\Infrastructure\Collection_Report.psm1" -Force
    foreach ($d in @(Get-ChildItem -LiteralPath $Base -Directory | Sort-Object CreationTimeUtc -Descending)) {
        $r = Read-CollectionReport $d.FullName
        if ($r -and $r.ChainOfCustody.Hostname -eq $env:COMPUTERNAME) { $Old = $r; break }
    }
    if (-not $Old) { Stop-Kit 12 "There is no earlier collection of $env:COMPUTERNAME in $Base. Choose 1, 2 or 3 first." }
    $Gap = @(Get-CollectionGap $Old)
    if (-not $Gap.Count) {
        Write-Host "      Nothing is missing in $($Old.Folder) that can be collected again." -ForegroundColor Green
        if (-not $Unattended) { [void](Read-Host 'Press Enter to close') }
        exit 0
    }
    Write-Host "      $($Gap.Count) item(s) of $($Old.Folder) are collected again."
    $Case = [string]$Old.ChainOfCustody.CaseNumber; $NeedMemory = 'RAM_Dump' -in $Gap
    if ($Unattended -and -not $Investigator.Trim()) { $Investigator = [string]$Old.ChainOfCustody.Investigator }
}
if (-not $Unattended) {
    while (-not $Case.Trim())         { $Case = Read-Host '      Case number' }
    while (-not $Investigator.Trim()) { $Investigator = Read-Host '      Your name' }
    if ($IsAdmin -and -not $env:DFIR_SECRETS_PASSWORD -and (Read-Host '      Also copy files that hold passwords and keys, encrypted? Only with written permission (y/N)') -match '^[yY]') {
        do {
            $P1, $P2 = foreach ($t in '      Password for that file, 12 characters or more', '      The same password again') { (New-Object Management.Automation.PSCredential('x', (Read-Host $t -AsSecureString))).GetNetworkCredential().Password }
        } until ($P1.Length -ge 12 -and $P1 -ceq $P2)
        $env:DFIR_SECRETS_PASSWORD = $P1; $P1 = $P2 = $null
    }
}
if (-not $Case.Trim() -or -not $Investigator.Trim() -or -not $Mode) { Stop-Kit 12 'Case, investigator and mode are needed.' }
if ($NeedMemory -and -not $IsAdmin) { Stop-Kit 12 'Copying the memory needs administrator rights.' }
if ($NeedMemory -and $Drive.DriveFormat -like 'FAT*' -and $RamGB -ge 3.9) { Stop-Kit 11 'This drive is FAT32 and cannot hold files over 4 GB. Use an exFAT or NTFS evidence drive for the memory.' }
if ($NeedMemory -and $FreeGB -lt [math]::Ceiling($RamGB * 1.1) + 5) { Stop-Kit 11 "The memory needs about $([math]::Ceiling($RamGB * 1.1) + 5) GB, only $FreeGB GB is free." }
if ($FreeGB -lt 2) { Stop-Kit 11 "Only $FreeGB GB is free." }

$Safe = ($Case -replace '[^A-Za-z0-9_-]', '_'); if ($Safe.Length -gt 40) { $Safe = $Safe.Substring(0, 40) }
$Out = "$Base\$($Safe)_$($env:COMPUTERNAME)_$([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'))"
Write-Host "[3/4] Collecting ($Mode). Leave this window open..."
Write-Host "      Folder: $Out"
$env:TMP = $Base     # PowerShell writes small test files when it starts: not on the examined disk
$env:DFIR_CASE = $Case; $env:DFIR_INV = $Investigator; $env:DFIR_ALLOW_DOWNLOAD = '0'
$env:VT_API_KEY = $null     # nothing is looked up online from a machine that may be hacked
$env:PYTHONDONTWRITEBYTECODE = '1'
$Pmem = "$Toolkit\Tools\winpmem_mini_$(if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x86' }).exe"
# The kit check above compared this file with the manifest, so its hash is the known-good one.
if ($IsKit -and (Test-Path -LiteralPath $Pmem)) { $env:DFIR_WINPMEM_SHA256 = Get-Sha256 $Pmem }
$A = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "$Toolkit\Run_IR_Collection.ps1", '-OutputPath', $Out)
if ($Mode -eq 'quick') { $A += '-Profile', 'Triage' }
if ($Mode -eq 'everything') { $A += '-Profile', 'Everything' }
if ($Mode -eq 'again') { $A += '-Recollect', $Old.Folder }
elseif (-not $NeedMemory) { $A += '-Skip', 'RAM_Dump' }
if ($NoViewer) { $A += '-NoViewer' }
$ErrorActionPreference = 'Continue'
& $PowerShell @A | Out-Host
$Code = $LASTEXITCODE

if ($IsKit) {
Write-Host '[4/4] Checking the kit again...'
$After = Test-Kit $Root
$Note = [ordered]@{ Kit = $K.KitId; FilesChecked = $K.Checked; UnchangedBefore = $true; UnchangedAfter = $After.Ok; AddedDuringRun = $After.Added; ChangedDuringRun = $After.Changed; Mode = $Mode; ExitCode = $Code; Finished = [DateTime]::UtcNow.ToString('o') }
# Beside the case folder: the package inside is already sealed.
[PSCustomObject]$Note | ConvertTo-Json | Out-File -LiteralPath "$Out.kit.json" -Encoding UTF8
if (-not $After.Ok -or $After.KitId -ne $K.KitId) {
    Show-KitResult $After
    Stop-Kit 13 "Something on this computer changed the kit while it ran. The evidence is in $Out. Do not use this kit again: format it on a clean PC."
}
Write-Host "      Unchanged.`n" -ForegroundColor Green
}
if ($Code -eq 0) { Write-Host '  DONE.' -ForegroundColor Green } else { Write-Host "  DONE, but some parts are missing (code $Code). The collection report says which, why and what to do." -ForegroundColor Yellow }
Write-Host "  Evidence: $Out"
Write-Host '  Read first: the file COLLECTION_REPORT_... in that folder. Then you can start again with option 4.'
if (Test-Path -LiteralPath "$Out\OPEN-RESULT.html") { Write-Host '  See everything: OPEN-RESULT.html in that folder. Open it on your own PC.' }
if ($IsKit) { Write-Host '  Next: eject the drives. On your own PC, run Check-UsbKit.ps1 before you open anything.' }
if (-not $Unattended) { [void](Read-Host 'Press Enter to close') }
exit $Code
