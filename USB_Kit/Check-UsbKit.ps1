<#
.SYNOPSIS
    Run this on YOUR OWN PC after every job, from your own copy of the toolkit, never from the stick.
    Tells whether the kit is still exactly as it was made, and whether the evidence drive holds
    files that could start malware. Nothing on the drives is opened or run.
.EXAMPLE
    .\Check-UsbKit.ps1 -Target E:\ -EvidenceDrive F:\
.NOTES
    Exit codes: 0 fine, 1 something is wrong, 2 cannot check.
#>
param(
    [string]$Target = '',
    [string]$EvidenceDrive = '',
    [string]$RecordFolder = "$([Environment]::GetFolderPath('MyDocuments'))\Hawk USB records"
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Kit_Check.ps1"
if (-not $Target -and -not $EvidenceDrive) { Write-Host 'Give -Target (the kit), -EvidenceDrive or both.'; exit 2 }
$Bad = $false
if ($Target) {
    $Target = [IO.Path]::GetFullPath($Target).TrimEnd('\')
    if ($PSScriptRoot.StartsWith("$Target\", [StringComparison]::OrdinalIgnoreCase)) { Write-Host '[!] Run your own copy of this check, not one from the stick.' -ForegroundColor Red; exit 2 }
    $K = Test-Kit $Target
    # The manifest on the stick could be changed together with the files. The record on this PC could not.
    $Known = @(Get-ChildItem -LiteralPath $RecordFolder -Filter '*.json' -ErrorAction SilentlyContinue |
        ForEach-Object { try { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json } catch {} } | Where-Object { $_.KitId -eq $K.KitId })
    if (-not $K.Ok) { Show-KitResult $K; $Bad = $true }
    if (-not $Known) { Write-Host '[!] No record on this PC has this kit''s ID. It was made elsewhere, or its list was changed too.' -ForegroundColor Red; $Bad = $true }
    if ($Bad) { Write-Host '[!] DO NOT USE THIS KIT. Format the stick and make it again.' -ForegroundColor Red }
    else { Write-Host "[+] Kit is exactly as made on $($Known[0].Made): $($K.Checked) files, nothing added." -ForegroundColor Green }
}
# The page OPEN-RESULT.html must be the page of this toolkit, byte by byte, and its data must be nothing but data.
$PageHere = Join-Path (Split-Path $PSScriptRoot -Parent) 'Tools\hawk_view.html'
$PageHash = if (Test-Path -LiteralPath $PageHere) { Get-Sha256 $PageHere } else { '' }
function Test-ViewerData([string]$File) {
    $R = New-Object IO.StreamReader $File
    try {
        $T = $R.ReadToEnd()
        if ((Split-Path $File -Leaf) -ne 'index.hawk') { return [regex]::IsMatch($T, '\AHAWK_PART\("[a-z0-9_]+","[A-Za-z0-9+/=]*"\);\s*\z') }
        if (-not ($T.StartsWith('HAWK_INDEX({') -and $T.TrimEnd().EndsWith('});'))) { return $false }
        Add-Type -AssemblyName System.Web.Extensions
        $J = New-Object Web.Script.Serialization.JavaScriptSerializer; $J.MaxJsonLength = [int]::MaxValue; $J.RecursionLimit = 20
        $T = $T.TrimEnd(); $T = $T.Substring(11, $T.Length - 13)
        # Strict JSON only: with every text taken out, no name or call may be left.
        if ([regex]::Replace($T, '"(?:[^"\\]|\\.)*"', '') -match '[^\[\]{},:\s0-9.\-+eEtrufalsn]') { return $false }
        [void]$J.DeserializeObject($T); return $true
    } catch { return $false } finally { $R.Dispose() }
}
$Look = @()
if ($EvidenceDrive) { $Look += [IO.Path]::GetFullPath($EvidenceDrive).TrimEnd('\') }
if ($Target -and (Test-Path -LiteralPath "$Target\Evidence")) { $Look += $Target }
foreach ($Root in $Look | Select-Object -Unique) {
    $Danger = @()
    $Outside = @(if ($Root -ne $Target) { Get-KitFile $Root | Where-Object { $_.Rel -ne 'HAWK-EVIDENCE.txt' } })
    $Inside  = @(if (Test-Path -LiteralPath "$Root\Evidence") { Get-KitFile "$Root\Evidence" })
    foreach ($F in $Outside) { $Danger += "$($F.Rel)   (not put there by the kit)" }
    foreach ($F in $Inside) {
        $Why = ''
        if ($F.Kind -ne 'File') { $Why = $F.Kind.ToLowerInvariant() }
        elseif ($F.Rel -match '\.(exe|dll|sys|scr|com|pif|cpl|msi|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|url|inf|jar|reg|iso|img|vhdx?|chm|one|appref-ms)$') { $Why = 'can start something' }
        elseif ($PageHash -and $F.Rel -match '(^|\\|/)OPEN-RESULT\.html$') { if ((Get-Sha256 $F.Full) -ne $PageHash) { $Why = 'is not the page of this version. Make it again: hawk.ps1 view' } }
        elseif ($F.Rel -match '\.hawk$') { if (-not (Test-ViewerData $F.Full)) { $Why = 'is not plain data. Make the page again: hawk.ps1 view' } }
        else {
            try { $S = [IO.File]::Open($F.Full, 'Open', 'Read', 'ReadWrite'); try { if ($S.ReadByte() -eq 0x4D -and $S.ReadByte() -eq 0x5A) { $Why = 'is a Windows program with another name' } } finally { $S.Dispose() } }
            catch { $Why = 'cannot be read' }
        }
        if ($Why) { $Danger += "Evidence/$($F.Rel)   ($Why)" }
    }
    if ($Danger) {
        $Bad = $true
        Write-Host "[!] $($Danger.Count) file(s) on $Root need care. Do not open them. They can be evidence or malware:" -ForegroundColor Yellow
        $Danger | Select-Object -First 25 | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow }
        if ($Danger.Count -gt 25) { Write-Host "    ... and $($Danger.Count - 25) more" -ForegroundColor Yellow }
    } else { Write-Host "[+] Evidence on ${Root}: $($Inside.Count) files, none can start by itself or is hidden outside the evidence folder." -ForegroundColor Green }
}
exit [int]$Bad
