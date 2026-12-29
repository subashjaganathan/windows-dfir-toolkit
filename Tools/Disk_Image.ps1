#Requires -Version 5.1
<#
.SYNOPSIS
    Makes a full sector-by-sector image of a disk or volume, with SHA-256.

.DESCRIPTION
    A live collection cannot take free space, slack space and files that are in many pieces.
    An image has everything. It is as large as the disk, so it is never part of a normal run.

    Unreadable sectors are filled with zeros and listed. The image is read again at the end and must
    give the same hash. The output must be on another disk.

    An unlocked BitLocker volume (C:) is imaged in clear. A whole disk (PhysicalDrive0) with
    BitLocker is imaged encrypted, so keep the recovery key.
    A disk in use changes while it is read. For court, image it switched off with a write blocker.

.EXAMPLE
    .\Tools\Disk_Image.ps1 -List
    .\Tools\Disk_Image.ps1 -Source PhysicalDrive0 -OutputPath E:\Case7
    .\Tools\Disk_Image.ps1 -Source C: -OutputPath E:\Case7
#>
[CmdletBinding()]
param([string]$Source, [string]$OutputPath, [switch]$List, [switch]$NoVerify)
$ErrorActionPreference = 'Stop'
if ($List -or -not $Source) {
    Get-Disk | Sort-Object Number | Select-Object @{n = 'Source'; e = { "PhysicalDrive$($_.Number)" } }, FriendlyName, @{n = 'SizeGB'; e = { [Math]::Round($_.Size / 1GB) } }, BusType | Format-Table -AutoSize
    Get-Volume | Where-Object DriveLetter | Sort-Object DriveLetter | Select-Object @{n = 'Source'; e = { "$($_.DriveLetter):" } }, FileSystemLabel, FileSystem, @{n = 'SizeGB'; e = { [Math]::Round($_.Size / 1GB) } } | Format-Table -AutoSize
    if (-not $Source) { return }
}
if (-not $OutputPath) { throw 'Give -OutputPath, a folder on another disk.' }
Add-Type -Path (Join-Path $PSScriptRoot '..\Scripts\Infrastructure\DFIR_Raw.cs')
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$OutputPath = (Get-Item -LiteralPath $OutputPath).FullName.TrimEnd('\')

$Device = $Source; $Disk = $null
if ($Source -match '^(\\\\\.\\)?PhysicalDrive(\d+)$') { $Disk = [int]$Matches[2]; $Device = "\\.\PhysicalDrive$Disk"; $Name = "PhysicalDrive$Disk" }
elseif ($Source -match '^([A-Za-z]):?\\?$') { $L = $Matches[1].ToUpperInvariant(); $Device = "\\.\${L}:"; $Name = "Volume_$L"; $Disk = (Get-Partition -DriveLetter $L -ErrorAction SilentlyContinue).DiskNumber }
elseif (Test-Path -LiteralPath $Source -PathType Leaf) { $Name = [IO.Path]::GetFileNameWithoutExtension($Source) }
else { throw "Unknown source: $Source. Use -List." }

if ($Device -like '\\.\*') {
    $out = [IO.Path]::GetPathRoot($OutputPath).TrimEnd('\')
    if ($out -match '^([A-Za-z]):$') {
        $outDisk = (Get-Partition -DriveLetter $Matches[1] -ErrorAction SilentlyContinue).DiskNumber
        if ($null -ne $outDisk -and $null -ne $Disk -and $outDisk -eq $Disk) { throw "The output $out is on the disk that is being imaged. Use another disk." }
        if ($null -eq $outDisk -or $null -eq $Disk) { Write-Warning "Could not check that $out is on another disk than $Source. Make sure of it." }
    }
}
$File = "$OutputPath\${env:COMPUTERNAME}_${Name}_$([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')).dd"
$Info = [IO.DriveInfo][IO.Path]::GetPathRoot($OutputPath)
$Start = [DateTime]::UtcNow
$Img = New-Object HawkRaw.DiskImage($Device, $File)
$ok = $false
try {
    if ($Info.AvailableFreeSpace -lt $Img.Length) { throw "The image needs $([Math]::Round($Img.Length / 1GB, 1)) GB, only $([Math]::Round($Info.AvailableFreeSpace / 1GB, 1)) GB is free on $($Info.Name)" }
    if ($Info.DriveFormat -like 'FAT*' -and $Img.Length -ge 4GB) { throw 'The output drive is FAT32 and cannot hold files over 4 GB. Use exFAT or NTFS.' }
    Write-Host "[*] $Device, $([Math]::Round($Img.Length / 1GB, 1)) GB -> $File"
    while ($Img.Step(32)) { Write-Progress -Activity "Imaging $Device" -Status "$([Math]::Round($Img.Done / 1GB, 1)) of $([Math]::Round($Img.Length / 1GB, 1)) GB" -PercentComplete (100 * $Img.Done / $Img.Length) }
    $Img.Finish(); $ok = $true
} finally { $Img.Dispose(); if (-not $ok) { Remove-Item -LiteralPath $File -Force -ErrorAction SilentlyContinue } }
$Check = if ($NoVerify) { 'not done (-NoVerify)' } else {
    Write-Host '[*] Reading the image again to check it...'
    if ((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -eq $Img.Sha256) { 'image matches' } else { 'IMAGE DOES NOT MATCH' }
}
[PSCustomObject]@{
    ArtifactType = 'DiskImage'; Source = $Device; Image = $File; SizeBytes = $Img.Length; SHA256 = $Img.Sha256; Verification = $Check
    UnreadableAreas = $Img.BadAreas; UnreadableNote = 'byte offset + length, filled with zeros in the image'
    Host = $env:COMPUTERNAME; CaseNumber = $env:DFIR_CASE; Investigator = $env:DFIR_INV; StartedUtc = $Start.ToString('o'); FinishedUtc = [DateTime]::UtcNow.ToString('o')
} | ConvertTo-Json -Depth 4 | Out-File -LiteralPath "$File.json" -Encoding UTF8
Write-Host "[+] SHA-256 $($Img.Sha256) | $Check | unreadable places: $($Img.BadAreas.Count)" -ForegroundColor $(if ($Check -eq 'IMAGE DOES NOT MATCH') { 'Red' } else { 'Green' })
if ($Check -eq 'IMAGE DOES NOT MATCH') { exit 1 }
