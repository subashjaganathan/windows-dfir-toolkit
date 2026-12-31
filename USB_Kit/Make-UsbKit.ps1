<#
.SYNOPSIS
    Makes a USB kit with this toolkit and the memory tools. Run it on your own clean PC.
.DESCRIPTION
    Never formats or deletes. Format the stick yourself first (exFAT or NTFS), so nothing old stays on it.
    A record of the kit stays on this PC. Check-UsbKit.ps1 compares the stick with it after every job.
.EXAMPLE
    .\Make-UsbKit.ps1 -Target E:\ -EvidenceDrive F:\ -GetMemoryTools
.EXAMPLE
    .\Make-UsbKit.ps1 -Target E:\ -LinuxToolkit D:\linux-dfir-toolkit -GetMemoryTools
    One stick for Windows and Linux.
.EXAMPLE
    .\Make-UsbKit.ps1 -EvidenceDrive F:\
#>
param(
    [string]$Target = '',
    [string]$LinuxToolkit = '',     # only for a stick that also works on Linux
    [string]$EvidenceDrive = '',
    [switch]$GetMemoryTools,        # download WinPmem and AVML from their makers (checked against known hashes)
    [string]$MemoryTools = '',      # or a folder that already holds them
    [string]$RecordFolder = "$([Environment]::GetFolderPath('MyDocuments'))\Hawk USB records"
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Kit_Check.ps1"
$WinToolkit = Split-Path $PSScriptRoot -Parent
# From the makers' release pages: github.com/Velocidex/WinPmem (v4.0.rc1), github.com/microsoft/avml (v0.21.0), busybox.net (1.35.0)
$Tools = @(
    @{ File = 'winpmem_mini_x64_rc2.exe'; To = 'Windows\Tools\winpmem_mini_x64.exe'; Url = 'https://github.com/Velocidex/WinPmem/releases/download/v4.0.rc1/'; Sha = 'a4d516b6fcaf3b5b1d4ee709ce86f8eabf1d8028b3a83101479b7568b933d21b' }
    @{ File = 'winpmem_mini_x86.exe';     To = 'Windows\Tools\winpmem_mini_x86.exe'; Url = 'https://github.com/Velocidex/WinPmem/releases/download/v4.0.rc1/'; Sha = 'dc6a82fc6cfda792d3182e07de10adbfba42bf336ef269dbc40732c4b2ae052c' }
    @{ File = 'avml';                     To = 'Linux\Tools\avml';                   Url = 'https://github.com/microsoft/avml/releases/download/v0.21.0/';      Sha = 'e75597dcdcaaa8475fdc61643effb050f72aaa9cff677c7271386a9781bf4460' }
    @{ File = 'avml-aarch64';             To = 'Linux\Tools\avml-aarch64';           Url = 'https://github.com/microsoft/avml/releases/download/v0.21.0/';      Sha = 'd97fd8bf043c8a14ad2bfe18ef6352ac9d3277a962f252d11fa34f4d40bacbfe' }
    @{ File = 'busybox';                  To = 'Linux\Tools\busybox';                Url = 'https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/'; Sha = '6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348' }
)

function Assert-Empty([string]$Path) {
    if ([IO.Path]::GetPathRoot("$Path\").TrimEnd('\') -eq $Path -and $Path -eq $env:SystemDrive) { throw 'That is the Windows drive.' }
    if (Test-Path -LiteralPath $Path) {
        $Old = @(Get-ChildItem -LiteralPath $Path -Force | Where-Object { $_.Name -ne 'System Volume Information' })
        if ($Old) { throw "$Path is not empty (for example '$($Old[0].Name)'). Save what you need, then format the drive as exFAT or NTFS and start again. Nothing was changed." }
    } else { [void](New-Item -ItemType Directory -Path $Path) }
}

if (-not $Target -and -not $EvidenceDrive) { throw 'Give -Target (the tools stick), -EvidenceDrive or both.' }
if ($EvidenceDrive) {
    $EvidenceDrive = [IO.Path]::GetFullPath($EvidenceDrive).TrimEnd('\')
    Assert-Empty $EvidenceDrive
    [void](New-Item -ItemType Directory -Path "$EvidenceDrive\Evidence")
    [IO.File]::WriteAllText("$EvidenceDrive\HAWK-EVIDENCE.txt", "The Hawk USB kit saves evidence on this drive.`r`nAfter a job, check it with Check-UsbKit.ps1 on your own PC before opening anything.`r`n")
    $Fmt = (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot("$EvidenceDrive\"))).DriveFormat
    if ($Fmt -like 'FAT*') { Write-Host "[!] $EvidenceDrive is $Fmt and cannot hold a memory copy over 4 GB. exFAT or NTFS is better." -ForegroundColor Yellow }
    Write-Host "[+] Evidence drive is ready: $EvidenceDrive ($Fmt)" -ForegroundColor Green
}
if (-not $Target) { exit 0 }

$Target = [IO.Path]::GetFullPath($Target).TrimEnd('\')
if ($LinuxToolkit) {
    if (-not (Test-Path -LiteralPath "$LinuxToolkit\collect.sh")) { throw '-LinuxToolkit must be the folder with collect.sh.' }
    $LinuxToolkit = (Resolve-Path -LiteralPath $LinuxToolkit).Path.TrimEnd('\')
} else { $Tools = @($Tools | Where-Object { $_.To -notlike 'Linux\*' }) }
Assert-Empty $Target

# Get and check the memory tools before writing anything to the stick.
$Have = @{}
if ($GetMemoryTools -and -not $MemoryTools) {
    $MemoryTools = Join-Path $RecordFolder 'memory-tools'; [void](New-Item -ItemType Directory -Force $MemoryTools)
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    foreach ($T in $Tools) {
        $File = Join-Path $MemoryTools $T.File
        if ((Test-Path -LiteralPath $File) -and (Get-Sha256 $File) -eq $T.Sha) { continue }
        Write-Host "[*] Downloading $($T.File)..."
        (New-Object Net.WebClient).DownloadFile($T.Url + $T.File, $File)
    }
}
if ($MemoryTools) {
    foreach ($T in $Tools) {
        $File = Join-Path $MemoryTools $T.File
        if (-not (Test-Path -LiteralPath $File)) { Write-Host "[!] $($T.File) is not in $MemoryTools" -ForegroundColor Yellow; continue }
        if ((Get-Sha256 $File) -ne $T.Sha) { throw "$File is not the known version of this tool. It is not used, and nothing was written." }
        $Have[$T.To] = $File
    }
}

function Copy-Part([string]$From, [string[]]$Names, [string]$To) {
    foreach ($N in $Names) {
        $Src = Join-Path $From $N
        if (-not (Test-Path -LiteralPath $Src)) { throw "$Src is missing. Use a complete copy of the toolkit." }
        $Files = if (Test-Path -LiteralPath $Src -PathType Container) { @(Get-ChildItem -LiteralPath $Src -Recurse -File -Force) } else { @(Get-Item -LiteralPath $Src) }
        foreach ($F in $Files) {
            # Only what the toolkit consists of: no captures, caches or tools somebody left there.
            if ($F.FullName -match '\\__pycache__\\' -or $F.Extension -notin '.ps1', '.psm1', '.cs', '.json', '.html', '.py', '.sh', '.conf', '.txt', '.md', '.toolkit', '.gz', '.tsv', '.awk', '.yml', '.rules', '') { continue }
            if ($F.Name -like 'avml*' -or $F.Name -like 'busybox*') { continue }
            $Dst = Join-Path $To $F.FullName.Substring($From.Length + 1)
            [void][IO.Directory]::CreateDirectory((Split-Path $Dst -Parent))
            [IO.File]::Copy($F.FullName, $Dst)
        }
    }
}
Write-Host '[*] Copying...'
$Kit = "$Target\Kit"
Copy-Part $WinToolkit @('Scripts', 'Tools', 'IOCs', 'Paths', 'Run_IR_Collection.ps1', 'Analyze-Evidence.ps1', 'Build-Viewer.ps1', 'hawk.ps1', 'README.md', 'LICENSE') "$Kit\Windows"
if ($LinuxToolkit) { Copy-Part $LinuxToolkit @('Scripts', 'Tools', 'Reports', 'Paths', 'collect.sh', 'hawk.sh', 'SHA256SUMS.toolkit', 'README.md', 'LICENSE') "$Kit\Linux" }
foreach ($To in $Have.Keys) { [IO.File]::Copy($Have[$To], "$Kit\$To") }
foreach ($N in 'Start-Hawk.ps1', 'Kit_Check.ps1', 'Hawk_Window.ps1') { [IO.File]::Copy("$PSScriptRoot\$N", "$Kit\$N") }
[IO.File]::Copy("$PSScriptRoot\START-WINDOWS.cmd", "$Target\START-WINDOWS.cmd")
$Read = [IO.File]::ReadAllText("$PSScriptRoot\READ-ME-FIRST.txt")
if ($LinuxToolkit) { [IO.File]::Copy("$PSScriptRoot\start-linux.sh", "$Target\start-linux.sh") }
else { $Read = $Read -replace '(?s)\r?\nLINUX\r?\n.*?(?=\r?\nCHOOSE)', '' }
[IO.File]::WriteAllText("$Target\READ-ME-FIRST.txt", $Read)
if ($LinuxToolkit) {
# Shell scripts with Windows line ends do not run on Linux.
foreach ($F in @(Get-ChildItem -LiteralPath "$Kit\Linux" -Recurse -File | Where-Object { $_.Extension -in '.sh', '.conf', '.toolkit', '.py', '.tsv', '.awk', '.yml', '.rules' }) + (Get-Item "$Target\start-linux.sh")) {
    $B = [IO.File]::ReadAllText($F.FullName); if ($B.Contains("`r`n")) { [IO.File]::WriteAllText($F.FullName, $B.Replace("`r`n", "`n")) }
}
# The Linux tests stay at home, so its own list must not name them: every collection would report a changed toolkit.
$Sums = "$Kit\Linux\SHA256SUMS.toolkit"
[IO.File]::WriteAllText($Sums, ((@([IO.File]::ReadAllLines($Sums) | Where-Object { $_ -and $_ -notmatch '^\S+  test/' }) -join "`n") + "`n"))
}
$Lines = foreach ($F in Get-KitFile $Target | Where-Object Rel -ne 'HAWK-EVIDENCE.txt' | Sort-Object Rel) { "$(Get-Sha256 $F.Full)  $($F.Rel)" }
[IO.File]::WriteAllText("$Target\KIT-MANIFEST.sha256", (($Lines -join "`n") + "`n"))
Get-ChildItem -LiteralPath $Target -Recurse -File | ForEach-Object { $_.IsReadOnly = $true }

$K = Test-Kit $Target
if (-not $K.Ok) { Show-KitResult $K; throw 'The stick does not hold what was written. Use another stick.' }
[void](New-Item -ItemType Directory -Force $RecordFolder)
$Id = $K.KitId.Substring(0, 16).ToUpperInvariant() -replace '(.{4})(?=.)', '$1-'
[PSCustomObject]@{ KitId = $K.KitId; ShortId = $Id; Made = (Get-Date).ToString('yyyy-MM-dd HH:mm'); Files = $K.Checked; MemoryTools = @($Have.Keys) } |
    ConvertTo-Json | Out-File -LiteralPath (Join-Path $RecordFolder "kit_$($K.KitId.Substring(0, 16)).json") -Encoding UTF8
Write-Host "[+] Kit is ready: $($K.Checked) files, all read back and checked." -ForegroundColor Green
Write-Host "    KIT ID: $Id" -ForegroundColor Cyan
Write-Host '    Write this ID on a label on the stick, then switch on write protection if the stick has it.'
if (-not $Have.Count) { Write-Host '[!] Without memory tools (-GetMemoryTools): the memory cannot be copied.' -ForegroundColor Yellow }
