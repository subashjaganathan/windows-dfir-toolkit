#Requires -Version 5.1
<#
.SYNOPSIS
    Collects lateral movement artifacts and remote access indicators.

.DESCRIPTION
    Enumerates SMB sessions, active RDP sessions, admin shares,
    WinRM configuration, DCOM settings, remote logon evidence,
    and PSExec artifacts.

.IR_PHASE
    Lateral Movement / Investigation

.MITRE_ATTCK
    T1021.001 - Remote Services: RDP
    T1021.002 - Remote Services: SMB/Windows Admin Shares
    T1021.006 - Remote Services: Windows Remote Management
    T1570     - Lateral Tool Transfer
    T1135     - Network Share Discovery

.FORENSIC_SAFETY
    Read-only, forensic-safe

.AUTHOR
    DFIR Toolkit

.VERSION
    2.0
#>

Set-StrictMode -Off
$ErrorActionPreference = "Continue"


# --- Shared toolkit module: single source of truth for version + base paths ---
$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.3' }
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) { Write-Warning "[!] Administrator privileges required for SMB session and share enumeration." }

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Hostname  = $env:COMPUTERNAME
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { "C:\IR_Collection" }
$CaseNum   = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$LogFile  = "$BasePath\Lateral_Movement_Execution.log"
$JsonFile = "$BasePath\Lateral_Movement_${Hostname}_${Timestamp}.json"

function Write-Log { param([string]$M,[string]$L="INFO") Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Lateral movement artifact collection started"

# -- SMB Sessions ---------------------------------------------------------------
Write-Host "[*] Collecting SMB sessions..." -ForegroundColor Cyan
$SMBSessions = @(Get-SmbSession -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        SessionID    = $_.SessionId
        ClientName   = $_.ClientComputerName
        ClientUser   = $_.ClientUserName
        NumOpens     = $_.NumOpens
        SecondsIdle  = $_.SecondsIdle
        SecondsExist = $_.SecondsExists
    }
})
Write-Log "SMB sessions: $($SMBSessions.Count)"

# -- SMB Open Files -------------------------------------------------------------
Write-Host "[*] Collecting SMB open files..." -ForegroundColor Cyan
$SMBFiles = @(Get-SmbOpenFile -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        FileID     = $_.FileId
        SessionID  = $_.SessionId
        Path       = $_.Path
        ShareName  = $_.ShareName
        ClientName = $_.ClientComputerName
    }
})
Write-Log "SMB open files: $($SMBFiles.Count)"

# -- Network Shares -------------------------------------------------------------
Write-Host "[*] Collecting network shares..." -ForegroundColor Cyan
$Shares = @(Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        Name          = $_.Name
        Path          = $_.Path
        Description   = $_.Description
        ShareType     = $_.ShareType
        CurrentUsers  = $_.CurrentUsers
        EncryptData   = $_.EncryptData
        FolderEnumMode= $_.FolderEnumerationMode
        IsHidden      = $_.Name.EndsWith("$")
        # A hidden share ($-suffixed) is normal admin practice, not an indicator by itself.
        # Report the fact; do not flag as suspicious (was a major false-positive source).
        IsNonAdminHidden = ($_.Name -notin @("ADMIN$","C$","D$","E$","F$","IPC$","print$","SYSVOL","NETLOGON","FAX$") -and $_.Name.EndsWith("$"))
        IsSuspicious  = $false
    }
})
Write-Log "Network shares: $($Shares.Count)"

# -- RDP Configuration ----------------------------------------------------------
Write-Host "[*] Collecting RDP configuration..." -ForegroundColor Cyan
$TSKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
$RDPConfig = [PSCustomObject]@{
    RDPEnabled          = -not [bool](Get-ItemProperty $TSKey -ErrorAction SilentlyContinue).fDenyTSConnections
    RDPPort             = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue).PortNumber
    NLARequired         = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue).UserAuthentication
    SingleSession       = (Get-ItemProperty $TSKey -ErrorAction SilentlyContinue).fSingleSessionPerUser
    MaxConnections      = (Get-ItemProperty $TSKey -ErrorAction SilentlyContinue).MaxInstanceCount
    ShadowingEnabled    = (Get-ItemProperty $TSKey -ErrorAction SilentlyContinue).Shadow
    NonStandardPort     = ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue).PortNumber -ne 3389)
}
Write-Log "RDP config collected"

# -- WinRM Configuration --------------------------------------------------------
Write-Host "[*] Collecting WinRM configuration..." -ForegroundColor Cyan
$WinRMData = [PSCustomObject]@{}
try {
    $WinRMConfig = winrm get winrm/config 2>&1
    $WinRMData = [PSCustomObject]@{
        RawConfig = ($WinRMConfig -join "`n")
        ServiceEnabled = (Get-Service WinRM -ErrorAction SilentlyContinue).Status -eq "Running"
    }
} catch { $WinRMData = [PSCustomObject]@{ Error = "WinRM query failed: $_" } }
Write-Log "WinRM config collected"

# -- PSExec Artifacts -----------------------------------------------------------
Write-Host "[*] Checking PSExec artifacts..." -ForegroundColor Cyan
$PSExecArtifacts = [PSCustomObject]@{
    PSEXESVCService   = "$(Get-CimInstance Win32_Service -Filter "Name='PSEXESVC'" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PathName -ErrorAction SilentlyContinue)"
    PSEXEPipeExists   = Test-Path "\\.\pipe\PSEXESVC" -ErrorAction SilentlyContinue
    PAExecService     = "$(Get-CimInstance Win32_Service -Filter "Name LIKE 'PAExec%'" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name -ErrorAction SilentlyContinue)"
    RemComService     = "$(Get-CimInstance Win32_Service -Filter "Name='RemCom'" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PathName -ErrorAction SilentlyContinue)"
    SmbExecService    = "$(Get-CimInstance Win32_Service -Filter "Name='smbexec'" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PathName -ErrorAction SilentlyContinue)"
}
Write-Log "PSExec artifacts checked"

# -- Admin Shares Access History ------------------------------------------------
Write-Host "[*] Checking mapped drives and UNC history..." -ForegroundColor Cyan
$MappedDrives = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayRoot -like "\\*" } |
    ForEach-Object { [PSCustomObject]@{ Drive=$_.Name; UNCPath=$_.DisplayRoot; Root=$_.Root } })

$UNCHistory = @()
try {
    $UNCHistory = @(foreach ($U in @(Get-DfirUserHives | Where-Object { $_.Readable })) {
        $MRUNet = Get-ItemProperty "$($U.Root)\Software\Microsoft\Windows\CurrentVersion\Explorer\Map Network Drive MRU" -ErrorAction SilentlyContinue
        if ($MRUNet) { $MRUNet.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS|MRUList" } |
            ForEach-Object { [PSCustomObject]@{ User=$U.User; Key=$_.Name; UNCPath=$_.Value } } } })
} catch {}
Write-Log "Mapped drives: $($MappedDrives.Count) | UNC history: $($UNCHistory.Count)"

# -- Hosts File ----------------------------------------------------------------
Write-Host "[*] Collecting hosts file..." -ForegroundColor Cyan
# Plain strings: Get-Content lines carry ETS properties (PSPath, PSProvider...) and
# ConvertTo-Json serializes the whole provider/type graph - a 1 KB file became MBs of evidence.
$HostsPath  = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$HostsLines = @(((Get-Content -LiteralPath $HostsPath -Raw -ErrorAction SilentlyContinue) -split "\r?\n") |
                Where-Object { $_ -notmatch "^\s*#" -and $_.Trim() -ne "" })
$HostsFile = [PSCustomObject]@{
    Path    = $HostsPath
    Content = $HostsLines
    NonStandardEntries = @($HostsLines | Where-Object { $_ -notmatch "^\s*(127\.|::1|0\.0\.0\.0)" })
}
# Custom hosts entries are common in dev/enterprise (internal servers, split-DNS).
# Surface them as context; a mapping is only truly suspicious when a well-known domain
# is redirected to an unexpected IP, which an analyst should judge - do not auto-flag.
$HostsFile | Add-Member -NotePropertyName IsSuspicious -NotePropertyValue $false
$HostsFile | Add-Member -NotePropertyName Note -NotePropertyValue "NonStandardEntries are informational; review any that redirect known domains to unexpected IPs."
Write-Log "Hosts file entries: $($HostsFile.Content.Count)"

$Evidence = [PSCustomObject]@{
    ChainOfCustody = [PSCustomObject]@{ CaseNumber=$CaseNum; Hostname=$Hostname; CollectedAt=([DateTime]::UtcNow).ToString("o"); ToolVersion=$Global:DFIR_ToolVersion }
    ArtifactType   = "LateralMovement"
    SMBSessions    = $SMBSessions
    SMBOpenFiles   = $SMBFiles
    NetworkShares  = $Shares
    RDPConfig      = $RDPConfig
    WinRMConfig    = $WinRMData
    PSExecArtifacts= $PSExecArtifacts
    MappedDrives   = $MappedDrives
    UNCHistory     = $UNCHistory
    HostsFile      = $HostsFile
}

$Evidence | ConvertTo-Json -Depth 7 | Out-File -FilePath $JsonFile -Encoding UTF8
$Hash = Get-FileHash -Path $JsonFile -Algorithm SHA256
[PSCustomObject]@{ FileName=$JsonFile; Hash=$Hash.Hash; Generated=([DateTime]::UtcNow).ToString("o") } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8

Write-Host "[+] Lateral movement artifacts collected" -ForegroundColor Green
Write-Host "    SMB Sessions: $($SMBSessions.Count) | Shares: $($Shares.Count) | Mapped Drives: $($MappedDrives.Count)" -ForegroundColor Cyan
Write-Host "[+] JSON: $JsonFile" -ForegroundColor Green
Dismount-DfirUserHives | Out-Null
Write-Log "Completed"
