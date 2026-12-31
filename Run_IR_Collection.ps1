#Requires -Version 5.1
<#
.SYNOPSIS
    Windows DFIR Toolkit - Master IR Collection Runner

.DESCRIPTION
    Runs all collection scripts in RFC 3227 order of volatility, then
    generates an HTML dashboard, forensic timeline and IR report.

    USAGE:
        cd "C:\path\to\dfir-v3"
        Set-ExecutionPolicy Bypass -Scope Process -Force
        $env:DFIR_CASE = "IR-2026-001"
        $env:DFIR_INV  = "InvestigatorName"
        $env:DFIR_DAYS = "30"
        .\Run_IR_Collection.ps1

        # Phase only
        .\Run_IR_Collection.ps1 -Phase Network
        .\Run_IR_Collection.ps1 -Phase Persistence

        # Fast first look: volatile state, event logs, persistence, accounts, and the most important files
        .\Run_IR_Collection.ps1 -Profile Triage

        # Full, plus the large and slow places (priority 3 of the path list: mail stores, virtual disks, downloads)
        .\Run_IR_Collection.ps1 -Profile Everything

        # Also copy files that hold passwords and keys, into one encrypted file. Needs written permission.
        # Asks for a password. Without this they are only listed.
        .\Run_IR_Collection.ps1 -SealSensitive

        # Collect only what failed or is incomplete in an earlier collection of this computer.
        # Goes into a new folder; the earlier evidence is not touched. -WithSkipped adds what was left out.
        .\Run_IR_Collection.ps1 -Recollect E:\Evidence\CASE1

        # Everything, plus a full image of the disk (hours; the evidence drive must be larger than the disk)
        .\Run_IR_Collection.ps1 -OutputPath E:\Evidence\CASE1 -DiskImage PhysicalDrive0

        # Without the page OPEN-RESULT.html (build it later on your own computer with Build-Viewer.ps1)
        .\Run_IR_Collection.ps1 -NoViewer

        # Skip modules
        .\Run_IR_Collection.ps1 -Skip Browser,SRUM,MFT

.AUTHOR
    DFIR Toolkit

.VERSION
    1.0
#>

param(
    [string]$OutputPath = "",
    [ValidateSet("All","System","Network","Network_Advanced","EventLogs","Memory",
                 "FileSystem","FileSystem_Advanced","Registry","Registry_Advanced",
                 "Credentials","Execution","Persistence","DefenseEvasion","Privilege",
                 "LateralMovement","ThreatHunting","Browser","TPM_SecureBoot",
                 "WindowsHello","ActiveDirectory","CloudArtifacts","USB_Devices",
                 "Certificates","WSL_HyperV","Email_Office","Reporting","Live_State","RAM_Dump","Pagefile","Patch_Level","AV_EDR","Scheduled_Task_XML","PS_Transcripts","AppX_UWP","LSA_Secrets","GPO_Cache","Backup_VSS","Defender_History","LAPS","Logon_Deep","IIS_WebShell","AI_Attack","Office365","NTDS","SQL_Server","Kerberoasting","DCSync","NetCapture","Anti_Forensics","Log_Rules","Program_History","Activity_Traces","Forensic_Paths","Suspect_Files","Deleted_Files","Raw_Artifacts")]
    [string]$Phase = "All",
    [ValidateSet("Full","Triage","Everything")]
    [string]$Profile = "Full",
    [string[]]$Skip = @(),
    [string]$Recollect = "",
    [switch]$WithSkipped,
    [string]$DiskImage = "",
    [switch]$SealSensitive,
    [switch]$NoViewer
)

$ErrorActionPreference = "Continue"

# Exit codes (stable - automation, EDR live response and the .exe launcher rely on them):
#   0  all scripts completed      2  one or more scripts failed, or it was stopped (partial collection)
#   3  evidence packaging failed  4  PowerShell in ConstrainedLanguage mode - nothing collected
#
# Constrained Language Mode (AppLocker / WDAC enforcing on unsigned scripts) blocks the .NET
# calls the scripts rely on; a run used to "complete" with exit 0 having silently collected a
# fraction of the evidence. Refuse up front instead.
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Host "[!] PowerShell is running in $($ExecutionContext.SessionState.LanguageMode) mode (AppLocker/WDAC policy)." -ForegroundColor Red
    Write-Host "    The toolkit needs FullLanguage. Sign the scripts with a certificate the host policy trusts," -ForegroundColor Red
    Write-Host "    or add a policy exception for the toolkit path. Nothing was collected." -ForegroundColor Red
    exit 4
}

# Resolve toolkit root
if ($PSScriptRoot -and $PSScriptRoot -ne "") {
    $ToolkitRoot = $PSScriptRoot
} elseif ($MyInvocation.MyCommand.Path) {
    $ToolkitRoot = Split-Path $MyInvocation.MyCommand.Path -Parent
} else {
    $ToolkitRoot = (Get-Location).Path
    Write-Warning "[!] PSScriptRoot empty. Using current directory: $ToolkitRoot"
}

if (-not (Test-Path (Join-Path $ToolkitRoot "Scripts"))) {
    Write-Error "[!] Scripts folder not found at: $ToolkitRoot\Scripts"
    exit 1
}

Import-Module (Join-Path $ToolkitRoot "Scripts\Infrastructure\Collection_Report.psm1") -Force
# Collect again: read what is missing in the earlier collection before anything is written.
$Earlier = $null; $Again = @()
if ($Recollect) {
    if (Test-Path -LiteralPath $Recollect -PathType Container) { $Earlier = Read-CollectionReport $Recollect }
    if (-not $Earlier) { Write-Host "[!] There is no collection report in $Recollect. Give the folder of an earlier collection (made with the current version)." -ForegroundColor Red; exit 1 }
    if ($Earlier.ChainOfCustody.Hostname -ne $env:COMPUTERNAME) { Write-Host "[!] That collection is from $($Earlier.ChainOfCustody.Hostname), this computer is $env:COMPUTERNAME. Run this on the same computer." -ForegroundColor Red; exit 1 }
    $Again = @(Get-CollectionGap $Earlier -WithSkipped:$WithSkipped)
    if (-not $Again.Count) { Write-Host "[+] Nothing is missing in $Recollect that can be collected again." -ForegroundColor Green; exit 0 }
    if (-not $OutputPath) { $OutputPath = "$($Earlier.Folder)_again_$(Get-Date -Format yyyyMMdd_HHmmss)" }
    if ([IO.Path]::GetFullPath($OutputPath).TrimEnd('\') -eq $Earlier.Folder) { Write-Host "[!] The earlier evidence is sealed. Choose another folder." -ForegroundColor Red; exit 1 }
    if (-not $env:DFIR_CASE) { $env:DFIR_CASE = $Earlier.ChainOfCustody.CaseNumber }
    if (-not $env:DFIR_INV -and $Earlier.ChainOfCustody.Investigator) { $env:DFIR_INV = $Earlier.ChainOfCustody.Investigator }
    $Phase = "All"; $Profile = "Full"
    # Of the path list, only the lines with a gap.
    $OldPaths = @(Get-ChildItem -LiteralPath $Earlier.Folder -Filter "Path_List_*.json" -File | Where-Object { $_.Name -notlike "*.hash.json" } | Sort-Object Name | Select-Object -Last 1)
    if ($OldPaths.Count) {
        $env:DFIR_PATHS_AGAIN = $OldPaths[0].FullName
        try { $env:DFIR_PRIORITY = "$(([IO.File]::ReadAllText($env:DFIR_PATHS_AGAIN) | ConvertFrom-Json).Priority)" } catch { $env:DFIR_PATHS_AGAIN = $null }
    }
} else { $env:DFIR_PATHS_AGAIN = $null; $env:DFIR_PRIORITY = @{ Triage = "1"; Full = "2"; Everything = "3" }[$Profile] }

if ($SealSensitive -and -not $env:DFIR_SECRETS_PASSWORD) {
    try {
    $One = (New-Object Management.Automation.PSCredential("x", (Read-Host "Password for the encrypted file (12 characters or more)" -AsSecureString))).GetNetworkCredential().Password
    $Two = (New-Object Management.Automation.PSCredential("x", (Read-Host "The same password again" -AsSecureString))).GetNetworkCredential().Password
    } catch { Write-Host "[!] Nobody is here to type the password. Set the variable DFIR_SECRETS_PASSWORD first, not by typing it in PowerShell: Windows may log that. Nothing was collected." -ForegroundColor Red; exit 1 }
    if ($One -cne $Two) { Write-Host "[!] The two passwords differ. Nothing was collected." -ForegroundColor Red; exit 1 }
    $env:DFIR_SECRETS_PASSWORD = $One; $One = $Two = $null
}
if ($env:DFIR_SECRETS_PASSWORD -and $env:DFIR_SECRETS_PASSWORD.Length -lt 12) { Write-Host "[!] The password for the encrypted file needs 12 characters or more. Nothing was collected." -ForegroundColor Red; exit 1 }

# Set output path - parameter takes priority over env var, then default. The default is the
# drive the toolkit runs from (normally the IR USB) so evidence is not written to the target's
# system drive, where every byte can overwrite unallocated space holding deleted-file evidence.
# Only when the toolkit itself sits on the system drive does it fall back to C:\IR_Collection.
$SysDrive = $env:SystemDrive.TrimEnd('\')
if ($OutputPath -and $OutputPath -ne "") {
    $env:DFIR_OUTPUT = $OutputPath
} elseif (-not $env:DFIR_OUTPUT) {
    $ToolkitDrive = [System.IO.Path]::GetPathRoot($ToolkitRoot).TrimEnd('\')
    $env:DFIR_OUTPUT = if ($ToolkitDrive -and $ToolkitDrive -ne $SysDrive -and $ToolkitDrive -notlike '\\*') {
        "$ToolkitDrive\IR_Collection"
    } else { "$SysDrive\IR_Collection" }
}
# Evidence can hold registry hives with password hashes, and a new folder on C:\ is readable by
# every user. A folder we create is limited to administrators, SYSTEM and this user; an existing
# folder, a network share and drives without permissions (FAT, exFAT) are left as they are.
if (-not (Test-Path -LiteralPath $env:DFIR_OUTPUT)) {
    $OutDir = New-Item -ItemType Directory -Path $env:DFIR_OUTPUT -Force
    if (-not $OutDir.FullName.StartsWith('\\')) {
        try {
            $Acl = New-Object System.Security.AccessControl.DirectorySecurity
            $Acl.SetAccessRuleProtection($true, $false)
            foreach ($Sid in 'S-1-5-32-544', 'S-1-5-18', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
                $Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    (New-Object Security.Principal.SecurityIdentifier $Sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            }
            $OutDir.SetAccessControl($Acl)
        } catch { Write-Warning "[!] Could not limit who can read $($OutDir.FullName): $_" }
    }
}
# Programs named without a path (w32tm, wevtutil, reg...) must come from Windows, not from a
# folder an attacker put first in PATH.
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot;$env:SystemRoot\System32\Wbem;$env:SystemRoot\System32\WindowsPowerShell\v1.0;$env:PATH"
# Absolute, normalized form (resolves relative paths / '..'); manifest and package paths are
# then enumerated FROM this exact string via Get-DfirFileTree so they always agree with it.
$env:DFIR_OUTPUT = (New-Object System.IO.DirectoryInfo $env:DFIR_OUTPUT).FullName.TrimEnd('\')
$OutputBase = $env:DFIR_OUTPUT
$OutputOnSystemDrive = $OutputBase.StartsWith($SysDrive, [StringComparison]::OrdinalIgnoreCase)
# Compiling the helpers makes temporary files. On the system drive each of them takes over the file table
# entry of a file that was just deleted, the newest evidence first. Only TMP is changed: the collectors
# look in TEMP for the files of the user.
$RunTemp = $null
if (-not $OutputOnSystemDrive) {
    $RunTemp = "$OutputBase\_tmp"
    try { [void][IO.Directory]::CreateDirectory($RunTemp); $env:TMP = $RunTemp } catch { $RunTemp = $null }
}

# Every file under Root with its Root-relative path. Enumerates through .NET from the Root string
# itself, so the relative path is always correct - FullName.Substring(Root.Length) silently cuts
# at the wrong offset when Root is an 8.3 short path (C:\Users\SUBASH~1\...) and the provider
# returns long names, which corrupted manifest RelativePath values and package entry names.
function Get-DfirFileTree([string]$Root) {
    $Di = New-Object System.IO.DirectoryInfo ($Root.TrimEnd('\') + '\')
    foreach ($F in $Di.EnumerateFiles('*', [System.IO.SearchOption]::AllDirectories)) {
        $F | Add-Member -NotePropertyName RelPath -NotePropertyValue $F.FullName.Substring($Di.FullName.Length) -PassThru
    }
}

# Shared toolkit module: single source of truth for the tool version (and shared constants).
# Imported after DFIR_OUTPUT is set so the module's base path matches. Best-effort: falls back
# to a literal if the module is missing so the run never depends on it.
$__DFIRMod = Join-Path $ToolkitRoot "Scripts\Infrastructure\DFIR_Common.psm1"
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
# Scripts that need a shadow copy (hive export, $MFT/USN) share ONE per volume for the whole run
# (each creation writes copy-on-write data to the evidence volume); removed before the manifest.
$env:DFIR_ORCHESTRATED = "1"
$__DFIRRaw = Join-Path $ToolkitRoot "Scripts\Infrastructure\DFIR_RawAcquisition.psm1"
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = "1.0" }

$CaseNumber   = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd-HHmmss)" }
$Investigator = if ($env:DFIR_INV)  { $env:DFIR_INV  } else { $env:USERNAME }
$DaysBack     = if ($env:DFIR_DAYS) { $env:DFIR_DAYS } else { "30" }
$BasePath     = $env:DFIR_OUTPUT
$RunTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$MasterLog    = "$OutputBase\MasterRun_${RunTimestamp}.log"
$ManifestFile = "$OutputBase\Evidence_Manifest_${RunTimestamp}.json"

New-Item -ItemType Directory -Path $BasePath -Force | Out-Null

function Write-MasterLog {
    param([string]$M, [string]$L = "INFO")
    $Entry = "$(Get-Date -Format o) [$L] $M"
    Add-Content -Path $MasterLog -Value $Entry
    $FG = switch ($L) { "OK"{"Green"} "WARN"{"Yellow"} "ERROR"{"Red"} "HEAD"{"Magenta"} default{"Cyan"} }
    Write-Host $Entry -ForegroundColor $FG
}

# Banner
Clear-Host
Write-Host "+==============================================================+" -ForegroundColor Magenta
Write-Host "|       WINDOWS DFIR TOOLKIT v1.0 -- IR COLLECTION            |" -ForegroundColor Magenta
Write-Host "|          Advanced Forensic Evidence Collector                |" -ForegroundColor Magenta
Write-Host "+==============================================================+" -ForegroundColor Magenta

Write-MasterLog "=== IR COLLECTION STARTED ===" "HEAD"
Write-MasterLog "Case Number  : $CaseNumber"
Write-MasterLog "Investigator : $Investigator"
Write-MasterLog "Hostname     : $env:COMPUTERNAME"
Write-MasterLog "Phase        : $Phase"
Write-MasterLog "Profile      : $(if ($Phase -eq 'All') { $Profile } else { 'n/a (single phase)' })"
Write-MasterLog "Days Lookback: $DaysBack"
Write-MasterLog "Toolkit Root : $ToolkitRoot"
Write-MasterLog "Output Path  : $OutputBase"
if ($env:DFIR_STARTED_FROM) { Write-MasterLog "Started from : $env:DFIR_STARTED_FROM" }
if ($OutputOnSystemDrive) {
    Write-MasterLog "Output is on the system drive ($SysDrive) - collection writes can overwrite deleted-file evidence. Prefer -OutputPath on external media." "WARN"
}
if ($env:DFIR_ALLOW_DOWNLOAD -eq "1") {
    Write-MasterLog "DFIR_ALLOW_DOWNLOAD=1: missing tools (WinPmem, etl2pcapng) may be downloaded from GitHub ON THIS HOST (outbound traffic)." "WARN"
}

# NTP check
try {
    $W32 = (w32tm /query /status 2>&1) -join " "
    $NTPSource = if ($W32 -match "Source\s*:\s*(\S+)") { $Matches[1] } else { "Unknown" }
    $NTPOffset = if ($W32 -match "Phase Offset\s*:\s*(\S+)") { $Matches[1] } else { "Unknown" }
} catch { $NTPSource="Error"; $NTPOffset="Error" }
Write-MasterLog "NTP Source: $NTPSource | Offset: $NTPOffset"

# Collector footprint - live IR necessarily perturbs the target (this PowerShell process, the
# child processes each script spawns, and the files written under the output path all become
# part of the system state). Recording our OWN footprint lets an analyst distinguish tool noise
# from attacker activity. Written early; it is hashed into the manifest like any other artifact.
try {
    $FootprintFile = "$OutputBase\Collector_Footprint_${RunTimestamp}.json"
    $CollectorProc = Get-Process -Id $PID -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        ArtifactType    = "CollectorFootprint"
        Note            = "Processes/files below are created by the DFIR toolkit itself - exclude them when triaging attacker activity."
        ToolVersion     = $Global:DFIR_ToolVersion
        CaseNumber      = $CaseNumber
        Hostname        = $env:COMPUTERNAME
        StartedAtUTC    = ([DateTime]::UtcNow).ToString("o")
        CollectorPID    = $PID
        StartedFrom     = $(if ($env:DFIR_STARTED_FROM) { $env:DFIR_STARTED_FROM } else { "command line" })
        ParentPID       = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction SilentlyContinue).ParentProcessId
        RunAsUser       = "$env:USERDOMAIN\$env:USERNAME"
        PSVersion       = $PSVersionTable.PSVersion.ToString()
        Host            = $Host.Name
        CommandLine     = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction SilentlyContinue).CommandLine
        ToolkitRoot     = $ToolkitRoot
        OutputPath      = $OutputBase
        ExpectedArtifactPrefixes = @("Collector_Footprint_","Evidence_Manifest_","Evidence_Package_","MasterRun_")
    } | ConvertTo-Json -Depth 4 | Out-File $FootprintFile -Encoding UTF8
    Write-MasterLog "Collector footprint recorded (PID $PID): $FootprintFile"
} catch { Write-MasterLog "Could not write collector footprint: $_" "WARN" }

# AV Exclusion - collection is READ-ONLY by default. Adding a Defender exclusion modifies
# system state, so it is OPT-IN: set $env:DFIR_ADD_AV_EXCLUSION = "1" to auto-add it. Otherwise
# we only print guidance, leaving the target unchanged (preserves forensic integrity).
try {
    $DefStatus = (Get-MpPreference -ErrorAction SilentlyContinue).DisableRealtimeMonitoring
    if (-not $DefStatus) {
        if ($env:DFIR_ADD_AV_EXCLUSION -eq "1") {
            try {
                Add-MpPreference -ExclusionPath $ToolkitRoot -ErrorAction SilentlyContinue
                Write-MasterLog "Defender exclusion added (opt-in via DFIR_ADD_AV_EXCLUSION) - THIS MODIFIED SYSTEM STATE: $ToolkitRoot" "WARN"
            } catch {
                Write-MasterLog "Cannot add Defender exclusion - add manually if scripts blocked" "WARN"
            }
        } else {
            Write-MasterLog "TIP: if AV blocks scripts, set `$env:DFIR_ADD_AV_EXCLUSION='1' (modifies state) or run: Add-MpPreference -ExclusionPath '$ToolkitRoot'"
        }
    }
} catch {}

# Execution plan, from what disappears first to what stays (test\Test-CollectionReport.ps1 checks the order):
#   NIST SP 800-86, 5.2.1.3: connections, login sessions, memory, processes, open files, network settings, time
#   RFC 3227, 2.1: routing table, ARP cache, process table, memory; temporary files; disk; archives
# The first snapshot takes seconds. Copying the memory takes minutes, and connections do not wait for it.
# The recording of live traffic runs near the end: it looks forward in time, so its place loses nothing.
$ExecutionPlan = [ordered]@{
    # -- 1. Connections and sessions, 2. memory --
    "Live_State"    = @("Network\Live_State")
    "RAM_Dump"      = @("Memory\RAM_Dump")
    # -- 3. Running state --
    "Network" = @("Network\Network_Connections","Network\DNS_Cache","Network\ARP_Entries")
    "Execution" = @("Execution\Running_Processes")
    "Memory" = @("Memory\Named_Pipes","Memory\Loaded_DLLs")
    "Network_Advanced" = @("Network_Advanced\Network_Advanced")
    # -- 4. Event logs: files, but Windows overwrites the oldest entries all the time, and the
    # toolkit itself adds some. So the originals are saved before the long part. Part of "-Phase EventLogs".
    "EventLogs_Raw" = @("EventLogs\EventLogs_Raw_Export")
    # -- 5. Disk --
    # First of the disk part, before any shadow copy: everything written later can overwrite deleted files.
    "Deleted_Files" = @("FileSystem_Advanced\Deleted_Files")
    "Pagefile"      = @("Memory\Pagefile_Hiberfil")   # paged memory + hiberfil (RAM-capture fallback)
    # On-disk execution artifacts: copied AFTER the live network state (they don't change in
    # seconds; connections and the DNS cache do). Part of "-Phase Execution".
    "Execution_Artifacts" = @("Execution\Collect_Prefetch","Execution\SRUM_PowerShell_History")
    # -- System baseline and event logs --
    "System" = @("System\System_Info")
    "EventLogs" = @("EventLogs\Security_EventLog","EventLogs\System_EventLog","EventLogs\PowerShell_EventLog")
    # -- Less volatile: disk, registry, persistence and the rest --
    "Persistence" = @("Persistence\Registry_RunKeys","Persistence\Scheduled_Tasks","Persistence\Windows_Services","Persistence\Startup_Folder","Persistence\WMI_Persistence")
    "Registry_Advanced" = @("Registry_Advanced\Registry_Deep_Persistence")
    "DefenseEvasion" = @("DefenseEvasion\Firewall_Rules")
    "Privilege" = @("Privilege\Local_Users_Groups")
    "Credentials" = @("Credentials\Credential_Artifacts")
    "Certificates" = @("Certificates\Certificate_Store")
    "Registry" = @("Registry\Registry_Execution_Artifacts","Registry\Registry_Hive_Export")
    "FileSystem" = @("FileSystem\FileSystem_Artifacts")
    "FileSystem_Advanced" = @("FileSystem_Advanced\MFT_USN_Collection")
    # The original files behind the evidence, from the same shadow copy.
    "Raw_Artifacts" = @("FileSystem_Advanced\Raw_Artifacts")
    # Reads the copies made above (hives, SRUM, $MFT, journal), so it comes after them.
    "Program_History" = @("Execution\Program_History")
    # Recycle Bin, networks, routes, clipboard and per-user program traces.
    "Activity_Traces" = @("FileSystem_Advanced\Activity_Traces")
    "Forensic_Paths" = @("FileSystem_Advanced\Forensic_Paths")
    # Copies of programs that ran, start by themselves or came in recently. Uses the lists made above.
    "Suspect_Files" = @("FileSystem_Advanced\Suspect_Files")
    "USB_Devices" = @("USB_Devices\USB_Device_History")
    "LateralMovement" = @("LateralMovement\Lateral_Movement")
    "ThreatHunting" = @("ThreatHunting\ThreatHunting")
    "Browser" = @("Browser\Browser_Artifacts")
    "Email_Office" = @("Email_Office\Email_Office_Artifacts")
    "WSL_HyperV" = @("WSL_HyperV\WSL_HyperV_Artifacts")
    "TPM_SecureBoot" = @("TPM_SecureBoot\TPM_SecureBoot_BitLocker")
    "WindowsHello" = @("WindowsHello\WindowsHello_ModernAuth")
    "ActiveDirectory" = @("ActiveDirectory\ActiveDirectory_Artifacts")
    "CloudArtifacts" = @("CloudArtifacts\Cloud_Artifacts")
    "Patch_Level"   = @("System\Patch_Level")
    "AV_EDR"        = @("DefenseEvasion\AV_EDR_Status")
    "Scheduled_Task_XML" = @("Persistence\Scheduled_Task_XML")
    "PS_Transcripts"= @("Execution\PS_Transcript_Collection")
    "AppX_UWP"      = @("FileSystem\AppX_UWP_Apps")
    "LSA_Secrets"   = @("Credentials\LSA_Secrets_Metadata")
    "GPO_Cache"     = @("Registry\GPO_Cache_Scripts")
    "Backup_VSS"    = @("FileSystem\Backup_VSS_Deep")
    "Defender_History" = @("DefenseEvasion\Defender_Scan_History")
    "LAPS"          = @("ActiveDirectory\LAPS_Status")
    "Logon_Deep"    = @("Privilege\Logon_Sessions_Deep")
    "IIS_WebShell"  = @("ThreatHunting\IIS_WebShell_Detection")
    "AI_Attack"     = @("ThreatHunting\AI_Attack_Detection")
    "Office365"     = @("Email_Office\Office365_Exchange")
    "NTDS"          = @("FileSystem_Advanced\NTDS_Location")
    "SQL_Server"    = @("Application\SQL_Server_Artifacts")
    "Kerberoasting" = @("ActiveDirectory\Kerberoasting_Evidence")
    "DCSync"        = @("ActiveDirectory\DCSync_Detection")
    "Anti_Forensics"= @("DefenseEvasion\Anti_Forensics")
    # Community attack rules on the event logs copied at the start.
    "Log_Rules"     = @("ThreatHunting\Log_Rules")
    # -- Forward-in-time live capture: runs last --
    "NetCapture"    = @("Network\Network_Packet_Capture")
    # Only with -DiskImage. After everything else: it takes hours, and the live data cannot wait.
    "Disk_Image"    = @("..\Tools\Disk_Image")
}

# Every item goes on the list of the collection report now, so nothing can go missing quietly.
$RunMode = if ($Recollect) { "Missing items again" } elseif ($Phase -ne "All") { "Only: $Phase" } elseif ($Profile -eq "Triage") { "Quick first look" } elseif ($Profile -eq "Everything") { "Everything" } else { "Full" }
$IsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$Collection = New-CollectionReport -BasePath $OutputBase -Case $CaseNumber -Investigator $Investigator -Mode $RunMode -Stamp $RunTimestamp -IsAdmin $IsElevated -Previous $Earlier
foreach ($P in $ExecutionPlan.Keys) { foreach ($F in $ExecutionPlan[$P]) { Add-CollectionItem $Collection $P (Split-Path $F -Leaf) } }

if ($Recollect) {
    foreach ($Name in @($ExecutionPlan.Keys)) {
        $Keep = @($ExecutionPlan[$Name] | Where-Object { $Again -contains (Split-Path $_ -Leaf) })
        if ($Keep.Count) { $ExecutionPlan[$Name] = $Keep } else { $ExecutionPlan.Remove($Name) }
    }
} elseif ($Phase -ne "All") {
    $PhasePlan = [ordered]@{}
    $PhasePlan[$Phase] = $ExecutionPlan[$Phase]
    if ($Phase -eq "Execution") { $PhasePlan["Execution_Artifacts"] = $ExecutionPlan["Execution_Artifacts"] }
    if ($Phase -eq "EventLogs") { $PhasePlan = [ordered]@{ "EventLogs_Raw" = $ExecutionPlan["EventLogs_Raw"]; "EventLogs" = $ExecutionPlan["EventLogs"] } }
    $ExecutionPlan = $PhasePlan
}

# Triage: what an analyst needs first and what disappears first. Leaves out the slow or bulky
# phases (RAM image, pagefile, loaded DLLs, browsers, packet capture). Same order as a full run.
# Of the original files only priority 1. The registry files and $MFT belong to it.
$TriagePhases = @("Live_State","EventLogs_Raw","Memory","Execution","Network","Network_Advanced","Execution_Artifacts",
                  "System","EventLogs","Persistence","Registry","FileSystem_Advanced","Raw_Artifacts","DefenseEvasion","Privilege","AV_EDR","Defender_History",
                  "Logon_Deep","LateralMovement","Anti_Forensics","Log_Rules","Program_History","Activity_Traces","Forensic_Paths","Suspect_Files")
if ($Profile -eq "Triage" -and $Phase -eq "All") {
    foreach ($Name in @($ExecutionPlan.Keys)) {
        if ($TriagePhases -notcontains $Name) { $ExecutionPlan.Remove($Name) }
    }
    $ExecutionPlan["Memory"] = @("Memory\Named_Pipes")
}
if (-not $DiskImage) { if ($ExecutionPlan.Contains("Disk_Image")) { $ExecutionPlan.Remove("Disk_Image") } }
else { $ExecutionPlan["Disk_Image"] = @("..\Tools\Disk_Image") }
$Planned = @($ExecutionPlan.Values | ForEach-Object { $_ } | ForEach-Object { Split-Path $_ -Leaf })
foreach ($I in @($Collection.Items.Values | Where-Object { $Planned -notcontains $_.Id })) {
    $Old = if ($Earlier) { @($Earlier.Items | Where-Object { $_.Id -eq $I.Id }) | Select-Object -First 1 }
    if ($Old -and $Old.Status -ne "Skipped") {
        $I.Status = $Old.Status; $I.Files = $Old.Files; $I.SizeBytes = $Old.SizeBytes; $I.DurationSec = $Old.DurationSec; $I.Attempts = $Old.Attempts
        $I.Artifacts = @($Old.Artifacts); $I.Types = @($Old.Types); $I.Reasons = @($Old.Reasons); $I.From = "first collection"
    } else {
        $Why = if ($I.Id -eq "Disk_Image") { "Not asked for. The collection takes the evidence itself; an image also has the empty space of the disk." }
               elseif ($Old) { @($Old.Reasons)[0].Text } elseif ($Recollect) { "The earlier collection was made before the toolkit had this item." } elseif ($Profile -eq "Triage") { "Not part of the quick first look." } else { "Not asked for: only $Phase was collected." }
        Add-CollectionItem $Collection $I.Phase $I.Id "Skipped" $Why $(if ($I.Id -eq "Disk_Image") { "Add -DiskImage PhysicalDrive0." } else { "Run a full collection." })
    }
}

Save-CollectionProgress $Collection

$Results      = [System.Collections.Generic.List[PSCustomObject]]::new()
$StartTime    = Get-Date
$TotalScripts = 0
foreach ($V in $ExecutionPlan.Values) { $TotalScripts += $V.Count }
$Completed = 0; $Failed = 0; $Skipped = 0

# A click into the console window selects text, and Windows then stops every program that writes there.
$ConsoleMode = $null
try {
    Add-Type -Namespace HawkConsole -Name Native -ErrorAction Stop -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern System.IntPtr GetStdHandle(int n);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool GetConsoleMode(System.IntPtr h, out uint m);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool SetConsoleMode(System.IntPtr h, uint m);
'@
    $Mode = [uint32]0; $ConsoleIn = [HawkConsole.Native]::GetStdHandle(-10)
    if ([HawkConsole.Native]::GetConsoleMode($ConsoleIn, [ref]$Mode)) {
        $ConsoleMode = $Mode
        [void][HawkConsole.Native]::SetConsoleMode($ConsoleIn, [uint32](($Mode -band 0xFFFFFFBFL) -bor 0x80))
    }
} catch { Write-MasterLog "The window can still be paused by a click into it: $($_.Exception.Message)" "WARN" }

# A Windows query that never answers must not hold up everything after it. The report names the step.
$CimSeconds = 180; if ($env:DFIR_QUERY_SECONDS -match '^[1-9]\d{0,4}$') { $CimSeconds = [int]$env:DFIR_QUERY_SECONDS }
$global:PSDefaultParameterValues['Get-CimInstance:OperationTimeoutSec'] = $CimSeconds

# Runs one script and judges it by what it left behind, not only by whether it threw.
function Invoke-CollectionScript([string]$PhaseName, [string]$ScriptName, [string]$ScriptFile) {
    Write-MasterLog "Running: $ScriptName"
    $Step = Start-CollectionStep $Collection $ScriptName; $ErrMsg = $null
    $Extra = @{}; if ($ScriptName -eq "Disk_Image") { $Extra = @{ Source = $DiskImage; OutputPath = "$OutputBase\DiskImage" } }
    try { & $ScriptFile @Extra | Out-Host } catch { $ErrMsg = $_.ToString() }
    $I = Stop-CollectionStep $Collection $Step $ErrMsg
    $Why = @($I.Reasons | Where-Object { $_.Kind -in "fail", "part" } | ForEach-Object { $_.Text }) -join " | "
    switch ($I.Status) {
        "Failed"  { $State = "Failed";  Write-MasterLog "ERROR: $ScriptName -- $Why" "ERROR" }
        "Partly"  { $State = "Partial"; Write-MasterLog "PARTLY: $ScriptName in $($I.DurationSec)s -- $Why" "WARN" }
        default   { $State = "Success"; Write-MasterLog "OK: $ScriptName in $($I.DurationSec)s" "OK" }
    }
    [void]$Results.RemoveAll([Predicate[PSCustomObject]]{ param($x) $x.Script -eq $ScriptName })
    $Results.Add([PSCustomObject]@{ Phase=$PhaseName; Script=$ScriptName; Status=$State; DurationSec=$I.DurationSec; Error=$(if ($Why) { $Why } else { $null }) })
}

# The start window puts this file here when somebody asks to stop. The running step ends first, the rest is
# "not started", and the reports and the evidence list are still written, so nothing is left half done.
$StopFile = "$OutputBase\_stop"; $Stopped = $false
foreach ($PhaseName in $ExecutionPlan.Keys) {
    if ($Stopped) { break }
    Write-MasterLog "--- Phase: $PhaseName ---" "HEAD"
    foreach ($ScriptRelPath in $ExecutionPlan[$PhaseName]) {
        $ScriptName = Split-Path $ScriptRelPath -Leaf
        $ScriptFile = Join-Path $ToolkitRoot ("Scripts\" + $ScriptRelPath + ".ps1")

        if (Test-Path -LiteralPath $StopFile) { $Stopped = $true; Write-MasterLog "Stopped on request before $ScriptName. What is left was not collected." "WARN"; break }
        $ShouldSkip = $false
        foreach ($SkipPattern in $Skip) { if ($ScriptName -match $SkipPattern) { $ShouldSkip = $true; break } }
        if ($ShouldSkip) {
            Write-MasterLog "SKIPPED: $ScriptName" "WARN"
            $Results.Add([PSCustomObject]@{ Phase=$PhaseName; Script=$ScriptName; Status="Skipped"; DurationSec=0; Error=$null })
            Add-CollectionItem $Collection $PhaseName $ScriptName "Skipped" $(if ($ScriptName -eq "RAM_Dump") { "The memory was not asked for in this run." } else { "Left out on request (-Skip)." }) "Collect again with -WithSkipped."
            $Skipped++; continue
        }

        if (-not (Test-Path $ScriptFile)) {
            Write-MasterLog "NOT FOUND: $ScriptFile" "ERROR"
            $Results.Add([PSCustomObject]@{ Phase=$PhaseName; Script=$ScriptName; Status="NotFound"; DurationSec=0; Error="File not found" })
            Add-CollectionItem $Collection $PhaseName $ScriptName "Failed" "This part of the toolkit is missing." "Use a complete copy of the toolkit. Security software may have removed the file."
            $Failed++; continue
        }

        Invoke-CollectionScript $PhaseName $ScriptName $ScriptFile
    }
}

# A second try for what failed for no lasting reason. A missing tool, missing rights or a full disk are left to the analyst.
foreach ($I in @($Collection.Items.Values | Where-Object { -not $Stopped -and (Test-CollectionRetry $_) })) {
    Write-MasterLog "Trying again: $($I.Id)" "WARN"
    $File = @($ExecutionPlan[$I.Phase] | Where-Object { (Split-Path $_ -Leaf) -eq $I.Id }) | Select-Object -First 1
    if ($File) { Invoke-CollectionScript $I.Phase $I.Id (Join-Path $ToolkitRoot "Scripts\$File.ps1") }
}
Remove-Item -LiteralPath $StopFile -Force -ErrorAction SilentlyContinue
$env:DFIR_SECRETS_PASSWORD = $null     # not needed any more
$Completed = @($Results | Where-Object { $_.Status -in "Success", "Partial" }).Count
$Failed    = @($Results | Where-Object { $_.Status -in "Failed", "NotFound" }).Count

# Shadow copies created during the run (Registry_Hive_Export / MFT_USN_Collection): record and remove.
$ShadowsCreated = @("$env:DFIR_SHADOWS_CREATED" -split ';' | Where-Object { $_ } | ForEach-Object {
    [PSCustomObject]@{ Volume = "$($_):"; ShadowId = [Environment]::GetEnvironmentVariable("DFIR_SHADOW_$($_)_ID") } })
if ($ShadowsCreated.Count -and (Test-Path $__DFIRRaw)) {
    Import-Module $__DFIRRaw -Force -ErrorAction SilentlyContinue
    Remove-DfirShadows -LogFile $MasterLog
    Write-MasterLog "Removed $($ShadowsCreated.Count) shadow copy(ies) created for this run: $(($ShadowsCreated | ForEach-Object { "$($_.Volume) $($_.ShadowId)" }) -join ', ')"
}

# Settings of signed-out users were read from loaded copies: unload and delete them.
$UserCoverage = @()
if ($Global:DFIR_UserHives) {
    $UserCoverage = @(Get-DfirUserCoverage)
    $Copies = @($Global:DFIR_UserHives | Where-Object { $_.Mounts.Count }).Count
    $Stuck  = @(Dismount-DfirUserHives -Force)
    if ($Copies) { Write-MasterLog "Unloaded the temporary settings copies of $Copies signed-out user(s)" }
    foreach ($M in $Stuck) { Write-MasterLog "Temporary registry copy HKU\$M could not be unloaded; Windows drops it at the next restart" "WARN" }
    foreach ($C in @($UserCoverage | Where-Object { -not $_.Checked })) { Write-MasterLog "User settings NOT checked: $($C.User) ($($C.Note))" "WARN" }
}

# The collection report. Before the other reports, because they read it, and before the evidence list, so it is sealed.
$CollectionDoc = $null
try {
    $CollectionDoc = Write-CollectionReport $Collection $UserCoverage
    Write-MasterLog "OK: Collection report: $($Collection.Html)" "OK"
} catch { Write-MasterLog "Collection report failed: $_" "ERROR" }

# Correlation
Write-MasterLog "--- Persistence Correlation ---" "HEAD"
$CorrScript = Join-Path $ToolkitRoot "Scripts\Infrastructure\Autoruns_Master_Summary.ps1"
if (Test-Path $CorrScript) {
    try { & $CorrScript; Write-MasterLog "OK: Autoruns_Master_Summary" "OK" }
    catch { Write-MasterLog "ERROR: Autoruns_Master_Summary -- $_" "ERROR" }
}

# Report Generation
if (-not $Recollect -and ($Phase -eq "All" -or $Phase -eq "Reporting")) {
    # User-supplied IOC sweep runs FIRST so the IR report can surface any matches.
    Write-MasterLog "--- User IOC Matching ---" "HEAD"
    $IOCMatchScript = Join-Path $ToolkitRoot "Scripts\Reporting\IOC_Match.ps1"
    if (Test-Path $IOCMatchScript) {
        try { & $IOCMatchScript; Write-MasterLog "OK: User IOC matching complete" "OK" }
        catch { Write-MasterLog "ERROR: IOC matching -- $_" "ERROR" }
    }
    # Cross-artifact attack chains - read by the IR report, so it runs first.
    Write-MasterLog "--- Correlating Artifacts ---" "HEAD"
    $ChainScript = Join-Path $ToolkitRoot "Scripts\Reporting\Correlation_Engine.ps1"
    if (Test-Path $ChainScript) {
        try { & $ChainScript; Write-MasterLog "OK: Correlation complete" "OK" }
        catch { Write-MasterLog "ERROR: Correlation -- $_" "ERROR" }
    }
    Write-MasterLog "--- Generating IR Report ---" "HEAD"
    $ReportScript = Join-Path $ToolkitRoot "Scripts\Reporting\Generate_IR_Report.ps1"
    if (Test-Path $ReportScript) {
        try { & $ReportScript; Write-MasterLog "OK: IR Report generated" "OK" }
        catch { Write-MasterLog "ERROR: Report generation -- $_" "ERROR" }
    }
    Write-MasterLog "--- Building Forensic Timeline ---" "HEAD"
    $TimelineScript = Join-Path $ToolkitRoot "Scripts\Reporting\Timeline_Builder.ps1"
    if (Test-Path $TimelineScript) {
        try { & $TimelineScript; Write-MasterLog "OK: Timeline built" "OK" }
        catch { Write-MasterLog "ERROR: Timeline -- $_" "ERROR" }
    }
    Write-MasterLog "--- IOC Threat Intel Enrichment ---" "HEAD"
    $IOCScript = Join-Path $ToolkitRoot "Scripts\Reporting\IOC_ThreatIntel.ps1"
    if (Test-Path $IOCScript) {
        try { & $IOCScript; Write-MasterLog "OK: IOC enrichment complete" "OK" }
        catch { Write-MasterLog "ERROR: IOC enrichment -- $_" "ERROR" }
    }
}

# Plain-language summary. PowerShell only: a Python found on the investigated machine is not trusted.
$SummaryFile = $null
try {
    Import-Module (Join-Path $ToolkitRoot "Scripts\Infrastructure\Hawk_Analyst.psm1") -Force -ErrorAction Stop
    $SummaryText = Get-HawkSummary $OutputBase
    $SummaryFile = "$OutputBase\SUMMARY_$($CaseNumber -replace '[^\w.\-]', '_').txt"
    $SummaryText -replace "`n", "`r`n" | Out-File $SummaryFile -Encoding UTF8
    Write-MasterLog "OK: Plain-language summary" "OK"
} catch { $SummaryFile = $null; Write-MasterLog "Plain-language summary failed: $_" "WARN" }

# Manifest - hash EVERY evidence file recursively (raw EVTX, registry hives, prefetch, $MFT,
# browser SQLite copies, RAM .raw, .pcap, JSON, reports), not just the JSON. This makes the
# master chain-of-custody complete. Excluded: .hash.json sidecars (derivatives), the manifest
# itself, and the master run log (still being written while we hash).
if ($RunTemp) { $env:TMP = $OutputBase; Remove-Item -LiteralPath $RunTemp -Recurse -Force -ErrorAction SilentlyContinue }
Write-MasterLog "--- Building Evidence Manifest (hashing all raw + structured evidence) ---" "HEAD"
$EvidenceFiles = @(Get-DfirFileTree $BasePath |
    Where-Object { $_.Name -notmatch "\.hash\.json$" -and $_.FullName -ne $ManifestFile -and $_.FullName -ne $MasterLog } |
    ForEach-Object {
        $FH = $null; try { $FH = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } catch {}
        [PSCustomObject]@{
            FileName     = $_.Name
            RelativePath = $_.RelPath
            FullPath     = $_.FullName
            SizeBytes    = $_.Length
            Extension    = $_.Extension
            SHA256       = $FH
            LastModified = $_.LastWriteTimeUtc.ToString("o")
        }
    })

$TotalRuntime  = [math]::Round(((Get-Date) - $StartTime).TotalMinutes, 2)
$TotalSizeCalc = 0; foreach ($F in $EvidenceFiles) { $TotalSizeCalc += $F.SizeBytes }

$Manifest = [PSCustomObject]@{
    ManifestVersion  = "1.0"
    ChainOfCustody   = [PSCustomObject]@{
        CaseNumber=$CaseNumber; Investigator=$Investigator; Hostname=$env:COMPUTERNAME
        Domain=$env:USERDOMAIN; CollectionStart=$StartTime.ToUniversalTime().ToString("o"); CollectionEnd=([DateTime]::UtcNow).ToString("o")
        TimeZone=[System.TimeZoneInfo]::Local.Id; NTPSource=$NTPSource; NTPOffset=$NTPOffset; ToolVersion=$Global:DFIR_ToolVersion
    }
    ExecutionSummary = [PSCustomObject]@{ TotalScripts=$TotalScripts; Completed=$Completed; Failed=$Failed; Skipped=$Skipped; TotalRuntimeMin=$TotalRuntime }
    # Collector footprint on the evidence volume(s): shadow copies this run created (now removed).
    ShadowCopiesCreated = $ShadowsCreated
    UserSettingsChecked = $UserCoverage
    EarlierCollection = $(if ($Earlier) { $Earlier.Folder } else { $null })
    ScriptResults    = $Results
    EvidenceFiles    = $EvidenceFiles
    TotalFilesCount  = $EvidenceFiles.Count
    TotalSizeBytes   = $TotalSizeCalc
}

$Manifest | ConvertTo-Json -Depth 8 | Out-File -FilePath $ManifestFile -Encoding UTF8
try {
    $MH = Get-FileHash $ManifestFile -Algorithm SHA256
    [PSCustomObject]@{ ManifestFile=$ManifestFile; SHA256=$MH.Hash; Generated=([DateTime]::UtcNow).ToString("o") } |
        ConvertTo-Json | Out-File "$ManifestFile.hash.json" -Encoding UTF8
    Write-MasterLog "Manifest SHA256: $($MH.Hash)"
} catch {}

# Sealed evidence package - bundle the whole collection into one hashed .zip for clean
# chain-of-custody handoff. Very large raw captures (RAM images, big pcaps) are referenced but
# NOT embedded (they are already hashed individually in the manifest) to keep packaging fast.
# Opt out with DFIR_PACKAGE=0; tune the per-file size ceiling with DFIR_PACKAGE_MAXMB.
$PackagePath = $null
if ($env:DFIR_PACKAGE -ne "0") {
    Write-MasterLog "--- Sealing Evidence Package ---" "HEAD"
    $MaxMB = if ($env:DFIR_PACKAGE_MAXMB) { [int]$env:DFIR_PACKAGE_MAXMB } else { 1024 }
    $PackagePath = "$OutputBase\Evidence_Package_${env:COMPUTERNAME}_${RunTimestamp}.zip"
    $Excluded = [System.Collections.Generic.List[object]]::new()
    try {
        # BOTH assemblies: ZipArchiveMode lives in System.IO.Compression. Loading only .FileSystem
        # worked only when an earlier script happened to load it, so e.g. "-Phase EventLogs"
        # silently produced no package.
        Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        if (Test-Path $PackagePath) { Remove-Item $PackagePath -Force }
        $Zip = [System.IO.Compression.ZipFile]::Open($PackagePath, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            # Enumerate BEFORE adding entries (the package itself lives under OutputBase).
            @(Get-DfirFileTree $OutputBase) | Where-Object {
                $_.FullName -ne $PackagePath -and $_.FullName -ne $MasterLog -and $_.Name -notlike "Evidence_Package_*.zip*"
            } | ForEach-Object {
                if ($_.Length -gt ($MaxMB * 1MB)) {
                    $Excluded.Add([PSCustomObject]@{ File=$_.FullName; SizeMB=[math]::Round($_.Length/1MB,1) })
                } else {
                    $Rel = $_.RelPath -replace '\\', '/'   # ZIP spec: '/' separators
                    try { [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($Zip, $_.FullName, $Rel) } catch {}
                }
            }
        } finally { $Zip.Dispose() }
        $ZH = (Get-FileHash $PackagePath -Algorithm SHA256).Hash
        [PSCustomObject]@{
            Package=$PackagePath; SHA256=$ZH; Generated=([DateTime]::UtcNow).ToString("o"); CaseNumber=$CaseNumber
            EmbeddedMaxMBPerFile=$MaxMB
            ReferencedNotEmbedded=$Excluded   # large raw captures - hashed individually in the manifest
        } | ConvertTo-Json -Depth 4 | Out-File "$PackagePath.sha256.json" -Encoding UTF8
        Write-MasterLog "Sealed evidence package: $PackagePath (SHA256: $ZH)" "OK"
        if ($Excluded.Count -gt 0) { Write-MasterLog "$($Excluded.Count) large file(s) referenced but not embedded (>$MaxMB MB) - hashed in manifest" "WARN" }
    } catch { Write-MasterLog "Evidence packaging failed: $_" "WARN"; $PackagePath = $null }
}

# Viewer - the page to look at everything that was collected. Last of all: the evidence is listed, hashed and
# packed by now, and the viewer only reads it. A problem here is no problem of the collection.
$Viewer = $null
$Builder = Join-Path $PSScriptRoot 'Build-Viewer.ps1'
if (-not $NoViewer -and $env:DFIR_VIEWER -ne '0' -and (Test-Path -LiteralPath $Builder)) {
    Write-MasterLog "--- Building the viewer ---" "HEAD"
    try {
        $Free = try { (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($OutputBase))).AvailableFreeSpace } catch { [long]::MaxValue }
        if ($Free -lt 1GB) { throw 'less than 1 GB is free on the evidence drive' }
        # A process of its own, so that its memory and any fault end with it.
        $ViewerRun = New-Object Diagnostics.ProcessStartInfo "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Builder`" `"$($OutputBase.TrimEnd('\'))`""
        $ViewerRun.UseShellExecute = $false
        [void]$ViewerRun.EnvironmentVariables.Remove('DFIR_SECRETS_PASSWORD')
        $ViewerJob = [Diagnostics.Process]::Start($ViewerRun)
        $Limit = 30; if ($env:DFIR_VIEWER_MINUTES -match '^\d{1,4}$') { $Limit = [int]$env:DFIR_VIEWER_MINUTES }
        if (-not $ViewerJob.WaitForExit($Limit * 60000)) {
            $ViewerJob.Kill(); $ViewerJob.WaitForExit()
            Remove-Item -LiteralPath "$OutputBase\Hawk_View" -Recurse -Force -ErrorAction SilentlyContinue
            throw "it was stopped after $Limit minutes"
        }
        if ($ViewerJob.ExitCode -ne 0 -or -not (Test-Path -LiteralPath "$OutputBase\OPEN-RESULT.html")) { throw 'the reason is above' }
        $Viewer = "$OutputBase\OPEN-RESULT.html"
        Write-MasterLog "Viewer: $Viewer (made from the sealed evidence, not part of it)" "OK"
    } catch { Write-MasterLog "The viewer was not built: $($_.Exception.Message). The evidence is complete without it. On your own computer: .\Build-Viewer.ps1 <this folder>" "WARN" }
}

# Summary
Write-Host ""
Write-Host "+==============================================================+" -ForegroundColor Magenta
Write-Host "|                   COLLECTION COMPLETE                       |" -ForegroundColor Magenta
Write-Host "+==============================================================+" -ForegroundColor Magenta
Write-Host "  Case Number   : $CaseNumber"    -ForegroundColor Cyan
Write-Host "  Investigator  : $Investigator"  -ForegroundColor Cyan
Write-Host "  Runtime       : $TotalRuntime minutes" -ForegroundColor Cyan
if ($CollectionDoc) { Show-CollectionReport $CollectionDoc }
else { Write-Host "  Scripts       : $Completed OK | $Failed Failed | $Skipped Skipped" -ForegroundColor Cyan }
Write-Host "  Evidence Files: $($EvidenceFiles.Count)" -ForegroundColor Cyan
Write-Host "  Total Size    : $([math]::Round($TotalSizeCalc/1MB,2)) MB" -ForegroundColor Cyan
Write-Host "  Output Path   : $OutputBase"      -ForegroundColor Green
Write-Host "  Manifest      : $ManifestFile"  -ForegroundColor Green
if ($PackagePath) { Write-Host "  Evidence Zip  : $PackagePath" -ForegroundColor Green }
Write-Host "  Master Log    : $MasterLog"     -ForegroundColor Green
if ($CollectionDoc) { Write-Host "  Read first    : $($Collection.Html)" -ForegroundColor Green }
if ($Viewer) { Write-Host "  See everything: $Viewer  (best on your own PC)" -ForegroundColor Green }
if ($SummaryFile) {
    Write-Host "  Then          : $SummaryFile" -ForegroundColor Green
    Write-Host "  On your own PC: .\hawk.ps1 summary | ask | compare | platform | ui" -ForegroundColor Cyan
}
Write-Host ""

Write-MasterLog "=== COMPLETE | $Completed OK | $Failed Failed | Runtime: ${TotalRuntime}m | Files: $($EvidenceFiles.Count) ===" "HEAD"

$ExitCode = if ($env:DFIR_PACKAGE -ne "0" -and -not $PackagePath) { 3 } elseif ($Failed -gt 0 -or $Stopped) { 2 } else { 0 }
Write-MasterLog "Exit code: $ExitCode (0 complete, 2 partial, 3 packaging failed)"
$global:PSDefaultParameterValues.Remove('Get-CimInstance:OperationTimeoutSec')
if ($null -ne $ConsoleMode) { [void][HawkConsole.Native]::SetConsoleMode($ConsoleIn, ($ConsoleMode -bor 0x80)) }
exit $ExitCode
