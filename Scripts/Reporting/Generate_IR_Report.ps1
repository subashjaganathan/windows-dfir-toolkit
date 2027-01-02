#Requires -Version 5.1
<#
.SYNOPSIS
    Generates a professional HTML incident response report.
.DESCRIPTION
    Reads all JSON evidence files and produces a detailed
    professional HTML report with full findings, risk scoring,
    MITRE ATT&CK mapping, IOC extraction, and chain of custody.
.STANDARDS
    NIST SP 800-61 Rev. 3, MITRE ATT&CK v20.1
.VERSION
    1.0
#>
Set-StrictMode -Off
$ErrorActionPreference = "Continue"


# --- Shared toolkit module: single source of truth for version + base paths ---
$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.0' }

$Timestamp    = Get-Date -Format "yyyyMMdd_HHmmss"
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { "C:\IR_Collection" }
$CaseInfo  = Get-DfirCaseInfo $BasePath
$Hostname  = $CaseInfo.SafeHost
$CaseNum   = $CaseInfo.CaseNumber
$Investigator = $CaseInfo.Investigator
$ReportDir    = "$BasePath\Report_${Timestamp}"
New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null

$LogFile    = "$BasePath\Report_Execution.log"
$HTMLFile   = "$ReportDir\IR_Report_${Hostname}_${Timestamp}.html"
$TextReport = "$ReportDir\IR_Summary_${Hostname}_${Timestamp}.txt"
$IOCJson    = "$ReportDir\IOC_${Hostname}_${Timestamp}.json"
$IOCCsv     = "$ReportDir\IOC_${Hostname}_${Timestamp}.csv"

function Write-Log { param([string]$M,[string]$L="INFO") Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Report generation started | Case: $CaseNum | Investigator: $Investigator"

# Load Evidence
Write-Host "[*] Loading evidence files from $BasePath ..." -ForegroundColor Cyan
$EvidenceFiles = @(Get-ChildItem $BasePath -Filter "*.json" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notmatch '\.hash\.json$|^(Evidence|IR_Report|IOC|Risk_Findings|Timeline)_' })

$Evidence = [ordered]@{}
foreach ($F in $EvidenceFiles) {
    try {
        $Data = Get-Content $F.FullName -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
        if ($Data -and $Data.ArtifactType) { $Evidence[$Data.ArtifactType] = $Data }
    } catch {}
}
Write-Log "Loaded $($Evidence.Count) artifact types"
Write-Host "[*] Loaded $($Evidence.Count) artifact types" -ForegroundColor Cyan

function HtmlEnc { param($s) if ($null -eq $s) { return "" } [System.Net.WebUtility]::HtmlEncode([string]$s) }
function Get-Safe { param($V, $Default="-") if ($null -ne $V -and $V.ToString() -ne "") { $V.ToString() } else { $Default } }
function Get-SafeCount { param($O) if ($null -eq $O) { return 0 } if ($O -is [System.Collections.ICollection] -or $O -is [array]) { return $O.Count } return 1 }

# Load all evidence objects
$SysInfo   = $Evidence["SystemInformation"]
$ProcData  = $Evidence["RunningProcesses"]
$NetData   = $Evidence["NetworkConnections"]
$SvcData   = $Evidence["WindowsServices"]
$RegRun    = $Evidence["RegistryRunKeys"]
$Tasks     = $Evidence["ScheduledTasks"]
$TasksXML  = $Evidence["ScheduledTaskXML"]
$WMIPers   = $Evidence["WMIPersistence"]
$THData    = $Evidence["ThreatHunting"]
$DeepPers  = $Evidence["Registry_Deep_Persistence"]
$CredData  = $Evidence["CredentialArtifacts"]
$USBData   = $Evidence["USB_Device_Driver_WER"]
$CertData  = $Evidence["CertificateStore"]
$PipeData  = $Evidence["NamedPipes"]
$DLLData   = $Evidence["LoadedDLLs"]
$UserData  = $Evidence["LocalUsersAndGroups"]
$DNSData   = $Evidence["DNSCache"]
$FirewallD = $Evidence["FirewallRules"]
$LMData    = $Evidence["LateralMovement"]
$PSLog     = $Evidence["PowerShellEventLog"]
$SecLog    = $Evidence["SecurityEventLog"]
$DefData   = $Evidence["Defender_Scan_History"]
$AVData    = $Evidence["AV_EDR_Status"]
$BrowData  = $Evidence["BrowserArtifacts"]
$CloudData = $Evidence["CloudServiceArtifacts"]
$LAPSData  = $Evidence["LAPS_Status"]
$LogonData = $Evidence["Logon_Sessions_Deep"]
$KerbData  = $Evidence["Kerberoasting_Evidence"]
$DCSData   = $Evidence["DCSync_Detection"]
$WebShell  = $Evidence["IIS_WebShell_Detection"]
$PatchData = $Evidence["PatchLevel"]
$RAMData   = $Evidence["RAMDump"]
$NetCapt   = $Evidence["NetworkPacketCapture"]
$AppXData  = $Evidence["AppX_UWP_Apps"]
$StartData = $Evidence["StartupFolder"]
$RegExec   = $Evidence["RegistryExecutionArtifacts"]
$WSLData   = $Evidence["WSL_HyperV_Virtualization"]
$TPMData   = $Evidence["TPM_SecureBoot_BitLocker"]
$ADData    = $Evidence["ActiveDirectory_DomainArtifacts"]
$AFData    = $Evidence["AntiForensics"]
$IOCMatch  = $Evidence["IOC_Matches"]
$CorrData  = $Evidence["CorrelationFindings"]   # Correlation_Engine.ps1: cross-artifact attack chains

# --- "Not collected" is not "nothing found" ------------------------------------------------
# A number is shown only when the evidence behind it was collected. Counts stay 0 inside the
# script (they feed the scores), but the reader never sees that 0 for missing evidence.
$NoData = "Not collected"
# Without administrator rights Windows refuses the Security log: "0 records" then means "not readable".
$NoAdmin  = @($Evidence.Values | Where-Object { $_.ChainOfCustody.IsAdmin -eq $false }).Count -gt 0
$NeedLog  = @{ SecurityEventLog = 'EventCount'; Logon_Sessions_Deep = 'LogonCount'; Kerberoasting_Evidence = 'KerberoastCandidateCount'; DCSync_Detection = 'DCSyncCandidateCount' }
function Test-Have { param([string[]]$Types)
    foreach ($x in $Types) {
        if (-not $Evidence.Contains($x) -or "$($Evidence[$x].Status)" -eq "Skipped") { continue }
        if ($NoAdmin -and $NeedLog[$x] -and -not $Evidence[$x].($NeedLog[$x])) { continue }
        return $true
    }
    return $false }
function Show { param($Value, [string[]]$Types) if ((Test-Have $Types) -and $null -ne $Value -and "$Value" -ne "") { "$Value" } else { $NoData } }
# One tile of the key figures.
function Get-Stat { param($Value, [string[]]$Types, [string]$Label, [string]$Class = '')
    $v = Show $Value $Types
    if ($v -eq $NoData) { "<div class='stat na'><div class='num'>$NoData</div><div class='lbl'>$Label</div></div>" }
    else { "<div class='stat $Class'><div class='num'>$v</div><div class='lbl'>$Label</div></div>" } }
# Badge of a report section: grey "not collected" instead of a green zero.
function Get-SectionBadge { param([string[]]$Types, [string]$Text, [bool]$Bad = $false, [string]$Good = '')
    if (-not (Test-Have $Types)) { return "<span class='badge badge-none'>not collected</span>" }
    "<span class='badge $(if ($Bad) { 'badge-red' } else { $Good })'>$Text</span>" }
# Empty table: say whether nothing was found or nobody looked.
function Get-EmptyRow { param([int]$Cols, [string[]]$Types, [string]$None)
    if (Test-Have $Types) { "<tr><td colspan='$Cols' style='padding:16px;text-align:center;color:#6b7280'>$None</td></tr>" }
    else { "<tr><td colspan='$Cols' style='padding:16px;text-align:center;color:#92400e;background:#fffbeb'><b>Not collected.</b> This evidence is not part of this case, so nothing can be said about it.</td></tr>" } }

Write-Host "[*] Extracting metrics..." -ForegroundColor Cyan

# System metrics
$OSCaption  = try { $SysInfo.System.OSCaption }    catch { "Unknown" }
$OSBuild    = try { $SysInfo.System.OSBuildNumber }   catch { "Unknown" }
$LastBoot   = try { $SysInfo.System.LastBootTime }  catch { "Unknown" }
$UptimeDays = try { $SysInfo.System.UptimeDays }    catch { "Unknown" }
$DomainName = try { $SysInfo.Domain.Domain }    catch { "Unknown" }
$DomainRole = try { $SysInfo.Domain.DomainRole }    catch { "Unknown" }
$TotalRAM   = if ($SysInfo.System.TotalRAMGB) { "$($SysInfo.System.TotalRAMGB) GB" } else { $NoData }
$CPU        = try { $SysInfo.System.CPUName }     catch { "Unknown" }
$TimeZone   = try { $SysInfo.System.Timezone }      catch { "Unknown" }

# The collectors record facts, not verdicts: rate programs here, the same way as the timeline.
foreach ($x in @($ProcData.Data | Where-Object { $_ })) { $x | Add-Member IsSuspicious (Test-DfirOddProgram "$($x.ExecutablePath)" "$($x.SignatureStatus)") -Force }
foreach ($x in @($SvcData.Data | Where-Object { $_ }))  { $x | Add-Member IsSuspicious (Test-DfirOddProgram "$($x.BinaryPath)" "$($x.SignatureStatus)") -Force }

# Process
$TotalProcs    = if ($ProcData) { $ProcData.ProcessCount } else { 0 }
$SuspProcs     = if ($ProcData) { @($ProcData.Data | Where-Object { $_.IsSuspicious }).Count } else { 0 }
# Only genuinely-unsigned states count. "Executable Not Found"/"UnknownError"/"Access Denied"
# mean the path was unreadable (protected/system processes, symlinked tools) - not unsigned -
# and previously inflated this to the hundreds on a clean host.
$RealUnsigned = @("NotSigned","HashMismatch","NotTrusted")
$UnsignedProcs = if ($ProcData) { @($ProcData.Data | Where-Object { $_.SignatureStatus -in $RealUnsigned }).Count } else { 0 }

# Network
$TotalConns = if ($NetData) { $NetData.ConnectionCount } else { 0 }
$ExtConns   = if ($NetData) { @($NetData.Data | Where-Object { $_.RemoteAddress -and $_.RemoteAddress -notmatch "^(0\.0\.0\.0|127\.|::1|^$)" -and $_.State -eq "Established" }).Count } else { 0 }
$SuspConns  = @($CorrData.Findings | Where-Object { $_.RuleId -eq 'C2' }).Count   # scored below as correlated findings

# Services
$TotalSvcs    = if ($SvcData) { $SvcData.ServiceCount } else { 0 }
$UnsignedSvcs = if ($SvcData) { @($SvcData.Data | Where-Object { $_.SignatureStatus -in @("NotSigned","HashMismatch","NotTrusted") }).Count } else { 0 }
$SuspSvcs     = if ($SvcData) { @($SvcData.Data | Where-Object { $_.IsSuspicious }).Count } else { 0 }

# Persistence
$RunKeyCount  = if ($RegRun)  { $RegRun.EntryCount }    else { 0 }
$TaskCount    = if ($Tasks)   { $Tasks.TaskCount }       else { 0 }
$SuspTasks    = if ($TasksXML){ $TasksXML.SuspiciousCount } else { 0 }
$WMISubCount  = if ($WMIPers) { $WMIPers.EntryCount }   else { 0 }
$StartupCount = if ($StartData){ $StartData.EntryCount } else { 0 }

# Threat indicators
$COMHijacks   = if ($THData)  { Get-SafeCount $THData.COMHijackCandidates } else { 0 }
$LOLBASHits   = if ($THData)  { Get-SafeCount $THData.LOLBASHits } else { 0 }
$DefExclCount = if ($THData)  { (Get-SafeCount $THData.DefenderExclusions.ExclusionPath) + (Get-SafeCount $THData.DefenderExclusions.ExclusionProcess) } else { 0 }
$UACDisabled  = if ($THData)  { $THData.UACConfig.UACDisabled } else { $false }
# Backups destroyed (classic ransomware preparation)
$BackupKills   = @($Evidence["Backup_VSS_Deep"].VSSDeletionCommands | Where-Object { $_ }).Count
# Anti-forensics
$LogClears    = if ($AFData) { Get-SafeCount $AFData.LogClearing } else { 0 }
$AFHigh       = if ($AFData) { [int]$AFData.HighFindings } else { 0 }
$AFMed        = if ($AFData) { [int]$AFData.MediumFindings } else { 0 }
# Defender being off shows up in several places. It is one problem and is counted once, below.
$DefTamper    = @($AFData.Findings | Where-Object { $_ -and $_.Category -eq 'DefenderTamper' })
$AFMed        = [Math]::Max(0, $AFMed - @($DefTamper | Where-Object Severity -eq 'MEDIUM').Count)
$AFHighOther  = [Math]::Max(0, $AFHigh - $LogClears - @($DefTamper | Where-Object Severity -eq 'HIGH').Count)   # HighFindings includes log-clear events
# User-supplied IOC matches
$IOCHitCount  = if ($IOCMatch) { [int]$IOCMatch.MatchCount } else { 0 }
$IOCHitInd    = if ($IOCMatch) { [int]$IOCMatch.MatchedIndicators } else { 0 }
$CritPers     = if ($DeepPers){ $DeepPers.CriticalFindings } else { 0 }
$HighPers     = if ($DeepPers){ $DeepPers.HighFindings }     else { 0 }

# Credentials
$WDigest       = try { $CredData.LSASSProtection.WDigestEnabled } catch { $null }
$WDigestRisk   = ($WDigest -eq 1)
# 1 = on with firmware lock, 2 = on without it. $null = not known, which is not "off".
$PPL           = $CredData.LSASSProtection.RunAsPPL
$LSASSKnown    = [bool]$CredData.LSASSProtection
$LSASSProtected= $PPL -in 1, 2
$CredMgrCount  = if ($CredData) { Get-SafeCount $CredData.CredentialManager } else { 0 }
$DPAPIKeys     = try { @($CredData.DPAPIKeyFiles | Where-Object { $_ }).Count } catch { 0 }

# USB and hardware
$USBCount     = if ($USBData) { Get-SafeCount $USBData.USBStorHistory } else { 0 }
$UnsignedDrvs = try { $USBData.UnsignedRunningDrivers } catch { 0 }
$WERCount     = if ($USBData) { Get-SafeCount $USBData.WERCrashReports } else { 0 }
$TotalDrivers = try { @($USBData.KernelDrivers | Where-Object { $_ }).Count } catch { 0 }

# Certs
$RogueCerts  = try { $CertData.RogueRootCount } catch { 0 }
$TotalCerts  = try { $CertData.TotalCerts } catch { 0 }

# Pipes / DLLs
$SuspPipes   = try { $PipeData.SuspiciousCount } catch { 0 }
$TotalPipes  = try { $PipeData.TotalPipes } catch { 0 }
$SuspDLLs    = try { $DLLData.SuspiciousCount } catch { 0 }
$TotalDLLs   = try { $DLLData.TotalEntries } catch { 0 }

# Network / Lateral
$SMBSessions  = if ($LMData) { Get-SafeCount $LMData.SMBSessions } else { 0 }
$OpenShares   = if ($LMData) { Get-SafeCount $LMData.NetworkShares } else { 0 }
$FWRuleCount  = try { $FirewallD.RuleCount } catch { 0 }
$WiFiCount    = try { $Evidence["Network_Advanced"].WiFiCount } catch { 0 }

# Event logs
$SecEvents    = try { $SecLog.EventCount } catch { 0 }
$SuspPS       = try { $PSLog.SuspiciousCount } catch { 0 }
$PSBlocks     = try { @($PSLog.ScriptBlockEvents | Where-Object { $_ }).Count } catch { 0 }

# Defender
$DefDetections = try { $DefData.TotalDetections } catch { 0 }
$DefCritical   = try { $DefData.CriticalDetections } catch { 0 }
$DefDisabled   = try { $DefData.DefenderDisabledEvents } catch { 0 }

# Active users
$LocalUsers   = if ($UserData) { Get-SafeCount $UserData.Users } else { 0 }
$AdminUsers   = if ($UserData) { @($UserData.Users | Where-Object { $_.IsAdmin }).Count } else { 0 }

# Logon
$TotalLogons  = try { $LogonData.LogonCount } catch { 0 }
$FailedLogons = try { $LogonData.FailedLogonCount } catch { 0 }
# The Security log alone also holds the failed logons.
if (-not $LogonData -and $SecLog) { $FailedLogons = @($SecLog.Data | Where-Object { $_.EventID -eq 4625 }).Count }
$BruteForce   = try { $LogonData.BruteForceIPCount } catch { 0 }

# Kerberoasting / DCSync
$KerbCandidates = try { $KerbData.KerberoastCandidateCount } catch { 0 }
$DCSyncCands    = try { $DCSData.DCSyncCandidateCount } catch { 0 }
$WebShellCount  = try { $WebShell.SuspectedShellCount } catch { 0 }

# Patch
$PatchCount   = try { $PatchData.HotfixCount } catch { 0 }
$PendingPatch = try { $PatchData.PendingCount } catch { 0 }
$CritPatch    = try { $PatchData.CriticalPending } catch { 0 }

# TPM / Secure Boot
$TPMPresent    = try { $TPMData.TPM.TpmPresent } catch { "Unknown" }
$SecureBootOn  = try { $TPMData.SecureBoot.SecureBootEnabled } catch { "Unknown" }
$BitLockerCount= try { @($TPMData.BitLocker | Where-Object { $_ }).Count } catch { 0 }

# RAM / Network capture
$RAMSize    = if ($RAMData.DumpResult.SizeGB) { "$($RAMData.DumpResult.SizeGB) GB" } else { $NoData }
$RAMHash    = try { $RAMData.DumpResult.SHA256.Substring(0,16) + "..." } catch { "-" }
$CaptureETL = if ($NetCapt.ETLSizeMB) { "$($NetCapt.ETLSizeMB) MB" } else { $NoData }

# -- Collection Coverage ------------------------------------------------------
# Compare the full catalog of artifacts the toolkit can collect against what actually
# landed in this evidence set, so the report shows what was collected vs missed.
Write-Host "[*] Computing collection coverage..." -ForegroundColor Cyan
$ArtifactCatalog = @(
    @{T=@("DeletedFiles");                  N="Deleted Files";                C="File System"}
    @{T=@("RawArtifacts");                  N="Original Files";               C="File System"}
    @{T=@("ForensicPaths");                 N="Forensic Paths";               C="File System"}
    @{T=@("SystemInformation");             N="System Info";                  C="System"}
    @{T=@("PatchLevel");                    N="Patch Level";                  C="System"}
    @{T=@("TPM_SecureBoot_BitLocker");      N="TPM / Secure Boot / BitLocker";C="System"}
    @{T=@("ARPEntries");                    N="ARP Cache";                    C="Network"}
    @{T=@("DNSCache");                      N="DNS Cache";                    C="Network"}
    @{T=@("NetworkConnections");            N="Network Connections";          C="Network"}
    @{T=@("NetworkPacketCapture");          N="Packet Capture";               C="Network"}
    @{T=@("Network_Advanced");              N="Network (Advanced)";           C="Network"}
    @{T=@("SecurityEventLog");              N="Security Event Log";           C="Event Logs"}
    @{T=@("SystemApplicationEventLog");     N="System / App Event Log";       C="Event Logs"}
    @{T=@("PowerShellEventLog");            N="PowerShell Event Log";         C="Event Logs"}
    @{T=@("RawEventLogExport");             N="Raw EVTX Export";              C="Event Logs"}
    @{T=@("RunningProcesses");              N="Running Processes";            C="Execution"}
    @{T=@("PrefetchFiles");                 N="Prefetch";                     C="Execution"}
    @{T=@("ExecutionHistory");              N="SRUM / Exec History";          C="Execution"}
    @{T=@("ActivityTraces");                N="Recycle Bin and Activity";     C="Execution"}
    @{T=@("ProgramHistory");                N="Program and File History";     C="Execution"}
    @{T=@("PSTranscriptCollection");        N="PowerShell Transcripts";       C="Execution"}
    @{T=@("RegistryRunKeys");               N="Registry Run Keys";            C="Persistence"}
    @{T=@("ScheduledTasks");                N="Scheduled Tasks";              C="Persistence"}
    @{T=@("ScheduledTaskXML");              N="Scheduled Tasks (XML)";        C="Persistence"}
    @{T=@("WindowsServices");               N="Windows Services";             C="Persistence"}
    @{T=@("StartupFolder");                 N="Startup Folder";               C="Persistence"}
    @{T=@("WMIPersistence");                N="WMI Persistence";              C="Persistence"}
    @{T=@("AutorunsPersistenceSummary");    N="Autoruns Summary";             C="Persistence"}
    @{T=@("RegistryExecutionArtifacts");    N="Registry Execution (BAM/UserAssist)"; C="Registry"}
    @{T=@("RegistryHiveExport");            N="Registry Hive Export";         C="Registry"}
    @{T=@("Registry_Deep_Persistence");     N="Deep Registry Persistence";    C="Registry"}
    @{T=@("GPO_Cache_Scripts");             N="GPO Cached Scripts";           C="Registry"}
    @{T=@("CredentialArtifacts");           N="Credential Artifacts";         C="Credentials"}
    @{T=@("LSA_Secrets_Metadata");          N="LSA Secrets (metadata)";       C="Credentials"}
    @{T=@("AV_EDR_Status");                 N="AV / EDR Status";              C="Defense Evasion"}
    @{T=@("Defender_Scan_History");         N="Defender Scan History";        C="Defense Evasion"}
    @{T=@("FirewallRules");                 N="Firewall Rules";               C="Defense Evasion"}
    @{T=@("AntiForensics");                 N="Anti-Forensics";               C="Defense Evasion"}
    @{T=@("LocalUsersAndGroups");           N="Local Users & Groups";         C="Privilege"}
    @{T=@("Logon_Sessions_Deep");           N="Logon Sessions";               C="Privilege"}
    @{T=@("LateralMovement");               N="Lateral Movement";             C="Lateral Movement"}
    @{T=@("ThreatHunting");                 N="Threat Hunting";               C="Threat Hunting"}
    @{T=@("IIS_WebShell_Detection");        N="IIS Web Shells";               C="Threat Hunting"}
    @{T=@("LogRuleFindings");               N="Community Log Rules";          C="Threat Hunting"}
    @{T=@("AI_Attack_Detection");           N="AI Attack Detection";          C="Threat Hunting"}
    @{T=@("BrowserArtifacts","WebServerLogs"); N="Browser / Web Server";      C="Browser"}
    @{T=@("NamedPipes");                    N="Named Pipes";                  C="Memory"}
    @{T=@("LoadedDLLs");                    N="Loaded DLLs";                  C="Memory"}
    @{T=@("RAMDump");                       N="RAM Dump";                     C="Memory"}
    @{T=@("FileSystemArtifacts");           N="File System Artifacts";        C="File System"}
    @{T=@("AppX_UWP_Apps");                 N="AppX / UWP Apps";              C="File System"}
    @{T=@("Backup_VSS_Deep");               N="VSS Backups";                  C="File System"}
    @{T=@("MFT_USNJournal_LogFile");        N="MFT / USN / LogFile";          C="File System"}
    @{T=@("USB_Device_Driver_WER");         N="USB / Driver / WER";           C="USB Devices"}
    @{T=@("CertificateStore");              N="Certificate Store";            C="Certificates"}
    @{T=@("Email_Office_Artifacts");        N="Email / Office Artifacts";     C="Email / Office"}
    @{T=@("Office365_Exchange");            N="Office 365 / Exchange";        C="Email / Office"}
    @{T=@("CloudServiceArtifacts");         N="Cloud Artifacts";              C="Cloud"}
    @{T=@("ActiveDirectory_DomainArtifacts");N="AD Domain Artifacts";         C="Active Directory"}
    @{T=@("LAPS_Status");                   N="LAPS Status";                  C="Active Directory"}
    @{T=@("Kerberoasting_Evidence");        N="Kerberoasting";                C="Active Directory"}
    @{T=@("DCSync_Detection");              N="DCSync";                       C="Active Directory"}
    @{T=@("NTDS_Location");                 N="NTDS Location";                C="Active Directory"}
    @{T=@("SQL_Server_Artifacts");          N="SQL Server";                   C="Application"}
    @{T=@("WindowsHello_ModernAuth");       N="Windows Hello / Modern Auth";  C="Accounts"}
    @{T=@("WSL_HyperV_Virtualization");     N="WSL / Hyper-V";                C="Virtualization"}
)
# Determine whether a collected artifact actually contains records (vs ran-but-empty).
# Returns $true if a count field is present and 0, else $false (config/state artifacts with
# no countable list are treated as having content).
function Test-ArtifactEmpty { param($obj)
    if (-not $obj) { return $false }
    $countFields = @('EventCount','ProcessCount','ConnectionCount','ServiceCount','TaskCount','TotalTasks',
        'RuleCount','EntryCount','TotalEntries','HotfixCount','USBCount','TotalDetections','TotalFilesScanned',
        'TotalFindings','LogonCount','RecordCount')
    foreach ($p in $countFields) {
        if (($obj.PSObject.Properties.Name -contains $p) -and ($null -ne $obj.$p)) { return ([int]$obj.$p -eq 0) }
    }
    foreach ($p in @('Data','Findings','PersistenceFindings','Records','Entries')) {
        if (($obj.PSObject.Properties.Name -contains $p) -and ($null -ne $obj.$p)) { return (@($obj.$p).Count -eq 0) }
    }
    return $false   # no countable field - assume this is a state/config artifact with content
}

$CovRows = foreach ($a in $ArtifactCatalog) {
    $present = $null
    foreach ($t in $a.T) { if ($Evidence.Contains($t)) { $present = $Evidence[$t]; break } }
    if (-not $present)                          { $status="Missing";   $empty=$false }
    elseif ("$($present.Status)" -eq "Skipped") { $status="Skipped";   $empty=$false }
    else                                        { $status="Collected"; $empty=(Test-ArtifactEmpty $present) }
    [PSCustomObject]@{ Name=$a.N; Cat=$a.C; Status=$status; Empty=$empty }
}
# The collection report judged each item by what it left behind. A file alone does not mean success:
# a failed memory copy also writes one. So its word counts more than the presence of a file.
if ($Evidence.Contains('CollectionReport')) {
    foreach ($row in $CovRows) {
        $types = @(($ArtifactCatalog | Where-Object { $_.N -eq $row.Name } | Select-Object -First 1).T)
        $it = @($Evidence['CollectionReport'].Items | Where-Object { @($_.Types | Where-Object { $_ -in $types }).Count })
        if (-not $it.Count) { continue }
        $why = (@($it[0].Reasons | Where-Object { $_.Kind -in 'fail', 'part', 'here' } | ForEach-Object { $_.Text }) -join ' ')
        $row | Add-Member Why $why -Force
        switch ("$($it[0].Status)") {
            'Failed'     { $row.Status = 'Missing' }
            'NotStarted' { $row.Status = 'Missing' }
            'Skipped'    { $row.Status = 'Skipped' }
            'Partly'     { if ($row.Status -eq 'Collected') { $row.Empty = $false; $row | Add-Member Partly $true -Force } }
        }
    }
}
$CovTotal     = $CovRows.Count
$CovCollected = @($CovRows | Where-Object { $_.Status -eq "Collected" }).Count
$CovWithData  = @($CovRows | Where-Object { $_.Status -eq "Collected" -and -not $_.Empty }).Count
$CovEmpty     = @($CovRows | Where-Object { $_.Status -eq "Collected" -and $_.Empty }).Count
$CovSkipped   = @($CovRows | Where-Object { $_.Status -eq "Skipped" }).Count
$CovMissing   = @($CovRows | Where-Object { $_.Status -eq "Missing" }).Count
$CovPct       = if ($CovTotal) { [math]::Round($CovCollected / $CovTotal * 100) } else { 0 }
$CovPctSkip   = if ($CovTotal) { [math]::Round(($CovCollected + $CovSkipped) / $CovTotal * 100) } else { 0 }
# Completeness bands: >=90% green, >=70% amber, else red.
$CovRingColor = if ($CovPct -ge 90) { "#15803d" } elseif ($CovPct -ge 70) { "#b45309" } else { "#991b1b" }

Write-Host "[*] Calculating risk score..." -ForegroundColor Cyan

# Settings in words. "Disabled (Secure)" may only be said when the setting was read.
$WDigestText = if (-not $CredData.LSASSProtection) { $NoData } elseif ($WDigestRisk) { 'ENABLED - CRITICAL: Plaintext creds in LSASS' } else { 'Disabled (Secure)' }
$PPLText     = if (-not $LSASSKnown) { $NoData } elseif ($LSASSProtected) { 'Enabled (Protected Process)' } else { 'Not Protected - credential dump risk' }
$UACText     = if ($null -eq $THData.UACConfig.UACDisabled) { $NoData } elseif ($UACDisabled) { 'DISABLED - HIGH RISK' } else { 'Enabled' }
$PatchText   = if (Test-Have 'PatchLevel') { "$PatchCount installed | $(Show $PendingPatch 'PatchLevel') pending | $(Show $CritPatch 'PatchLevel') critical missing" } else { $NoData }

# Two independent scores so hardening posture never inflates the active-threat level:
#   $RiskScore    = Threat score  - active-compromise indicators (drives the headline risk level)
#   $PostureScore = Posture score - hardening/config gaps (reported separately, informational)
$RiskScore    = 0
$PostureScore = 0
$RiskFindings = [System.Collections.Generic.List[PSCustomObject]]::new()

function Add-Risk {
    param([string]$Cat,[string]$Finding,[string]$Sev,[int]$Score,[string]$Rec,[string]$MITRE="",
          [ValidateSet("Threat","Posture")][string]$Class="Threat", $When=$null, [string]$Detail="")
    # $null and not "nothing": PowerShell writes nothing as {} in JSON.
    $utc = $null
    if ($When) { try { $utc = [datetime]::Parse("$When", [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal,AssumeUniversal').ToString("yyyy-MM-ddTHH:mm:ssZ") } catch { $utc = $null } }
    if ($Class -eq "Posture") { $script:PostureScore += $Score } else { $script:RiskScore += $Score }
    $script:RiskFindings.Add([PSCustomObject]@{
        Category=$Cat; Finding=$Finding; Severity=$Sev
        Score=$Score; Recommendation=$Rec; MITRE=$MITRE; Class=$Class
        RuleId="R{0:d2}" -f ($script:RiskFindings.Count + 1); FirstSeenUtc=$utc; Detail=$Detail
    })
}

# The records behind a counted finding, oldest first: when, who, and what exactly.
function Get-Proof($Rows, [string]$Artifact, [scriptblock]$Text, [scriptblock]$Who = { '' }) {
    $r = @($Rows | Where-Object { $_ } | Sort-Object { "$($_.TimeCreated)" })
    if (-not $r.Count) { return @{ When = $null; Detail = '' } }
    $lines = @($r | Select-Object -First 5 | ForEach-Object {
        $w = "$(& $Who $_)"; "$($_.TimeCreated)$(if ($w) { " by $w" }): $(& $Text $_)" })
    if ($r.Count -gt 5) { $lines += "and $($r.Count - 5) more" }
    @{ When = $r[0].TimeCreated; Detail = "$Artifact | " + ($lines -join ' | ') }
}
$DefProof  = Get-Proof @($DefData.DefenderEvents | Where-Object { $_.EventID -in 5001,5004,5010,5012,2002 }) 'Defender log' { "event $($_.EventID) $($_.Message)" }
$KillProof = Get-Proof $Evidence["Backup_VSS_Deep"].VSSDeletionCommands 'Security log' { "$($_.CommandLine)" } { $_.SubjectUser }
$LogProof  = Get-Proof $AFData.LogClearing 'Event log' { "$($_.Log) log cleared (event $($_.EventID))" } { $_.ClearedBy }
$LolProof  = Get-Proof @($THData.LOLBASHits | Where-Object { $_ }) 'Windows program' { "$($_.CommandLine)" } { $_.Source }
# The same script is logged again each time a program loads it. Count scripts, not loads.
$PSDiffer  = @($PSLog.ScriptBlockEvents | Where-Object { $_.IsSuspicious } | ForEach-Object { "$($_.ScriptText)" } | Sort-Object -Unique).Count
$PSProof   = Get-Proof @($PSLog.ScriptBlockEvents | Where-Object { $_.IsSuspicious }) 'PowerShell log' { $t = "$($_.ScriptText)"; "record $($_.RecordID): $($t.Substring(0, [Math]::Min(160, $t.Length)))" } { $_.UserSID }

# Critical
if ($WDigestRisk)       { Add-Risk "Credential Access" "WDigest enabled - plaintext credentials in LSASS memory" "CRITICAL" 40 "Set HKLM\System\...\WDigest\UseLogonCredential = 0 and reboot" "T1003.001" -Class "Posture" }
if ($CritPers -gt 0)    { Add-Risk "Persistence" "$CritPers critical registry persistence (IFEO/SSP/AppCert DLL)" "CRITICAL" 35 "Investigate and remove unauthorized registry entries immediately" "T1546" }
if ($RogueCerts -gt 0)  { Add-Risk "Defense Evasion" "$RogueCerts unauthorized root certificate(s) installed" "CRITICAL" 30 "Remove from Trusted Root Certification Authorities store" "T1553.004" }
if ($WebShellCount -gt 0){ Add-Risk "Initial Access" "$WebShellCount web shell(s) detected in IIS web root" "CRITICAL" 35 "Immediately quarantine and remove identified web shell files" "T1505.003" }
if ($DCSyncCands -gt 0) { Add-Risk "Credential Access" "$DCSyncCands DCSync candidate(s) detected - unauthorized replication" "CRITICAL" 40 "Revoke replication permissions from non-DC accounts immediately" "T1003.006" }
$DefOffNow = @($DefTamper | Where-Object Severity -eq 'HIGH').Count -gt 0 -or (-not $AFData -and $DefData.CurrentStatus.RealTimeProtectionEnabled -eq $false)
$DefDetail = (@($DefProof.Detail) + @($DefTamper | ForEach-Object { $_.Title }) | Where-Object { $_ }) -join ' | '
if ($DefDisabled -gt 0 -or $DefTamper.Count -or $DefOffNow) {
    $DefTimes = if ($DefDisabled -gt 0) { " ($DefDisabled switch-off event(s) in the log)" } else { '' }
    if ($DefOffNow) { Add-Risk "Defender" "Defender live protection is off$DefTimes" "HIGH" 20 "Turn Defender on again and find out who switched it off" "T1685" -When $DefProof.When -Detail $DefDetail }
    elseif ($DefDisabled -gt 0 -and $DefData.CurrentStatus.RealTimeProtectionEnabled -eq $true) { Add-Risk "Defender" "Defender live protection was off for a time, and is on again$DefTimes" "MEDIUM" 10 "Ask who switched it off, and check what ran in that time" "T1685" -When $DefProof.When -Detail $DefDetail }
    elseif ($DefDisabled -gt 0) { Add-Risk "Defender" "Defender was switched off$DefTimes" "HIGH" 20 "Check that Defender is on, and find out who switched it off" "T1685" -When $DefProof.When -Detail $DefDetail }
    else { Add-Risk "Defender" "$($DefTamper.Count) Defender protection setting(s) are switched off" "MEDIUM" 8 "Switch the settings on again and find out who changed them" "T1685" -Detail $DefDetail }
}
if ($BackupKills -gt 0) { Add-Risk "Impact" "$BackupKills command(s) that delete backups or switch off recovery were run (ransomware sign)" "CRITICAL" 35 "Disconnect the machine now, protect the offline backups, and find what ran the command" "T1490" -When $KillProof.When -Detail $KillProof.Detail }
if ($LogClears -gt 0)   { Add-Risk "Defense Evasion" "$LogClears event log clearing event(s) detected (anti-forensics)" "CRITICAL" 35 "Identify who cleared logs and when; treat surrounding timeline as suspect" "T1685.005" -When $LogProof.When -Detail $LogProof.Detail }
if ($IOCHitInd -gt 0)   { Add-Risk "Indicator Match" "$IOCHitInd user-supplied IOC(s) matched collected evidence ($IOCHitCount hit(s))" "CRITICAL" 40 "Investigate every artifact containing a matched indicator; treat host as compromised pending review" "T1587" }
if ($BruteForce -gt 0)  { Add-Risk "Credential Access" "$BruteForce source IP(s) performing brute force attacks" "CRITICAL" 30 "Block source IPs and investigate compromised account access" "T1110" }

# High
if ($UnsignedDrvs -gt 0){ Add-Risk "Defense Evasion" "$UnsignedDrvs unsigned kernel driver(s) running" "HIGH" 25 "Investigate unsigned drivers - potential rootkit or malicious driver" "T1014" }
if ($AFHighOther -gt 0) { Add-Risk "Anti-forensics" "$AFHighOther sign(s) that logs or script checks were switched off" "HIGH" 20 "Review the disabled log channels and the AMSI state" "T1685" }
if ($LOLBASHits -gt 0)  { Add-Risk "Execution" "$LOLBASHits LOLBAS binary abuse event(s) in event logs" "HIGH" 20 "Review event logs for context around each LOLBAS execution" "T1218" -When $LolProof.When -Detail $LolProof.Detail }
if ($COMHijacks -gt 0)  { Add-Risk "Persistence" "$COMHijacks COM hijacking candidate(s) in HKCU" "HIGH" 20 "Review HKCU\Software\Classes\CLSID for unauthorized entries" "T1546.015" }
if ($UACDisabled)       { Add-Risk "Privilege Escalation" "UAC is disabled - no elevation barrier" "HIGH" 20 "Re-enable UAC via Group Policy or registry" "T1548.002" -Class "Posture" }
if ($SuspPipes -gt 0)   { Add-Risk "Command and Control" "$SuspPipes suspicious named pipe(s) matching C2 patterns" "HIGH" 15 "Investigate named pipes matching known C2 framework patterns (Cobalt Strike etc)" "T1071" }
if ($KerbCandidates -gt 0){ Add-Risk "Credential Access" "$KerbCandidates Kerberoasting RC4 TGS request(s) detected" "HIGH" 20 "Rotate service account passwords and enforce AES-only encryption" "T1558.003" }
if ($DefDetections -gt 0){ Add-Risk "Malware" "$DefDetections historical Defender detection(s) including $DefCritical critical" "HIGH" 20 "Review all detections and verify successful remediation" "T1587" -Class "Posture" }
if ($CritPatch -gt 0)   { Add-Risk "Vulnerability" "$CritPatch critical security patch(es) missing" "HIGH" 15 "Apply missing patches immediately - risk of exploitation" "T1190" -Class "Posture" }

# Medium
if ($LSASSKnown -and -not $LSASSProtected){ Add-Risk "Credential Access" "LSASS not running as Protected Process (PPL disabled)" "MEDIUM" 10 "Enable RunAsPPL: HKLM\SYSTEM\...\Lsa\RunAsPPL = 1" "T1003.001" -Class "Posture" }
if ($WMISubCount -gt 0)  { Add-Risk "Persistence" "$WMISubCount WMI event subscription(s) active" "MEDIUM" 10 "Review all WMI subscriptions for unauthorized entries" "T1546.003" }
if ($UnsignedProcs -gt 0){ Add-Risk "Execution" "$UnsignedProcs unsigned process executable(s) running" "MEDIUM" 10 "Investigate unsigned processes especially in user-writable paths" "T1204" -Class "Posture" }
if ($DefExclCount -gt 0) { Add-Risk "Defense Evasion" "$DefExclCount Defender exclusion(s) configured" "MEDIUM" 10 "Verify all exclusions are legitimate and authorized" "T1685" -Class "Posture" }
if ($AFMed -gt 0)        { Add-Risk "Anti-forensics" "$AFMed anti-forensic configuration indicator(s) (logging/prefetch/USN/audit policy)" "MEDIUM" 8 "Review PowerShell logging, prefetch, USN journal and audit-policy changes" "T1685" }
if ($HighPers -gt 0)     { Add-Risk "Persistence" "$HighPers high-risk deep registry persistence entries" "MEDIUM" 10 "Review SSP, time providers, port monitors, logon scripts" "T1547" }
if ($SuspDLLs -gt 0)     { Add-Risk "Defense Evasion" "$SuspDLLs suspicious DLL(s) loaded from non-standard paths" "MEDIUM" 10 "Investigate DLLs from TEMP/AppData into system processes" "T1574" }
if ($SuspTasks -gt 0)    { Add-Risk "Persistence" "$SuspTasks suspicious scheduled task(s) with encoded/download commands" "MEDIUM" 10 "Review and remove unauthorized scheduled tasks" "T1053.005" }
if ($SuspPS -gt 0)       { Add-Risk "Execution" "$PSDiffer different suspicious PowerShell script block(s) logged, $SuspPS time(s) in all" "MEDIUM" 10 "Review PowerShell event log for malicious command patterns" "T1059.001" -When $PSProof.When -Detail $PSProof.Detail }
if ($FailedLogons -gt 5) { Add-Risk "Credential Access" "$FailedLogons failed logon attempts recorded" "MEDIUM" 5 "Investigate source of failed logons - possible credential stuffing" "T1110" -Class "Posture" }

# Correlated attack chains (Correlation_Engine.ps1). Each joins >= 2 independent artifacts,
# so it is scored as an active-threat finding in its own right.
# @(...) around the whole if: a one-element result is otherwise unrolled to a scalar, and a
# [pscustomobject] has no .Count in Windows PowerShell 5.1 (the section then read "none").
$CorrFindings = @(if ($CorrData) { $CorrData.Findings | Where-Object { $_ } })
$CorrRec = @{
    C1 = "Isolate the host; recover the parent process's input (web request / document) and every child command"
    C2 = "Block the remote address(es), capture the process (memory + binary) and trace how it was launched"
    C3 = "Disable the persistence entry, acquire the binary for analysis, and find the initial installation"
    C4 = "Treat the downloaded file as malicious until analysed; trace the download source (ReferrerUrl/HostUrl)"
    C5 = "Reset the compromised account, block the source, and review everything done in that logon session"
    C6 = "Disable the new account, remove it from privileged groups, and investigate the account that created it"
    C8 = "Disconnect the machine now and protect the backups. Disable the account named here, and look for encrypted files on this and other machines"
    C9 = "Reset the passwords of every account that signed in here, administrators first. On a domain controller, plan a reset of the whole domain"
    C10 = "Check the other machines named here next, and disable the account until its owner confirms the work"
    C11 = "Ask for firewall and proxy records for that day to learn where the data went, and tell whoever handles data breach duties"
    C12 = "Disconnect the machine now, keep one encrypted file and the note, and check shared folders for the same ending"
    C7 = "Review the remote session end to end; reset the account and trace the source host"
}
foreach ($cf in $CorrFindings) {
    $pts = switch ($cf.Severity) { 'CRITICAL' { 35 } 'HIGH' { 20 } default { 10 } }
    Add-Risk "Correlated ($($cf.RuleId))" $cf.Title $cf.Severity $pts $CorrRec["$($cf.RuleId)"] ((@($cf.MITRE) | Where-Object { $_ }) -join ', ') -When $cf.FirstSeenUtc -Detail $cf.Summary
}

# Forensic paths (user traces, hidden autostarts, remote-control tools).
foreach ($pf in @($Evidence["ForensicPaths"].Findings | Where-Object { $_.Severity -in 'HIGH','MEDIUM' })) {
    Add-Risk "Forensic paths" $pf.Title $pf.Severity $(if ($pf.Severity -eq 'HIGH') { 15 } else { 3 }) $pf.Recommendation ((@($pf.MITRE) | Where-Object { $_ }) -join ', ')
}

foreach ($pf in @($Evidence["ActivityTraces"].Findings | Where-Object { $_.Severity -in 'HIGH','MEDIUM' })) {
    Add-Risk "Activity traces" $pf.Title $pf.Severity $(if ($pf.Severity -eq 'HIGH') { 15 } else { 3 }) $pf.Recommendation ((@($pf.MITRE) | Where-Object { $_ }) -join ', ') -When $pf.FirstSeenUtc -Detail $pf.Detail
}

foreach ($pf in @($Evidence["LocalUsersAndGroups"].Findings | Where-Object { $_.Severity -in 'HIGH','MEDIUM' })) {
    Add-Risk "Local accounts" $pf.Title $pf.Severity $(if ($pf.Severity -eq 'HIGH') { 15 } else { 3 }) $pf.Recommendation ((@($pf.MITRE) | Where-Object { $_ }) -join ', ') -When $pf.FirstSeenUtc -Detail $pf.Detail
}

# Community log rules: a match is a lead. The worst ten count here; the history section of the page lists the rest.
foreach ($pf in @($Evidence["LogRuleFindings"].Findings | Where-Object { $_.Severity -in 'HIGH','MEDIUM' } | Select-Object -First 10)) {
    Add-Risk "Log rule" $pf.Title $pf.Severity $(if ($pf.Severity -eq 'HIGH') { 15 } else { 3 }) "Open the log record named in the evidence and check who did it and why." ((@($pf.MITRE) | Where-Object { $_ }) -join ', ') -When $pf.FirstSeenUtc -Detail "$($pf.Summary) $(@($pf.Evidence)[0].Detail)"
}

# Saved for hawk.ps1, which explains, compares and answers questions about them.
$RiskJson = "$BasePath\Risk_Findings_${Hostname}_${Timestamp}.json"
[PSCustomObject]@{
    ChainOfCustody = [PSCustomObject]@{ CaseNumber=$CaseNum; Investigator=$Investigator; Hostname=$Hostname; CollectedAt=([DateTime]::UtcNow).ToString("o"); ToolVersion=$Global:DFIR_ToolVersion }
    ArtifactType   = "RiskFindings"
    Findings       = @($RiskFindings)
} | ConvertTo-Json -Depth 5 | Out-File $RiskJson -Encoding UTF8

# Weak signs do not add up to proof: all medium and low findings together give at most 20 points.
$Threats   = @($RiskFindings | Where-Object { $_.Class -ne 'Posture' })
$Strong    = @($Threats | Where-Object { $_.Severity -in 'HIGH','CRITICAL' })
$RiskScore = [int]($Strong | Measure-Object Score -Sum).Sum + [Math]::Min(20, [int]($Threats | Where-Object { $_.Severity -notin 'HIGH','CRITICAL' } | Measure-Object Score -Sum).Sum)
# The worst finding sets the level, the same way hawk.ps1 does. The points only place it inside that level.
$ScoreWhy = ''
$Band = if (@($Strong | Where-Object Severity -eq 'CRITICAL').Count) { 60, 100 } elseif ($Strong.Count) { 30, 59 } elseif (@($Threats | Where-Object Severity -eq 'MEDIUM').Count) { 10, 29 } else { 0, 9 }
$RiskScore = [Math]::Max($Band[0], [Math]::Min($Band[1], $RiskScore))
if ($Band[0] -eq 30) { $ScoreWhy = ' Not critical: no single finding proves an attack. Check the high findings first.' }
if ($PostureScore -gt 100) { $PostureScore = 100 }
# Headline risk level is driven ONLY by active-threat indicators, so a well-collected but
# merely-unhardened machine reads LOW/MEDIUM rather than falsely CRITICAL.
$RiskLevel = if ($RiskScore -ge 60) { "CRITICAL" } elseif ($RiskScore -ge 30) { "HIGH" } elseif ($RiskScore -ge 10) { "MEDIUM" } else { "LOW" }
# "LOW" is a statement about the machine, so it needs the evidence that would show an attack.
$ThreatNeeds = [ordered]@{ RunningProcesses = "running processes"; NetworkConnections = "network connections"; SecurityEventLog = "Security event log"; RegistryRunKeys = "autostart entries" }
$ThreatGaps  = @($ThreatNeeds.Keys | Where-Object { -not (Test-Have $_) } | ForEach-Object { $ThreatNeeds[$_] })
if ($RiskLevel -eq "LOW" -and $ThreatGaps.Count) { $RiskLevel = "NOT ASSESSED" }
$RiskColor = switch ($RiskLevel) { "CRITICAL"{"#991b1b"} "HIGH"{"#c2410c"} "MEDIUM"{"#b45309"} "NOT ASSESSED"{"#475569"} default{"#15803d"} }
$PostureLevel = if ($PostureScore -ge 60) { "WEAK" } elseif ($PostureScore -ge 30) { "FAIR" } elseif ($PostureScore -ge 10) { "GOOD" } else { "STRONG" }
# A good grade needs the settings to have been read. A bad one stands on what was found.
$PostureNeeds = [ordered]@{ CredentialArtifacts = "password protection settings"; ThreatHunting = "UAC and Defender exclusions"; PatchLevel = "missing patches"; Defender_Scan_History = "Defender history" }
$PostureGaps  = @($PostureNeeds.Keys | Where-Object { -not (Test-Have $_) } | ForEach-Object { $PostureNeeds[$_] })
if ($PostureLevel -ne "WEAK" -and $PostureGaps.Count) { $PostureLevel = "NOT ASSESSED" }
$PostureShown = if ($PostureLevel -eq "NOT ASSESSED") { $PostureLevel } else { "$PostureLevel ($PostureScore/100)" }
$PostureColor = switch ($PostureLevel) { "WEAK"{"#991b1b"} "FAIR"{"#b45309"} "NOT ASSESSED"{"#475569"} default{"#15803d"} }
# Settings of these users could not be read (Registry_RunKeys.ps1).
$UsersNotRead = @($RegRun.UsersChecked | Where-Object { $_ -and -not $_.Checked })
# One sentence about how far the verdict reaches, shown next to it.
$VerdictLimit = "Based on $CovCollected of $CovTotal evidence types ($CovPct%).$ScoreWhy"
if ($ThreatGaps.Count)   { $VerdictLimit += " Not collected: $($ThreatGaps -join ', ')." }
if ($PostureGaps.Count)  { $VerdictLimit += " Posture cannot be graded without: $($PostureGaps -join ', ')." }
if ($NoAdmin)            { $VerdictLimit += " Collected without administrator rights: the Security log and protected files could not be read." }
if ($UsersNotRead.Count) { $VerdictLimit += " Settings of these users were not read: $(($UsersNotRead | ForEach-Object { $_.User }) -join ', ')." }
$ThreatFindingCount  = @($RiskFindings | Where-Object { $_.Class -ne "Posture" }).Count
$PostureFindingCount = @($RiskFindings | Where-Object { $_.Class -eq "Posture" }).Count

Write-Host "[*] Extracting IOCs..." -ForegroundColor Cyan

# Two lists that must never be mixed:
#   indicators - named in a finding, each with its reason. Safe to load into a firewall or SIEM after review.
#   observed   - everything else seen on the machine. Mostly normal programs; for enrichment only.
$Indicators = [ordered]@{}
$ConfRank   = @{ High = 3; Medium = 2; Low = 1 }
function Add-Indicator {
    param([string]$Type, [string]$Value, [string]$Source, [string]$Reason, $FirstSeen, [string]$Confidence = "Medium", [string]$Assessment = "Suspicious", [string]$File = "")
    $Value = "$Value".Trim()
    if (-not $Value -or $Value -in '-', 'N/A') { return }
    if ($Type -eq 'IP' -and -not (Test-DfirPublicIp $Value)) { $null = $script:InternalSeen.Add("$Value|$Reason"); return }
    $When = ""
    if ($FirstSeen) { try { $When = $(if ($FirstSeen -is [datetime]) { $FirstSeen.ToUniversalTime() } else { [datetimeoffset]::Parse("$FirstSeen", [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal').UtcDateTime }).ToString("yyyy-MM-dd HH:mm:ss") } catch {} }
    $Key = "$Type|$Value".ToLowerInvariant()
    $Old = $Indicators[$Key]
    if (-not $Old) {
        $Indicators[$Key] = [PSCustomObject]@{ Type = $Type; Value = $Value; Source = $Source; Case = $CaseNum; Assessment = $Assessment; Confidence = $Confidence; FirstSeenUtc = $When; Reason = $Reason; File = $File }
        return
    }
    if ($Old.Source -notlike "*$Source*") { $Old.Source += "; $Source" }
    if (-not $Old.Reason.Contains($Reason)) { $Old.Reason += "; $Reason" }
    if ($When -and (-not $Old.FirstSeenUtc -or $When -lt $Old.FirstSeenUtc)) { $Old.FirstSeenUtc = $When }
    if ($ConfRank[$Confidence] -gt $ConfRank[$Old.Confidence]) { $Old.Confidence = $Confidence }
    if ($Assessment -eq 'Known bad (your list)') { $Old.Assessment = $Assessment }
}
$InternalSeen = [System.Collections.Generic.HashSet[string]]::new()
$KnownV6 = @(@($NetData.Data.RemoteAddress) + @($SecLog.Data.EventData.IpAddress) + @($LogonData.LogonEvents.SourceIP) + @($LogonData.FailedLogons.SourceIP) | Where-Object { "$_" -like '*:*' } | Select-Object -Unique)
$ProgByPath = @{}
foreach ($x in @($ProcData.Data | Where-Object { $_.ExecutablePath })) { $ProgByPath["$($x.ExecutablePath)".ToLowerInvariant()] = $x }

# 1. Attack chains: addresses, links and the unsigned programs they name.
foreach ($cf in $CorrFindings) {
    $Src  = "Correlation $($cf.RuleId)"
    $Conf = if ($cf.Severity -eq 'MEDIUM') { 'Low' } elseif ($cf.Confidence -in 'High', 'Medium') { "$($cf.Confidence)" } else { 'Medium' }
    $Text = (@($cf.Title, $cf.Summary) + @($cf.Evidence | ForEach-Object { $_.Detail })) -join "`n"
    foreach ($m in [regex]::Matches($Text, '(?<![\d.])(?:10|127|172|192|169)\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])')) { Add-Indicator 'IP' $m.Value $Src "$($cf.Title)" }
    foreach ($x in @(Get-DfirTextIndicators $Text $KnownV6)) { Add-Indicator $x.Type $x.Value $Src "$($cf.Title)" $cf.FirstSeenUtc $Conf }
    $Low = $Text.ToLowerInvariant()
    foreach ($k in $ProgByPath.Keys) {
        $x = $ProgByPath[$k]
        # Windows' own signed programs (powershell.exe ...) are used by attackers but are no indicator.
        if ($x.SignatureStatus -notin $RealUnsigned -or -not $Low.Contains($k)) { continue }
        Add-Indicator 'FilePath' $x.ExecutablePath $Src "$($cf.Title)" $x.StartTime $Conf
        if ("$($x.SHA256)" -match '^[0-9A-Fa-f]{64}$') { Add-Indicator 'SHA256' "$($x.SHA256)".ToUpperInvariant() $Src "$($cf.Title)" $x.StartTime $Conf -File $x.ExecutablePath }
    }
}
# 2. Unsigned programs that run from a folder any user can write to.
foreach ($x in @($ProcData.Data | Where-Object { $_.IsSuspicious })) {
    Add-Indicator 'FilePath' $x.ExecutablePath 'RunningProcesses' 'Unsigned program running from a user-writable folder' $x.StartTime 'Medium'
    if ("$($x.SHA256)" -match '^[0-9A-Fa-f]{64}$') { Add-Indicator 'SHA256' "$($x.SHA256)".ToUpperInvariant() 'RunningProcesses' 'Unsigned program running from a user-writable folder' $x.StartTime 'Medium' -File $x.ExecutablePath }
}
foreach ($x in @($SvcData.Data | Where-Object { $_.IsSuspicious })) {
    if ("$($x.SHA256)" -match '^[0-9A-Fa-f]{64}$') { Add-Indicator 'SHA256' "$($x.SHA256)".ToUpperInvariant() 'WindowsServices' 'Unsigned service program in a user-writable folder' $null 'Medium' -File $x.BinaryPath }
}
# 3. Logons, scripts, web shells and other findings.
foreach ($x in @($LogonData.BruteForceIPs | Where-Object { $_ }))  { Add-Indicator 'IP' $x.SourceIP 'Logon_Sessions_Deep' "$($x.FailCount) failed logons from this address" $null 'High' }
foreach ($x in @($LogonData.LogonEvents | Where-Object { $_.IsSuspicious -and $_.SourceIP })) { Add-Indicator 'IP' $x.SourceIP 'Logon_Sessions_Deep' "Suspicious $($x.LogonTypeName) logon as $($x.TargetUser)" $x.TimeCreated 'Medium' }
foreach ($x in @($KerbData.KerberoastCandidates | Where-Object { $_.ClientAddress })) { Add-Indicator 'IP' $x.ClientAddress 'Kerberoasting_Evidence' 'Asked for weakly encrypted service tickets' $x.TimeCreated 'Medium' }
foreach ($x in @($PSLog.ScriptBlockEvents | Where-Object { $_.IsSuspicious })) {
    foreach ($y in @(Get-DfirTextIndicators "$($x.ScriptText)" $KnownV6)) {
        if ($y.Value -match '(?i)^(https?://)?([\w-]+\.)*(microsoft|windows|windowsupdate|w3|xmlsoap)\.(com|org)(/|$)') { continue }
        Add-Indicator $y.Type $y.Value 'PowerShellEventLog' 'Named in a suspicious PowerShell script' $x.TimeCreated 'Medium'
    }
}
foreach ($x in @($THData.LOLBASHits | Where-Object { $_ })) { foreach ($y in @(Get-DfirTextIndicators "$($x.CommandLine)" $KnownV6)) { Add-Indicator $y.Type $y.Value 'ThreatHunting' "Named in a $($x.MatchedBin) command" $x.TimeCreated 'Medium' } }
foreach ($x in @($WebShell.SuspectedShells | Where-Object { $_ })) {
    Add-Indicator 'FilePath' $x.FullPath 'IIS_WebShell_Detection' 'Suspected web shell' $x.LastModified 'High'
    if ("$($x.SHA256)" -match '^[0-9A-Fa-f]{64}$') { Add-Indicator 'SHA256' "$($x.SHA256)".ToUpperInvariant() 'IIS_WebShell_Detection' 'Suspected web shell' $x.LastModified 'High' -File $x.FullPath }
}
foreach ($x in @(@($Evidence["ForensicPaths"].Findings) + @($Evidence["ActivityTraces"].Findings) | Where-Object { $_.Severity -eq 'HIGH' })) { foreach ($y in @(Get-DfirTextIndicators "$($x.Title)`n$($x.Detail)" $KnownV6)) { Add-Indicator $y.Type $y.Value 'ForensicPaths' "$($x.Title)" $null 'Medium' } }
# 4. Your own list matched.
foreach ($x in @($IOCMatch.Matches | Where-Object { $_ })) {
    $k = switch ("$($x.Type)") { 'ip' { 'IP' } 'domain' { 'Domain' } 'sha256' { 'SHA256' } 'filename' { 'FileName' } default { "$($x.Type)".ToUpperInvariant() } }
    Add-Indicator $k $(if ($k -match '^(SHA|MD)') { "$($x.Indicator)".ToUpperInvariant() } else { $x.Indicator }) 'IOC_Matches' "On your indicator list ($($x.Source)), found in $($x.ArtifactType)" $null 'High' 'Known bad (your list)'
}

$IOCRows    = @($Indicators.Values | Sort-Object @{E={ -$ConfRank[$_.Confidence] }}, Type, Value)
$IOCIPs     = @($IOCRows | Where-Object { $_.Type -eq 'IP' } | ForEach-Object { $_.Value })
$IOCDomains = @($IOCRows | Where-Object { $_.Type -eq 'Domain' } | ForEach-Object { $_.Value })
$IOCSHA256  = @($IOCRows | Where-Object { $_.Type -eq 'SHA256' } | ForEach-Object { $_.Value })
$IOCUsers   = @($UserData.Users | Where-Object { $_.Enabled -and $_.UserName -and $_.UserName -notin @("Administrator","DefaultAccount","Guest","WDAGUtilityAccount") } | ForEach-Object { $_.UserName } | Select-Object -Unique)
$IOCInternal= @($InternalSeen | ForEach-Object { $a, $r = $_ -split '\|', 2; if ($a -as [Net.IPAddress] -and $a -notmatch '^(127\.|0\.|::1?$)') { [PSCustomObject]@{ Address = $a; Reason = $r } } })

# Everything else that was seen, with what is known about it.
$Observed = [ordered]@{}
function Add-Observed([string]$Type, [string]$Value, [string]$Source, [string]$Assessment) {
    $k = "$Type|$Value".ToLowerInvariant()
    if ($Value -and -not $Indicators.Contains($k) -and -not $Observed.Contains($k)) { $Observed[$k] = [PSCustomObject]@{ Type = $Type; Value = $Value; Source = $Source; Assessment = $Assessment } }
}
foreach ($x in @($NetData.Data | Where-Object { $_ })) { if (Test-DfirPublicIp "$($x.RemoteAddress)") { Add-Observed 'IP' $x.RemoteAddress "NetworkConnections ($($x.ProcessName))" 'Not assessed' } }
foreach ($x in @(@($ProcData.Data) + @($SvcData.Data) | Where-Object { "$($_.SHA256)" -match '^[0-9A-Fa-f]{64}$' })) {
    Add-Observed 'SHA256' "$($x.SHA256)".ToUpperInvariant() $(if ($x.ExecutablePath) { $x.ExecutablePath } else { $x.BinaryPath }) $(if ($x.SignatureStatus -eq 'Valid') { 'Signed, signature valid' } elseif ($x.SignatureStatus -in $RealUnsigned) { 'Unknown: not validly signed' } else { 'Unknown' })
}
foreach ($x in @($DNSData.Data | Where-Object { $_.EntryName -and $_.EntryName -match '\.' -and $_.EntryName -notmatch '^(\d{1,3}\.){3}\d{1,3}$|\.(arpa|local|lan|corp|internal)$' })) { Add-Observed 'Domain' "$($x.EntryName)".ToLowerInvariant() 'DNSCache' 'Not assessed' }

$IOCData = [PSCustomObject]@{
    CaseNumber="$CaseNum"; Hostname="$Hostname"; GeneratedAt=([DateTime]::UtcNow).ToString("o")
    Note="Indicators are named in a finding; review them before blocking. Observed values are not assessed and must not be blocked."
    Indicators=$IOCRows; InternalAddresses=$IOCInternal
    ExternalIPs=$IOCIPs; Domains=$IOCDomains; SHA256Hashes=$IOCSHA256
    LocalUsers=$IOCUsers; TotalIOCs=$IOCRows.Count; ObservedCount=$Observed.Count
}
$IOCData | ConvertTo-Json -Depth 4 | Out-File $IOCJson -Encoding UTF8
if ($IOCRows.Count) { $IOCRows | Export-Csv $IOCCsv -NoTypeInformation -Encoding UTF8 }
else { '"Type","Value","Source","Case","Assessment","Confidence","FirstSeenUtc","Reason","File"' | Out-File $IOCCsv -Encoding UTF8 }
$ObservedCsv = "$ReportDir\Observed_not_assessed_${Hostname}_${Timestamp}.csv"
if ($Observed.Count) { @($Observed.Values) | Export-Csv $ObservedCsv -NoTypeInformation -Encoding UTF8 }
else { '"Type","Value","Source","Assessment"' | Out-File $ObservedCsv -Encoding UTF8 }
Write-Log "Indicators: $($IOCRows.Count) (IPs=$($IOCIPs.Count) Domains=$($IOCDomains.Count) Hashes=$($IOCSHA256.Count)) | observed, not assessed: $($Observed.Count)"

# Honest list for the custody section: a live collection always leaves traces.
$SignedOutRead = @($RegRun.UsersChecked | Where-Object { $_.Checked -and -not $_.SignedIn })
$KnownChanges = @(
    "PowerShell and other Windows programs were started: this adds entries to memory, Prefetch and the event logs, and can push out old ones."
    "Reading files can update their last-access time."
    "The evidence was written to $BasePath. If that is on the examined disk, it can overwrite deleted data."
    "If raw files were needed, Windows made temporary shadow copies and they were removed afterwards (the evidence manifest lists them)."
    if ($SignedOutRead.Count) { "Copies of the saved settings of $($SignedOutRead.Count) signed-out user(s) were loaded into the registry for reading and unloaded again. The original files were not opened for writing." }
    "Memory and network captures, if chosen, load a driver or start a trace."
)

Write-Host "[*] Generating HTML report..." -ForegroundColor Cyan
$GenDate    = Get-Date -Format "dd MMMM yyyy HH:mm:ss"                                  # local time (labelled local)
$GenDateUtc = (Get-Date).ToUniversalTime().ToString("dd MMMM yyyy HH:mm:ss")            # UTC (labelled UTC)

# Real collection-start time: earliest artifact collection timestamp (UTC), not last boot.
$CollectionStart = try {
    $earliest = $Evidence.Values | Where-Object { $_.ArtifactType -notin "CorrelationFindings", "IOC_Matches", "IOC_ThreatIntel", "ForensicTimeline", "RiskFindings" } |
        ForEach-Object { try { $x = $_.ChainOfCustody.CollectedAt; if ($x -is [datetime]) { $x.ToUniversalTime() } elseif ($x) { [datetimeoffset]::Parse("$x", [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal').UtcDateTime } } catch { $null } } |
        Where-Object { $_ } | Sort-Object | Select-Object -First 1
    if ($earliest) { ([datetime]$earliest).ToString("dd MMMM yyyy HH:mm:ss") + " UTC (first evidence file)" } else { "Unknown" }
} catch { "Unknown" }

# Helper: HTML-encode any evidence-derived string before interpolating it into the report,
# so attacker-controlled artifact content (commands, paths, script text) cannot break or
# inject markup. Returns "" for null so empty cells stay empty.

# Helper: build badge
function Get-Badge { param([string]$Text,[string]$Color) "<span style='background:$Color;color:white;padding:2px 8px;border-radius:10px;font-size:10px;font-weight:600'>$Text</span>" }
function Get-SevBadge { param([string]$Sev) switch($Sev){"CRITICAL"{Get-Badge "CRITICAL" "#991b1b"}"HIGH"{Get-Badge "HIGH" "#c2410c"}"MEDIUM"{Get-Badge "MEDIUM" "#b45309"}default{Get-Badge "LOW" "#15803d"}} }

# Risk findings rows
$RiskRows = ($RiskFindings | Sort-Object Score -Descending | ForEach-Object {
    $RowBG = switch($_.Severity){"CRITICAL"{"#fff5f5"}"HIGH"{"#fff7ed"}"MEDIUM"{"#fffbeb"}default{"#f0fdf4"}}
    $Border = switch($_.Severity){"CRITICAL"{"#991b1b"}"HIGH"{"#c2410c"}"MEDIUM"{"#b45309"}default{"#15803d"}}
    "<tr style='background:$RowBG;border-left:4px solid $Border'>
        <td style='padding:10px 14px'>$(Get-SevBadge $_.Severity)</td>
        <td style='padding:10px 14px;font-weight:500'>$(HtmlEnc $_.Category)</td>
        <td style='padding:10px 14px'>$(HtmlEnc $_.Finding)<div style='font-size:11px;color:#64748b;margin-top:3px;word-break:break-word'>$(HtmlEnc $_.RuleId)$(if ($_.FirstSeenUtc) { " | $(($_.FirstSeenUtc -replace 'T', ' ') -replace 'Z$', ' UTC')" })$(if ($_.Detail) { " | $(HtmlEnc $_.Detail)" })</div></td>
        <td style='padding:10px 14px;font-size:11px;color:#6b7280'>$(HtmlEnc $_.Recommendation)</td>
        <td style='padding:10px 14px;font-size:11px;font-family:monospace;color:#3b82f6'>$(HtmlEnc $_.MITRE)</td>
    </tr>"
}) -join ""
$CorrRows = ($CorrFindings | ForEach-Object {
    $sc = switch ($_.Severity) { 'CRITICAL' { 'color:#991b1b' } 'HIGH' { 'color:#c2410c' } default { 'color:#b45309' } }
    $evl = (@($_.Evidence) | ForEach-Object { "<li><b>$(HtmlEnc $_.Artifact)</b>: $(HtmlEnc $_.Detail)</li>" }) -join ''
    "<tr><td style='padding:7px 12px;font-weight:600;$sc'>$(HtmlEnc $_.Severity)</td><td style='padding:7px 12px'>$(HtmlEnc $_.RuleId)</td>" +
    "<td style='padding:7px 12px'><div style='font-weight:600'>$(HtmlEnc $_.Title)</div><div style='font-size:12px;color:#475569'>$(HtmlEnc $_.Summary)</div>" +
    "<ul style='margin:6px 0 0 18px;font-size:11px;word-break:break-all'>$evl</ul></td>" +
    "<td style='padding:7px 12px;font-size:12px'>$(HtmlEnc ((@($_.MITRE) | Where-Object { $_ }) -join ', '))</td><td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.FirstSeenUtc)</td></tr>"
}) -join "`n"
$CorrSection = if (-not $CorrData) {
    "<div class='section' id='scorr'><div class='section-hdr'><h2>Correlated Attack Chains</h2><span class='badge'>not run</span></div><p style='padding:12px'>Correlation_Engine.ps1 did not run for this evidence set.</p></div>"
} elseif (-not $CorrFindings.Count) {
    "<div class='section' id='scorr'><div class='section-hdr'><h2>Correlated Attack Chains</h2><span class='badge badge-green'>none</span></div><p style='padding:12px;color:#15803d'>No cross-artifact attack chain matched ($(HtmlEnc (@($CorrData.RulesEvaluated) -join '; '))).</p></div>"
} else {
    "<div class='section' id='scorr'><div class='section-hdr'><h2>Correlated Attack Chains</h2><span class='badge badge-red'>$($CorrFindings.Count) chain(s)</span></div>" +
    "<p style='padding:8px 12px;font-size:13px;color:#475569'>Each finding joins two or more independent artifacts (process tree, network, persistence, Mark-of-the-Web, Security events). Evidence records are listed under each chain.</p>" +
    "<table><tr><th style='width:90px'>Severity</th><th style='width:50px'>Rule</th><th>Chain and evidence</th><th style='width:130px'>MITRE</th><th style='width:170px'>First seen (UTC)</th></tr>$CorrRows</table></div>"
}

if (-not $RiskRows) { $RiskRows = "<tr><td colspan='5' style='padding:20px;text-align:center;color:#15803d;font-weight:500'>No significant risk findings detected</td></tr>" }

# Page one: what happened, in what order, what to do, what is not known.
$Brief = $null; $BriefSection = ""
try {
    Import-Module (Join-Path $PSScriptRoot '..\Infrastructure\Hawk_Analyst.psm1') -Force -ErrorAction Stop
    $Brief = Get-HawkBriefing $BasePath
} catch { Write-Host "[!] The summary page could not be made: $($_.Exception.Message)" -ForegroundColor Yellow }
if ($Brief) {
    $cell = "style='padding:7px 12px;font-size:12px;vertical-align:top'"
    $small = "style='font-size:11px;color:#64748b'"
    $h3 = "style='margin:18px 0 6px;font-size:14px;color:#0f2744'"
    $gl = foreach ($g in $Brief.groups) {
        "<li style='margin:5px 0'><b>$(HtmlEnc $g.label)</b> ($(HtmlEnc $g.plain)): $(HtmlEnc ($g.examples -join '; '))$(if ($g.could_be) { "<div $small>Could also be: $(HtmlEnc $g.could_be)</div>" })</li>" }
    $el = foreach ($e in $Brief.events) {
        "<tr><td $cell>$(HtmlEnc $e.time)</td><td $cell>$(Get-SevBadge $e.level.ToUpperInvariant())</td><td $cell>$(HtmlEnc $e.title)<div $small>$(HtmlEnc $e.id)$(if ($e.detail) { ": $(HtmlEnc $e.detail)" })</div></td></tr>" }
    $i = 0
    $pl = foreach ($s in $Brief.next_steps) { "<tr><td $cell><b>$($Brief.plan[$i])</b></td><td $cell>$($i + 1). $(HtmlEnc $s)</td><td $cell></td><td $cell></td></tr>"; $i++ }
    $BriefSection = "<div class='section' id='sbrief'><div class='section-hdr'><h2>What Happened</h2></div><div style='padding:16px 20px;font-size:13px;line-height:1.55'>" +
        "<p style='font-size:16px;font-weight:600;color:#0f2744'>$(HtmlEnc $Brief.headline)</p><p $small>How sure: $(HtmlEnc $Brief.confidence)</p>" +
        $(if ($gl) { "<h3 $h3>What was found</h3><ul style='padding-left:20px'>$($gl -join '')</ul>" }) +
        $(if ($el) { "<h3 $h3>In order of time (UTC)</h3><table><tr><th style='width:130px'>Time</th><th style='width:90px'>Level</th><th>What</th></tr>$($el -join '')</table>" }) +
        "<h3 $h3>What to do next</h3><table><tr><th style='width:90px'>When</th><th>Step</th><th style='width:130px'>Owner</th><th style='width:110px'>Done on</th></tr>$($pl -join '')</table>" +
        $(if ($Brief.unknown.Count) { "<h3 $h3>What is not known</h3><ul style='padding-left:20px'>$(($Brief.unknown | ForEach-Object { "<li>$(HtmlEnc $_)</li>" }) -join '')</ul>" }) +
        "<p $small style='margin-top:12px'>Written by rules in the toolkit from the findings below. A person must confirm it before it is used.</p></div></div>"
}

# Network connections
$NetRows = ""
if ($NetData) {
    $Ext = @($NetData.Data | Where-Object { $_.RemoteAddress -and $_.RemoteAddress -notmatch "^(0\.0\.0\.0|127\.|::1|^$)" -and $_.State -eq "Established" } | Select-Object -First 30)
    $NetRows = ($Ext | ForEach-Object {
        $Susp = if ($_.IsSuspicious) { "background:#fff5f5" } else { "" }
        $RemColor = if ($_.IsSuspicious) { "color:#991b1b;font-weight:600" } else { "" }
        "<tr style='$Susp'>
            <td style='padding:7px 12px;font-size:12px'>$(if($_.IsSuspicious){'<span style=''background:#991b1b;color:white;padding:1px 5px;border-radius:3px;font-size:9px''>SUSP</span> '})$(HtmlEnc $_.ProcessName)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.PID)</td>
            <td style='padding:7px 12px;font-size:12px;font-family:monospace'>$(HtmlEnc $_.LocalAddress):$($_.LocalPort)</td>
            <td style='padding:7px 12px;font-size:12px;font-family:monospace;$RemColor'>$(HtmlEnc $_.RemoteAddress)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.RemotePort)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.State)</td>
            <td style='padding:7px 12px;font-size:10px;color:#6b7280;max-width:200px;overflow:hidden;text-overflow:ellipsis'>$(HtmlEnc $_.ProcessPath)</td>
        </tr>"
    }) -join ""
}

# Running processes
$ProcRows = ""
if ($ProcData) {
    $Procs = @($ProcData.Data | Where-Object { $_.IsSuspicious -or ($_.SignatureStatus -in $RealUnsigned) } | Select-Object -First 30)
    if (-not $Procs) { $Procs = @($ProcData.Data | Select-Object -First 20) }
    $ProcRows = ($Procs | ForEach-Object {
        $Susp = if ($_.IsSuspicious) { "background:#fff5f5" } else { "" }
        $SigColor = if ($_.SignatureStatus -notin @("Valid","Unknown","")) { "color:#991b1b" } else { "color:#15803d" }
        "<tr style='$Susp'>
            <td style='padding:7px 12px;font-size:12px'>$(if($_.IsSuspicious){'<span style=''background:#991b1b;color:white;padding:1px 5px;border-radius:3px;font-size:9px''>!</span> '})$(HtmlEnc $_.ProcessName)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.PID)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.PPID)</td>
            <td style='padding:7px 12px;font-size:12px;$SigColor'>$(if($_.SignatureStatus){HtmlEnc $_.SignatureStatus}else{'N/A'})</td>
            <td style='padding:7px 12px;font-size:11px;word-break:break-all'>$(HtmlEnc $_.ExecutablePath)</td>
            <td style='padding:7px 12px;font-size:11px;font-family:monospace;color:#6b7280'>$(if($_.SHA256){HtmlEnc ($_.SHA256.Substring(0,12)+'...')}else{'-'})</td>
            <td style='padding:7px 12px;font-size:11px;color:#6b7280'>$(HtmlEnc $_.Owner)</td>
        </tr>"
    }) -join ""
}

# Services
$SvcRows = ""
if ($SvcData) {
    $SvcList = @($SvcData.Data | Where-Object { $_.IsSuspicious -or ($_.SignatureStatus -and $_.SignatureStatus -notin @("Valid","Unknown")) } | Select-Object -First 20)
    if (-not $SvcList) { $SvcList = @($SvcData.Data | Where-Object { $_.State -eq "Running" } | Select-Object -First 20) }
    $SvcRows = ($SvcList | ForEach-Object {
        $Susp = if ($_.IsSuspicious) { "background:#fff5f5" } else { "" }
        "<tr style='$Susp'>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.ServiceName)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.DisplayName)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.State)</td>
            <td style='padding:7px 12px;font-size:11px;word-break:break-all'>$(HtmlEnc $_.BinaryPath)</td>
            <td style='padding:7px 12px;font-size:11px'>$(HtmlEnc $_.RunAsAccount)</td>
        </tr>"
    }) -join ""
}

# Users
$UserRows = ""
if ($UserData) {
    $UserRows = ($UserData.Users | ForEach-Object {
        $AdminBadge = if ($_.IsAdmin) { "<span style='background:#c2410c;color:white;padding:1px 5px;border-radius:3px;font-size:9px'>ADMIN</span> " } else { "" }
        $EnabledColor = if (-not $_.Enabled) { "color:#6b7280" } else { "" }
        "<tr style='$EnabledColor'>
            <td style='padding:7px 12px;font-size:12px'>$AdminBadge$(HtmlEnc $_.UserName)</td>
            <td style='padding:7px 12px;font-size:12px'>$(if($_.Enabled){'<span style=''color:#15803d''>Active</span>'}else{'<span style=''color:#6b7280''>Disabled</span>'})</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.LastLogon)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.PasswordLastSet)</td>
            <td style='padding:7px 12px;font-size:11px;font-family:monospace;color:#6b7280'>$(HtmlEnc $_.SID)</td>
        </tr>"
    }) -join ""
}

# Persistence - run keys
$RunRows = ""
if ($RegRun) {
    $RunRows = ($RegRun.Data | Select-Object -First 40 | ForEach-Object {
        "<tr>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $(if ($_.User) { $_.User } else { 'not recorded' }))</td>
            <td style='padding:7px 12px;font-size:12px;font-weight:500'>$(HtmlEnc $_.ValueName)</td>
            <td style='padding:7px 12px;font-size:11px;word-break:break-all'>$(HtmlEnc $_.Command)</td>
            <td style='padding:7px 12px;font-size:11px;color:#6b7280'>$(HtmlEnc ($_.RegistryPath -replace 'HKEY_LOCAL_MACHINE','HKLM' -replace 'HKEY_CURRENT_USER','HKCU'))</td>
            <td style='padding:7px 12px;font-size:11px'>$(HtmlEnc $(if ($_.KeyLastChangedUtc) { "$($_.KeyLastChangedUtc)" -replace 'T',' ' -replace '\.\d+Z?$','' } else { 'not recorded' }))</td>
        </tr>"
    }) -join ""
}

# Suspicious tasks
$TaskRows = ""
if ($TasksXML) {
    $SuspTaskList = @($TasksXML.AllTasks | Where-Object { $_.IsSuspicious } | Select-Object -First 20)
    if (-not $SuspTaskList) { $SuspTaskList = @($TasksXML.AllTasks | Select-Object -First 15) }
    $TaskRows = ($SuspTaskList | ForEach-Object {
        $Susp = if ($_.IsSuspicious) { "background:#fff5f5" } else { "" }
        "<tr style='$Susp'>
            <td style='padding:7px 12px;font-size:12px'>$(if($_.IsSuspicious){'<span style=''background:#991b1b;color:white;padding:1px 5px;border-radius:3px;font-size:9px''>!</span> '})$(HtmlEnc $_.TaskName)</td>
            <td style='padding:7px 12px;font-size:11px;color:#6b7280'>$(HtmlEnc $_.TaskPath)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.State)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.RunAs)</td>
            <td style='padding:7px 12px;font-size:11px;color:#c2410c'>$(HtmlEnc $_.SuspiciousReasons)</td>
        </tr>"
    }) -join ""
}

# Deep persistence
$DeepRows = ""
if ($DeepPers -and $DeepPers.PersistenceFindings) {
    $DeepRows = ($DeepPers.PersistenceFindings | Select-Object -First 20 | ForEach-Object {
        $Color = if ($_.RiskLevel -eq "CRITICAL") { "background:#fff5f5" } elseif ($_.RiskLevel -eq "HIGH") { "background:#fff7ed" } else { "" }
        "<tr style='$Color'>
            <td style='padding:7px 12px;font-size:12px'>$(Get-SevBadge $_.RiskLevel)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.Category)</td>
            <td style='padding:7px 12px;font-size:12px;word-break:break-all'>$(HtmlEnc $_.RegistryKey)</td>
            <td style='padding:7px 12px;font-size:11px;color:#6b7280;word-break:break-all'>$(HtmlEnc $_.Value)</td>
        </tr>"
    }) -join ""
}

# Defender detections
$DefRows = ""
if ($DefData -and $DefData.ThreatHistory) {
    $DefRows = ($DefData.ThreatHistory | Select-Object -First 20 | ForEach-Object {
        $Sev = if ($_.Severity -in @("Severe","High")) { "background:#fff5f5" } else { "" }
        "<tr style='$Sev'>
            <td style='padding:7px 12px;font-size:12px;font-weight:500'>$(HtmlEnc $_.ThreatName)</td>
            <td style='padding:7px 12px;font-size:12px'>$(Get-SevBadge $_.Severity)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.InitialDetectionTime)</td>
            <td style='padding:7px 12px;font-size:12px'>$(if($_.ActionSuccess){'<span style=''color:#15803d''>Remediated</span>'}else{'<span style=''color:#991b1b''>FAILED</span>'})</td>
            <td style='padding:7px 12px;font-size:11px;color:#6b7280'>$(HtmlEnc ($_.Resources -join ','))</td>
        </tr>"
    }) -join ""
}

# USB history
$USBRows = ""
if ($USBData -and $USBData.USBStorHistory) {
    $USBRows = ($USBData.USBStorHistory | Select-Object -First 15 | ForEach-Object {
        "<tr>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.FriendlyName)</td>
            <td style='padding:7px 12px;font-size:11px;font-family:monospace'>$(HtmlEnc $_.SerialNumber)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.Manufacturer)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.DeviceType)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.LastArrival)</td>
        </tr>"
    }) -join ""
}

# Logon events (suspicious)
$LogonRows = ""
if ($LogonData -and $LogonData.LogonEvents) {
    $SuspLogons = @($LogonData.LogonEvents | Where-Object { $_.IsSuspicious } | Select-Object -First 20)
    if (-not $SuspLogons) { $SuspLogons = @($LogonData.LogonEvents | Select-Object -Last 15) }
    $LogonRows = ($SuspLogons | ForEach-Object {
        $Susp = if ($_.IsSuspicious) { "background:#fff5f5" } else { "" }
        "<tr style='$Susp'>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.TimeCreated)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.TargetUser)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.LogonTypeName)</td>
            <td style='padding:7px 12px;font-size:12px;font-family:monospace'>$(HtmlEnc $_.SourceIP)</td>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.AuthPackage)</td>
            <td style='padding:7px 12px;font-size:11px;color:#c2410c'>$(HtmlEnc $_.SuspiciousReasons)</td>
        </tr>"
    }) -join ""
}

# PS suspicious
$PSRows = ""
if ($PSLog -and $PSLog.ScriptBlockEvents) {
    $SuspPS2 = @($PSLog.ScriptBlockEvents | Where-Object { $_.IsSuspicious } | Select-Object -First 15)
    $PSRows = ($SuspPS2 | ForEach-Object {
        "<tr style='background:#fff5f5'>
            <td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.TimeCreated)</td>
            <td style='padding:7px 12px;font-size:11px;color:#c2410c'>$(HtmlEnc ($_.SuspiciousIndicators -join ', '))</td>
            <td style='padding:7px 12px;font-size:11px;font-family:monospace;word-break:break-all;max-width:400px'>$(if($_.ScriptText){HtmlEnc $_.ScriptText.Substring(0,[Math]::Min(200,$_.ScriptText.Length))})</td>
        </tr>"
    }) -join ""
}

# Tables without rows: nothing found, or not collected.
if (-not $NetRows)   { $NetRows   = Get-EmptyRow 7 "NetworkConnections" "No established external connections found" }
if (-not $ProcRows)  { $ProcRows  = Get-EmptyRow 7 "RunningProcesses" "No processes in the evidence" }
if (-not $SvcRows)   { $SvcRows   = Get-EmptyRow 5 "WindowsServices" "No services in the evidence" }
if (-not $UserRows)  { $UserRows  = Get-EmptyRow 5 "LocalUsersAndGroups" "No users in the evidence" }
if (-not $RunRows)   { $RunRows   = Get-EmptyRow 5 "RegistryRunKeys" "No run key entries found" }
if (-not $TaskRows)  { $TaskRows  = Get-EmptyRow 5 "ScheduledTaskXML" "No scheduled tasks in the evidence" }
if (-not $DeepRows)  { $DeepRows  = Get-EmptyRow 4 "Registry_Deep_Persistence" "No deep persistence findings" }
if (-not $DefRows)   { $DefRows   = Get-EmptyRow 5 "Defender_Scan_History" "No Defender detections found" }
# Program and file history: what each source can and cannot say comes first.
$HistData = $Evidence["ProgramHistory"]
function Get-HistTable([string]$Title, [string[]]$Heads, $Rows, [scriptblock]$Cells, [string]$None, [int]$Total = 0) {
    $body = (@($Rows | Where-Object { $_ }) | ForEach-Object { "<tr>" + ((@(& $Cells $_) | ForEach-Object { "<td style='padding:7px 12px;font-size:12px;overflow-wrap:anywhere;min-width:76px'>$(HtmlEnc $_)</td>" }) -join '') + "</tr>" }) -join ''
    if (-not $body) { $body = Get-EmptyRow $Heads.Count 'ProgramHistory' $None }
    "<div style='padding:16px 18px 8px;font-size:12px;font-weight:600;color:#0f2744;border-top:1px solid #e2e8f0'>$(HtmlEnc $Title)</div><table><tr>$(($Heads | ForEach-Object { "<th>$_</th>" }) -join '')</tr>$body</table>" +
        $(if ($Total -gt @($Rows).Count) { "<div class='table-note'>Showing $(@($Rows).Count) of $Total. The rest is in Program_History_*.json.</div>" })
}
function Get-Mb($n) { '{0:N1} MB' -f ([double]$n / 1MB) }
function Get-Utc($t) { if ($t) { "$t" -replace 'T', ' ' -replace '\.\d+Z?$|Z$', '' } else { '-' } }
$HistHtml = (Get-HistTable 'What was read' @('Source','Entries','What it means') $HistData.Sources { param($r) $r.Source; $(if ($r.Read) { $r.Entries } else { 'not read' }); $r.Note } 'Nothing was read')
if ($HistData) {
    if (@($HistData.MassRenames).Count) {
        $HistHtml += Get-HistTable 'Many files given the same new ending' @('Ending','Files','Kinds','Folders','From (UTC)','To (UTC)','Note left behind') @($HistData.MassRenames | Select-Object -First 10) { param($r) $r.Extension; $r.Files; $r.KindsOfFile; $r.Folders; (Get-Utc $r.FirstUtc); (Get-Utc $r.LastUtc); $(if ($r.NoteName) { $r.NoteName } else { '-' }) } ''
    }
    $exe = @($HistData.ProgramFiles | Where-Object { $_.Path -match '\.(exe|dll|scr|com|sys|msi|hta|vbs|vbe|bat|cmd|ps1|lnk|iso|img|docm|xlsm)$' } | Sort-Object { -not $_.DownloadedFrom }, { $_.Path -notmatch '\.(exe|scr|msi|hta|vbs|docm|xlsm|iso)$' }, @{ Expression = 'CreatedUtc'; Descending = $true })
    $HistHtml += Get-HistTable "New program files in places any user can write, last $($HistData.DaysBack) days" @('Made (UTC)','File','Still there','Downloaded from') @($exe | Select-Object -First 25) { param($r) (Get-Utc $r.CreatedUtc); $r.Path; $(if ($r.Deleted) { 'no, deleted' } else { 'yes' }); $(if ($r.DownloadedFrom) { $r.DownloadedFrom } else { '-' }) } 'None found, or the file table was not read (see above)' $exe.Count
    $net = @($HistData.NetworkUse)
    $HistHtml += Get-HistTable 'Programs that sent the most' @('Program','User','Sent','Received','Most in one day','Signature') @($net | Select-Object -First 15) { param($r) $r.Program; $r.User; (Get-Mb $r.BytesSent); (Get-Mb $r.BytesReceived); "$(Get-Mb $r.BytesSentBusiestDay) on $($r.BusiestDay)"; $(if ($r.Signature) { "$($r.Signature) $($r.Signer)" } else { '-' }) } 'SRUM was not read (see above)' $net.Count
    $jl = @($HistData.JumpLists | Sort-Object LastOpenedUtc -Descending)
    $HistHtml += Get-HistTable 'Files opened by users, newest first' @('Last opened (UTC)','User','File','Times') @($jl | Select-Object -First 15) { param($r) (Get-Utc $r.LastOpenedUtc); $r.User; $r.Path; $r.Count } 'None found' $jl.Count
}
$LogData = $Evidence["LogRuleFindings"]
if ($LogData) {
    $lr = @($LogData.Findings | Where-Object { $_ })
    $HistHtml += "<p style='padding:12px 18px 0;font-size:12px;color:#475569'>$(HtmlEnc "$($LogData.Rules.Count) community (Sigma) rules were checked on $($LogData.EventsRead) events from $("$($LogData.FirstEventUtc)" -replace 'T.*') to $("$($LogData.LastEventUtc)" -replace 'T.*'). A match is a lead to check, not proof. Rules by the SigmaHQ authors, Detection Rule License 1.1.")</p>"
    $HistHtml += Get-HistTable 'Community log rules that matched, highest level first' @('Level','Rule','Times','First seen (UTC)','Last seen (UTC)','First record') @($lr | Select-Object -First 40) { param($r) $r.RuleLevel; "$($r.Title) (rule by $($r.RuleAuthor))"; $r.Count; (Get-Utc $r.FirstSeenUtc); (Get-Utc $r.LastSeenUtc); $e = "$(@($r.Evidence)[0].Detail)"; $(if ($e.Length -gt 260) { $e.Substring(0, 260) + '...' } else { $e }) } 'No rule matched' $lr.Count
}
$ActData = $Evidence["ActivityTraces"]
if ($ActData) {
    $bin = @($ActData.RecycleBin | Sort-Object DeletedUtc -Descending)
    $HistHtml += Get-HistTable 'Files in the Recycle Bin, newest first' @('Deleted (UTC)','User','File','Still in the bin') @($bin | Select-Object -First 25) { param($r) (Get-Utc $r.DeletedUtc); $r.User; $r.Path; $(if ($r.StillInBin) { 'yes' } else { 'no' }) } 'Empty' $bin.Count
    $HistHtml += Get-HistTable 'Networks this machine joined' @('Name','Kind','First joined (UTC)','Last joined (UTC)') @($ActData.Networks | Sort-Object LastJoinedUtc -Descending | Select-Object -First 15) { param($r) $r.Name; $r.Kind; (Get-Utc $r.FirstJoinedUtc); (Get-Utc $r.LastJoinedUtc) } 'None found or no access' @($ActData.Networks).Count
    $HistHtml += Get-HistTable 'Activity sources' @('Source','Entries','Note') $ActData.Sources { param($r) $r.Source; $(if ($r.Read) { $r.Entries } else { 'not read' }); $r.Note } 'Nothing was read'
}
$DelData = $Evidence["DeletedFiles"]
if ($DelData) {
    $saved = @($DelData.Files | Where-Object { $_.SavedAs })
    $HistHtml += "<p style='padding:12px 18px 0;font-size:12px;color:#475569'>$(HtmlEnc ((@($DelData.Volumes | ForEach-Object { "$($_.Volume) $($_.Deleted) deleted files listed, $($_.Whole) recovered whole, $($_.Part) in part, $($_.NameOnly) known by name only.$(if ($_.Note) { " $($_.Note)." })" }) -join ' ') + ' Recovered means that the space was still free. It can hold later data.'))</p>"
    $HistHtml += Get-HistTable 'Deleted files that were recovered' @('Last change (UTC)','File','Size','State','SHA-256') @($saved | Select-Object -First 40) { param($r) (Get-Utc $r.ChangedUtc); $r.Path; $r.Size; "$($r.State): $($r.Note)"; $r.SHA256 } 'Nothing could be recovered' $saved.Count
}
$RawData = $Evidence["RawArtifacts"]
if ($RawData) {
    $HistHtml += Get-HistTable "Original files kept as evidence ($($RawData.FilesCopied) files, $($RawData.SizeMB) MB, read from: $($RawData.ReadFrom))" @('Group','Copied','MB','Not copied','Why') $RawData.Groups { param($r) $r.Group; $r.Copied; $r.SizeMB; $r.NotCopied; (@($r.Reasons) -join '; ') } 'Nothing was copied'
}
if (-not $USBRows)   { $USBRows   = Get-EmptyRow 5 "USB_Device_Driver_WER" "No USB storage devices found" }
if (-not $LogonRows) { $LogonRows = Get-EmptyRow 6 "Logon_Sessions_Deep" "No logon events in the evidence" }
if (-not $PSRows)    { $PSRows    = Get-EmptyRow 3 "PowerShellEventLog" "No suspicious PowerShell script blocks found" }
$IOCRowsHtml = ($IOCRows | Select-Object -First 50 | ForEach-Object {
    $cc = switch ($_.Confidence) { 'High' { '#991b1b' } 'Medium' { '#b45309' } default { '#64748b' } }
    "<tr><td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.Type)</td><td style='padding:7px 12px;font-size:12px;font-family:monospace;word-break:break-all'>$(HtmlEnc $_.Value)$(if ($_.File) { "<div style='color:#64748b;font-size:11px'>$(HtmlEnc $_.File)</div>" })</td><td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.Assessment)</td><td style='padding:7px 12px;font-size:12px;font-weight:600;color:$cc'>$(HtmlEnc $_.Confidence)</td><td style='padding:7px 12px;font-size:12px;white-space:nowrap'>$(if ($_.FirstSeenUtc) { HtmlEnc $_.FirstSeenUtc } else { 'not recorded' })</td><td style='padding:7px 12px;font-size:12px'>$(HtmlEnc $_.Reason)</td></tr>"
}) -join ""
if (-not $IOCRowsHtml) { $IOCRowsHtml = "<tr><td colspan='6' style='padding:16px;text-align:center;color:#6b7280'>No finding names an indicator$(if ($ThreatGaps.Count) { '. Not collected: ' + (HtmlEnc ($ThreatGaps -join ', ')) })</td></tr>" }
$InternalHtml = if ($IOCInternal.Count) { "<p style='padding:0 18px 12px;font-size:12px;color:#475569'><strong>Internal addresses named in findings</strong> (computers to check next, not to block): $(HtmlEnc (($IOCInternal | ForEach-Object { $_.Address } | Select-Object -Unique) -join ', '))</p>" }

# Evidence collection table
$EvidRows = ($Evidence.Keys | Sort-Object | ForEach-Object {
    $D = $Evidence[$_]
    $Cnt = try {
        if     ($D.EventCount)      { $D.EventCount }
        elseif ($D.ProcessCount)    { $D.ProcessCount }
        elseif ($D.ConnectionCount) { $D.ConnectionCount }
        elseif ($D.ServiceCount)    { $D.ServiceCount }
        elseif ($D.TaskCount)       { $D.TaskCount }
        elseif ($D.RuleCount)       { $D.RuleCount }
        elseif ($D.EntryCount)      { $D.EntryCount }
        elseif ($D.TotalEntries)    { $D.TotalEntries }
        elseif ($D.HotfixCount)     { $D.HotfixCount }
        elseif ($D.USBCount)        { $D.USBCount }
        elseif ($D.TotalDetections) { $D.TotalDetections }
        else { "-" }
    } catch { "-" }
    $ColTime = try { $D.ChainOfCustody.CollectedAt.ToString() -replace "T"," " -replace "\.\d+.*","" } catch { "-" }
    $SHA = try { $D.ChainOfCustody.SHA256 } catch { "" }
    "<tr>
        <td style='padding:8px 12px;font-size:12px;font-weight:500'>$(HtmlEnc $_)</td>
        <td style='padding:8px 12px;text-align:center'><span style='color:#15803d;font-weight:600'>Collected</span></td>
        <td style='padding:8px 12px;text-align:center;font-size:12px'>$Cnt</td>
        <td style='padding:8px 12px;font-size:11px;color:#6b7280'>$(HtmlEnc $ColTime)</td>
    </tr>"
}) -join ""

# Per-category coverage bars (collected = data or empty; both mean the source was captured)
$CovCatRows = ($CovRows | Group-Object Cat | Sort-Object @{E={($_.Group|Where-Object{$_.Status -eq 'Collected'}).Count / $_.Count}} | ForEach-Object {
    $c = @($_.Group | Where-Object { $_.Status -eq "Collected" }).Count
    $pct = [math]::Round($c / $_.Count * 100)
    $barCol = if ($pct -ge 90) { "#15803d" } elseif ($pct -ge 60) { "#b45309" } else { "#991b1b" }
    "<div class='cov-cat'><div class='lbl2'>$(HtmlEnc $_.Name)</div><div class='cov-bar'><i style='width:${pct}%;background:$barCol'></i></div><div class='pct'>$c/$($_.Count) ($pct%)</div></div>"
}) -join ""

# Artifact chips: green = collected with data, outlined slate = collected but empty,
# amber = skipped (needs admin/tool), red = not collected.
$CovChips = ($CovRows | Sort-Object Cat,Name | ForEach-Object {
    if ($_.Status -eq "Collected" -and $_.Empty) {
        $col="#64748b"; $tag="o"; $suffix=" (empty)"; $state="Collected (no records)"
    } elseif ($_.Partly) {
        $col="#b45309"; $tag="+"; $suffix=" (partly)"; $state="Collected in part"
    } elseif ($_.Status -eq "Collected") {
        $col="#15803d"; $tag="+"; $suffix="";         $state="Collected"
    } elseif ($_.Status -eq "Skipped") {
        $col="#b45309"; $tag="~"; $suffix="";         $state="Skipped"
    } else {
        $col="#991b1b"; $tag="x"; $suffix="";         $state="Not collected"
    }
    "<span class='cov-chip' style='border-color:$col;color:$col' title='$(HtmlEnc "$($_.Cat) - $state$(if ($_.Why) { ": $($_.Why)" })")'>$tag $(HtmlEnc $_.Name)$suffix</span>"
}) -join ""

$CoverageSection = @"
<!-- S1B: Collection Coverage -->
<div class="section" id="scov">
<div class="section-hdr"><h2>Collection Coverage - What Was Collected vs Missed</h2><span class="badge $(if($CovPct -lt 70){'badge-red'}elseif($CovPct -lt 90){'badge-amber'}else{'badge-green'})">$CovPct% collected</span></div>
<div class="cov-wrap">
  <div class="cov-donut" style="background:conic-gradient($CovRingColor 0% $CovPct%, #b45309 $CovPct% $CovPctSkip%, #e2e8f0 $CovPctSkip% 100%)">
    <div class="cov-donut-inner"><div class="p" style="color:$CovRingColor">$CovPct%</div><div class="s">collected</div></div>
  </div>
  <div class="cov-cats">
    <div style="display:flex;gap:18px;margin-bottom:10px;flex-wrap:wrap">
      <div><div style="font-size:22px;font-weight:800;color:#15803d">$CovWithData</div><div style="font-size:11px;color:#64748b">Collected (with data)</div></div>
      <div><div style="font-size:22px;font-weight:800;color:#64748b">$CovEmpty</div><div style="font-size:11px;color:#64748b">Collected (no records)</div></div>
      <div><div style="font-size:22px;font-weight:800;color:#b45309">$CovSkipped</div><div style="font-size:11px;color:#64748b">Skipped (needs admin/tool)</div></div>
      <div><div style="font-size:22px;font-weight:800;color:#991b1b">$CovMissing</div><div style="font-size:11px;color:#64748b">Not Collected</div></div>
      <div><div style="font-size:22px;font-weight:800;color:#0f2744">$CovTotal</div><div style="font-size:11px;color:#64748b">Total Artifact Types</div></div>
    </div>
    $CovCatRows
    <div class="cov-legend">
      <span><span class="cov-dot" style="background:#15803d"></span>Collected (with data)</span>
      <span><span class="cov-dot" style="background:#64748b"></span>Collected (no records)</span>
      <span><span class="cov-dot" style="background:#b45309"></span>Skipped (needs admin or tool)</span>
      <span><span class="cov-dot" style="background:#991b1b"></span>Not collected</span>
    </div>
  </div>
</div>
<div class="cov-chips">$CovChips</div>
</div>
"@

# HTML
$HTML = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>IR Report - $(HtmlEnc $CaseNum) - $(HtmlEnc $Hostname)</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',Arial,sans-serif;background:#f1f5f9;color:#1e293b}
.page-header{background:#0f2744}
.header-top{background:#07192d;padding:10px 40px;display:flex;justify-content:space-between;align-items:center;font-size:11px;color:rgba(255,255,255,.6);letter-spacing:.5px}
.header-main{padding:24px 40px 20px;color:white}
.header-main h1{font-size:24px;font-weight:700;letter-spacing:.3px}
.header-main p{font-size:12px;opacity:.7;margin-top:4px}
.meta-bar{background:#162d4a;padding:12px 40px;display:flex;gap:28px;flex-wrap:wrap}
.meta-item .lbl{font-size:10px;text-transform:uppercase;letter-spacing:.8px;opacity:.55;color:white}
.meta-item .val{font-size:13px;font-weight:500;color:white;margin-top:1px}
.risk-banner{padding:18px 40px;background:$RiskColor;color:white;display:flex;align-items:center;gap:24px;flex-wrap:wrap}
.risk-banner .big{font-size:28px;font-weight:800}
.risk-banner .small{font-size:11px;opacity:.8;text-transform:uppercase;letter-spacing:.5px}
.risk-banner .desc{font-size:13px;opacity:.9;max-width:600px}
.container{max-width:1600px;margin:0 auto;padding:24px 32px}
.section{background:white;border-radius:8px;margin-bottom:20px;box-shadow:0 1px 4px rgba(0,0,0,.07);overflow:hidden}
.section-hdr{background:#f8fafc;border-bottom:2px solid #e2e8f0;padding:13px 18px;display:flex;align-items:center;gap:10px}
.section-hdr h2{font-size:14px;font-weight:700;color:#0f2744}
.badge{background:#0f2744;color:white;font-size:10px;padding:2px 8px;border-radius:10px;font-weight:600}
.badge-red{background:#991b1b}
.badge-amber{background:#b45309}
.badge-green{background:#15803d}
.badge-none{background:#64748b}
.stat.na{background:#f8fafc;border-style:dashed}
.stat.na .num{font-size:13px;font-weight:600;color:#64748b;padding:8px 0}
.verdict-limit{padding:10px 40px;background:#fffbeb;border-bottom:1px solid #fde68a;color:#78350f;font-size:13px}
.stat-grid{display:flex;flex-wrap:wrap;gap:12px;padding:18px}
.stat{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:14px 18px;text-align:center;min-width:105px}
.stat .num{font-size:26px;font-weight:800;color:#0f2744}
.stat .lbl{font-size:11px;color:#64748b;margin-top:3px}
.stat.alert{background:#fff5f5;border-color:#fca5a5}
.stat.alert .num{color:#991b1b}
.stat.warn{background:#fffbeb;border-color:#fde68a}
.stat.warn .num{color:#b45309}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:20px}
.grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px}
.info-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;padding:18px}
.info-row{background:#f8fafc;border-left:3px solid #0f2744;border-radius:4px;padding:9px 14px}
.info-row .k{font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:.5px}
.info-row .v{font-size:13px;font-weight:500;margin-top:2px}
table{width:100%;border-collapse:collapse}
th{background:#0f2744;color:white;padding:9px 12px;text-align:left;font-size:11px;font-weight:600;letter-spacing:.3px;text-transform:uppercase}
td{border-bottom:1px solid #f1f5f9;vertical-align:top}
tr:hover td{background:#f8fafc!important}
.toc{padding:20px}
.toc a{display:block;color:#0f2744;font-size:13px;padding:4px 0;text-decoration:none;border-bottom:1px solid #f1f5f9}
.toc a:hover{color:#2563eb}
.toc-num{display:inline-block;width:24px;font-size:11px;color:#94a3b8}
.footer{background:#0f2744;color:white;padding:18px 40px;display:flex;justify-content:space-between;font-size:11px;opacity:.9;margin-top:24px}
@media print{body{background:white}.container{padding:0 10px}}
.cov-wrap{display:flex;gap:28px;padding:20px;flex-wrap:wrap;align-items:center}
.cov-donut{width:150px;height:150px;border-radius:50%;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.cov-donut-inner{width:112px;height:112px;border-radius:50%;background:white;display:flex;flex-direction:column;align-items:center;justify-content:center}
.cov-donut-inner .p{font-size:30px;font-weight:800;line-height:1}
.cov-donut-inner .s{font-size:10px;color:#64748b;text-transform:uppercase;letter-spacing:.5px;margin-top:2px}
.cov-cats{flex:1;min-width:300px}
.cov-cat{display:flex;align-items:center;gap:10px;margin:5px 0;font-size:12px}
.cov-cat .lbl2{width:170px;color:#334155;flex-shrink:0}
.cov-bar{flex:1;height:12px;background:#e2e8f0;border-radius:6px;overflow:hidden}
.cov-bar > i{display:block;height:100%;border-radius:6px}
.cov-cat .pct{width:86px;text-align:right;color:#64748b;flex-shrink:0}
.cov-legend{display:flex;gap:16px;font-size:12px;flex-wrap:wrap;margin-top:12px;color:#475569}
.cov-legend span{display:inline-flex;align-items:center;gap:5px}
.cov-dot{width:10px;height:10px;border-radius:2px;display:inline-block}
.cov-chips{display:flex;flex-wrap:wrap;gap:6px;padding:4px 18px 18px}
.cov-chip{border:1px solid;border-radius:12px;padding:2px 10px;font-size:11px;font-weight:500;background:white;white-space:nowrap}
.rpt-toolbar{position:sticky;top:0;z-index:5;background:#0f2744;padding:10px 16px;border-radius:8px;margin-bottom:16px;display:flex;gap:10px;align-items:center;box-shadow:0 2px 6px rgba(0,0,0,.15)}
.rpt-toolbar input{flex:1;padding:8px 12px;border:none;border-radius:5px;font-size:13px}
.rpt-toolbar .hint{color:rgba(255,255,255,.7);font-size:11px;white-space:nowrap}
th.sortable{cursor:pointer;user-select:none} th.sortable:hover{background:#163758}
th.sortable .arrow{opacity:.5;font-size:9px;margin-left:4px}
.table-note{padding:6px 18px 14px;font-size:11px;color:#6b7280;font-style:italic}
</style>
</head>
<body>

<div class="page-header">
<div class="header-top">
  <span>WINDOWS DFIR TOOLKIT v$($Global:DFIR_ToolVersion) - CONFIDENTIAL INCIDENT RESPONSE REPORT</span>
  <span>RESTRICTED - AUTHORIZED INVESTIGATORS ONLY</span>
</div>
<div class="header-main">
  $(try { [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\Tools\hawk_mark.html')).Replace('@NAME@', 'Windows') } catch { '' })
  <h1>Incident Response Investigation Report</h1>
  <p>Digital Forensics Evidence Collection and Analysis - Powered by Windows DFIR Toolkit v$($Global:DFIR_ToolVersion)</p>
</div>
<div class="meta-bar">
  <div class="meta-item"><div class="lbl">Case Number</div><div class="val">$(HtmlEnc $CaseNum)</div></div>
  <div class="meta-item"><div class="lbl">Investigator</div><div class="val">$(HtmlEnc $Investigator)</div></div>
  <div class="meta-item"><div class="lbl">Host Examined</div><div class="val">$(HtmlEnc $Hostname)</div></div>
  <div class="meta-item"><div class="lbl">Operating System</div><div class="val">$(HtmlEnc (Show $OSCaption 'SystemInformation')) (Build $(HtmlEnc (Show $OSBuild 'SystemInformation')))</div></div>
  <div class="meta-item"><div class="lbl">Domain</div><div class="val">$(HtmlEnc (Show $DomainName 'SystemInformation')) - $(HtmlEnc (Show $DomainRole 'SystemInformation'))</div></div>
  <div class="meta-item"><div class="lbl">Last Boot Time</div><div class="val">$(HtmlEnc (Show $LastBoot 'SystemInformation'))</div></div>
  <div class="meta-item"><div class="lbl">Uptime</div><div class="val">$(HtmlEnc (Show $UptimeDays 'SystemInformation'))$(if ($null -ne $UptimeDays) { ' days' })</div></div>
  <div class="meta-item"><div class="lbl">Report Generated</div><div class="val">$GenDateUtc UTC</div></div>
</div>
</div>

<div class="risk-banner">
  <div>
    <div class="small">Threat Level</div>
    <div class="big">$RiskLevel</div>
  </div>
  <div style="width:1px;height:44px;background:rgba(255,255,255,.3)"></div>
  <div>
    <div class="small">Threat Score</div>
    <div class="big">$RiskScore<span style="font-size:16px;font-weight:400">/100</span></div>
    <div class="small" style="opacity:.75">$ThreatFindingCount active-threat finding(s)</div>
  </div>
  <div style="width:1px;height:44px;background:rgba(255,255,255,.3)"></div>
  <div>
    <div class="small">Security Posture</div>
    <div class="big" style="color:$(if($PostureLevel -in @('WEAK','FAIR')){'#fca5a5'}elseif($PostureLevel -eq 'NOT ASSESSED'){'white'}else{'#bbf7d0'})">$PostureLevel$(if ($PostureLevel -ne 'NOT ASSESSED') { " <span style='font-size:16px;font-weight:400'>($PostureScore/100)</span>" })</div>
    <div class="small" style="opacity:.75">$PostureFindingCount hardening gap(s) - not a compromise signal</div>
  </div>
  <div style="width:1px;height:44px;background:rgba(255,255,255,.3)"></div>
  <div>
    <div class="small">Evidence Coverage</div>
    <div class="big">$CovPct%</div>
    <div class="small" style="opacity:.75">$CovCollected of $CovTotal evidence types</div>
  </div>
  <div style="width:1px;height:44px;background:rgba(255,255,255,.3)"></div>
  <div class="desc">Threat Score reflects active-compromise indicators only (log clearing, web shells, DCSync, C2, IOC matches, ...). Security Posture reflects hardening gaps (WDigest, LSASS PPL, patches, ...) and does NOT raise the threat level. Designed to support: NIST SP 800-61, MITRE ATT&amp;CK v20.1.</div>
</div>

<div class="verdict-limit"><strong>How far this verdict reaches:</strong> $(HtmlEnc $VerdictLimit)</div>

<div class="container">

<div class="rpt-toolbar">
  <input type="text" id="rptSearch" placeholder="Search the whole report (process, IP, user, hash, path, service...)" oninput="rptFilter()">
  <span class="hint">click any column header to sort</span>
</div>

$BriefSection

<!-- Table of Contents -->
<div class="section">
<div class="section-hdr"><h2>Table of Contents</h2></div>
<div class="toc">
  <a href="#sbrief"><span class="toc-num">*</span> What Happened, What To Do Next</a>
  <a href="#s1"><span class="toc-num">01</span> Key Figures</a>
  <a href="#scov"><span class="toc-num">*</span> Collection Coverage (collected vs missed)</a>
  <a href="#scorr"><span class="toc-num">*</span> Correlated Attack Chains</a>
  <a href="#s2"><span class="toc-num">02</span> Risk Findings and Recommendations</a>
  <a href="#s3"><span class="toc-num">03</span> System Information</a>
  <a href="#s4"><span class="toc-num">04</span> Network Connections</a>
  <a href="#s5"><span class="toc-num">05</span> Running Processes</a>
  <a href="#s6"><span class="toc-num">06</span> Windows Services</a>
  <a href="#s7"><span class="toc-num">07</span> User Accounts</a>
  <a href="#s8"><span class="toc-num">08</span> Persistence Mechanisms</a>
  <a href="#s9"><span class="toc-num">09</span> Defender Detections</a>
  <a href="#s10"><span class="toc-num">10</span> Logon Activity</a>
  <a href="#s11"><span class="toc-num">11</span> Suspicious PowerShell Activity</a>
  <a href="#s12"><span class="toc-num">12</span> USB Device History</a>
  <a href="#s12b"><span class="toc-num">12b</span> Program and File History</a>
  <a href="#s13"><span class="toc-num">13</span> IOC Summary</a>
  <a href="#s14"><span class="toc-num">14</span> Evidence Collection Summary</a>
  <a href="#s15"><span class="toc-num">15</span> Chain of Custody</a>
</div>
</div>

<!-- S1: Executive Summary -->
<div class="section" id="s1">
<div class="section-hdr"><h2>01 - Key Figures</h2><span class="badge">$($Evidence.Count) artifact types collected</span></div>
<div class="stat-grid">
  $(Get-Stat $TotalProcs 'RunningProcesses' 'Running Processes' $(if($UnsignedProcs -gt 0){'alert'}else{''}))
  $(Get-Stat $UnsignedProcs 'RunningProcesses' 'Unsigned Processes' $(if($UnsignedProcs -gt 0){'alert'}else{''}))
  $(Get-Stat $SuspProcs 'RunningProcesses' 'Suspicious Processes' $(if($SuspProcs -gt 0){'alert'}else{''}))
  $(Get-Stat $ExtConns 'NetworkConnections' 'External Connections' $(if($ExtConns -gt 5){'warn'}else{''}))
  $(Get-Stat $SuspConns 'NetworkConnections' 'Suspicious Connections' $(if($SuspConns -gt 0){'alert'}else{''}))
  $(Get-Stat $TotalSvcs 'WindowsServices' 'Windows Services' '')
  $(Get-Stat $UnsignedSvcs 'WindowsServices' 'Unsigned Services' $(if($UnsignedSvcs -gt 0){'alert'}else{''}))
  $(Get-Stat $DefDetections 'Defender_Scan_History' 'AV Detections' $(if($DefDetections -gt 0){'alert'}else{''}))
  $(Get-Stat $SuspPS 'PowerShellEventLog' 'Suspicious PS Blocks' $(if($SuspPS -gt 0){'alert'}else{''}))
  $(Get-Stat $FailedLogons @('Logon_Sessions_Deep','SecurityEventLog') 'Failed Logons' $(if($FailedLogons -gt 5){'warn'}else{''}))
  $(Get-Stat $BruteForce 'Logon_Sessions_Deep' 'Brute Force IPs' $(if($BruteForce -gt 0){'alert'}else{''}))
  $(Get-Stat $RogueCerts 'CertificateStore' 'Rogue Root Certs' $(if($RogueCerts -gt 0){'alert'}else{''}))
  $(Get-Stat $WebShellCount 'IIS_WebShell_Detection' 'Web Shells' $(if($WebShellCount -gt 0){'alert'}else{''}))
  $(Get-Stat ($LogClears + $AFHighOther) 'AntiForensics' 'Anti-Forensics' $(if($LogClears -gt 0){'alert'}elseif($AFHighOther -gt 0){'warn'}else{''}))
  $(Get-Stat $(if ($IOCMatch.IndicatorsLoaded) { $IOCHitInd }) 'IOC_Matches' 'Matches With Your List' $(if($IOCHitInd -gt 0){'alert'}else{''}))
  $(Get-Stat $KerbCandidates 'Kerberoasting_Evidence' 'Kerberoasting' $(if($KerbCandidates -gt 0){'alert'}else{''}))
  $(Get-Stat $DCSyncCands 'DCSync_Detection' 'DCSync Candidates' $(if($DCSyncCands -gt 0){'alert'}else{''}))
  $(Get-Stat $UnsignedDrvs 'USB_Device_Driver_WER' 'Unsigned Drivers' $(if($UnsignedDrvs -gt 0){'alert'}else{''}))
  $(Get-Stat $SuspPipes 'NamedPipes' 'C2 Pipe Patterns' $(if($SuspPipes -gt 0){'warn'}else{''}))
  $(Get-Stat $SuspDLLs 'LoadedDLLs' 'Suspicious DLLs' $(if($SuspDLLs -gt 0){'warn'}else{''}))
  $(Get-Stat $CritPatch 'PatchLevel' 'Critical Patches Missing' $(if($CritPatch -gt 0){'alert'}else{''}))
  <div class="stat"><div class="num" style="color:$RiskColor">$RiskScore/100</div><div class="lbl">Threat Score</div></div>
  <div class="stat"><div class="num" style="color:$PostureColor$(if ($PostureLevel -eq 'NOT ASSESSED') { ';font-size:15px' })">$(if ($PostureLevel -eq 'NOT ASSESSED') { 'Not assessed' } else { "$PostureScore/100" })</div><div class="lbl">Posture Gaps</div></div>
</div>
</div>

$CoverageSection

$CorrSection

<!-- S2: Risk Findings -->
<div class="section" id="s2">
<div class="section-hdr"><h2>02 - Risk Findings and Recommendations</h2><span class="badge badge-red">$($RiskFindings.Count) findings</span></div>
<table>
  <tr><th style="width:100px">Severity</th><th style="width:160px">Category</th><th>Finding</th><th style="width:300px">Recommendation</th><th style="width:100px">MITRE</th></tr>
  $RiskRows
</table>
</div>

<!-- S3: System Info -->
<div class="section" id="s3">
<div class="section-hdr"><h2>03 - System Information</h2></div>
<div class="info-grid">
  <div class="info-row"><div class="k">Hostname</div><div class="v">$(HtmlEnc $Hostname)</div></div>
  <div class="info-row"><div class="k">Operating System</div><div class="v">$(HtmlEnc (Show $OSCaption 'SystemInformation'))</div></div>
  <div class="info-row"><div class="k">OS Build</div><div class="v">$(HtmlEnc (Show $OSBuild 'SystemInformation'))</div></div>
  <div class="info-row"><div class="k">Processor</div><div class="v">$(HtmlEnc (Show $CPU 'SystemInformation'))</div></div>
  <div class="info-row"><div class="k">Total RAM</div><div class="v">$(HtmlEnc $TotalRAM)</div></div>
  <div class="info-row"><div class="k">Domain</div><div class="v">$(HtmlEnc (Show $DomainName 'SystemInformation'))</div></div>
  <div class="info-row"><div class="k">Domain Role</div><div class="v">$(HtmlEnc (Show $DomainRole 'SystemInformation'))</div></div>
  <div class="info-row"><div class="k">Time Zone</div><div class="v">$(HtmlEnc (Show $TimeZone 'SystemInformation'))</div></div>
  <div class="info-row"><div class="k">Last Boot Time</div><div class="v">$(HtmlEnc (Show $LastBoot 'SystemInformation'))</div></div>
  <div class="info-row"><div class="k">System Uptime</div><div class="v">$(HtmlEnc (Show $UptimeDays 'SystemInformation'))$(if ($null -ne $UptimeDays) { ' days' })</div></div>
  <div class="info-row"><div class="k">WDigest Status</div><div class="v" style="color:$(if($WDigestRisk){'#991b1b'}elseif($WDigestText -eq $NoData){'#64748b'}else{'#15803d'})">$WDigestText</div></div>
  <div class="info-row"><div class="k">LSASS PPL Protection</div><div class="v" style="color:$(if($LSASSProtected){'#15803d'}elseif($PPLText -eq $NoData){'#64748b'}else{'#b45309'})">$PPLText</div></div>
  <div class="info-row"><div class="k">UAC Status</div><div class="v" style="color:$(if($UACDisabled){'#991b1b'}elseif($UACText -eq $NoData){'#64748b'}else{'#15803d'})">$UACText</div></div>
  <div class="info-row"><div class="k">TPM Present</div><div class="v">$(HtmlEnc (Show $TPMPresent 'TPM_SecureBoot_BitLocker'))</div></div>
  <div class="info-row"><div class="k">Secure Boot</div><div class="v">$(HtmlEnc (Show $SecureBootOn 'TPM_SecureBoot_BitLocker'))</div></div>
  <div class="info-row"><div class="k">BitLocker Volumes</div><div class="v">$(Show $BitLockerCount 'TPM_SecureBoot_BitLocker')</div></div>
  <div class="info-row"><div class="k">Installed Patches</div><div class="v">$(HtmlEnc $PatchText)</div></div>
  <div class="info-row"><div class="k">RAM Dump</div><div class="v">$(HtmlEnc $RAMSize)</div></div>
  <div class="info-row"><div class="k">Network Capture (ETL)</div><div class="v">$(HtmlEnc $CaptureETL)</div></div>
  <div class="info-row"><div class="k">Credential Manager</div><div class="v">$(if (Test-Have 'CredentialArtifacts') { "$CredMgrCount stored credentials" } else { $NoData })</div></div>
</div>
</div>

<!-- S4: Network -->
<div class="section" id="s4">
<div class="section-hdr"><h2>04 - Active Network Connections (External)</h2>$(Get-SectionBadge 'NetworkConnections' "$ExtConns external established" ($SuspConns -gt 0))</div>
<table>
  <tr><th>Process</th><th>PID</th><th>Local</th><th>Remote Address</th><th>Port</th><th>State</th><th>Path</th></tr>
  $NetRows
</table>
$(if($ExtConns -gt 30){"<div class='table-note'>Showing first 30 of $ExtConns external connections (search/sort above). Full data in the NetworkConnections JSON.</div>"})
</div>

<!-- S5: Processes -->
<div class="section" id="s5">
<div class="section-hdr"><h2>05 - Running Processes</h2>$(Get-SectionBadge 'RunningProcesses' "$TotalProcs total | $SuspProcs suspicious | $UnsignedProcs unsigned" ($SuspProcs -gt 0))</div>
<table>
  <tr><th>Process Name</th><th>PID</th><th>PPID</th><th>Signature</th><th>Executable Path</th><th>SHA256</th><th>Owner</th></tr>
  $ProcRows
</table>
$(if($TotalProcs -gt 30){"<div class='table-note'>Showing up to 30 of $TotalProcs processes (suspicious/unsigned prioritized; search/sort above). Full data in the RunningProcesses JSON.</div>"})
</div>

<!-- S6: Services -->
<div class="section" id="s6">
<div class="section-hdr"><h2>06 - Windows Services</h2>$(Get-SectionBadge 'WindowsServices' "$TotalSvcs total | $SuspSvcs suspicious" ($SuspSvcs -gt 0))</div>
<table>
  <tr><th>Service Name</th><th>Display Name</th><th>State</th><th>Binary Path</th><th>Run As</th></tr>
  $SvcRows
</table>
$(if($TotalSvcs -gt 20){"<div class='table-note'>Showing up to 20 of $TotalSvcs services (suspicious/unsigned/running prioritized; search/sort above). Full data in the WindowsServices JSON.</div>"})
</div>

<!-- S7: Users -->
<div class="section" id="s7">
<div class="section-hdr"><h2>07 - Local User Accounts</h2>$(Get-SectionBadge 'LocalUsersAndGroups' "$LocalUsers users | $AdminUsers admins")</div>
<table>
  <tr><th>Username</th><th>Status</th><th>Last Logon</th><th>Password Last Set</th><th>SID</th></tr>
  $UserRows
</table>
</div>

<!-- S8: Persistence -->
<div class="section" id="s8">
<div class="section-hdr"><h2>08 - Persistence Mechanisms</h2>$(Get-SectionBadge @('RegistryRunKeys','ScheduledTasks','ScheduledTaskXML','WMIPersistence') "run keys: $(Show $RunKeyCount 'RegistryRunKeys') | tasks: $(Show $TaskCount 'ScheduledTasks') | suspicious tasks: $(Show $SuspTasks 'ScheduledTaskXML') | WMI: $(Show $WMISubCount 'WMIPersistence')" (($CritPers+$HighPers) -gt 0))</div>
<div style="padding:16px 18px 8px;font-size:12px;font-weight:600;color:#0f2744;border-bottom:1px solid #f1f5f9">Registry Run Keys</div>
<table>
  <tr><th>User</th><th>Value Name</th><th>Command</th><th>Registry Path</th><th>Key last changed (UTC)</th></tr>
  $RunRows
</table>
<div style="padding:16px 18px 8px;font-size:12px;font-weight:600;color:#0f2744;border-bottom:1px solid #f1f5f9;border-top:2px solid #e2e8f0">Scheduled Tasks</div>
<table>
  <tr><th>Task Name</th><th>Task Path</th><th>State</th><th>Run As</th><th>Suspicious Reasons</th></tr>
  $TaskRows
</table>
<div style="padding:16px 18px 8px;font-size:12px;font-weight:600;color:#0f2744;border-bottom:1px solid #f1f5f9;border-top:2px solid #e2e8f0">Deep Registry Persistence</div>
<table>
  <tr><th>Risk</th><th>Category</th><th>Finding</th><th>Detail</th></tr>
  $DeepRows
</table>
</div>

<!-- S9: Defender -->
<div class="section" id="s9">
<div class="section-hdr"><h2>09 - Defender Detections</h2>$(Get-SectionBadge 'Defender_Scan_History' "$DefDetections total | $DefCritical critical" ($DefDetections -gt 0) 'badge-green')</div>
<table>
  <tr><th>Threat Name</th><th>Severity</th><th>Detection Time</th><th>Remediation</th><th>Resources</th></tr>
  $DefRows
</table>
</div>

<!-- S10: Logon -->
<div class="section" id="s10">
<div class="section-hdr"><h2>10 - Logon Activity</h2>$(Get-SectionBadge 'Logon_Sessions_Deep' "$TotalLogons logons | $FailedLogons failed | $BruteForce brute force IPs" ($BruteForce -gt 0))</div>
<table>
  <tr><th>Time</th><th>User</th><th>Logon Type</th><th>Source IP</th><th>Auth Package</th><th>Suspicious Reason</th></tr>
  $LogonRows
</table>
</div>

<!-- S11: PowerShell -->
<div class="section" id="s11">
<div class="section-hdr"><h2>11 - Suspicious PowerShell Activity</h2>$(Get-SectionBadge 'PowerShellEventLog' "$PSBlocks script blocks | $SuspPS suspicious" ($SuspPS -gt 0) 'badge-green')</div>
<table>
  <tr><th style="width:160px">Time</th><th style="width:200px">Indicators</th><th>Script Content (truncated)</th></tr>
  $PSRows
</table>
</div>

<!-- S12: USB -->
<div class="section" id="s12">
<div class="section-hdr"><h2>12 - USB Device Connection History</h2>$(Get-SectionBadge 'USB_Device_Driver_WER' "$USBCount devices ever connected")</div>
<table>
  <tr><th>Friendly Name</th><th>Serial Number</th><th>Manufacturer</th><th>Type</th><th>Last Connected</th></tr>
  $USBRows
</table>
</div>

<!-- S12b: Program and file history -->
<div class="section" id="s12b">
<div class="section-hdr"><h2>12b - Program and File History</h2>$(Get-SectionBadge 'ProgramHistory' "$(@($HistData.Sources | Where-Object { $_.Read }).Count) of $(@($HistData.Sources).Count) sources read")</div>
$HistHtml
</div>

<!-- S13: IOC -->
<div class="section" id="s13">
<div class="section-hdr"><h2>13 - Indicators of Compromise</h2><span class="badge">$($IOCRows.Count) named in findings</span></div>
<p style="padding:12px 18px;font-size:13px;color:#475569">Only values that a finding names, each with its reason. Review them before you block anything: a public address can be shared by many customers. "Suspicious" is this report's own view, not a confirmed verdict.</p>
<table>
  <tr><th>Type</th><th>Value</th><th>Assessment</th><th>Confidence</th><th>First seen (UTC)</th><th>Why it is on the list</th></tr>
  $IOCRowsHtml
</table>
$(if($IOCRows.Count -gt 50){"<div class='table-note'>Showing 50 of $($IOCRows.Count). The full list is in the CSV.</div>"})
$InternalHtml
<div style="padding:12px 18px 18px;font-size:12px;color:#64748b">
  Indicators (for SIEM import): <code>$(HtmlEnc (Split-Path $IOCCsv -Leaf))</code> and <code>$(HtmlEnc (Split-Path $IOCJson -Leaf))</code><br>
  Other values seen on this computer ($($Observed.Count), <strong>not assessed, do not block</strong>): <code>$(HtmlEnc (Split-Path $ObservedCsv -Leaf))</code>
</div>
</div>

<!-- S14: Evidence Collection -->
<div class="section" id="s14">
<div class="section-hdr"><h2>14 - Evidence Collection Summary</h2><span class="badge badge-green">$($Evidence.Count) artifact types collected</span></div>
<table>
  <tr><th>Artifact Type</th><th style="text-align:center;width:100px">Status</th><th style="text-align:center;width:100px">Records</th><th>Collection Time</th></tr>
  $EvidRows
</table>
</div>

<!-- S15: Chain of Custody -->
<div class="section" id="s15">
<div class="section-hdr"><h2>15 - Chain of Custody Record</h2></div>
<div class="info-grid">
  <div class="info-row"><div class="k">Case Number</div><div class="v">$(HtmlEnc $CaseNum)</div></div>
  <div class="info-row"><div class="k">Investigator</div><div class="v">$(HtmlEnc $Investigator)</div></div>
  <div class="info-row"><div class="k">Host Examined</div><div class="v">$(HtmlEnc $Hostname)</div></div>
  <div class="info-row"><div class="k">Collection Started</div><div class="v">$(HtmlEnc $CollectionStart)</div></div>
  <div class="info-row"><div class="k">Report Generated</div><div class="v">$GenDateUtc UTC</div></div>
  <div class="info-row"><div class="k">Evidence Location</div><div class="v">$(HtmlEnc $BasePath)</div></div>
  <div class="info-row"><div class="k">Toolkit</div><div class="v">Windows DFIR Toolkit v$($Global:DFIR_ToolVersion) - MIT License</div></div>
  <div class="info-row"><div class="k">Evidence Integrity</div><div class="v">SHA256 hash per artifact + master manifest</div></div>
  <div class="info-row"><div class="k">Collection Method</div><div class="v">Live collection on the running computer, designed to change as little as possible, most short-lived evidence first (RFC 3227)</div></div>
  <div class="info-row"><div class="k">Designed To Support</div><div class="v">NIST SP 800-61 Rev. 3, NIST SP 800-86, RFC 3227. Not certified or audited against any of them. Techniques named after MITRE ATT&amp;CK v20.1</div></div>
  <div class="info-row"><div class="k">Artifacts Collected</div><div class="v">$($Evidence.Count) types | $($EvidenceFiles.Count) files | Evidence directory: $(HtmlEnc $BasePath)</div></div>
</div>
<div style="padding:0 18px 18px;font-size:13px;color:#334155">
  <p style="font-weight:600;margin-bottom:6px">What the collection itself changes on the computer</p>
  <ul style="margin:0 0 14px 20px;line-height:1.6">$(($KnownChanges | ForEach-Object { "<li>$(HtmlEnc $_)</li>" }) -join '')</ul>
  <p style="margin-bottom:14px">This page was written by a program. It records what the tool did; it is not a statement by a person, and whether the evidence is accepted is for the court or authority to decide. The person who did the work completes and signs below.</p>
  <table style="border:1px solid #cbd5e1"><tr><th>Role</th><th>Name</th><th>Signature</th><th>Date and time (with time zone)</th></tr>
  <tr><td style="padding:16px 12px">Collected by</td><td></td><td></td><td></td></tr>
  <tr><td style="padding:16px 12px">Received by</td><td></td><td></td><td></td></tr>
  <tr><td style="padding:16px 12px">Reviewed by</td><td></td><td></td><td></td></tr></table>
</div>
</div>

</div>

<div class="footer">
  <div>Windows DFIR Toolkit v$($Global:DFIR_ToolVersion) | Case: $(HtmlEnc $CaseNum) | Host: $(HtmlEnc $Hostname) | Generated: $GenDate</div>
  <div>CONFIDENTIAL - FOR AUTHORIZED INVESTIGATORS ONLY</div>
  <div>Developed by <a href='https://subashjaganathan.github.io/' target='_blank' rel='noopener noreferrer' style='color:inherit'>Subash J</a></div>
</div>
<script>
// Report-wide search + click-to-sort on every data table (no external dependencies).
function rptDataTables(){ return Array.prototype.slice.call(document.querySelectorAll('.container table')); }
function rptHeaderRow(t){ var rows=t.rows; for(var i=0;i<rows.length;i++){ if(rows[i].querySelector('th')) return rows[i]; } return null; }
function rptDataRows(t){ return Array.prototype.slice.call(t.rows).filter(function(r){ return !r.querySelector('th'); }); }
function rptFilter(){
  var s=(document.getElementById('rptSearch').value||'').toLowerCase();
  rptDataTables().forEach(function(t){
    rptDataRows(t).forEach(function(r){
      r.style.display = (!s || r.textContent.toLowerCase().indexOf(s)>=0) ? '' : 'none';
    });
  });
}
(function(){
  rptDataTables().forEach(function(t){
    var hdr=rptHeaderRow(t); if(!hdr) return;
    Array.prototype.forEach.call(hdr.cells, function(th, idx){
      th.className=(th.className?th.className+' ':'')+'sortable';
      th.innerHTML=th.innerHTML+'<span class="arrow">&#8597;</span>';
      var dir=1;
      th.addEventListener('click', function(){
        var rows=rptDataRows(t);
        rows.sort(function(a,b){
          var x=(a.cells[idx]?a.cells[idx].textContent:'').trim();
          var y=(b.cells[idx]?b.cells[idx].textContent:'').trim();
          var nx=parseFloat(x.replace(/[^0-9.\-]/g,'')), ny=parseFloat(y.replace(/[^0-9.\-]/g,''));
          var xnum=/^[\s0-9.,:\-]+$/.test(x)&&x!=='', ynum=/^[\s0-9.,:\-]+$/.test(y)&&y!=='';
          if(xnum&&ynum&&!isNaN(nx)&&!isNaN(ny)) return (nx-ny)*dir;
          return x.localeCompare(y)*dir;
        });
        dir=-dir;
        var parent=rows.length?rows[0].parentNode:t;
        rows.forEach(function(r){ parent.appendChild(r); });
      });
    });
  });
})();
</script>
</body>
</html>
"@

$HTML | Out-File $HTMLFile -Encoding UTF8

# Text summary
$FindingsText = ($RiskFindings | ForEach-Object { "  [$($_.Severity)] $($_.Category): $($_.Finding)`n    MITRE: $($_.MITRE)`n    Action: $($_.Recommendation)" }) -join "`n`n"
if (-not $FindingsText) { $FindingsText = "  No significant findings detected." }

$TextReportContent = @"
================================================================================
    INCIDENT RESPONSE INVESTIGATION REPORT
    Windows DFIR Toolkit v$($Global:DFIR_ToolVersion)
================================================================================
CASE NUMBER     : $CaseNum
INVESTIGATOR    : $Investigator
HOST EXAMINED   : $Hostname
OPERATING SYSTEM: $(Show $OSCaption 'SystemInformation') (Build $(Show $OSBuild 'SystemInformation'))
DOMAIN          : $(Show $DomainName 'SystemInformation') ($(Show $DomainRole 'SystemInformation'))
REPORT GENERATED: $GenDateUtc UTC
SUPPORTS        : NIST SP 800-61 Rev. 3, MITRE ATT&CK v20.1
================================================================================

THREAT LEVEL    : $RiskLevel (Threat Score: $RiskScore / 100, from $ThreatFindingCount active-threat finding(s))
SECURITY POSTURE: $PostureShown (from $PostureFindingCount hardening gap(s) - not a compromise signal)
COVERAGE        : $VerdictLimit

================================================================================
SYSTEM BASELINE
================================================================================
  Last Boot       : $(Show $LastBoot 'SystemInformation')
  Uptime          : $(Show $UptimeDays 'SystemInformation')$(if ($null -ne $UptimeDays) { ' days' })
  RAM             : $TotalRAM
  WDigest         : $WDigestText
  LSASS PPL       : $PPLText
  UAC             : $UACText
  TPM             : $(Show $TPMPresent 'TPM_SecureBoot_BitLocker') | Secure Boot: $(Show $SecureBootOn 'TPM_SecureBoot_BitLocker')
  BitLocker       : $(Show $BitLockerCount 'TPM_SecureBoot_BitLocker')$(if (Test-Have 'TPM_SecureBoot_BitLocker') { ' volumes' })
  Patches         : $PatchText

================================================================================
KEY FINDINGS ($($RiskFindings.Count) total)
================================================================================
$FindingsText

================================================================================
COLLECTION SUMMARY
================================================================================
  Artifact Types        : $($Evidence.Count)
  Running Processes     : $(if (Test-Have 'RunningProcesses') { "$TotalProcs ($SuspProcs suspicious, $UnsignedProcs unsigned)" } else { $NoData })
  Network Connections   : $(if (Test-Have 'NetworkConnections') { "$TotalConns ($ExtConns external, $SuspConns suspicious)" } else { $NoData })
  Windows Services      : $(if (Test-Have 'WindowsServices') { "$TotalSvcs ($SuspSvcs suspicious, $UnsignedSvcs unsigned)" } else { $NoData })
  Registry Run Keys     : $(if (Test-Have 'RegistryRunKeys') { "$RunKeyCount" } else { $NoData })
  Scheduled Tasks       : $(if (Test-Have 'ScheduledTasks') { "$TaskCount" } else { $NoData })
  Suspicious Tasks      : $(if (Test-Have 'ScheduledTaskXML') { "$SuspTasks" } else { $NoData })
  WMI Subscriptions     : $(if (Test-Have 'WMIPersistence') { "$WMISubCount" } else { $NoData })
  Deep Persistence      : $(if (Test-Have 'Registry_Deep_Persistence') { "$CritPers critical, $HighPers high" } else { $NoData })
  USB Devices (ever)    : $(if (Test-Have 'USB_Device_Driver_WER') { "$USBCount" } else { $NoData })
  Unsigned Drivers      : $(if (Test-Have 'USB_Device_Driver_WER') { "$UnsignedDrvs" } else { $NoData })
  Rogue Root Certs      : $(if (Test-Have 'CertificateStore') { "$RogueCerts" } else { $NoData })
  Suspicious Pipes      : $(if (Test-Have 'NamedPipes') { "$SuspPipes" } else { $NoData })
  Suspicious DLLs       : $(if (Test-Have 'LoadedDLLs') { "$SuspDLLs" } else { $NoData })
  Defender Detections   : $(if (Test-Have 'Defender_Scan_History') { "$DefDetections ($DefCritical critical)" } else { $NoData })
  Total Logons          : $(if (Test-Have 'Logon_Sessions_Deep') { "$TotalLogons ($FailedLogons failed, $BruteForce brute force)" } else { $NoData })
  Suspicious PS Blocks  : $(if (Test-Have 'PowerShellEventLog') { "$SuspPS of $PSBlocks" } else { $NoData })
  Kerberoasting Cands   : $(if (Test-Have 'Kerberoasting_Evidence') { "$KerbCandidates" } else { $NoData })
  DCSync Candidates     : $(if (Test-Have 'DCSync_Detection') { "$DCSyncCands" } else { $NoData })
  Web Shells Detected   : $(if (Test-Have 'IIS_WebShell_Detection') { "$WebShellCount" } else { $NoData })
  RAM Dump              : $RAMSize
  Network Capture       : $CaptureETL

================================================================================
COLLECTION COVERAGE
================================================================================
  Coverage          : $CovPct% ($CovCollected of $CovTotal artifact types collected)
  Collected w/ data : $CovWithData
  Collected empty   : $CovEmpty
  Skipped           : $CovSkipped (needs admin or tool)
  Not collected     : $CovMissing
  Missed artifacts  : $(($CovRows | Where-Object { $_.Status -eq 'Missing' } | ForEach-Object { $_.Name }) -join ', ')
  Skipped artifacts : $(($CovRows | Where-Object { $_.Status -eq 'Skipped' } | ForEach-Object { $_.Name }) -join ', ')

================================================================================
INDICATORS NAMED IN FINDINGS ($($IOCRows.Count)) - review before blocking
================================================================================
$(if ($IOCRows.Count) { ($IOCRows | Select-Object -First 40 | ForEach-Object { "  [$($_.Confidence)] $($_.Type): $($_.Value)`n      $($_.Reason)" }) -join "`n" } else { "  None." })

  Indicator CSV (SIEM)  : $IOCCsv
  Other values seen, not assessed ($($Observed.Count)): $ObservedCsv

================================================================================
CHAIN OF CUSTODY
================================================================================
  Report made by Windows DFIR Toolkit v$($Global:DFIR_ToolVersion) on $GenDateUtc UTC. SHA256 values of the
  evidence files are in the manifest. The collection is designed to change as
  little as possible and to support NIST SP 800-86 and RFC 3227. This record was
  written by a program; it is not a statement by a person.

  What the collection itself changes on the computer:
$(($KnownChanges | ForEach-Object { "   - $_" }) -join "`n")

  Collected by : ______________________  Signature : __________________  Date/time : ______________
  Received by  : ______________________  Signature : __________________  Date/time : ______________

  Evidence Directory    : $BasePath
  HTML Report           : $HTMLFile
  Text Summary          : $TextReport
================================================================================
  END OF REPORT | Windows DFIR Toolkit v$($Global:DFIR_ToolVersion)
================================================================================
"@

$TextReportContent | Out-File $TextReport -Encoding UTF8

Write-Host "[+] Report generation complete" -ForegroundColor Green
Write-Host "[+] HTML Report   : $HTMLFile"  -ForegroundColor Green
Write-Host "[+] Text Summary  : $TextReport" -ForegroundColor Green
Write-Host "[+] IOC JSON      : $IOCJson"    -ForegroundColor Green
Write-Host "[+] IOC CSV       : $IOCCsv"     -ForegroundColor Green
Write-Host "[+] Risk Level    : $RiskLevel (Score: $RiskScore/100)" -ForegroundColor $(if($RiskLevel -eq "CRITICAL"){"Red"}elseif($RiskLevel -eq "HIGH"){"Yellow"}else{"Green"})
Write-Log "Report completed | Risk: $RiskLevel ($RiskScore) | Findings: $($RiskFindings.Count) | IOCs: $($IOCData.TotalIOCs)"
