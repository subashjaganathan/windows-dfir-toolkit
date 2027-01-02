#Requires -Version 5.1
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
$ReportDir    = "$BasePath\Timeline_${Timestamp}"
New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
$LogFile  = "$BasePath\Timeline_Execution.log"
$JsonFile = "$BasePath\Timeline_${Hostname}_${Timestamp}.json"
$CSVFile  = "$ReportDir\Timeline_${Hostname}_${Timestamp}.csv"
$HTMLFile = "$ReportDir\Timeline_${Hostname}_${Timestamp}.html"

function Write-Log { param([string]$M,[string]$L="INFO") Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Timeline builder started | Case: $CaseNum"

# Not every entry has a time of its own. "Time type" says what the time means, so nobody reads
# "this is when we looked" as "this is when it happened":
#   Event time          the thing happened then
#   File time           creation or change time stored with the file (can be set to any value)
#   Key last changed    something in that registry key changed then, maybe another entry
#   Seen at collection  the real time is unknown; it was there when the evidence was collected
# Get-COC returns the collection time and remembers it: Add-Event recognises it again.
$SeenAt = ''
function Get-COC {
    param($Data)
    $t = ''
    try {
        if ($Data.ChainOfCustody -and $Data.ChainOfCustody.CollectedAt) { $t = $Data.ChainOfCustody.CollectedAt.ToString() }
        elseif ($Data.CollectedAt) { $t = $Data.CollectedAt.ToString() }
    } catch {}
    if (-not $t) { $t = ([DateTime]::UtcNow).ToString("o") }
    $script:SeenAt = $t
    return $t
}

Write-Host "[*] Loading all evidence artifacts..." -ForegroundColor Cyan

$EvidenceFiles = @(Get-ChildItem $BasePath -Filter "*.json" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notmatch '\.hash\.json$|^(Evidence|Timeline|IR_Report|IOC|IndicatorMatch|Risk_Findings)_' })

Write-Host "[*] Found $($EvidenceFiles.Count) evidence files" -ForegroundColor Cyan

$Timeline = [System.Collections.Generic.List[PSCustomObject]]::new()

function Add-Event {
    param(
        $Time,
        [string]$Source,
        [string]$Category,
        [string]$Description,
        [string]$User = "",
        [string]$HostVal = "",
        [string]$Detail = "",
        [string]$Severity = "INFO",
        [string]$TimeType = ""
    )
    if (-not $Time) { return }
    if (-not $TimeType) { $TimeType = if ($script:SeenAt -and "$Time" -eq $script:SeenAt) { "Seen at collection" } else { "Event time" } }
    $TimeStr = "$Time"
    if ($TimeStr -eq "" -or $TimeStr -eq "null" -or $TimeStr -match "^0001|^1/1/0001") { return }

    # Normalise every event time to UTC so a mixed-source timeline sorts correctly and the
    # "UTC" column/label is truthful (producers emit a mix of UTC and local timestamps).
    $DT = $null
    if ($Time -is [datetime]) {
        $DT = if ($Time.Kind -eq [System.DateTimeKind]::Utc) { $Time } else { $Time.ToUniversalTime() }
    } elseif ($Time -is [datetimeoffset]) {
        $DT = $Time.UtcDateTime
    } else {
        # ISO 8601 with offset (e.g. "2026-05-28T21:12:01.123+05:30") -> convert to UTC.
        if (-not $DT) { try { $DT = [datetimeoffset]::Parse($TimeStr, [System.Globalization.CultureInfo]::InvariantCulture).UtcDateTime } catch {} }
        if (-not $DT) { try { $DT = [datetime]::Parse($TimeStr, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal) } catch {} }
        if (-not $DT) { try { $DT = ([datetime]::Parse($TimeStr)).ToUniversalTime() } catch {} }
    }
    if ($null -eq $DT) { return }
    if ($DT.Year -lt 2000 -or $DT.Year -gt 2100) { return }

    $DetailTrim = ""
    if ($Detail -and $Detail.Length -gt 0) { $DetailTrim = $Detail.Substring(0,[Math]::Min(200,$Detail.Length)) }
    $HostFinal = if ($HostVal) { $HostVal } else { $script:Hostname }

    $script:Timeline.Add([PSCustomObject]@{
        DateTime    = $DT.ToString("o")
        DateTimeUTC = $DT.ToString("yyyy-MM-dd HH:mm:ss")
        TimeType    = $TimeType
        Source      = $Source
        Category    = $Category
        Severity    = $Severity
        Description = $Description
        User        = $User
        Hostname    = $HostFinal
        Detail      = $DetailTrim
    })
}

# Entries that the correlation engine tied to an attack get its severity here too.
$Flagged = @{}
$Rank = @{ CRITICAL = 3; HIGH = 2; MEDIUM = 1 }
foreach ($F in @($EvidenceFiles | Where-Object { $_.Name -match "^Correlation_?Findings_" })) {
    try {
        foreach ($Fi in @((Get-Content $F.FullName -Raw | ConvertFrom-Json).Findings | Where-Object { $_ })) {
            foreach ($Ev in @($Fi.Evidence)) {
                if ($Ev.Artifact -notin 'Run key', 'Service', 'Scheduled task', 'Startup folder') { continue }
                $K = "$($Ev.Artifact)|" + ("$($Ev.Detail)" -split ' -> ', 2)[0]
                if (-not $Flagged[$K] -or $Rank["$($Fi.Severity)"] -gt $Rank["$($Flagged[$K].Severity)"]) { $Flagged[$K] = $Fi }
            }
        }
    } catch { Write-Log "Correlation findings not readable: $_" "WARN" }
}
function Get-Flagged([string]$Kind, [string]$Name, [string]$Default = "INFO") {
    $Fi = $Flagged["$Kind|$Name"]
    if ($Fi -and $Rank["$($Fi.Severity)"] -gt [int]$Rank[$Default]) { [PSCustomObject]@{ Severity = "$($Fi.Severity)"; Note = " [see $($Fi.RuleId): $($Fi.Title)]" } }
    else { [PSCustomObject]@{ Severity = $Default; Note = "" } }
}
# An autostart entry that hides its command, fetches from the internet or lives in a drop folder.
function Get-AutostartSeverity([string]$Command) {
    if ($Command -match '(?i)\b(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(\.exe)?\b' -and
        $Command -match '(?i)\s-e(nc|ncodedcommand|c)?\s|\s-w(indowstyle)?\s+hidden|https?:|DownloadString|FromBase64String|javascript:|vbscript:') { return "HIGH" }
    if ($Command -match '(?i)\\(Temp|Downloads|Users\\Public|PerfLogs|\$Recycle\.Bin)\\') { return "MEDIUM" }
    "INFO"
}

foreach ($F in $EvidenceFiles) {
    try {
        $script:SeenAt = ''
        $Raw = Get-Content $F.FullName -Raw -ErrorAction SilentlyContinue
        if (-not $Raw) { continue }
        $Data = $Raw | ConvertFrom-Json -ErrorAction SilentlyContinue
        if (-not $Data) { continue }
        $AT = $Data.ArtifactType
        if (-not $AT) { continue }

        $Pre = $Timeline.Count
        Write-Host "  [*] Processing $AT..." -ForegroundColor Cyan

        switch ($AT) {

            #  Security Event Log 
            "SecurityEventLog" {
                $Col = (Get-COC $Data)
                $EventArray = if ($Data.Data) { $Data.Data } elseif ($Data.Events) { $Data.Events } else { @() }
                foreach ($E in $EventArray) {
                    if (-not $E) { continue }
                    $T = $Col
                    try { if ($E.TimeCreated -and $E.TimeCreated.ToString() -ne "") { $T = $E.TimeCreated.ToString() } } catch {}
                    $Msg = ""
                    # Prefer the structured one-line Summary (account / logon type / source); the
                    # first 150 chars of a rendered Message are boilerplate ("Subject: Security ID: ...").
                    try { if ($E.Summary) { $Msg = "$($E.Summary)" } elseif ($E.Message) { $Msg = $E.Message.ToString().Substring(0,[Math]::Min(150,$E.Message.ToString().Length)) } } catch {}
                    $EID = 0
                    try { $EID = [int]$E.EventID } catch {}
                    $Sev = if ($EID -in @(4625,4648,4720,4728,4732,4756,4768,4769,4776)) { "HIGH" } else { "INFO" }
                    Add-Event $T "SecurityLog" "Authentication" "EventID $EID : $($E.EventType)" "" "$($E.Computer)" $Msg $Sev
                }
            }

            #  System/App Event Log 
            "SystemApplicationEventLog" {
                if ($Data.EventGroups) {
                    $Data.EventGroups.PSObject.Properties | ForEach-Object {
                        foreach ($E in $_.Value) {
                            $Msg = if ($E.Message) { $E.Message.Substring(0,[Math]::Min(100,$E.Message.Length)) } else { "" }
                            Add-Event $E.TimeCreated "SystemLog" "System" "EventID $($E.EventID): $Msg" "" $E.Computer "" "INFO"
                        }
                    }
                }
            }

            #  PowerShell Event Log 
            "PowerShellEventLog" {
                foreach ($S in $Data.ScriptBlockEvents) {
                    if ($S.IsSuspicious) {
                        $ST = if ($S.ScriptText) { $S.ScriptText.Substring(0,[Math]::Min(200,$S.ScriptText.Length)) } else { "" }
                        Add-Event $S.TimeCreated "PowerShellLog" "SuspiciousExecution" "Suspicious PowerShell script block" $S.UserSID "" $ST "HIGH"
                    }
                }
                foreach ($E in $Data.LegacyEvents) {
                    Add-Event $E.TimeCreated "PowerShellLog" "Execution" "PS Legacy Event $($E.EventID)" "" "" "" "INFO"
                }
            }

            #  Logon Sessions 
            "Logon_Sessions_Deep" {
                foreach ($L in $Data.LogonEvents) {
                    if ($L.IsSuspicious) {
                        $Sev = "HIGH"
                        Add-Event $L.TimeCreated "LogonSessions" "Authentication" "Suspicious logon: $($L.LogonTypeName) from $($L.SourceIP)" $L.TargetUser "" $L.AuthPackage $Sev
                    }
                }
                foreach ($F2 in $Data.FailedLogons) {
                    Add-Event $F2.TimeCreated "FailedLogon" "Authentication" "Failed logon from $($F2.SourceIP): $($F2.FailureReason)" $F2.TargetUser "" "" "MEDIUM"
                }
                foreach ($B in $Data.BruteForceIPs) {
                    Add-Event (Get-COC $Data) "BruteForce" "Authentication" "Brute force: $($B.FailCount) attempts from $($B.SourceIP)" "" "" "" "CRITICAL"
                }
            }

            #  Running Processes 
            "RunningProcesses" {
                $ProcArray = if ($Data.Data) { $Data.Data } else { @() }
                foreach ($P in $ProcArray) {
                    if (-not $P) { continue }
                    try {
                        if ($P.StartTime) {
                            $Odd = Test-DfirOddProgram "$($P.ExecutablePath)" "$($P.SignatureStatus)"
                            $Sev = if ($Odd) { "HIGH" } else { "INFO" }
                            Add-Event $P.StartTime.ToString() "RunningProcesses" "ProcessExecution" "$( if($Odd){'SUSPICIOUS: '} )$($P.ProcessName) PID:$($P.PID)" "$($P.Owner)" "" "$($P.ExecutablePath)" $Sev
                        }
                    } catch {}
                }
            }

            #  Scheduled Tasks 
            "ScheduledTasks" {
                $TaskArray = if ($Data.Data) { $Data.Data } else { @() }
                foreach ($T in $TaskArray) {
                    if (-not $T) { continue }
                    try {
                        if ($T.LastRunTime -and $T.LastRunTime.ToString() -ne "") {
                            $Flag = Get-Flagged "Scheduled task" "$($T.TaskPath)$($T.TaskName)"
                            Add-Event $T.LastRunTime.ToString() "ScheduledTasks" "Execution" "Task: $($T.TaskName)$($Flag.Note)" "$($T.RunAsUser)" "" "$($T.Command) $($T.Arguments)" $Flag.Severity
                        }
                    } catch {}
                }
            }
            "ScheduledTaskXML" {
                foreach ($T in $Data.AllTasks) {
                    if ($T.LastRunTime -and $T.IsSuspicious) {
                        Add-Event $T.LastRunTime "ScheduledTaskXML" "Persistence" "Suspicious task: $($T.TaskName) - $($T.SuspiciousReasons)" $T.RunAs "" $T.TaskPath "HIGH"
                    }
                }
            }

            #  Windows Services 
            "WindowsServices" {
                $SvcArray = if ($Data.Data) { $Data.Data } else { @() }
                $ColAT = try { (Get-COC $Data).ToString() } catch { ([DateTime]::UtcNow).ToString("o") }
                foreach ($S in $SvcArray) {
                    if (-not $S) { continue }
                    try {
                        $Odd = Test-DfirOddProgram "$($S.BinaryPath)" "$($S.SignatureStatus)"
                        $Flag  = Get-Flagged "Service" "$($S.ServiceName)" $(if ($Odd) { "HIGH" } else { "INFO" })
                        if ($Odd -or $Flag.Note) {
                            Add-Event $ColAT "WindowsServices" "Persistence" "Suspicious service: $($S.ServiceName) | $($S.BinaryPath)$($Flag.Note)" "$($S.RunAsAccount)" "" "$($S.BinaryPath)" $Flag.Severity
                        }
                    } catch {}
                }
            }

            #  Registry 
            "RegistryRunKeys" {
                $RegArray = if ($Data.Data) { $Data.Data } else { @() }
                $ColAT = try { (Get-COC $Data).ToString() } catch { ([DateTime]::UtcNow).ToString("o") }
                foreach ($R in $RegArray) {
                    if (-not $R) { continue }
                    try {
                        $Flag = Get-Flagged "Run key" "$($R.RegistryPath)\$($R.ValueName)" (Get-AutostartSeverity "$($R.Command)")
                        # Evidence of older versions has no key time: then only the collection time is known.
                        $When = if ($R.KeyLastChangedUtc) { $R.KeyLastChangedUtc } else { $ColAT }
                        Add-Event $When "RegistryRunKeys" "Persistence" "Run key: $($R.ValueName) = $($R.Command)$($Flag.Note)" "$($R.User)" "" "$($R.RegistryPath)" $Flag.Severity $(if ($R.KeyLastChangedUtc) { "Key last changed" })
                    } catch {}
                }
            }
            "RegistryExecutionArtifacts" {
                foreach ($B in $Data.BAM) {
                    if ($B.LastExecution) { Add-Event $B.LastExecution "BAM" "Execution" "BAM execution: $($B.ExecutablePath)" $B.UserSID "" "" "INFO" }
                }
                foreach ($U in $Data.UserAssist) {
                    if ($U.LastRun) { Add-Event $U.LastRun "UserAssist" "UserActivity" "UserAssist: $($U.DecodedName)" "$($U.User)" "" "" "INFO" }
                }
            }
            "LogRuleFindings" {
                foreach ($R in @($Data.Findings | Where-Object { $_.RuleLevel -in 'critical','high','medium' })) { Add-Event $R.FirstSeenUtc "LogRules" "Detection" "Log rule: $($R.Title)$(if ($R.Count -gt 1) { " (first of $($R.Count))" })" "" "" "$(@($R.Evidence)[0].Detail)" $R.Severity }
            }
            "ActivityTraces" {
                foreach ($R in @($Data.RecycleBin | Sort-Object DeletedUtc -Descending | Select-Object -First 500)) { Add-Event $R.DeletedUtc "RecycleBin" "FileSystem" "File moved to the Recycle Bin: $($R.Path)" "$($R.User)" "" "$($R.Size) bytes" "INFO" }
                foreach ($R in $Data.Networks) {
                    Add-Event $R.FirstJoinedUtc "NetworkList" "Network" "Joined a network for the first time: $($R.Name)" "" "" "$($R.Kind)" "INFO"
                    Add-Event $R.LastJoinedUtc "NetworkList" "Network" "Last joined network: $($R.Name)" "" "" "$($R.Kind)" "INFO"
                }
                foreach ($R in @($Data.AutostartState | Where-Object { $_.SwitchedOffUtc })) { Add-Event $R.SwitchedOffUtc "Registry" "Persistence" "Autostart entry switched off: $($R.Name)" "$($R.User)" "" "" "INFO" }
            }
            "DeletedFiles" {
                foreach ($R in @($Data.Files | Where-Object { $_.SavedAs -and $_.ChangedUtc } | Select-Object -First 500)) { Add-Event $R.ChangedUtc "DeletedFiles" "FileSystem" "Deleted file, last recorded change: $($R.Path)" "" "" "$($R.State), $($R.Size) bytes, SHA-256 $($R.SHA256)" "INFO" }
            }
            "ProgramHistory" {
                $Own = '(?i)\\(appdata|temp|downloads|public|programdata|perflogs|desktop|\$recycle\.bin)\\'
                foreach ($R in $Data.Amcache) {
                    if ($R.Path -match $Own) { Add-Event $R.RecordedUtc "Amcache" "Execution" "Windows took stock of a program: $($R.Path)" "" "" "SHA-1 $($R.Sha1) $($R.Publisher)" "INFO" "Key last changed" }
                }
                foreach ($R in $Data.JumpLists)    { Add-Event $R.LastOpenedUtc "JumpList" "UserActivity" "File opened: $($R.Path)" "$($R.User)" "" "opened $($R.Count) time(s)" "INFO" }
                foreach ($R in $Data.NetworkUse)   {
                    if ($R.Program -match $Own) { Add-Event $R.FirstUtc "SRUM" "Network" "First recorded network use: $($R.Program)" "$($R.User)" "" "sent $([math]::Round($R.BytesSent / 1MB, 1)) MB, received $([math]::Round($R.BytesReceived / 1MB, 1)) MB in all" "INFO" }
                }
                foreach ($R in $Data.ProgramFiles) { Add-Event $R.CreatedUtc "FileTable" "FileSystem" "Program file made: $($R.Path)$(if ($R.Deleted) { ' (deleted since)' })" "" "" "$(if ($R.DownloadedFrom) { "downloaded from $($R.DownloadedFrom)" })$(if ($R.TimesDisagree) { " shown creation time is $($R.ShownCreatedUtc): it may have been changed" })" "INFO" "File time" }
                foreach ($R in $Data.FileChanges)  { Add-Event $R.TimeUtc "ChangeJournal" "FileSystem" "File $($R.What): $($R.Path)" "" "" "" "INFO" }
            }
            "PrefetchFiles" {
                # Parsed .pf files: one execution event per recorded last-run timestamp.
                foreach ($P in $Data.Data) {
                    if (-not $P.Parsed) { continue }
                    $exe = if ($P.ExecutableName) { $P.ExecutableName } else { $P.FileName }
                    foreach ($rt in $P.LastRunTimes) {
                        if ($rt) { Add-Event $rt "Prefetch" "Execution" "Program executed: $exe (run count $($P.RunCount))" "" "" "$($P.FileName)" "INFO" }
                    }
                }
            }
            "Registry_Deep_Persistence" {
                # Producer emits PersistenceFindings[] with Category/RegistryKey/Value/RiskLevel.
                foreach ($F2 in $Data.PersistenceFindings) {
                    $Sev = if ($F2.RiskLevel -eq "CRITICAL") { "CRITICAL" } elseif ($F2.RiskLevel -eq "HIGH") { "HIGH" } else { "INFO" }
                    Add-Event (Get-COC $Data) "DeepPersistence" "Persistence" "$($F2.RiskLevel): $($F2.Category) - $($F2.RegistryKey)" "" "" "$($F2.Value)" $Sev
                }
            }
            "WMIPersistence" {
                # Producer emits Data[] (not EventBindings) with FilterName/ConsumerName.
                foreach ($B in $Data.Data) {
                    Add-Event (Get-COC $Data) "WMI" "Persistence" "WMI binding: $($B.FilterName) -> $($B.ConsumerName)" "" "" "$($B.ConsumerType)" "HIGH"
                }
            }
            "StartupFolder" {
                foreach ($S in $Data.Data) {
                    $Flag = Get-Flagged "Startup folder" "$($S.FullPath)" "MEDIUM"
                    Add-Event $S.CreationTimeUtc "StartupFolder" "Persistence" "Startup item: $($S.FileName)$($Flag.Note)" "" "" $S.FullPath $Flag.Severity "File time"
                }
            }
            "GPO_Cache_Scripts" {
                foreach ($S in $Data.SuspiciousScripts) {
                    Add-Event $S.CreationTime "GPO" "Persistence" "Suspicious GPO script: $($S.ScriptName)" "" "" $S.FullPath "HIGH" "File time"
                }
            }

            #  File System 
            "FileSystemArtifacts" {
                foreach ($F2 in $Data.RecentLNKFiles) {
                    if ($F2.LastWriteTime) { Add-Event $F2.LastWriteTime "LNKFiles" "UserActivity" "File accessed: $($F2.TargetPath)" $F2.User "" $F2.LNKPath "INFO" "File time" }
                }
                foreach ($F2 in $Data.SuspiciousDrops) {
                    if ($F2.CreationTime) { Add-Event $F2.CreationTime "SuspiciousDrops" "FileSystem" "Suspicious file: $($F2.FileName)" "" "" $F2.Path "HIGH" "File time" }
                }
            }
            "Backup_VSS_Deep" {
                foreach ($E in $Data.VSSDeletionCommands) {
                    Add-Event $E.TimeCreated "VSS_Deletion" "Impact" "VSS deletion: $($E.CommandLine)" $E.SubjectUser "" "" "CRITICAL"
                }
                foreach ($S in $Data.ShadowCopies) {
                    Add-Event $S.CreationDate "ShadowCopy" "Backup" "Shadow copy: $($S.VolumeName)" "" "" $S.ID "INFO"
                }
            }
            "AppX_UWP_Apps" {
                foreach ($A in $Data.SuspiciousPackages) {
                    Add-Event (Get-COC $Data) "AppX" "Execution" "Suspicious AppX: $($A.Name)" "" "" $A.InstallLocation "MEDIUM"
                }
            }

            #  USB and Devices 
            "USB_Device_Driver_WER" {
                # The registry list has no connection times, so the entries carry the collection time.
                foreach ($U in $Data.USBStorHistory) {
                    Add-Event (Get-COC $Data) "USB" "DeviceConnection" "USB storage seen on this computer (connection time not recorded): $($U.FriendlyName)" "" "" $U.SerialNumber "INFO"
                }
                foreach ($W in $Data.WERCrashReports) {
                    if ($W.CreationTime) { Add-Event $W.CreationTime "WERCrash" "ApplicationCrash" "Crash: $($W.AppName)" "" "" $W.ReportPath "MEDIUM" }
                }
            }

            #  Network 
            "NetworkConnections" {
                # Which connections are suspicious is decided by the correlation engine (CorrelationFindings).
                foreach ($C in $Data.Data) {
                    if ($C.State -eq 'Established' -and $C.CreationTime -and $C.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0|::$)') {
                        Add-Event $C.CreationTime "NetConnections" "Network" "Connection: $($C.ProcessName) PID:$($C.PID) -> $($C.RemoteAddress):$($C.RemotePort)" "" "" $C.ProcessPath "INFO"
                    }
                }
            }
            "Network_Advanced" {
                foreach ($R in $Data.RDPHistory) {
                    Add-Event (Get-COC $Data) "RDP_History" "LateralMovement" "RDP connection: $($R.ServerName)" "" "" "" "INFO"
                }
            }
            "NetworkPacketCapture" {
                if ($Data.CaptureStart) {
                    Add-Event $Data.CaptureStart "NetCapture" "Collection" "Network capture: $($Data.CaptureDurationSec)s ETL $($Data.ETLSizeMB)MB" "" "" "" "INFO"
                }
            }
            "LateralMovement" {
                # Producer's SMB session objects use ClientName/ClientUser (Get-SmbSession has no IP).
                foreach ($S in $Data.SMBSessions) {
                    Add-Event (Get-COC $Data) "SMBSessions" "LateralMovement" "SMB session: $($S.ClientName) user $($S.ClientUser)" "$($S.ClientUser)" "" "" "INFO"
                }
                # PSExecArtifacts is a single object of named indicators, not an array. Emit an
                # event only for indicators that are actually present.
                $PX = $Data.PSExecArtifacts
                if ($PX) {
                    if ("$($PX.PSEXESVCService)") { Add-Event (Get-COC $Data) "PSExec" "LateralMovement" "PsExec service present (PSEXESVC)" "" "" "$($PX.PSEXESVCService)" "HIGH" }
                    if ($PX.PSEXEPipeExists) { Add-Event (Get-COC $Data) "PSExec" "LateralMovement" "PsExec named pipe present (\\.\pipe\PSEXESVC)" "" "" "" "HIGH" }
                    if ("$($PX.PAExecService)")   { Add-Event (Get-COC $Data) "PSExec" "LateralMovement" "PAExec service present: $($PX.PAExecService)" "" "" "" "HIGH" }
                    if ("$($PX.RemComService)")   { Add-Event (Get-COC $Data) "PSExec" "LateralMovement" "RemCom service present" "" "" "$($PX.RemComService)" "HIGH" }
                    if ("$($PX.SmbExecService)")  { Add-Event (Get-COC $Data) "PSExec" "LateralMovement" "smbexec service present" "" "" "$($PX.SmbExecService)" "HIGH" }
                }
            }

            #  Credentials 
            "CredentialArtifacts" {
                foreach ($C in $Data.CredentialManager) {
                    Add-Event (Get-COC $Data) "CredMgr" "CredentialAccess" "Stored credential: $($C.Target)" $C.User "" $C.Type "INFO"
                }
            }
            "LSA_Secrets_Metadata" {
                foreach ($K in $Data.LSASecretKeys) {
                    if ($K.IsSuspicious) {
                        Add-Event (Get-COC $Data) "LSA_Secrets" "CredentialAccess" "Suspicious LSA key: $($K.SecretName)" "" "" $K.SuspiciousReason "HIGH"
                    }
                }
            }
            "Kerberoasting_Evidence" {
                foreach ($K in $Data.KerberoastCandidates) {
                    Add-Event $K.TimeCreated "Kerberoasting" "CredentialAccess" "RC4 TGS: $($K.ServiceName) by $($K.RequestedBy) from $($K.ClientAddress)" $K.RequestedBy "" "" "HIGH"
                }
                foreach ($A in $Data.ASREPRoastingCandidates) {
                    Add-Event $A.TimeCreated "ASREP_Roasting" "CredentialAccess" "AS-REP roastable: $($A.AccountName)" $A.AccountName "" "" "HIGH"
                }
                foreach ($B in $Data.BurstRequests) {
                    Add-Event $B.FirstSeen "Kerberoast_Burst" "CredentialAccess" "Burst Kerberoasting: $($B.RC4RequestCount) requests from $($B.ClientAddress)" "" "" "" "CRITICAL"
                }
            }
            "DCSync_Detection" {
                foreach ($D2 in $Data.DCSyncCandidates) {
                    Add-Event $D2.TimeCreated "DCSync" "CredentialAccess" "DCSync: $($D2.SubjectAccount) accessed replication rights" $D2.SubjectAccount "" $D2.Note "CRITICAL"
                }
                foreach ($P in $Data.PSToolSignatures) {
                    Add-Event $P.TimeCreated "DCSync_PS" "CredentialAccess" "DCSync PS tool detected" "" "" $P.ScriptText "CRITICAL"
                }
            }

            #  Defense Evasion 
            "AV_EDR_Status" {
                foreach ($P in $Data.RegisteredProducts) {
                    if ($P.ProductState -and $P.ProductState -match "disabled|off|266240|397568") {
                        Add-Event (Get-COC $Data) "AV_Status" "DefenseEvasion" "AV disabled: $($P.ProductName)" "" "" "" "HIGH"
                    }
                }
            }
            "Defender_Scan_History" {
                foreach ($T in $Data.ThreatHistory) {
                    if ($T.InitialDetectionTime) {
                        $Sev = if ($T.Severity -in @("High","Severe")) { "HIGH" } else { "MEDIUM" }
                        Add-Event $T.InitialDetectionTime "DefenderDetect" "Malware" "Defender: $($T.ThreatName) [$($T.Severity)] ActionSuccess:$($T.ActionSuccess)" "" "" ($T.Resources -join ",") $Sev
                    }
                }
                foreach ($E in $Data.DefenderEvents) {
                    if ($E.EventID -in @(5001,5010,5012,2002)) {
                        Add-Event $E.TimeCreated "DefenderDisabled" "DefenseEvasion" "Defender disabled: Event $($E.EventID)" "" "" "" "CRITICAL"
                    }
                }
            }
            "FirewallRules" {
                # Inbound allow rules for a program in a temporary or download folder.
                foreach ($R in $Data.Data) {
                    if ("$($R.Enabled)" -in 'True', '1' -and "$($R.Direction)" -in 'Inbound', '1' -and "$($R.Action)" -in 'Allow', '2' -and
                        "$($R.Program)" -match '(?i)\\(Temp|Downloads|Public|PerfLogs)\\') {
                        Add-Event (Get-COC $Data) "FirewallRule" "DefenseEvasion" "Inbound allowed for a program in a temporary folder: $($R.RuleName)" "" "" "$($R.Program)" "MEDIUM"
                    }
                }
            }
            "AntiForensics" {
                # Log-clearing events carry their own real timestamp; other findings use collection time.
                foreach ($C in $Data.LogClearing) {
                    Add-Event $C.TimeCreated "AntiForensics" "DefenseEvasion" "Event log cleared: $($C.Log) (Event $($C.EventID))" "$($C.ClearedBy)" "" "" "CRITICAL"
                }
                foreach ($F2 in $Data.Findings) {
                    if ($F2.Category -eq "LogClearing") { continue }   # already emitted above with real time
                    $sev = if ($F2.Severity -in @("CRITICAL","HIGH","MEDIUM")) { $F2.Severity } else { "INFO" }
                    $t = if ($F2.TimeCreated) { $F2.TimeCreated } else { (Get-COC $Data) }
                    Add-Event $t "AntiForensics" "DefenseEvasion" "$($F2.Title)" "" "" "$($F2.Detail)" $sev
                }
            }
            "ThreatHunting" {
                # LOLBAS hits now carry CommandLine/MatchedBin/Confidence; COM candidates live in
                # COMHijackCandidates with HKCUPath/ServerPath.
                foreach ($H in $Data.LOLBASHits) {
                    $sev = if ($H.Confidence -eq "High") { "HIGH" } else { "MEDIUM" }
                    Add-Event $H.TimeCreated "LOLBAS" "DefenseEvasion" "LOLBAS $($H.MatchedBin): $($H.CommandLine)" "" "" "$($H.Reason)" $sev
                }
                foreach ($C in $Data.COMHijackCandidates) {
                    Add-Event (Get-COC $Data) "COM_Hijack" "Persistence" "COM hijack: $($C.CLSID)" "" "" "$($C.ServerPath)" "HIGH"
                }
            }
            "IIS_WebShell_Detection" {
                foreach ($S in $Data.SuspectedShells) {
                    Add-Event $S.LastModified "WebShell" "InitialAccess" "Web shell ($($S.SignatureCount) sigs): $($S.FileName)" "" "" $S.FullPath "CRITICAL" "File time"
                }
                foreach ($R in $Data.SuspiciousRequests) {
                    Add-Event (Get-COC $Data) "WebShellAccess" "InitialAccess" "Suspicious web request from $($R.ClientIP): $($R.RequestURI)" "" "" "" "HIGH"
                }
            }

            #  Cloud and Modern 
            "CloudServiceArtifacts" {
                foreach ($C in $Data.CloudCredentials) {
                    if ($C.CredPath) { Add-Event (Get-COC $Data) "Cloud" "CredentialAccess" "$($C.Tool) credential file on disk ($($C.UserProfile))" "" "" $C.CredPath "INFO" }
                }
            }
            "WSL_HyperV_Virtualization" {
                if ($Data.WSLInstalled) {
                    Add-Event (Get-COC $Data) "WSL" "Execution" "WSL installed - potential AV evasion vector" "" "" "" "MEDIUM"
                }
            }
            "WindowsHello_ModernAuth" {
                Add-Event (Get-COC $Data) "WindowsHello" "Authentication" "Hello enrolled users: $(@($Data.HelloEnrollmentByUser | Where-Object { $_.PINConfigured }).Count)" "" "" "" "INFO"
            }
            "Office365_Exchange" {
                if ($Data.BECRiskCount -gt 0) {
                    Add-Event (Get-COC $Data) "BEC_Risk" "Exfiltration" "BEC risk: $($Data.BECRiskIndicators -join '; ')" "" "" "" "HIGH"
                }
            }
            "Email_Office_Artifacts" {
                foreach ($F2 in $Data.MacroEnabledFiles) {
                    if ($F2.LastModified) { Add-Event $F2.LastModified "MacroFile" "Execution" "Macro file: $($F2.FileName)" "" "" $F2.FullPath "MEDIUM" "File time" }
                }
            }

            #  Active Directory 
            "ActiveDirectory_DomainArtifacts" {
                Add-Event (Get-COC $Data) "ActiveDirectory" "Discovery" "AD: $($Data.DomainControllers.Count) DCs found | Domain: $($Data.DomainName)" "" "" "" "INFO"
            }
            "LAPS_Status" {
                foreach ($R in $Data.RiskFindings) {
                    Add-Event (Get-COC $Data) "LAPS" "PrivilegeEscalation" "LAPS risk: $R" "" "" "" "MEDIUM"
                }
            }

            #  System 
            "SystemInformation" {
                Add-Event (Get-COC $Data) "SystemInfo" "Collection" "System: $($Data.System.OSCaption) | Uptime since: $($Data.System.LastBootTime)" "" "" "" "INFO"
            }
            "PatchLevel" {
                if ($Data.CriticalPending -gt 0) {
                    Add-Event (Get-COC $Data) "PatchLevel" "Vulnerability" "$($Data.CriticalPending) critical patches missing" "" "" "" "HIGH"
                }
                foreach ($H in $Data.Hotfixes | Select-Object -First 10) {
                    if ($H.InstalledOn -and $H.InstalledOn -ne "") {
                        try {
                            [datetime]::Parse($H.InstalledOn) | Out-Null
                            Add-Event $H.InstalledOn "WindowsUpdate" "SystemChange" "Hotfix: $($H.HotFixID) - $($H.Description)" $H.InstalledBy "" "" "INFO"
                        } catch {}
                    }
                }
            }
            "CertificateStore" {
                foreach ($C in $Data.SuspiciousCerts) {
                    Add-Event (Get-COC $Data) "Certificate" "DefenseEvasion" "Suspicious cert: $($C.Subject)" "" "" $C.Thumbprint "HIGH"
                }
            }
            "TPM_SecureBoot_BitLocker" {
                Add-Event (Get-COC $Data) "TPM_SecureBoot" "Collection" "TPM: $($Data.TPM.TpmPresent) | SecureBoot: $($Data.SecureBoot.SecureBootEnabled) | BitLocker: $(@($Data.BitLocker | Where-Object { $_ }).Count) vols" "" "" "" "INFO"
            }

            #  Memory 
            "RAMDump" {
                if ($Data.PreDumpState.CaptureStartTime) {
                    Add-Event $Data.PreDumpState.CaptureStartTime "RAMDump" "Collection" "RAM capture: $($Data.DumpResult.SizeGB) GB | SHA256: $($Data.DumpResult.SHA256)" "" "" $Data.DumpResult.DumpFile "INFO"
                }
            }
            "LoadedDLLs" {
                foreach ($D2 in @($Data.Data | Where-Object { $_.IsSuspicious })) {
                    Add-Event (Get-COC $Data) "LoadedDLLs" "DefenseEvasion" "Suspicious DLL: $($D2.ModuleName) in $($D2.ProcessName)" "" "" $D2.ModulePath "HIGH"
                }
            }
            "NamedPipes" {
                foreach ($P in @($Data.Data | Where-Object { $_.IsSuspicious })) {
                    Add-Event (Get-COC $Data) "NamedPipes" "C2Detection" "C2 pipe: $($P.PipeName)" "" "" $P.MatchedPattern "HIGH"
                }
            }

            #  Application 
            "SQL_Server_Artifacts" {
                foreach ($E in $Data.SuspiciousLogEntries) {
                    Add-Event (Get-COC $Data) "SQL_Server" "Execution" "SQL suspicious: $($E.MatchedKeyword)" "" "" $E.LogEntry "HIGH"
                }
            }
            "PSTranscriptCollection" {
                foreach ($T in $Data.SuspiciousTranscripts) {
                    Add-Event $T.CreationTime "PSTranscript" "Execution" "Suspicious transcript: $($T.FileName) - $($T.SuspiciousReasons)" $T.UserName "" "" "HIGH"
                }
            }
            "ExecutionHistory" {
                Add-Event (Get-COC $Data) "SRUM" "Collection" "SRUM and PowerShell history collected" "" "" "" "INFO"
            }
            "NTDS_Location" {
                if ($Data.DCRole.IsDomainController) {
                    Add-Event (Get-COC $Data) "NTDS" "Collection" "DC detected | NTDS: $($Data.NTDSDatabase.Found) | Size: $($Data.NTDSDatabase.NTDSSizeGB)GB" "" "" $Data.NTDSDatabase.NTDSPath "INFO"
                }
            }
            "RawEventLogExport" {
                Add-Event (Get-COC $Data) "EVTX_Export" "Collection" "EVTX export: $($Data.ExportedCount) logs to $($Data.OutputDirectory)" "" "" "" "INFO"
            }
            # AutorunsPersistenceSummary repeats run keys, tasks, services and startup items: not added twice.

            #  Findings that carry a real time
            "CorrelationFindings" {
                foreach ($F2 in $Data.Findings) {
                    $t = if ($F2.FirstSeenUtc) { $F2.FirstSeenUtc } else { (Get-COC $Data) }
                    Add-Event $t "Correlation" "AttackChain" "$($F2.Title)" "" "" "$($F2.Summary)" "$($F2.Severity)"
                }
            }

            # AI Attack Detection
            "AI_Attack_Detection" {
                $ColAT = Get-COC $Data
                foreach ($F2 in $Data.Findings) {
                    if (-not $F2) { continue }
                    try {
                        $Sev = if ($F2.Severity -eq "CRITICAL") { "CRITICAL" } elseif ($F2.Severity -eq "HIGH") { "HIGH" } else { "MEDIUM" }
                        Add-Event $ColAT "AI_Attack" $F2.Category "$($F2.Severity): $($F2.Title)" "" "" "$($F2.Detail)" $Sev
                    } catch {}
                }
                foreach ($P in $Data.AIProcesses) {
                    if (-not $P) { continue }
                    # 'if' is a statement, not an expression - it cannot be passed inline as an
                    # argument. Assign to a local first.
                    $pt = if ($P.StartTime) { $P.StartTime } else { $ColAT }
                    try { Add-Event $pt "AI_Tool" "Execution" "LLM tool running: $($P.ProcessName) PID:$($P.PID)" "" "" "$($P.Path)" "HIGH" } catch {}
                }
            }

            #  Fallback for any unhandled artifact 
            default {
                $COC = (Get-COC $Data)
                if ($COC) {
                    Add-Event $COC $AT "Collection" "Artifact collected: $AT" "" "" "" "INFO"
                }
            }
        }

        $Added = $Timeline.Count - $Pre
        if ($Added -gt 0) {
            Write-Host "    [+] Added $Added events" -ForegroundColor Green
        }

    } catch {
        Write-Log "Error processing $($F.Name): $_" "WARN"
    }
}

$Sorted = @($Timeline | Sort-Object DateTime)
Write-Host ""
Write-Host "[+] Total timeline events: $($Sorted.Count)" -ForegroundColor $(if($Sorted.Count -gt 0){"Green"}else{"Yellow"})
Write-Log "Timeline events: $($Sorted.Count)"

#  HTML REPORT 
Write-Host "[*] Generating HTML timeline..." -ForegroundColor Cyan

$SevColors = @{
    "CRITICAL" = "dc2626"
    "HIGH"     = "ea580c"
    "MEDIUM"   = "d97706"
    "LOW"      = "65a30d"
    "INFO"     = "3b82f6"
}
$CatColors = @{
    "Authentication"="3b82f6"; "ProcessExecution"="10b981"; "C2Detection"="7c3aed"
    "Persistence"="f59e0b"; "CredentialAccess"="ec4899"; "DefenseEvasion"="6b7280"
    "LateralMovement"="0ea5e9"; "Exfiltration"="f97316"; "Execution"="22c55e"
    "Malware"="dc2626"; "UserActivity"="84cc16"; "NetworkActivity"="06b6d4"
    "InitialAccess"="ef4444"; "Impact"="991b1b"; "Discovery"="78716c"
    "Collection"="94a3b8"; "SystemChange"="eab308"; "Backup"="22d3ee"
    "DeviceConnection"="14b8a6"; "FileSystem"="64748b"; "ApplicationCrash"="f43f5e"
    "SuspiciousExecution"="b91c1c"; "PrivilegeEscalation"="f87171"; "Vulnerability"="fbbf24"
}

# HTML-encode evidence-derived strings so attacker-controlled artifact content (command
# lines, script text, paths) cannot break the table or inject markup into the analyst's browser.
function HtmlEnc { param($s) if ($null -eq $s) { return "" } [System.Net.WebUtility]::HtmlEncode([string]$s) }

$EventRows = foreach ($E in $Sorted) {
    $SC = if ($SevColors[$E.Severity]) { $SevColors[$E.Severity] } else { "94a3b8" }
    $CC = if ($CatColors[$E.Category]) { $CatColors[$E.Category] } else { "64748b" }
    "<tr>
        <td style='white-space:nowrap;font-family:monospace;font-size:11px;padding:6px 10px'>$($E.DateTimeUTC)</td>
        <td style='font-size:11px;padding:6px 10px;white-space:nowrap;$(if ($E.TimeType -eq "Seen at collection") { "color:#b45309" } else { "color:#4b5563" })'>$(HtmlEnc $E.TimeType)</td>
        <td style='padding:6px 10px'><span style='background:#$SC;color:white;padding:1px 6px;border-radius:10px;font-size:9px;font-weight:600'>$(HtmlEnc $E.Severity)</span></td>
        <td style='padding:6px 10px'><span style='background:#$CC;color:white;padding:1px 6px;border-radius:3px;font-size:10px'>$(HtmlEnc $E.Category)</span></td>
        <td style='font-size:11px;padding:6px 10px'>$(HtmlEnc $E.Source)</td>
        <td style='font-size:11px;padding:6px 10px'>$(HtmlEnc $E.Description)</td>
        <td style='font-size:11px;padding:6px 10px;color:#4b5563'>$(HtmlEnc $E.User)</td>
        <td style='font-size:10px;padding:6px 10px;color:#9ca3af;max-width:200px;overflow:hidden'>$(HtmlEnc $E.Detail)</td>
    </tr>"
}

# Stats
$CritCount = @($Sorted | Where-Object { $_.Severity -eq "CRITICAL" }).Count
$HighCount = @($Sorted | Where-Object { $_.Severity -eq "HIGH" }).Count
$TopCats   = @($Sorted | Group-Object Category | Sort-Object Count -Descending | Select-Object -First 5)
$TopSources= @($Sorted | Group-Object Source | Sort-Object Count -Descending | Select-Object -First 5)
# First and last event: the time of our own visit is not an event on the machine.
$Real      = @($Sorted | Where-Object { $_.TimeType -ne "Seen at collection" })
$SeenCount = $Sorted.Count - $Real.Count
$FirstEvent= if ($Real.Count -gt 0) { $Real[0].DateTimeUTC } else { "N/A" }
$LastEvent = if ($Real.Count -gt 0) { $Real[-1].DateTimeUTC } else { "N/A" }

$TopCatRows = ($TopCats | ForEach-Object { "<tr><td style='padding:4px 10px;font-size:12px'>$($_.Name)</td><td style='padding:4px 10px;font-size:12px;font-weight:600'>$($_.Count)</td></tr>" }) -join ""

$HTML = @"
<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>DFIR Timeline - $(HtmlEnc $Hostname) - $(HtmlEnc $CaseNum)</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',Arial,sans-serif;background:#f8fafc}
.header{background:linear-gradient(135deg,#1e3a5f,#1d4ed8);color:white;padding:20px 30px}
.header h1{font-size:20px;font-weight:700}
.header p{font-size:12px;opacity:.8;margin-top:4px}
.stats{display:flex;gap:12px;padding:16px 30px;background:white;border-bottom:1px solid #e2e8f0;flex-wrap:wrap}
.stat{background:#f1f5f9;padding:10px 16px;border-radius:6px;text-align:center;min-width:90px}
.stat strong{display:block;font-size:22px;font-weight:700}
.stat span{font-size:10px;color:#64748b}
.toolbar{padding:10px 30px;background:white;border-bottom:1px solid #e2e8f0;display:flex;gap:10px;flex-wrap:wrap}
.toolbar input{padding:6px 12px;border:1px solid #d1d5db;border-radius:4px;font-size:12px;flex:1;min-width:200px}
.toolbar select{padding:6px 10px;border:1px solid #d1d5db;border-radius:4px;font-size:12px}
.table-wrap{overflow-x:auto;padding:0 15px 30px}
table{width:100%;border-collapse:collapse}
th{background:#1e3a5f;color:white;padding:8px 10px;text-align:left;font-size:11px;position:sticky;top:0;z-index:1}
tr:nth-child(even){background:#f9fafb}
tr:hover{background:#eff6ff!important}
td{border-bottom:1px solid #f1f5f9;vertical-align:top}
.summary{display:grid;grid-template-columns:1fr 1fr;gap:16px;padding:16px 30px}
.summary-card{background:white;border-radius:8px;padding:16px;box-shadow:0 1px 3px rgba(0,0,0,.07)}
.summary-card h3{font-size:13px;font-weight:600;color:#1e3a5f;margin-bottom:10px}
.summary-card table{font-size:12px}
</style>
</head><body>
<div class="header">
$(try { [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\Tools\hawk_mark.html')).Replace('@NAME@', 'Windows') } catch { '' })
<h1>DFIR Forensic Timeline</h1>
<p>Case: $(HtmlEnc $CaseNum) | Host: $(HtmlEnc $Hostname) | Investigator: $(HtmlEnc $Investigator) | Generated: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) UTC</p>
</div>
<div class="stats">
<div class="stat"><strong>$($Sorted.Count)</strong><span>Total Events</span></div>
<div class="stat"><strong style="color:#dc2626">$CritCount</strong><span>Critical</span></div>
<div class="stat"><strong style="color:#ea580c">$HighCount</strong><span>High</span></div>
<div class="stat"><strong>$($EvidenceFiles.Count)</strong><span>Artifacts</span></div>
<div class="stat"><strong style="font-size:13px">$FirstEvent</strong><span>First Event</span></div>
<div class="stat"><strong style="font-size:13px">$LastEvent</strong><span>Last Event</span></div>
</div>
<div class="summary">
<div class="summary-card"><h3>Top Event Categories</h3><table>$TopCatRows</table></div>
<div class="summary-card"><h3>Evidence Sources</h3><table>$(($TopSources | ForEach-Object {"<tr><td style='padding:4px 10px;font-size:12px'>$($_.Name)</td><td style='padding:4px 10px;font-size:12px;font-weight:600'>$($_.Count)</td></tr>"}) -join "")</table></div>
</div>
<div class="toolbar">
<input type="text" id="search" placeholder="Search timeline (IP, process name, username, event...)" oninput="filterTable()">
<select id="sevFilter" onchange="filterTable()">
<option value="">All Severities</option>
<option value="CRITICAL">CRITICAL</option>
<option value="HIGH">HIGH</option>
<option value="MEDIUM">MEDIUM</option>
<option value="INFO">INFO</option>
</select>
<select id="catFilter" onchange="filterTable()">
<option value="">All Categories</option>
$(($Sorted | Select-Object -ExpandProperty Category -Unique | Sort-Object | ForEach-Object { "<option value='$(HtmlEnc $_)'>$(HtmlEnc $_)</option>" }) -join "")
</select>
<select id="typFilter" onchange="filterTable()">
<option value="">All time types</option>
<option>Event time</option><option>File time</option><option>Key last changed</option><option>Seen at collection</option>
</select>
</div>
<p style="padding:10px 30px;font-size:12px;color:#475569"><b>Time type</b>: <b>Event time</b> - it happened then. <b>File time</b> - stored with the file, can be changed by an attacker. <b>Key last changed</b> - something in that registry key changed then, maybe another entry. <b style="color:#b45309">Seen at collection</b> - the real time is unknown, it was there when the evidence was collected ($SeenCount of $($Sorted.Count) rows).</p>
<div class="table-wrap">
<table id="tbl">
<thead><tr><th>Date/Time UTC</th><th>Time type</th><th>Severity</th><th>Category</th><th>Source</th><th>Description</th><th>User</th><th>Detail</th></tr></thead>
<tbody id="tbody">$($EventRows -join "")</tbody>
</table>
</div>
<script>
function filterTable() {
    var q = document.getElementById('search').value.toLowerCase();
    var sev = document.getElementById('sevFilter').value;
    var cat = document.getElementById('catFilter').value;
    var typ = document.getElementById('typFilter').value;
    var rows = document.getElementById('tbody').rows;
    var vis = 0;
    for (var r of rows) {
        var txt = r.textContent.toLowerCase();
        var sevOk = !sev || r.cells[2].textContent.includes(sev);
        var catOk = !cat || r.cells[3].textContent.includes(cat);
        var typOk = !typ || r.cells[1].textContent === typ;
        var show = txt.includes(q) && sevOk && catOk && typOk;
        r.style.display = show ? '' : 'none';
        if (show) vis++;
    }
}
</script>
<p style='text-align:right;font-size:11px;margin:20px 0 0;opacity:.8'>Developed by <a href='https://subashjaganathan.github.io/' target='_blank' rel='noopener noreferrer' style='color:inherit'>Subash J</a></p>
</body></html>
"@

$HTML | Out-File $HTMLFile -Encoding UTF8 -Force
$Sorted | Export-Csv $CSVFile -NoTypeInformation -Encoding UTF8

$Evidence = [PSCustomObject]@{
    ChainOfCustody  = [PSCustomObject]@{ CaseNumber=$CaseNum; Hostname=$Hostname; CollectedAt=([DateTime]::UtcNow).ToString("o"); ToolVersion=$Global:DFIR_ToolVersion }
    ArtifactType    = "ForensicTimeline"
    TotalEvents     = $Sorted.Count
    CriticalEvents  = $CritCount
    HighEvents      = $HighCount
    SeenAtCollection = $SeenCount
    HTMLReport      = $HTMLFile
    CSVExport       = $CSVFile
    TopCategories   = @($Sorted | Group-Object Category | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { [PSCustomObject]@{ Category=$_.Name; Count=$_.Count } })
    TopSources      = @($Sorted | Group-Object Source | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { [PSCustomObject]@{ Source=$_.Name; Count=$_.Count } })
}
$Evidence | ConvertTo-Json -Depth 5 | Out-File $JsonFile -Encoding UTF8
$Hash = Get-FileHash $JsonFile -Algorithm SHA256
[PSCustomObject]@{ FileName=$JsonFile; Hash=$Hash.Hash; Generated=([DateTime]::UtcNow).ToString("o") } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8

Write-Host "[+] Timeline complete | Events: $($Sorted.Count) | Critical: $CritCount | High: $HighCount" -ForegroundColor Green
Write-Host "[+] HTML: $HTMLFile" -ForegroundColor Green
Write-Host "[+] CSV : $CSVFile" -ForegroundColor Green
Write-Log "Completed | Events: $($Sorted.Count) Critical: $CritCount High: $HighCount"
