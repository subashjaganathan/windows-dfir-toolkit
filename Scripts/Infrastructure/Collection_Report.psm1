<#
.SYNOPSIS
    The collection report: what was collected, what was not, why, and what to do about it.

.DESCRIPTION
    Run_IR_Collection.ps1 opens a step before each script and closes it afterwards. A script that
    ends without an error has not always collected something: it can lack a tool, a right or a
    readable log and still end normally. So a step is judged by what it left behind:
      - the files it wrote
      - the warnings and errors in its own log
      - what its evidence file says about parts that could not be read

    States: Collected, Partly, Failed, Skipped (nobody asked for it), NotHere (the computer has no
    such thing), NotStarted (the collection was interrupted).

    Writes one page for people (HTML) and one file for programs (JSON). Both are written before the
    evidence list, so they are hashed and sealed with the rest.
#>
Set-StrictMode -Off

# Script | group | name | what it is | A = Windows gives it to administrators only
$Script:Catalog = [ordered]@{}
foreach ($L in (@'
Live_State|Network|First snapshot|Connections, sessions, neighbours and routes, before anything else|
RAM_Dump|Memory|Copy of the memory (RAM)|Everything that was running, also what never touched the disk|A
Pagefile_Hiberfil|Memory|Page file and hibernation file|Memory that Windows moved to the disk|A
Named_Pipes|Memory|Named pipes|Channels programs use to talk to each other|
Loaded_DLLs|Memory|Loaded program libraries|DLL files inside every running program|A
Running_Processes|Running programs|Running programs|Name, path, command line, parent and owner|A
Network_Connections|Network|Network connections|Open connections and the program behind each|
DNS_Cache|Network|Recent name lookups|DNS cache|
ARP_Entries|Network|Neighbours on the network|ARP table|
Network_Advanced|Network|Wi-Fi, proxy, shares and hosts file|Network settings and saved networks|
Network_Packet_Capture|Network|Live network traffic|A short recording of the traffic|A
EventLogs_Raw_Export|Event logs|Original event log files|The .evtx files themselves|A
Security_EventLog|Event logs|Security log|Logons, accounts, processes|A
System_EventLog|Event logs|System and application logs|Services, errors, shutdowns|
PowerShell_EventLog|Event logs|PowerShell log|Commands and scripts that were run|
Deleted_Files|Files|Deleted files|Names, and content where it is still on the disk|A
MFT_USN_Collection|Files|File table and change journal|$MFT, $LogFile, $UsnJrnl|A
Raw_Artifacts|Files|Original files behind the evidence|Links, history, tasks, caches, quarantine of every user|A
FileSystem_Artifacts|Files|Recent and suspicious files|Temporary folders, hidden streams|
Forensic_Paths|Files|Known attack places|Folders and settings that attackers use|A
Suspect_Files|Files|Suspicious files for the malware check|Copies of unsigned programs that run, start by themselves or are new|A
Activity_Traces|Files|Recycle Bin and user activity|Deleted items, networks, clipboard, folders used|A
Backup_VSS_Deep|Files|Shadow copies and backups|What is left to restore from|A
AppX_UWP_Apps|Files|Store apps|Installed app packages|A
Collect_Prefetch|Programs that ran|Prefetch|Which programs ran, when and how often|A
SRUM_PowerShell_History|Programs that ran|Usage records and command history|SRUM, typed commands, tasks, services|A
Program_History|Programs that ran|Program and file history|Amcache, ShimCache, file changes|A
PS_Transcript_Collection|Programs that ran|PowerShell transcripts|Saved sessions, if switched on|
Registry_Execution_Artifacts|Programs that ran|Programs started per user|UserAssist, BAM, ShimCache|A
Registry_RunKeys|Autostart|Autostart keys|Programs that start with Windows or a user|
Scheduled_Tasks|Autostart|Scheduled tasks|Tasks and what they start|A
Scheduled_Task_XML|Autostart|Scheduled tasks, full definition|The original XML|A
Windows_Services|Autostart|Services|Services and drivers|
Startup_Folder|Autostart|Startup folders|Of every user|A
WMI_Persistence|Autostart|WMI autostart|Event filters and consumers|A
Registry_Deep_Persistence|Autostart|Rare autostart places|Less known registry places|A
Registry_Hive_Export|Registry|Original registry files|System and user hives with their logs|A
GPO_Cache_Scripts|Registry|Group policy|Policies and their scripts|A
System_Info|System|System information|Windows version, hardware, time, disks|
Patch_Level|System|Installed updates|Updates installed and missing|
TPM_SecureBoot_BitLocker|System|Secure Boot, TPM and BitLocker|State of the start-up protection|A
Certificate_Store|System|Certificates|Trusted and personal certificates|
Local_Users_Groups|Accounts|Local users and groups|Accounts, administrators, hidden accounts|
Logon_Sessions_Deep|Accounts|Logon sessions|Who was signed in, from where|A
Credential_Artifacts|Accounts|Saved logins (names only)|Which logins are stored, no passwords|A
LSA_Secrets_Metadata|Accounts|Protected secrets (names only)|Which secrets exist, not their content|A
WindowsHello_ModernAuth|Accounts|Windows Hello and cloud sign-in|State of modern sign-in|
Firewall_Rules|Protection|Firewall rules|All rules and their state|
AV_EDR_Status|Protection|Antivirus state|Defender and other products|
Defender_Scan_History|Protection|Antivirus findings|What Defender found and did|
Anti_Forensics|Protection|Signs of covering up|Cleared logs, switched-off protection|A
USB_Device_History|Devices and apps|USB devices|Devices that were connected|A
Browser_Artifacts|Devices and apps|Browser history|History, downloads, extensions of every user|A
Email_Office_Artifacts|Devices and apps|Office and mail traces|Recent documents, trust settings|A
Office365_Exchange|Devices and apps|Outlook and Exchange|Profiles and forwarding|A
Cloud_Artifacts|Devices and apps|Cloud drives|OneDrive, Google Drive, Dropbox and others|A
WSL_HyperV_Artifacts|Devices and apps|Virtual machines and Linux on Windows|Hyper-V, WSL, Docker, Sandbox|A
Lateral_Movement|Attack checks|Movement between computers|Remote desktop, shares, remote services|A
ThreatHunting|Attack checks|Attack traces|Known tricks with Windows programs|A
IIS_WebShell_Detection|Attack checks|Web server backdoors|Scripts in web folders|A
AI_Attack_Detection|Attack checks|Script and AI-assisted attacks|Suspicious scripts and prompts|A
Log_Rules|Attack checks|Community rules on the event logs|Sigma rules|
ActiveDirectory_Artifacts|Domain|Domain information|Domain, controllers, policies|
LAPS_Status|Domain|Local password management|LAPS|
Kerberoasting_Evidence|Domain|Kerberoasting|Requests for service tickets|A
DCSync_Detection|Domain|Copying of domain passwords|Directory replication events|A
NTDS_Location|Domain|Domain database|Where NTDS.dit is|A
SQL_Server_Artifacts|Server|SQL Server|Instances and their logs|A
Disk_Image|Whole disk|Full image of the disk|Every sector, with the empty space|A
'@ -split "`r?`n")) {
    $c = $L.Split('|'); if ($c.Count -ge 5) { $Script:Catalog[$c[0]] = @{ Group = $c[1]; Name = $c[2]; What = $c[3]; Admin = $c[4] -eq 'A' } }
}
# The order of volatility: what disappears first is taken first. Everything not named here is on the disk (5).
$Script:Stage = @{ Live_State = 1; RAM_Dump = 2; Network_Connections = 3; DNS_Cache = 3; ARP_Entries = 3; Running_Processes = 3; Named_Pipes = 3; Loaded_DLLs = 3; Network_Advanced = 3
    EventLogs_Raw_Export = 4; Network_Packet_Capture = 6; Disk_Image = 7 }
$Script:StageName = @{ 1 = 'Connections and signed-in sessions'; 2 = 'Memory'; 3 = 'Running programs and network state'; 4 = 'Event logs (they overwrite themselves)'; 5 = 'Disk: deleted files, registry, files, history'; 6 = 'Recording of live traffic (looks forward in time)'; 7 = 'Full image of the disk' }
function Get-CollectionStage([string]$Id) { if ($Stage[$Id]) { $Stage[$Id] } else { 5 } }
# These read what other steps copied, so they need those steps when they run again.
$Script:Needs = @{ Log_Rules = @('EventLogs_Raw_Export'); Program_History = @('Registry_Hive_Export', 'MFT_USN_Collection', 'SRUM_PowerShell_History') }

$FixAdmin = 'Start the collection as administrator and collect this item again.'
$FixAgain = 'Collect this item again. If it fails again, its log in the evidence folder has the details.'
# A line from the log of a script -> what it means for the reader. First match counts.
# fail = the main thing is missing, part = a part is missing, here = this computer has no such thing,
# info = worth knowing, nothing is missing, none = not about the collection.
$Script:Meaning = @(
    @('FINDING:|HTML truncated|No API key|FailedRemediation|records hit cap|temporary registry copy still loaded|read=(True|False)|Not running as Administrator|auto-download disabled|attempting download|download(ed)? .*failed|asset found|pktmon produced', 'none', '', ''),
    @('RAM dump aborted|WinPmem not available', 'fail', 'The tool that copies the memory (WinPmem) is not in the Tools folder.', 'Put winpmem_mini_x64.exe in the Tools folder, or use the USB kit with option 3. Do it soon: memory is lost when the computer restarts.'),
    @('WinPmem hash MISMATCH', 'fail', 'The memory tool is not the one that was approved (its fingerprint differs), so it was not used.', 'Replace winpmem_mini_x64.exe with a fresh download and collect this item again.'),
    @('WinPmem UNVERIFIED', 'info', 'The memory tool was used without a known fingerprint to compare with.', ''),
    @('Insufficient disk space', 'fail', 'Not enough free space on the evidence drive.', 'Connect a larger evidence drive and collect this item again.'),
    @('Dump file not created', 'fail', 'The memory tool ran but wrote no file. Security software or Memory Integrity may block its driver.', 'Check whether security software blocked it, then collect this item again.'),
    @('is on the disk that is being imaged', 'fail', 'The evidence drive is the disk that should be copied.', 'Connect another drive for the evidence and collect this item again.'),
    @('The image needs .* GB|FAT32 and cannot hold', 'fail', '', 'Connect a larger evidence drive (exFAT or NTFS) and collect this item again.'),
    @('requires Administrator|not admin', 'fail', 'Needs administrator rights.', $FixAdmin),
    @('netsh trace failed|Netsh unavailable|ETL file missing', 'fail', 'Windows could not start the traffic recording.', 'Another recording may be running (netsh trace stop). Then collect this item again.'),
    @('trace status check|ETL not at expected', 'none', '', ''),
    @('No conversion tool|etl2pcapng', 'info', 'The recording is saved in the format of Windows (.etl). It can be converted for Wireshark later with etl2pcapng.', ''),
    @('Not domain-joined|AD module not available|ActiveDirectory module not available|NTDS registry key not found|Directory Service log not available', 'info', 'This computer has no domain data for a part of this check.', ''),
    @('(SQL event log|O365 event) query failed: .*(parameter is incorrect|not find|No events)', 'none', '', ''),
    @('Hyper-V not available|Windows Sandbox feature|DFS events not available|Backup log not available|Server roles query failed', 'none', '', ''),
    @('Secure Boot query failed: .*(not supported|0xC0000002)', 'info', 'This computer starts the old way (BIOS), so it has no Secure Boot.', ''),
    @('Pending update check failed', 'info', 'The list of missing updates was not read: the update service gave no answer. Installed updates were read.', ''),
    @('Defender status failed|Defender status query failed|Defender check error', 'part', 'Defender did not answer about its state.', 'Check in Windows Security whether Defender is switched off or another product replaced it.'),
    @('damaged records', 'info', '', ''),
    @('command-line auditing is DISABLED', 'info', 'Windows does not record the command lines of programs here (auditing is off), so checks that need them see less.', ''),
    @('Prefetch folder (empty|not found)', 'part', 'There are no Prefetch files. Servers often have them switched off; an attacker may also have deleted them.', 'Nothing to collect again. Compare with "Program and file history".'),
    @('SRUM not found', 'part', 'The usage database (SRUM) was not found, or this account may not see it.', 'As administrator this works on Windows 8 and later, and on servers from 2019.'),
    @('No shadow|Shadow copy (creation|of .*) failed', 'part', 'Windows could not make a shadow copy, so files in use were read in a simpler way or not at all.', 'Check that the service "Volume Shadow Copy" is not disabled and that the disk has free space, then collect this item again.'),
    @('query session failed: .*not recognized', 'info', 'This edition of Windows has no list of sessions (query.exe). The first snapshot has the signed-in users.', ''),
    @('LSA Secrets key not accessible', 'info', 'Windows keeps this key for itself. The original registry files hold it.', ''),
    @('Could not copy DB', 'part', '', 'Close the browser and collect this item again as administrator.'),
    @('No event log files|No log could be read', 'fail', 'There were no event log files to check.', 'Collect the original event log files again, then this item.'),
    @('exported via reg save|via reg save \(re-serialized\)', 'info', 'Some registry files were saved in a simpler way: deleted keys are not in them.', ''),
    @('denied|refused|unauthorized|privilege', 'part', '', $FixAdmin)
)

function Get-ShortText([string]$t, [int]$n = 260) {
    $t = ($t -replace '[\x00-\x1f]+', ' ' -replace '\s{2,}', ' ').Trim()
    if ($t.Length -gt $n) { $t.Substring(0, $n) + '...' } else { $t }
}
function New-Reason([string]$Kind, [string]$Text, [string]$Fix) { [PSCustomObject]@{ Kind = $Kind; Text = Get-ShortText $Text; Fix = $Fix } }

# What a line of a script log means. $null = nothing for the reader.
function Get-LogMeaning([string]$Line) {
    $msg = ($Line -replace '^\S+\s+(\[\w+\s*\]\s*)?(::)?\s*', '').Trim()
    if (-not $msg) { return }
    foreach ($m in $Script:Meaning) {
        if ($msg -match $m[0]) {
            if ($m[1] -eq 'none') { return }
            return New-Reason $m[1] $(if ($m[2]) { $m[2] } else { $msg }) $m[3]
        }
    }
    New-Reason 'part' $msg $FixAgain
}

# What the evidence file itself says about parts that are missing.
function Get-ArtifactReason($Doc) {
    $why = "$($Doc.Reason) $($Doc.Error)".Trim()
    if ("$($Doc.Status)" -in 'Skipped', 'Failed') {
        $m = Get-LogMeaning "x $why"
        if ($m -and $m.Kind -eq 'fail') { $m } else { New-Reason 'fail' $(if ($why) { $why } else { 'The step reported that it failed.' }) $FixAgain }
    }
    if ($Doc.DumpResult -and $Doc.DumpResult.Success -eq $false) { New-Reason 'fail' "The memory was not copied. $($Doc.DumpResult.Error)" 'Check whether security software blocked the memory tool, then collect this item again.' }
    if ($Doc.ArtifactType -eq 'DiskImage') {
        if ($Doc.Verification -eq 'IMAGE DOES NOT MATCH') { New-Reason 'fail' 'The image does not match what was read from the disk. The evidence drive may be faulty.' 'Use another evidence drive and collect this item again.' }
        if (@($Doc.UnreadableAreas).Count) { New-Reason 'part' "$(@($Doc.UnreadableAreas).Count) place(s) on the disk could not be read. They are filled with zeros and listed beside the image." 'Nothing to collect again: the disk itself is damaged there.' }
    }
    if ($Doc.ArtifactType -eq 'PathList') {
        $c = $Doc.Counts
        if ($c.Failed -or $c.Partly) { New-Reason 'part' "Path list: $($c.Failed) place(s) could not be read and $($c.Partly) only partly. The page COLLECTION_PATHS has the reason for each." $(if ($Doc.IsAdmin) { $FixAgain } else { $FixAdmin }) }
        if ($c.TooLarge) { New-Reason 'part' "Path list: $($c.TooLarge) place(s) are over the size limits." 'Raise the limits (DFIR_RAW_MAXGB, DFIR_RAW_FILEMB) and collect this item again.' }
        if ($c.LeftOut) { New-Reason 'info' "Path list: $($c.LeftOut) place(s) hold passwords or keys and were only listed." '' }
    }
    foreach ($g in @($Doc.Groups | Where-Object { $_.NotCopied })) {
        $r = @($g.Reasons) -join '; '
        $cloud = $r -and -not (@($g.Reasons) | Where-Object { $_ -notmatch 'only in the cloud' })
        $size = $r -match 'limit per file|no room'
        New-Reason $(if ($cloud) { 'info' } else { 'part' }) "$($g.Group): $($g.NotCopied) not copied, $($g.Copied) copied. $r" $(if ($cloud) { '' } elseif ($size) { 'Raise the limits (DFIR_RAW_MAXGB, DFIR_RAW_FILEMB) and collect this item again.' } else { $FixAgain })
    }
    foreach ($s in @($Doc.Sources | Where-Object { $_ -and $_.PSObject.Properties['Read'] -and -not $_.Read })) { New-Reason 'part' "$($s.Source): not read. $($s.Note)" $FixAgain }
    # The same note may stand in the general limits too, in a full sentence: once is enough.
    foreach ($v in @($Doc.Volumes | Where-Object { $_.Note })) { if (-not ("$($Doc.Limits)".Contains("$($v.Note)"))) { New-Reason 'info' "$($v.Volume) $($v.Note)" '' } }
    foreach ($v in @($Doc.VolumeResults | Where-Object { $_.Error })) {
        if ($v.Error -match 'holds the evidence') { New-Reason 'info' "$($v.Drive) was not read, because the evidence is written to it." '' }
        else { New-Reason 'part' "$($v.Drive) $($v.Error)" $FixAgain }
    }
    foreach ($p in 'ExportResults', 'Hives', 'HiveResults', 'Results') {
        $rows = @($Doc.$p | Where-Object { $_ })
        $absent = @($rows | Where-Object { "$($_.CopyStatus)" -like 'NotFound*' })
        if ($absent.Count) { New-Reason 'info' "$($absent.Count) log(s) do not exist or are switched off on this computer: $(($absent | ForEach-Object { $_.LogName -replace '^Microsoft-Windows-' }) -join ', ')" '' }
        foreach ($x in @($rows | Where-Object { "$($_.CopyStatus)" -like 'Failed*' -or ($_.PSObject.Properties['Exported'] -and -not $_.Exported -and "$($_.Note)" -notmatch 'not present on|^Left out on purpose') })) {
            New-Reason 'part' "$($x.LogName)$($x.HiveName): $($x.CopyStatus)$($x.Note)" $FixAgain }
    }
    foreach ($l in @($Doc.Limits | Where-Object { $_ -is [string] -and $_ })) { New-Reason 'info' $l '' }
}

function New-CollectionReport {
    param([string]$BasePath, [string]$Case, [string]$Investigator, [string]$Mode, [string]$Stamp, [bool]$IsAdmin, $Previous)
    $R = [PSCustomObject]@{
        BasePath = $BasePath; Case = $Case; Investigator = $Investigator; Mode = $Mode; Stamp = $Stamp; IsAdmin = $IsAdmin
        Started = [DateTime]::UtcNow; Items = [ordered]@{}; Progress = "$BasePath\_collection_progress.state"
        Previous = $Previous; Facts = $null; Html = $null; Json = $null; Current = ''
    }
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $R.Facts = @{
        Domain = [bool]$cs.PartOfDomain; Controller = $cs.DomainRole -ge 4
        Web = [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)
        Sql = [bool](Get-Service 'MSSQLSERVER', 'MSSQL$*' -ErrorAction SilentlyContinue)
    }
    $R
}

function Add-CollectionItem {
    # Every item of the toolkit is on the list from the start, so nothing can go missing quietly.
    param($Report, [string]$Phase, [string]$Script, [string]$Status = 'NotStarted', [string]$Why = '', [string]$Fix = '')
    $c = $Catalog[$Script]
    $Report.Items[$Script] = [PSCustomObject]@{
        Id = $Script; Stage = (Get-CollectionStage $Script); Phase = $Phase; Group = $(if ($c) { $c.Group } else { 'Other' }); Name = $(if ($c) { $c.Name } else { $Script -replace '_', ' ' })
        What = $(if ($c) { $c.What } else { '' }); Status = $Status; Files = 0; SizeBytes = [long]0; DurationSec = 0; Attempts = 0
        StartedUtc = $null; Artifacts = @(); Types = @(); Reasons = @($(if ($Why) { New-Reason 'fail' $Why $Fix })); From = ''
    }
}

function Get-TopNames([string]$Base) {
    $h = @{}; foreach ($i in (New-Object IO.DirectoryInfo $Base).GetFileSystemInfos()) { $h[$i.Name] = $(if ($i -is [IO.FileInfo]) { $i.Length } else { -1 }) }; $h
}

function Start-CollectionStep {
    param($Report, [string]$Script)
    $i = $Report.Items[$Script]; $i.StartedUtc = [DateTime]::UtcNow.ToString('o'); $i.Attempts++
    $Report.Current = $Script; Save-CollectionProgress $Report
    $global:Error.Clear()
    [PSCustomObject]@{ Item = $i; Before = Get-TopNames $Report.BasePath; Watch = [Diagnostics.Stopwatch]::StartNew() }
}

function Stop-CollectionStep {
    param($Report, $Step, [string]$Failure)
    $i = $Step.Item; $why = [System.Collections.Generic.List[object]]::new()
    $i.DurationSec = [math]::Round($i.DurationSec + $Step.Watch.Elapsed.TotalSeconds, 1)
    $denied = @($global:Error | Where-Object { $_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.Exception -is [UnauthorizedAccessException] })
    $late = @($global:Error | Where-Object { $_.FullyQualifiedErrorId -like 'HRESULT 0x40004,*' })
    if ($late.Count) { $why.Add((New-Reason 'part' "Windows did not answer $($late.Count) question(s) of this step in time." 'Restart the Windows Management Instrumentation service or wait until the computer is less busy, then collect this item again.')) }
    $base = $Report.BasePath
    $new = @(); $logs = @{}
    foreach ($e in (Get-TopNames $base).GetEnumerator()) {
        if ($e.Key -like '_*' -or $e.Key -like 'MasterRun_*') { continue }
        if ($e.Key -like '*.log') { $from = [long]$Step.Before[$e.Key]; if ($e.Value -gt $from) { $logs[$e.Key] = $from }; continue }
        if (-not $Step.Before.ContainsKey($e.Key)) { $new += $e.Key }
    }
    if ($Failure) {
        $m = Get-LogMeaning "x $Failure"
        if ($m -and $m.Kind -eq 'fail') { $why.Add($m) } else { $why.Add((New-Reason 'fail' $Failure $FixAgain)) }
    }
    # Its own log. Only what this step added.
    foreach ($n in $logs.Keys) {
        try {
            $fs = [IO.File]::Open("$base\$n", 'Open', 'Read', 'ReadWrite')
            try { [void]$fs.Seek($logs[$n], 'Begin'); $text = (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
        } catch { continue }
        foreach ($line in ($text -split "`r?`n")) {
            if ($line -match '^\S+\s+\[(WARN|ERROR)\s*\]' -or $line -match '^\S+\s+(\[INFO\] )?:: (WARNING|ERROR)\b') { $m = Get-LogMeaning $line; if ($m) { $why.Add($m) } }
        }
    }
    # Its evidence.
    $files = 0; $bytes = [long]0; $data = 0; $names = @(); $types = @()
    foreach ($n in $new) {
        $p = "$base\$n"
        if (Test-Path -LiteralPath $p -PathType Container) {
            $in = @((New-Object IO.DirectoryInfo $p).GetFiles('*', 'AllDirectories'))
            if ($in.Count) { $files += $in.Count; $data += $in.Count; $bytes += ($in | Measure-Object Length -Sum).Sum; $names += "$n\" }
            foreach ($j in @($in | Where-Object { $i.Id -eq 'Disk_Image' -and $_.Name -like '*.dd.json' })) { $types += 'DiskImage'; foreach ($m in @(Get-ArtifactReason ([IO.File]::ReadAllText($j.FullName) | ConvertFrom-Json))) { if ($m) { $why.Add($m) } } }
            continue
        }
        $files++; $len = (Get-Item -LiteralPath $p -Force).Length; $bytes += $len
        if ($n -like '*.hash.json') { continue }
        $data++; $names += $n
        if ($n -like '*.json') {
            try {
                if ($len -gt 16MB) {
                    $rd = New-Object IO.StreamReader $p; try { $buf = New-Object char[] 65536; $k = $rd.Read($buf, 0, 65536) } finally { $rd.Dispose() }
                    if ((New-Object string($buf, 0, $k)) -match '"ArtifactType"\s*:\s*"([^"]+)"') { $types += $Matches[1] }
                } else {
                    $doc = [IO.File]::ReadAllText($p) | ConvertFrom-Json -ErrorAction Stop
                    if ($doc.ArtifactType) { $types += "$($doc.ArtifactType)" }
                    foreach ($m in @(Get-ArtifactReason $doc)) { if ($m) { $why.Add($m) } }
                }
            } catch { $why.Add((New-Reason 'part' "$n is not complete and cannot be read: $($_.Exception.Message)" $FixAgain)) }
        }
    }
    if (-not $data -and -not $Failure) { $why.Add((New-Reason 'fail' 'The step ended but left no evidence file.' $FixAgain)) }
    $c = $Catalog[$i.Id]
    # An image that was made is complete: without the rights there is none at all.
    if (-not $Report.IsAdmin -and $c -and $c.Admin -and $i.Id -ne 'Disk_Image' -and -not @($why | Where-Object { $_.Kind -eq 'fail' }).Count) {
        $why.Add((New-Reason 'part' 'Collected without administrator rights. Windows hides a part of this from normal users.' $FixAdmin))
    }
    if ($denied.Count) {
        $where = @($denied | ForEach-Object { "$($_.TargetObject)" } | Where-Object { $_ } | Select-Object -Unique -First 3) -join ', '
        $why.Add((New-Reason 'info' "Windows refused access in $($denied.Count) place(s)$(if ($where) { ", for example: $where" })." ''))
    }
    # "Run it as administrator" helps nobody who already did.
    if ($Report.IsAdmin) { foreach ($m in $why) { if ($m.Fix -eq $FixAdmin) { $m.Fix = 'Windows or security software blocks this even for administrators. If it matters for the case, take an image of the disk.' } } }
    $i.Files = $files; $i.SizeBytes = $bytes; $i.Artifacts = @($names | Select-Object -First 40); $i.Types = @($types | Select-Object -Unique)
    $i.Reasons = @($why | Group-Object Kind, Text | ForEach-Object { $_.Group[0] })
    $i.Status = if (@($i.Reasons | Where-Object { $_.Kind -eq 'fail' }).Count) { 'Failed' } elseif (@($i.Reasons | Where-Object { $_.Kind -eq 'part' }).Count) { 'Partly' } else { 'Collected' }
    $f = $Report.Facts; $absent = switch ($i.Id) {
        'ActiveDirectory_Artifacts' { if (-not $f.Domain) { 'This computer is not in a domain.' } }
        'Kerberoasting_Evidence'    { if (-not $f.Domain) { 'This computer is not in a domain.' } }
        'DCSync_Detection'          { if (-not $f.Domain) { 'This computer is not in a domain.' } }
        'NTDS_Location'             { if (-not $f.Controller) { 'This computer is not a domain controller.' } }
        'SQL_Server_Artifacts'      { if (-not $f.Sql) { 'SQL Server is not installed.' } }
    }
    if ($absent -and $i.Status -ne 'Failed') { $i.Status = 'NotHere'; $i.Reasons = @(New-Reason 'here' $absent '') }
    $Report.Current = ''; Save-CollectionProgress $Report
    $i
}

# Kept up to date during the run. If the computer loses power, this still says how far it came.
function Save-CollectionProgress($Report) {
    try { ConvertTo-ReportObject $Report $false | ConvertTo-Json -Depth 6 -Compress | Out-File -LiteralPath $Report.Progress -Encoding UTF8 } catch {}
}

# Worth a second try right away: things that can go better the next minute. A missing tool,
# missing rights or a full disk do not.
function Test-CollectionRetry($Item) {
    $Item.Status -eq 'Failed' -and $Item.Attempts -eq 1 -and
        -not @($Item.Reasons | Where-Object { $_.Kind -eq 'fail' -and $_.Fix -ne $FixAgain }).Count
}

function ConvertTo-ReportObject($Report, [bool]$Complete) {
    $items = @($Report.Items.Values); $n = [ordered]@{}
    foreach ($s in 'Collected', 'Partly', 'Failed', 'NotStarted', 'Skipped', 'NotHere') { $n[$s] = @($items | Where-Object { $_.Status -eq $s }).Count }
    $gaps = @($items | Where-Object { $_.Status -in 'Failed', 'NotStarted' })
    [PSCustomObject]@{
        ChainOfCustody = [PSCustomObject]@{ CaseNumber = $Report.Case; Investigator = $Report.Investigator; Hostname = $env:COMPUTERNAME; CollectedAt = $Report.Started.ToString('o'); ToolVersion = $Global:DFIR_ToolVersion; IsAdmin = $Report.IsAdmin }
        ArtifactType = 'CollectionReport'; Complete = $Complete; Mode = $Report.Mode
        FinishedAt = [DateTime]::UtcNow.ToString('o'); EarlierCollection = $(if ($Report.Previous) { $Report.Previous.Folder } else { $null })
        Current = $Report.Current      # the step that runs now, for the start window
        Counts = $n; Limits = @($gaps | ForEach-Object { "Not collected: $($_.Name). $(@($_.Reasons | Where-Object { $_.Kind -eq 'fail' } | Select-Object -First 1).Text)" })
        Items = $items
    }
}

function Read-CollectionReport {
    # The last report in an evidence folder, or the progress file of an interrupted run.
    param([string]$Folder)
    $f = @(Get-ChildItem -LiteralPath $Folder -Filter 'Collection_Report_*.json' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*.hash.json' } | Sort-Object LastWriteTimeUtc | Select-Object -Last 1)
    if (-not $f.Count) { $f = @(Get-Item -LiteralPath "$Folder\_collection_progress.state" -Force -ErrorAction SilentlyContinue) }
    if (-not $f.Count) { return $null }
    try { $d = [IO.File]::ReadAllText($f[0].FullName) | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ($d.ArtifactType -ne 'CollectionReport') { return $null }
    $d | Add-Member Folder ((Get-Item -LiteralPath $Folder).FullName.TrimEnd('\')) -Force -PassThru
}

function Get-CollectionGap {
    # The scripts to run again, with the ones they depend on.
    param($Previous, [switch]$WithSkipped)
    $want = @($Previous.Items | Where-Object {
        $_.Id -in $Catalog.Keys -and $_.Id -ne 'Disk_Image' -and ($_.Status -in 'Failed', 'NotStarted' -or ($WithSkipped -and $_.Status -eq 'Skipped') -or
        ($_.Status -eq 'Partly' -and @($_.Reasons | Where-Object { $_.Kind -eq 'part' -and $_.Fix -and $_.Fix -notlike 'Nothing to collect again*' }).Count)) } | ForEach-Object { $_.Id })
    @($want + @($want | ForEach-Object { $Needs[$_] } | Where-Object { $_ }) | Select-Object -Unique)
}

function ConvertTo-Html([string]$t) { [System.Net.WebUtility]::HtmlEncode($t) }
function Format-Size([long]$b) { if ($b -ge 1GB) { '{0:n1} GB' -f ($b / 1GB) } elseif ($b -ge 1MB) { '{0:n1} MB' -f ($b / 1MB) } elseif ($b -gt 0) { '{0:n0} KB' -f [math]::Max(1, $b / 1KB) } else { '' } }

# One page with every line of the path list and what became of it.
$Script:PathLabel = [ordered]@{ Failed = 'Failed'; Partly = 'Partly'; TooLarge = 'Too large'; LeftOut = 'Only listed: passwords or keys'; Manual = 'By hand'; Collected = 'Collected'; Empty = 'There, but empty'; NotHere = 'Not on this computer'; NotAsked = 'Not asked for'; Never = 'Never read' }
function Write-PathReport {
    param([string]$BasePath, [string]$Case)
    $f = @(Get-ChildItem -LiteralPath $BasePath -Filter 'Path_List_*.json' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*.hash.json' } | Sort-Object Name | Select-Object -Last 1)
    if (-not $f.Count) { return }
    try { $d = [IO.File]::ReadAllText($f[0].FullName) | ConvertFrom-Json } catch { return }
    $file = "$BasePath\COLLECTION_PATHS_$($Case -replace '[^\w.\-]', '_').html"; $h = [Text.StringBuilder]::new()
    [void]$h.Append(@"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Every path on the list - $(ConvertTo-Html $env:COMPUTERNAME)</title><style>
*{box-sizing:border-box}body{margin:0;background:#eef1f5;color:#1c2733;font:14.5px/1.5 'Segoe UI',system-ui,sans-serif}main{max-width:1360px;margin:28px auto;background:#fff;border:1px solid #d5dbe3;border-top:6px solid #16324f;padding:36px 44px 48px}h1{font-size:28px;line-height:1.2;margin:0;color:#16324f}.sub{font-size:16px;color:#4d5b6b;margin:4px 0 0}p{margin:0 0 4px}.m{color:#566475}details{border:1px solid #d5dbe3;margin:12px 0}summary{cursor:pointer;padding:11px 14px;font-size:16px;font-weight:600;color:#16324f;background:#f6f8fa}summary span{color:#566475;font-weight:400}table{width:100%;border-collapse:collapse;table-layout:fixed}th,td{text-align:left;vertical-align:top;padding:6px 10px;border-top:1px solid #e3e8ee;overflow-wrap:anywhere}th{background:#16324f;color:#fff;font-size:13px}td.r,th.r{text-align:right}td.p{font:13px Consolas,monospace}@media print{body{background:#fff}main{border:0;margin:0;padding:0;max-width:none}tr{break-inside:avoid}}
</style></head><body><main>$(try { [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\Tools\hawk_mark.html')).Replace('@NAME@', 'Windows') } catch { '' })<h1>Every path on the list</h1><p class="m">$(ConvertTo-Html $env:COMPUTERNAME), case $(ConvertTo-Html $Case). $('{0:n0}' -f @($d.Paths).Count) paths; priority 1 to $($d.Priority) was asked for$(if (-not $d.IsAdmin) { '. Without administrator rights: Windows hid many of them' }).</p>
<p class="m">"Not on this computer" means that nothing exists at this path. It does not say why: the program may never have been there, or somebody removed it.</p>
"@)
    foreach ($s in $PathLabel.Keys) {
        $rows = @($d.Paths | Where-Object { $_.Status -eq $s }); if (-not $rows.Count) { continue }
        [void]$h.Append("<details$(if ($s -in 'Failed', 'Partly', 'TooLarge', 'LeftOut') { ' open' })><summary>$($PathLabel[$s]) <span>$('{0:n0}' -f $rows.Count)</span></summary><table><colgroup><col style='width:70px'><col style='width:44px'><col style='width:38%'><col style='width:16%'><col style='width:64px'><col style='width:84px'><col></colgroup><tr><th>ID</th><th>Pr.</th><th>Path</th><th>What</th><th class='r'>Files</th><th class='r'>Size</th><th>Note</th></tr>")
        foreach ($x in $rows) { [void]$h.Append("<tr><td>$(ConvertTo-Html $x.Id)</td><td>$($x.Priority)</td><td class='p'>$(ConvertTo-Html $x.Path)</td><td>$(ConvertTo-Html $x.What)</td><td class='r'>$(if ($x.Files + $x.Elsewhere) { '{0:n0}' -f ($x.Files + $x.Elsewhere) })</td><td class='r'>$(Format-Size $x.Bytes)</td><td class='m'>$(ConvertTo-Html $x.Reason)</td></tr>") }
        [void]$h.Append('</table></details>')
    }
    if ($d.OtherLogs) { [void]$h.Append("<p class='m'>The tool also looked for logs that are not on the list: $('{0:n0}' -f $d.OtherLogs.Found) .evtx, .etl and .log files are named with size and dates in $(ConvertTo-Html $d.OtherLogs.File)$(if (-not $d.OtherLogs.Complete) { ' (stopped at its limit, not complete)' }).</p>") }
    [void]$h.Append('<p style=''text-align:right;font-size:11px;margin:20px 0 0;opacity:.8''>Developed by <a href=''https://subashjaganathan.github.io/'' target=''_blank'' rel=''noopener noreferrer'' style=''color:inherit''>Subash J</a></p></main></body></html>')
    $h.ToString() | Out-File -LiteralPath $file -Encoding UTF8
    [PSCustomObject]@{ File = Split-Path $file -Leaf; Total = @($d.Paths).Count; Counts = $d.Counts; Priority = $d.Priority }
}

function Write-CollectionReport {
    # Called once, after the last script.
    param($Report, $UserCoverage = @())
    foreach ($u in @($UserCoverage | Where-Object { $_ -and -not $_.Checked })) {
        $k = "User_Settings_$($u.User)"; $left = "$($u.Note)" -match 'no saved settings file'
        Add-CollectionItem $Report 'Users' $k; $i = $Report.Items[$k]; $i.Group = 'Accounts'; $i.Name = "Settings of the user $($u.User)"; $i.What = 'The personal part of the registry'
        $i.Status = $(if ($left) { 'NotHere' } else { 'Failed' })
        $i.Reasons = @(New-Reason $(if ($left) { 'here' } else { 'fail' }) $(if ($left) { 'The folder has no settings file, so there was nothing to read. It may be a leftover folder of an old account.' } else { "$($u.Note)" }) $(if ($left) { '' } else { $FixAgain }))
    }
    $doc = ConvertTo-ReportObject $Report $true; $n = $doc.Counts; $items = @($doc.Items)
    $safe = $Report.Case -replace '[^\w.\-]', '_'
    $Report.Json = "$($Report.BasePath)\Collection_Report_${env:COMPUTERNAME}_$($Report.Stamp).json"
    $Report.Html = "$($Report.BasePath)\COLLECTION_REPORT_$safe.html"
    $doc | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $Report.Json -Encoding UTF8
    [PSCustomObject]@{ FileName = $Report.Json; Hash = (Get-FileHash -LiteralPath $Report.Json -Algorithm SHA256).Hash; Generated = [DateTime]::UtcNow.ToString('o') } | ConvertTo-Json | Out-File -LiteralPath "$($Report.Json).hash.json" -Encoding UTF8

    $Label = @{ Collected = 'Collected'; Partly = 'Partly'; Failed = 'Failed'; NotStarted = 'Not started'; Skipped = 'Skipped'; NotHere = 'Not on this computer' }
    $Tag = { param($s) "<span class='t $s'>$($Label[$s])</span>" }
    $Reasons = { param($x, $kinds) $r = @($x.Reasons | Where-Object { $_.Kind -in $kinds }); (@($r | Select-Object -First 6 | ForEach-Object { "<p>$(ConvertTo-Html $_.Text)</p>" }) -join '') + $(if ($r.Count -gt 6) { "<p class='m'>and $($r.Count - 6) more, listed in the JSON file</p>" }) }
    $bad = @($items | Where-Object { $_.Status -in 'Failed', 'NotStarted' }) + @($items | Where-Object { $_.Status -eq 'Partly' })
    $applies = $items.Count - $n.NotHere
    $missing = $n.Failed + $n.NotStarted
    $head = if (-not $missing -and -not $n.Partly -and -not $n.Skipped) { 'Everything this toolkit looks for was collected.' }
            elseif (-not $missing -and -not $n.Partly) { 'Everything that was asked for was collected.' }
            elseif ($missing) { "$missing item$(if ($missing -gt 1) { 's' }) could not be collected." }
            else { "All items were collected, $($n.Partly) of them only partly." }
    $gap = @(Get-CollectionGap $doc)
    $h = [Text.StringBuilder]::new()
    [void]$h.Append(@"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Collection report - $(ConvertTo-Html $env:COMPUTERNAME)</title><style>
*{box-sizing:border-box}body{margin:0;background:#eef1f5;color:#1c2733;font:14.5px/1.5 'Segoe UI',system-ui,sans-serif}main{max-width:1120px;margin:28px auto;background:#fff;border:1px solid #d5dbe3;border-top:6px solid #16324f;padding:36px 44px 48px}h1{font-size:28px;line-height:1.2;margin:0;color:#16324f}.sub{font-size:16px;color:#4d5b6b;margin:4px 0 0}p{margin:0 0 4px}.m{color:#566475}
body{counter-reset:s}h2{font-size:18px;color:#16324f;margin:36px 0 10px;padding-bottom:6px;border-bottom:1px solid #c9d1db;break-after:avoid}h2:before{counter-increment:s;content:counter(s) '. '}.box{background:#f6f8fa;border-left:3px solid #16324f;padding:12px 16px;margin-top:12px}.big{font-size:19px;font-weight:600;margin:0 0 12px}
.n{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));border:1px solid #d5dbe3}.n div{padding:12px 14px;border-right:1px solid #d5dbe3}.n div:last-child{border-right:0}.n b{display:block;font-size:26px;line-height:1.25;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid #e3e8ee;overflow-wrap:anywhere}th{background:#16324f;color:#fff;font-weight:600;font-size:13px}td.r,th.r{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}tr.g td{background:#eef2f6;font-weight:600;color:#16324f}table.d th{background:#f6f8fa;color:#4d5b6b;width:19%}table.d td{width:31%}table.s td{height:46px}
.t{display:inline-block;border-radius:3px;padding:1px 8px;font-size:13px;font-weight:600;white-space:nowrap}.Collected{background:#dff3e4;color:#14532d}.Partly{background:#fdf0d0;color:#7a4b00}.Failed,.NotStarted{background:#fbdcdc;color:#8b1a1a}.Skipped,.NotHere{background:#e8ecf1;color:#3d4a5a}
code{background:#eef2f6;border-radius:3px;padding:2px 6px;font:13px Consolas,monospace;overflow-wrap:anywhere}@media(max-width:760px){main{margin:0;padding:22px 16px}table{display:block;overflow-x:auto}}@media print{@page{size:A4;margin:14mm}body{background:#fff;font-size:11px;print-color-adjust:exact;-webkit-print-color-adjust:exact}main{border:0;margin:0;padding:0;max-width:none}tr{break-inside:avoid}}
</style></head><body><main>$(try { [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\Tools\hawk_mark.html')).Replace('@NAME@', 'Windows') } catch { '' })<h1>Evidence Collection Report</h1><p class="sub">$(ConvertTo-Html $env:COMPUTERNAME), case $(ConvertTo-Html $Report.Case)</p>
<h2>Summary</h2><p class="big">$(ConvertTo-Html $head)</p><div class="n">
"@)
    foreach ($s in 'Collected', 'Partly', 'Failed', 'NotStarted', 'Skipped', 'NotHere') { if ($n[$s] -or $s -notin 'NotStarted', 'NotHere') { [void]$h.Append("<div><b>$($n[$s])</b>$(& $Tag $s)</div>") } }
    [void]$h.Append("</div><p class='m' style='margin-top:10px'>$($n.Collected) of the $applies items that apply to this computer were collected in full.</p>")
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue; $end = [DateTime]::UtcNow; $tz = [TimeZoneInfo]::Local
    $row = { param($a, $b, $c, $d) "<tr><th>$a</th><td>$(ConvertTo-Html $b)</td><th>$c</th><td>$(ConvertTo-Html $d)</td></tr>" }
    $facts = "<h2>Case and system</h2><table class='d'>" +
        (& $row 'Case' $Report.Case 'Investigator' $Report.Investigator) +
        (& $row 'Computer' $env:COMPUTERNAME 'Operating system' "$($os.Caption) $($os.Version)") +
        (& $row 'Started' "$($Report.Started.ToString('yyyy-MM-dd HH:mm:ss')) UTC" 'Finished' "$($end.ToString('yyyy-MM-dd HH:mm:ss')) UTC") +
        (& $row 'Duration' "$([math]::Max(1, [math]::Round(($end - $Report.Started).TotalMinutes))) min" 'Time zone of the computer' "$($tz.Id) (UTC$(if ($tz.GetUtcOffset($end) -lt 0) { '-' } else { '+' })$($tz.GetUtcOffset($end).ToString('hh\:mm')))") +
        (& $row 'Collection' $Report.Mode 'Administrator rights' $(if ($Report.IsAdmin) { 'Yes' } else { 'No' })) +
        (& $row 'Evidence' "$('{0:n0}' -f ($items | Measure-Object Files -Sum).Sum) files, $(Format-Size ($items | Measure-Object SizeBytes -Sum).Sum)" 'Tool' "Windows DFIR Toolkit v$Global:DFIR_ToolVersion") + '</table>'
    if (-not $Report.IsAdmin) { [void]$h.Append('<p class="box" style="margin-top:12px"><b>This collection ran without administrator rights.</b> Windows hides much of the evidence from normal users. Collect again as administrator if you can.</p>') }
    if ($Report.Previous) { [void]$h.Append("<p class='box' style='margin-top:12px'>This is a repeat of an earlier collection. Items marked <b>first collection</b> are in <code>$(ConvertTo-Html (Split-Path $Report.Previous.Folder -Leaf))</code>. Keep both folders together.</p>") }
    [void]$h.Append($facts)
    if ($bad.Count) {
        [void]$h.Append('<h2>Items not complete</h2><table><tr><th>Item</th><th>State</th><th>Why</th><th>What to do</th></tr>')
        foreach ($x in $bad) {
            $fix = @($x.Reasons | Where-Object { $_.Kind -in 'fail', 'part' -and $_.Fix } | ForEach-Object { $_.Fix } | Select-Object -Unique)
            $w = if ($x.Status -eq 'NotStarted') { '<p>The collection stopped before it reached this item.</p>' } else { & $Reasons $x @('fail', 'part') }
            [void]$h.Append("<tr><td><b>$(ConvertTo-Html $x.Name)</b><p class='m'>$(ConvertTo-Html $x.What)</p></td><td>$(& $Tag $x.Status)$(if ($x.Attempts -gt 1) { "<p class='m'>tried $($x.Attempts) times</p>" })</td><td>$w</td><td>$(($fix | ForEach-Object { "<p>$(ConvertTo-Html $_)</p>" }) -join '')</td></tr>")
        }
        [void]$h.Append('</table>')
    }
    $pl = Write-PathReport $Report.BasePath $Report.Case
    if ($pl) {
        [void]$h.Append("<h2>Path list</h2><div><p>$('{0:n0}' -f $pl.Total) paths were on the list, priority 1 to $($pl.Priority) was asked for:</p><p>$(@(foreach ($s in $PathLabel.Keys) { if ($pl.Counts.$s) { "<b>$($pl.Counts.$s)</b> $($PathLabel[$s].Substring(0, 1).ToLower() + $PathLabel[$s].Substring(1))" } }) -join ', ').</p><p>Each path with its reason: <a href='$(ConvertTo-Html ([Uri]::EscapeDataString($pl.File)))'>$(ConvertTo-Html $pl.File)</a></p></div>")
    }
    if ($gap.Count) {
        [void]$h.Append("<h2>Collecting the missing items</h2><div class='box'><p>Fix the cause first. Then run this on the same computer as administrator. It collects only these $($gap.Count) item(s) into a new folder; this folder stays as it is.</p><p><code>.\Run_IR_Collection.ps1 -Recollect `"$(ConvertTo-Html $Report.BasePath)`"</code></p><p class='m'>With the USB kit: start it again and choose option 4.</p></div>")
    }
    [void]$h.Append("<h2>Order of collection</h2><p class='m'>What disappears first was taken first, as NIST SP 800-86 (5.2.1.3) and RFC 3227 (2.1) advise.</p><table><tr><th class='r'>Step</th><th>What</th><th class='r'>Items run</th><th>Began (UTC)</th></tr>")
    foreach ($k in 1..7) {
        $ran = @($items | Where-Object { $_.Stage -eq $k -and $_.StartedUtc -and -not $_.From } | Sort-Object StartedUtc)
        [void]$h.Append("<tr><td class='r'>$k</td><td>$($StageName[$k])</td><td class='r'>$(if ($ran.Count) { $ran.Count } else { '-' })</td><td>$(if ($ran.Count) { ([DateTime]$ran[0].StartedUtc).ToUniversalTime().ToString('HH:mm:ss') } else { 'not run' })</td></tr>")
    }
    [void]$h.Append('</table>')
    $quiet = @($items | Where-Object { $_.Status -in 'Skipped', 'NotHere' })
    if ($quiet.Count) {
        [void]$h.Append('<h2>Items left out</h2><table><tr><th>Item</th><th>State</th><th>Why</th></tr>')
        $same = [ordered]@{}
        foreach ($x in $quiet) { $k = "$(& $Tag $x.Status)</td><td>$(& $Reasons $x @('fail', 'part', 'here'))"; if (-not $same.Contains($k)) { $same[$k] = @() }; $same[$k] += ConvertTo-Html $x.Name }
        foreach ($k in $same.Keys) { [void]$h.Append("<tr><td style='width:50%'>$($same[$k] -join ', ')</td><td>$k</td></tr>") }
        [void]$h.Append('</table>')
    }
    [void]$h.Append('<h2>All items</h2><table><colgroup><col style="width:32%"><col style="width:16%"><col style="width:7%"><col style="width:9%"><col style="width:8%"><col></colgroup><tr><th>Item</th><th>State</th><th class="r">Files</th><th class="r">Size</th><th class="r">Time</th><th>Good to know</th></tr>')
    foreach ($g in ($items | Group-Object Group)) {
        [void]$h.Append("<tr class='g'><td colspan='6'>$(ConvertTo-Html $g.Name)</td></tr>")
        foreach ($x in $g.Group) {
            [void]$h.Append("<tr><td>$(ConvertTo-Html $x.Name)<p class='m'>$(ConvertTo-Html $x.What)</p></td><td>$(& $Tag $x.Status)$(if ($x.From) { "<p class='m'>$(ConvertTo-Html $x.From)</p>" })</td><td class='r'>$(if ($x.Files) { '{0:n0}' -f $x.Files })</td><td class='r'>$(Format-Size $x.SizeBytes)</td><td class='r'>$(if ($x.DurationSec) { "$([math]::Round($x.DurationSec, 1)) s" })</td><td class='m'>$(& $Reasons $x @('info'))</td></tr>")
        }
    }
    [void]$h.Append("</table><h2>Integrity</h2><p>Every evidence file is listed with its SHA-256 value in <code>Evidence_Manifest_$(ConvertTo-Html $Report.Stamp).json</code>. To check the evidence later:</p><p><code>.\Scripts\Reporting\Verify-Evidence.ps1 -ManifestPath &lt;manifest&gt;</code></p><h2>Notes</h2><p><b>Collected</b> means that the tool read this place and saved what was there. It does not mean that something bad was found.</p><p>Data that was overwritten, or that was only in the memory before the last restart, cannot be collected by any tool.</p><p>This report describes the collection only. Findings are in the analysis report.</p><h2>Handover</h2><table class='s'><tr><th style='width:20%'></th><th>Name</th><th>Signature</th><th>Date and time</th></tr><tr><td>Collected by</td><td>$(ConvertTo-Html $Report.Investigator)</td><td></td><td></td></tr><tr><td>Received by</td><td></td><td></td><td></td></tr></table><p style='text-align:right;font-size:11px;margin:20px 0 0;opacity:.8'>Developed by <a href='https://subashjaganathan.github.io/' target='_blank' rel='noopener noreferrer' style='color:inherit'>Subash J</a></p></main></body></html>")
    $h.ToString() | Out-File -LiteralPath $Report.Html -Encoding UTF8
    Remove-Item -LiteralPath $Report.Progress -Force -ErrorAction SilentlyContinue
    $doc
}

function Show-CollectionReport($Doc) {
    $n = $Doc.Counts
    Write-Host "  Collected     : $($n.Collected) in full | $($n.Partly) partly | $($n.Failed + $n.NotStarted) failed | $($n.Skipped) skipped | $($n.NotHere) not on this computer" -ForegroundColor Cyan
    foreach ($x in @($Doc.Items | Where-Object { $_.Status -in 'Failed', 'NotStarted', 'Partly' })) {
        $w = @($x.Reasons | Where-Object { $_.Kind -in 'fail', 'part' } | Select-Object -First 1).Text
        Write-Host "    $(if ($x.Status -eq 'Partly') { '~' } else { 'x' }) $($x.Name): $w" -ForegroundColor $(if ($x.Status -eq 'Partly') { 'Yellow' } else { 'Red' })
    }
}

Export-ModuleMember -Function New-CollectionReport, Add-CollectionItem, Start-CollectionStep, Stop-CollectionStep, Test-CollectionRetry, Save-CollectionProgress,
    Read-CollectionReport, Get-CollectionGap, Write-CollectionReport, Show-CollectionReport, Get-LogMeaning, Get-ArtifactReason, Get-CollectionStage
