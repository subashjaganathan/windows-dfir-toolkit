#Requires -Version 5.1
<#
.SYNOPSIS
    Copies the original files behind the evidence, from every user and from Windows itself.

.DESCRIPTION
    Other scripts read these places and write down what they found. This one keeps the files
    themselves, so that another tool or another examiner can check the result:
    Recycle Bin content, links and jump lists, web cache, notifications, Notepad and Sticky Notes,
    thumbnails, remote desktop image cache, WMI repository, BITS queue, program launch lists,
    device install logs, error reports and crash dumps, Defender logs, history and quarantine,
    firewall and web server logs, server user access logs, tasks, PowerShell history of every
    account, settings files that the registry export leaves out, startup folders, scripts and
    programs in temporary folders, remote-control logs and what is left of an older Windows.

    Files are read from a shadow copy when possible, so locked files are included. Folder names and
    times are kept. Files that can start by accident get the extra ending .evidence.
    What could not be copied, and why, is in the JSON. Nothing is left out silently.

    With a path list (Paths\windows.tsv, see Paths\README.md) every path on it is handled too, by
    priority. The place of the folders is taken from the computer itself: its system drive, its user
    profiles, and the log folders set in IIS, DNS, DHCP, SQL Server, Exchange, Apache, nginx, Oracle
    and the firewall. Path_List_*.json says for every path: collected, not here, or why not.

    Files that hold passwords or keys are only listed. With DFIR_SECRETS_PASSWORD they are copied into
    one encrypted file (Sensitive_Files_*.tar.enc, AES-256); Tools\Open-SensitiveFiles.ps1 opens it.
    Mail stores need priority 3. The Windows Search index can hold text of private files: it is copied
    with DFIR_COPY_SEARCH=1 or when the path list names it.

    Limits: DFIR_PRIORITY (1 to 3, default 2), DFIR_RAW_MAXGB (all files, default 4, with a path list 10),
    DFIR_RAW_FILEMB (one file, default 512), DFIR_PATH_SECONDS (one path, default 120).

.IR_PHASE
    File System Forensics

.MITRE_ATTCK
    T1005 - Data from Local System

.FORENSIC_SAFETY
    Read only. Cloud files that are not on this computer are not downloaded.

.AUTHOR
    Subash J
#>
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.0' }
Import-Module (Join-Path $PSScriptRoot '..\Infrastructure\DFIR_RawAcquisition.psm1') -Force -ErrorAction Stop
if (-not ('HawkRaw.Copier' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Raw.cs') -ErrorAction Stop }

$Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { 'C:\IR_Collection' }
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$BasePath  = (Get-Item -LiteralPath $BasePath).FullName.TrimEnd('\')
$CaseNum   = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
$LogFile   = "$BasePath\Raw_Artifacts_Execution.log"
$JsonFile  = "$BasePath\Raw_Artifacts_${env:COMPUTERNAME}_${Timestamp}.json"
$OutDir    = "$BasePath\RawFiles_$Timestamp"      # short on purpose: Windows limits path length
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
function Write-Log { param([string]$M, [string]$L = 'INFO') Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Raw artifacts started | Case: $CaseNum"
Write-Host '[*] Copying original files...' -ForegroundColor Cyan

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$FileMax = [long]$(if ($env:DFIR_RAW_FILEMB) { $env:DFIR_RAW_FILEMB } else { 512 }) * 1MB
$ListFile = if ($env:DFIR_PATH_LIST) { $env:DFIR_PATH_LIST } else { Join-Path $PSScriptRoot '..\..\Paths\windows.tsv' }
$HasList = Test-Path -LiteralPath $ListFile
$MaxPriority = if ($env:DFIR_PRIORITY -match '^[123]$') { [int]$env:DFIR_PRIORITY } else { 2 }
$PathSeconds = if ($env:DFIR_PATH_SECONDS -match '^\d+$') { [int]$env:DFIR_PATH_SECONDS } else { 120 }
$Budget  = [long]($(if ($env:DFIR_RAW_MAXGB) { [double]$env:DFIR_RAW_MAXGB } elseif ($HasList) { 10 } else { 4 }) * 1GB)
# Leave room for the rest of the collection.
try { $Budget = [Math]::Max([long]0, [Math]::Min($Budget, ([IO.DriveInfo][IO.Path]::GetPathRoot($BasePath)).AvailableFreeSpace - 2GB)) } catch {}

$Sys  = $env:SystemDrive.TrimEnd('\')
$Win  = $env:SystemRoot.Substring($Sys.Length).Trim('\')
$Data = $env:ProgramData.Substring([Math]::Min($Sys.Length, $env:ProgramData.Length)).Trim('\')
# Profiles come from the registry: they are not always below C:\Users.
$AllHomes = @(@(Get-DfirUserProfiles) | ForEach-Object { "$($_.Path)".TrimEnd('\') } | Where-Object { $_ })
$Homes = @(@(Get-DfirUserProfiles) | ForEach-Object { "$($_.Path)" } | Where-Object { $_ -like "$Sys\*" } | ForEach-Object { $_.Substring($Sys.Length).Trim('\') })
$Homes += "$Win\System32\config\systemprofile", "$Win\SysWOW64\config\systemprofile", "$Win\ServiceProfiles\LocalService", "$Win\ServiceProfiles\NetworkService"

# Group, patterns below the system drive, ending for files that could be started. ** = everything below.
# {U} is replaced by every profile. The order decides who gets room first.
$Plan = @(
    @{ N = 'Recycle Bin: names and dates'; Q = 1; P = '$Recycle.Bin\*\$I*' }
    @{ N = 'PowerShell history and saved work, all accounts'; Q = 1; P = '{U}\AppData\Roaming\Microsoft\Windows\PowerShell\**', '{U}\AppData\Local\Microsoft\Windows\PowerShell\ScheduledJobs\**', '{U}\AppData\Local\Microsoft_Corporation\**' }
    @{ N = 'Links and jump lists'; Q = 1; P = '{U}\AppData\Roaming\Microsoft\Windows\Recent\**', '{U}\AppData\Roaming\Microsoft\Office\Recent\*', '{U}\Desktop\*.lnk' }
    @{ N = 'Startup folders'; Q = 1; P = '{U}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\**', "$Data\Microsoft\Windows\Start Menu\Programs\Startup\**"; X = 1 }
    @{ N = 'Scheduled tasks'; Q = 1; P = "$Win\System32\Tasks\**", "$Win\SysWOW64\Tasks\**", "$Win\Tasks\*", "$Win\SchedLgU.txt" }
    @{ N = 'WMI repository'; Q = 1; P = "$Win\System32\wbem\Repository\**", "$Win\System32\wbem\AutoRecover\*" }
    @{ N = 'BITS download queue'; Q = 1; P = "$Data\Microsoft\Network\Downloader\*" }
    @{ N = 'Program launch and inventory records'; Q = 1; P = "$Win\appcompat\pca\*", "$Win\appcompat\Programs\**" }
    @{ N = 'Name lookup files'; Q = 1; P = "$Win\System32\drivers\etc\*" }
    @{ N = 'Group policy and its scripts'; P = "$Win\System32\GroupPolicy\**", "$Data\Microsoft\Group Policy\History\**" }
    @{ N = 'Defender logs, history and quarantine'; Q = 1; P = "$Data\Microsoft\Windows Defender\Support\*", "$Data\Microsoft\Windows Defender\Scans\History\Service\**", "$Data\Microsoft\Windows Defender\Quarantine\**" }
    @{ N = 'Firewall logs'; Q = 1; P = "$Win\System32\LogFiles\Firewall\*" }
    @{ N = 'Server user access logs (SUM)'; P = "$Win\System32\LogFiles\SUM\*" }
    @{ N = 'Web server logs'; P = 'inetpub\logs\LogFiles\**', "$Win\System32\LogFiles\HTTPERR\*" }
    @{ N = 'Settings files of services and spare registry copies'; P = "$Win\System32\config\RegBack\*", "$Win\ServiceProfiles\*\NTUSER.DAT*", "$Win\System32\config\systemprofile\NTUSER.DAT*", "$Win\System32\config\BBI*", "$Win\System32\config\DRIVERS*", "$Win\System32\config\ELAM*", 'System Volume Information\Syscache.hve*' }
    @{ N = 'Settings of Store apps'; P = '{U}\AppData\Local\Packages\*\Settings\settings.dat*', '{U}\AppData\Local\Packages\*\SystemAppData\Helium\*.dat*' }
    @{ N = 'Windows web cache'; P = '{U}\AppData\Local\Microsoft\Windows\WebCache\*' }
    @{ N = 'Notifications'; P = '{U}\AppData\Local\Microsoft\Windows\Notifications\*' }
    @{ N = 'Windows timeline'; P = '{U}\AppData\Local\ConnectedDevicesPlatform\**' }
    @{ N = 'Notepad tabs and Sticky Notes'; P = '{U}\AppData\Local\Packages\Microsoft.WindowsNotepad_*\LocalState\**', '{U}\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_*\LocalState\**', '{U}\AppData\Roaming\Microsoft\Sticky Notes\*' }
    @{ N = 'Remote desktop image cache and saved connections'; P = '{U}\AppData\Local\Microsoft\Terminal Server Client\Cache\*', '{U}\Documents\*.rdp', '{U}\Desktop\*.rdp', '{U}\Downloads\*.rdp' }
    @{ N = 'Remote-control tool logs'; Q = 1; P = "$Data\AnyDesk\*.trace", '{U}\AppData\Roaming\AnyDesk\*.trace', "$Data\AnyDesk\*.txt", '{U}\AppData\Roaming\AnyDesk\*.txt', 'Program Files*\TeamViewer\*.log', 'Program Files*\TeamViewer\Connections*.txt', '{U}\AppData\Roaming\TeamViewer\*.log', "$Data\RustDesk\log\**", '{U}\AppData\Roaming\RustDesk\log\**', "$Win\Temp\ScreenConnect\**" }
    @{ N = 'Addresses fetched by Windows'; P = '{U}\AppData\LocalLow\Microsoft\CryptnetUrlCache\**' }
    @{ N = 'Device install logs'; P = "$Win\inf\setupapi*.log" }
    @{ N = 'Error reports'; P = "$Data\Microsoft\Windows\WER\**", '{U}\AppData\Local\Microsoft\Windows\WER\**' }
    @{ N = 'Start, stop and performance traces'; P = "$Win\System32\WDI\LogFiles\**", "$Win\System32\LogFiles\WMI\**", "$Win\System32\SleepStudy\**" }
    @{ N = 'Diagnostic records of Windows'; P = "$Data\Microsoft\Diagnosis\EventTranscript\*" }
    @{ N = 'Cloud drive logs'; P = '{U}\AppData\Local\Microsoft\OneDrive\logs\**' }
    @{ N = 'Scripts and programs in temporary and public folders'; X = 1; P = @(foreach ($d in "$Win\Temp", '{U}\AppData\Local\Temp', 'Users\Public', 'Users\Public\*', 'PerfLogs', $Data, '{U}\Downloads') { foreach ($e in 'exe', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'js', 'hta', 'lnk', 'wsf') { "$d\*.$e" } }); Max = 50MB }
    @{ N = 'Pictures of folder contents'; P = '{U}\AppData\Local\Microsoft\Windows\Explorer\thumbcache_*.db', '{U}\AppData\Local\Microsoft\Windows\Explorer\iconcache_*.db' }
    @{ N = 'An older Windows on the same disk'; P = 'Windows.old\Windows\System32\config\*', 'Windows.old\Windows\System32\winevt\Logs\*.evtx', 'Windows.old\Users\*\NTUSER.DAT*', 'Windows.old\Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat*', 'Windows.old\Windows\appcompat\Programs\*' }
    @{ N = 'Crash dumps'; P = "$Win\Minidump\*", '{U}\AppData\Local\CrashDumps\*', "$Win\LiveKernelReports\**", "$Win\MEMORY.DMP" }
    @{ N = 'Recycle Bin: the files'; P = '$Recycle.Bin\*\$R*', '$Recycle.Bin\*\$R*\**'; X = 1; Max = 100MB }
)
# Only listed, unless the investigator gave a password: then they go into the encrypted file.
$Plan += @{ N = 'Files with passwords and keys'; Q = 1; P = "$Win\System32\config\SAM*", "$Win\System32\config\SECURITY*", '{U}\AppData\Roaming\Microsoft\Protect\**', '{U}\AppData\Local\Microsoft\Credentials\*', '{U}\AppData\Roaming\Microsoft\Credentials\*', '{U}\AppData\Local\Microsoft\Vault\**', "$Win\System32\Microsoft\Protect\**" }
if ($env:DFIR_COPY_SEARCH -eq '1') { $Plan += @{ N = 'Search index'; P = "$Data\Microsoft\Search\Data\Applications\Windows\*" } }

# Places that hold passwords or keys, also when a wider path covers them.
$SecretPaths = @("$Win\System32\config\SAM*", "$Win\System32\config\SECURITY*", "$Win\System32\config\RegBack\SAM*", "$Win\System32\config\RegBack\SECURITY*", 'Windows.old\Windows\System32\config\SAM*', 'Windows.old\Windows\System32\config\SECURITY*',
    '**\AppData\*\Microsoft\Credentials\**', '**\AppData\*\Microsoft\Vault\**', '**\AppData\*\Microsoft\Protect\**', '**\AppData\*\Microsoft\Crypto\**', '**\AppData\*\Microsoft\Ngc\**', '**\Microsoft\SystemCertificates\*\Keys\**', "$Data\Microsoft\Crypto\**", "$Data\Microsoft\Vault\**", "$Win\System32\Microsoft\Protect\**", "$Win\NTDS\ntds.dit",
    '**\Login Data*', '**\Web Data*', '**\logins*.json', '**\key3.db*', '**\key4.db*', '**\*.kdbx', '**\*.pfx', '**\*.p12', '**\*.ppk', '**\id_rsa', '**\id_ed25519', '**\id_ecdsa', '**\.git-credentials',
    '**\.credentials.json', '**\oauth_creds.json', '**\.codex\auth.json', '**\.claude.json', '**\claude_desktop_config.json', '**\mcp_config.json', '**\mcp.json', '**\.mcp.json', '**\.claude\settings*.json', '**\.gemini\settings*.json', '**\.codex\config.toml')

# -- The path list ----------------------------------------------------------------------------------
# Status: Collected, Partly, Failed, LeftOut (secret, only listed), TooLarge, Empty, NotHere,
#         NotAsked (priority not chosen), Never (priority 0), Manual
$Rows = [System.Collections.Generic.List[object]]::new()
$Only = $null
if ($env:DFIR_PATHS_AGAIN -and (Test-Path -LiteralPath $env:DFIR_PATHS_AGAIN)) {
    $Only = @{}; foreach ($x in ([IO.File]::ReadAllText($env:DFIR_PATHS_AGAIN) | ConvertFrom-Json).Paths) { if ($x.Status -in 'Failed', 'Partly', 'TooLarge') { $Only[$x.Id] = $true } }
}
if ($HasList) {
    foreach ($line in [IO.File]::ReadAllLines((Get-Item -LiteralPath $ListFile).FullName)) {
        if (-not $line -or $line[0] -eq '#') { continue }
        $c = $line.Split("`t"); if ($c.Count -lt 8) { Write-Log "Path list: a line with $($c.Count) columns was skipped: $line" 'WARN'; continue }
        $Rows.Add([PSCustomObject]@{ Id = $c[0]; Priority = [int]$c[1]; How = $c[2]; Flags = $c[3]; Path = $c[5]; What = $c[6]; Attack = $c[7]; Status = ''; Files = 0; Bytes = [long]0; Elsewhere = 0; Reason = ''; Places = @() })
        # SYSTEM is needed to read the other evidence. Event logs are collected by their own step.
        if ($c[3].Contains('S') -and $c[2] -ne 'log' -and $c[5] -notmatch '\\config\\SYSTEM$' -and $c[5] -match '^[A-Za-z]:\\') { $SecretPaths += $c[5].Substring(3) + $(if ($c[3].Contains('F')) { '**' }) }
    }
}
function ConvertTo-PathRegex([string]$p) {
    if ($p.EndsWith('\**')) { $tail = '\\.+'; $p = $p.Substring(0, $p.Length - 3) } else { $tail = '' }
    (([regex]::Escape($p) -replace '\\\*\\\*\\\\', '(?:.+\\)?' -replace '\\\*', '[^\\]*' -replace '\\\?', '[^\\]') + $tail)
}

$Files = [System.Collections.Generic.List[object]]::new(); $Groups = [System.Collections.Generic.List[object]]::new(); $Seen = @{}
$State = New-Object HawkRaw.CopyState; $State.Reserve = [long]($Budget / 10)
$State.Secret = New-Object Text.RegularExpressions.Regex(('^[^\\]+\\(?:' + (@($SecretPaths | Select-Object -Unique | ForEach-Object { ConvertTo-PathRegex $_ }) -join '|') + ')$'), 'IgnoreCase, CultureInvariant, Compiled')
$BoxFile = "$BasePath\Sensitive_Files_${env:COMPUTERNAME}_${Timestamp}.tar.enc"
if ($env:DFIR_SECRETS_PASSWORD) { $State.Box = New-Object HawkRaw.SealedTar($BoxFile, $env:DFIR_SECRETS_PASSWORD) }

# What other steps of this run have saved already: original path -> step.
$Elsewhere = @{}
foreach ($j in @(Get-ChildItem -LiteralPath $BasePath -Filter '*.json' -File | Where-Object { $_.Name -match '^(EventLogs_Raw|Registry_Hive_Export|MFT_USN)_' -and $_.Name -notlike '*.hash.json' })) {
    try { $d = [IO.File]::ReadAllText($j.FullName) | ConvertFrom-Json } catch { continue }
    foreach ($x in @($d.ExportResults | Where-Object { $_.CopiedPath })) { $Elsewhere["$($x.SourcePath)"] = 'EventLogs_Raw_Export' }
    foreach ($x in @($d.Results | Where-Object { $_.Exported -and $_.Method -like 'VSS*' })) {
        $Elsewhere["$($x.Source)"] = 'Registry_Hive_Export'
        foreach ($t in @($x.TransactionLogs)) { $Elsewhere["$($x.Source)" + [IO.Path]::GetExtension($t.File)] = 'Registry_Hive_Export' }
    }
    foreach ($v in @($d.VolumeResults)) { foreach ($n in 'MFT', 'LogFile', 'USN', 'Boot', 'Bitmap', 'Secure') { if ($v."${n}Copied" -or $v."${n}SHA256") { $Elsewhere["$($v.Drive)|$n"] = 'MFT_USN_Collection' } } }
}
foreach ($k in @($Elsewhere.Keys)) { if ($k -notmatch '\|') { $State.Taken[$k] = $Elsewhere[$k] } }
# Collecting again: what the first collection saved, and what has not changed since, is not copied twice.
$Earlier = @()
if ($Only) {
    try {
        $d = Split-Path $env:DFIR_PATHS_AGAIN -Parent; $doc = [IO.File]::ReadAllText($env:DFIR_PATHS_AGAIN) | ConvertFrom-Json
        $Earlier = @(@("$d\$($doc.FileList)") + @($doc.EarlierLists) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -Unique)
        foreach ($l in $Earlier) {
            foreach ($x in (Import-Csv -LiteralPath $l -Delimiter "`t")) {
                if (-not $x.SavedAs -or $x.Error -or $State.Taken.ContainsKey($x.Source)) { continue }
                $f = New-Object IO.FileInfo $x.Source
                try { if ($f.Exists -and $f.Length -eq [long]$x.Size -and $f.LastWriteTimeUtc.ToString('o') -eq $x.ModifiedUtc) { $State.Taken[$x.Source] = 'the first collection' } } catch {}
            }
        }
    } catch { Write-Log "The file list of the first collection could not be read: $($_.Exception.Message)" 'WARN' }
}

# -- One copier for each drive. Drives other than the system drive only when a path leads there. -----
$OutDrive = [IO.Path]::GetPathRoot($BasePath).TrimEnd('\'); $Copiers = @{}; $NoShadow = @()
function Get-Copier([string]$drive) {
    $drive = $drive.ToUpperInvariant()
    if (-not $Copiers.ContainsKey($drive)) {
        $sh = $null
        if ($drive -match '^[A-Z]:$') {
            $di = [IO.DriveInfo]$drive; if (-not $di.IsReady -or "$($di.DriveType)" -notin 'Fixed', 'Removable') { $script:Copiers[$drive] = $null; return $null }
            # A shadow copy writes to its drive, so never on the drive with the evidence unless Windows is there too.
            if ($IsAdmin -and $di.DriveFormat -in 'NTFS', 'ReFS' -and ($drive -eq $Sys -or $drive -ne $OutDrive)) { $sh = Get-DfirShadow -Volume $drive -LogFile $LogFile }
            if (-not $sh) { $script:NoShadow += $drive }
            $root = if ($sh) { $sh.Device } else { "\\?\$drive" }
        } else {
            # The start partition has no letter. It is read through its own name, nothing is mounted.
            $part = @(Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' }) | Select-Object -First 1
            if (-not $part) { $script:Copiers[$drive] = $null; return $null }
            $root = "\\?\GLOBALROOT\Device\Harddisk$($part.DiskNumber)\Partition$($part.PartitionNumber)"
        }
        $script:Copiers[$drive] = New-Object HawkRaw.Copier($root, $OutDir, $drive, $State)
    }
    $Copiers[$drive]
}
$Copier = Get-Copier $Sys
$Shadow = $NoShadow -notcontains $Sys
$Method = if ($Shadow) { 'shadow copy' } else { 'live files (locked files cannot be copied)' }
Write-Log "Reading from: $Method | limit $([Math]::Round($Budget / 1GB, 1)) GB | path list: $($Rows.Count) paths, priority 1 to $MaxPriority"

function Add-Files($new, [string]$group) { foreach ($f in $new) { if (-not $f.Already) { $Files.Add([PSCustomObject]@{ Group = $group; File = $f }) } } }

# -- The built-in groups ----------------------------------------------------------------------------
function Copy-BuiltIn {
    foreach ($g in $Plan) {
        if ($MaxPriority -eq 1 -and -not $g.Q) { continue }
        $new = @(); $State.Deadline = [DateTime]::UtcNow.AddSeconds($PathSeconds * 3)
        try {
            foreach ($p in @($g.P)) {
                foreach ($q in $(if ($p.StartsWith('{U}')) { $Homes | ForEach-Object { $_ + $p.Substring(3) } } else { $p })) {
                    if ($Seen[$q]) { continue }; $Seen[$q] = $true
                    $new += $Copier.Copy($q, 20000, $(if ($g.Max) { [Math]::Min($g.Max, $FileMax) } else { $FileMax }), $Budget, $(if ($g.X) { '.evidence' } else { '' }), $g.N)
                }
            }
        } catch { Write-Log "$($g.N): $($_.Exception.GetBaseException().Message)" 'WARN'; $new += [PSCustomObject]@{ Source = $g.N; Error = $_.Exception.GetBaseException().Message } }
        $ok = @($new | Where-Object { $_.SavedAs }); $had = @($new | Where-Object { $_.Already }); $left = @($new | Where-Object { $_.LeftOut }); $bad = @($new | Where-Object { $_.Error -and -not $_.LeftOut })
        $mb = [Math]::Round((($ok | Measure-Object Size -Sum).Sum) / 1MB, 1)
        $Groups.Add([PSCustomObject]@{ Group = $g.N; Copied = $ok.Count + $had.Count; SizeMB = $mb; NotCopied = $bad.Count; LeftOut = $left.Count; Reasons = @($bad | Group-Object Error | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count))" }) })
        Add-Files $new $g.N
        Write-Log "$($g.N): $($ok.Count) copied, $mb MB, $($bad.Count) not copied"
    }
}

# -- Where programs of this computer really keep their logs -------------------------------------------
function Get-CustomPlaces {
    $add = { param($what, $path, $attack) if ($path) { $p = [Environment]::ExpandEnvironmentVariables("$path").Trim('"', ' ').Replace('/', '\'); if ($p -match '^[A-Za-z]:\\.+') { [PSCustomObject]@{ What = $what; Path = $p; Attack = $attack } } } }
    $reg = { param($k, $n) try { (Get-ItemProperty -LiteralPath $k -ErrorAction Stop).$n } catch {} }
    try {
        [xml]$iis = [IO.File]::ReadAllText("$env:SystemRoot\System32\inetsrv\config\applicationHost.config")
        foreach ($n in @($iis.SelectNodes('//logFile[@directory] | //centralW3CLogFile[@directory] | //centralBinaryLogFile[@directory] | //traceFailedRequestsLogging[@directory]'))) { & $add 'IIS log folder (from its settings)' "$($n.directory)\" 'T1190' }
    } catch {}
    & $add 'HTTP error log folder (from its settings)' "$(& $reg 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' 'ErrorLoggingDir')\HTTPERR\" 'T1190'
    & $add 'DNS debug log (from its settings)' (& $reg 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'LogFilePath') 'T1071.004'
    & $add 'DHCP log folder (from its settings)' "$(& $reg 'HKLM:\SYSTEM\CurrentControlSet\Services\DHCPServer\Parameters' 'DhcpLogFilePath')\" ''
    foreach ($f in 'DomainProfile', 'StandardProfile', 'PublicProfile') { foreach ($b in 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy', 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall') { $x = & $reg "$b\$f\Logging" 'LogFilePath'; & $add 'Firewall log (from its settings)' $x 'T1562.004'; if ($x) { & $add 'Firewall log (from its settings)' "$x.old" 'T1562.004' } } }
    & $add 'PowerShell transcripts (from the policy)' "$(& $reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'OutputDirectory')\" 'T1059.001'
    $inst = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
    foreach ($n in @($inst.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
        $a = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($n.Value)\MSSQLServer\Parameters" -ErrorAction SilentlyContinue
        foreach ($v in @($a.PSObject.Properties | Where-Object { "$($_.Value)" -like '-e*' })) { & $add 'SQL Server error logs (from its settings)' ((Split-Path "$($v.Value)".Substring(2) -Parent) + '\ERRORLOG*') 'T1190' }
    }
    $ex = & $reg 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' 'MsiInstallPath'
    if ($ex) { foreach ($d in 'Logging\', 'TransportRoles\Logs\') { & $add 'Exchange logs (from its settings)' "$($ex.TrimEnd('\'))\$d" 'T1190' } }
    & $add 'Oracle base folder (from its settings)' $(foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\ORACLE' -ErrorAction SilentlyContinue)) { $b = & $reg $k.PSPath.Replace('Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE', 'HKLM:') 'ORACLE_BASE'; if ($b) { "$b\diag\rdbms\*\*\trace\alert_*.log"; break } }) 'T1190'
}
# Install folders for the paths that start with "*\": from services and running programs.
$Script:Roots = $null
function Get-ProgramRoots {
    if ($null -eq $Script:Roots) {
        $cmd = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { $_.PathName }) + @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $_.ExecutablePath })
        $dirs = foreach ($c in ($cmd | Where-Object { $_ } | Select-Object -Unique)) {
            $exe = if ($c -match '^"([^"]+)"') { $Matches[1] } elseif ($c -match '^(.+?\.exe)') { $Matches[1] } else { $c }
            if ($exe -match '(?i)\\(httpd|nginx|tomcat\d*|oracle|tnslsnr|java|nssm)\.exe$') { $d = Split-Path $exe -Parent; $d; if ((Split-Path $d -Leaf) -eq 'bin') { Split-Path $d -Parent } }
            if ($c -match '(?i)\s-(?:d|p)\s+"?([A-Za-z]:[^"]+?)"?(\s-|$)') { $Matches[1] }
        }
        $dirs = @($dirs) + @(Get-ChildItem 'HKLM:\SOFTWARE\ORACLE' -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ORACLE_BASE })
        foreach ($h in $AllHomes) {   # machines of VMware Workstation, as each user registered them
            try { foreach ($m in [regex]::Matches([IO.File]::ReadAllText("$h\AppData\Roaming\VMware\inventory.vmls"), '(?m)\.config = "([A-Za-z]:\\[^"]+)\\[^"\\]+\.vmx"')) { $dirs += $m.Groups[1].Value } } catch {}
        }
        $Script:Roots = @($dirs | Where-Object { $_ -match '^[A-Za-z]:\\.' } | ForEach-Object { $_.TrimEnd('\') } | Select-Object -Unique)
    }
    , $Script:Roots
}

# The real places for one line of the list: @(drive, path below it)
function Resolve-Row($r) {
    $p = $r.Path; $deep = if ($r.Flags.Contains('F')) { '**' } else { '' }
    if ($r.How -eq 'efi') { return , @('EFI', ($p.Trim('\') + $(if ($deep) { '\**' }))) }
    if ($p.StartsWith('*\')) { foreach ($d in (Get-ProgramRoots)) { , @($d.Substring(0, 2), ($d.Substring(3) + $p.Substring(1) + $deep)) }; return }
    if ($p -notmatch '^([A-Za-z]:)\\(.*)$') { return }
    $rest = $Matches[2] + $deep; $drive = $Matches[1]
    if ($drive -ne 'C:') { return , @($drive, $rest) }
    # C: in the list means the drive with Windows on it. Special folders are asked from Windows.
    if ($rest -match '^(?i)Windows\\(.*)$') { return , @($Sys, "$Win\$($Matches[1])") }
    if ($rest -match '^(?i)ProgramData\\(.*)$') { return , @($Sys, "$Data\$($Matches[1])") }
    if ($rest -match '^(?i)Users\\\*\\(.*)$') {
        $below = $Matches[1]; , @($Sys, "Users\*\$below")
        foreach ($h in $AllHomes) { if ($h -match '^([A-Za-z]:)\\(.+)$' -and $h -notlike "$Sys\Users\*") { , @($Matches[1], "$($Matches[2])\$below") } }
        return
    }
    , @($Sys, $rest)
    if ($rest -match '^(?i)Program Files( \(x86\))?\\(.*)$') { $pf = if ($Matches[1]) { ${env:ProgramFiles(x86)} } else { $env:ProgramW6432 }; if ($pf -and $pf.Substring(0, 2) -ne $Sys) { , @($pf.Substring(0, 2), ($pf.Substring(3) + '\' + $Matches[2])) } }
}

function Copy-Row($r, [int]$seconds) {
    $new = @(); $folder = $false; $missing = @(); $State.TimedOut = $false; $State.Cut = $false; $State.Deadline = [DateTime]::UtcNow.AddSeconds($seconds)
    # No single path may use up the room of all others.
    $room = [Math]::Min($Budget, $State.Bytes + [long]([Math]::Max([long]0, $Budget - $State.Bytes) / $(if ($r.Priority -eq 1) { 1 } else { 3 })))
    $run = if ($r.Path -match '(?i)\\(Startup|Temp|Downloads|Public|Tasks|Recycle\.Bin)\\|\.(exe|dll|ps1|bat|cmd|vbs|js|hta|lnk|wsf|com|scr)$') { '.evidence' } else { '' }
    foreach ($x in @(Resolve-Row $r)) {
        $cp = Get-Copier $x[0]
        if (-not $cp) { $missing += $x[0]; continue }
        $r.Places += "$($x[0])\$($x[1])"
        try {
            $new += $cp.Copy($x[1], 50000, $FileMax, $room, $run, $r.Id)
            if (-not $folder -and $x[1].EndsWith('\**')) { $folder = $cp.HasFolder($x[1].Substring(0, $x[1].Length - 3)) }
        } catch { $new += [PSCustomObject]@{ Source = $r.Path; Error = $_.Exception.GetBaseException().Message } }
    }
    Add-Files $new $r.Id
    $ok = @($new | Where-Object { $_.SavedAs }); $had = @($new | Where-Object { $_.Already -and $_.Already -ne $r.Id }); $left = @($new | Where-Object { $_.LeftOut })
    $size = @($new | Where-Object { $_.Error -like 'larger than*' -or $_.Error -like 'no room*' }); $cloud = @($new | Where-Object { $_.Error -like 'only in the cloud*' })
    $bad = @($new | Where-Object { $_.Error -and -not $_.LeftOut -and $_.Error -notlike 'larger than*' -and $_.Error -notlike 'no room*' -and $_.Error -notlike 'only in the cloud*' })
    $r.Files += $ok.Count; $r.Bytes += [long]($ok | Measure-Object Size -Sum).Sum; $r.Elsewhere = $had.Count
    $why = @()
    if ($State.TimedOut) { $why += "stopped after $seconds seconds" }
    if ($State.Cut) { $why += 'more than 50000 files: only the first ones were taken' }
    $why += @($bad | Group-Object Error | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name) ($($_.Count))" })
    if ($size.Count) { $why += "$($size.Count) file(s) over the size limits, $([Math]::Round(($size | Measure-Object Size -Sum).Sum / 1MB)) MB" }
    if ($cloud.Count) { $why += "$($cloud.Count) file(s) only in the cloud" }
    if ($left.Count) { $why += "$($left.Count) file(s) may hold passwords or keys: only listed" }
    if ($had.Count) { $why += "$($had.Count) file(s) already saved by: $((@($had | Group-Object Already | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { $_.Name })) -join ', ')" }
    $have = $r.Files + $had.Count; $short = $bad.Count -or $State.TimedOut -or $State.Cut
    $r.Status = if ($have -and ($short -or $size.Count)) { 'Partly' } elseif ($have) { 'Collected' } elseif ($short) { 'Failed' } elseif ($size.Count) { 'TooLarge' } elseif ($left.Count) { 'LeftOut' }
                elseif ($cloud.Count) { 'NotHere' } elseif ($folder) { $why += 'the folder is there, but empty'; 'Empty' } else { 'NotHere' }
    $r.Reason = $why -join '; '
    $State.TimedOut
}

function Copy-List([int]$priority) {
    # Paths that can be very large come last within their priority.
    foreach ($r in @($Rows | Where-Object { $_.Priority -eq $priority -and -not $_.Status } | Sort-Object @{ e = { $_.Flags.Contains('L') } }, @{ e = { $_.Path -match '^C:\\ProgramData\\\*\\$' } }, Id)) {
        switch ($r.How) {
            'manual' { $r.Status = 'Collected'; $r.Reason = 'recorded by FileSystem_Artifacts, and kept on copied files when the evidence drive is NTFS'; if ($r.Path -notlike '*Zone.Identifier') { $r.Status = 'Manual'; $r.Reason = 'needs to be done by hand' } }
            'registry' {
                $hive = if ($r.Path -like 'HKLM\SYSTEM\*') { "$Sys\$Win\System32\config\SYSTEM" } else { 'NTUSER' }
                $got = @($State.Taken.Keys | Where-Object { if ($hive -eq 'NTUSER') { $_ -match '\\NTUSER\.DAT$' } else { $_ -eq $hive } })
                if ($got.Count) { $r.Status = 'Collected'; $r.Elsewhere = $got.Count; $r.Reason = "inside the saved registry file(s): $(if ($hive -eq 'NTUSER') { "NTUSER.DAT of $($got.Count) account(s)" } else { 'SYSTEM' })" }
                else { $r.Status = 'Failed'; $r.Reason = 'the registry file that holds this key was not saved' }
            }
            'ntfs' {
                $n = switch -Wildcard ($r.Path) { '*$MFT' { 'MFT' } '*$LogFile' { 'LogFile' } '*$UsnJrnl*' { 'USN' } '*$Boot' { 'Boot' } '*$Bitmap' { 'Bitmap' } '*$Secure*' { 'Secure' } default { '' } }
                if ($n -and $Elsewhere["$Sys|$n"]) { $r.Status = 'Collected'; $r.Elsewhere = 1; $r.Reason = 'already saved by: MFT_USN_Collection' }
                elseif (-not $n) { $r.Status = 'Manual'; $r.Reason = 'only in an image of the disk' }
                else { $r.Status = 'Failed'; $r.Reason = if (-not $IsAdmin) { 'needs administrator rights' } else { 'the step MFT_USN_Collection did not save it' } }
            }
            default { if (Copy-Row $r $PathSeconds) { $r.Again = $true } }
        }
    }
}

foreach ($r in $Rows) {
    $r | Add-Member Again $false
    if ($r.Priority -eq 0 -or $r.How -eq 'never') { $r.Status = 'Never'; $r.Reason = 'reading it can harm or block the computer' }
    elseif ($Only -and -not $Only[$r.Id]) { $r.Status = 'NotAsked'; $r.Reason = 'not missing in the first collection' }
    elseif ($r.Priority -gt $MaxPriority) { $r.Status = 'NotAsked'; $r.Reason = "priority $($r.Priority) was not chosen" }
}
if ($Rows.Count) { $n = 0; foreach ($c in @(Get-CustomPlaces | Sort-Object Path -Unique)) { $n++; $Rows.Add([PSCustomObject]@{ Id = 'X{0:000}' -f $n; Priority = 1; How = 'copy'; Flags = $(if ($c.Path.EndsWith('\')) { 'F' } else { '-' }); Path = $c.Path; What = $c.What; Attack = $c.Attack; Status = $(if ($Only) { 'NotAsked' } else { '' }); Files = 0; Bytes = [long]0; Elsewhere = 0; Reason = $(if ($Only) { 'not missing in the first collection' } else { '' }); Places = @(); Again = $false }) } }
Copy-List 1
if ($Only) {   # of the built-in groups only those with a gap
    $o = @(Get-ChildItem -LiteralPath (Split-Path $env:DFIR_PATHS_AGAIN -Parent) -Filter 'Raw_Artifacts_*.json' -File | Where-Object { $_.Name -notlike '*.hash.json' } | Sort-Object Name | Select-Object -Last 1)
    $names = @(if ($o.Count) { ([IO.File]::ReadAllText($o[0].FullName) | ConvertFrom-Json).Groups | Where-Object { $_.NotCopied } | ForEach-Object { $_.Group } })
    $Plan = @($Plan | Where-Object { $names -contains $_.N })
}
Copy-BuiltIn
foreach ($p in 2, 3) { if ($p -le $MaxPriority) { Copy-List $p } }
# One more try, with twice the time, for paths that ran out of it.
foreach ($r in @($Rows | Where-Object { $_.Again })) { [void](Copy-Row $r ($PathSeconds * 2)) }

# -- Logs that nobody has on a list: name, size and dates of every .evtx, .etl and .log --------------
$FoundLogs = 0; $FoundFile = $null
if ($Rows.Count -and $MaxPriority -ge 2 -and -not $Only) {
    $FoundFile = "$BasePath\Other_Logs_${env:COMPUTERNAME}_${Timestamp}.tsv"; $w = New-Object IO.StreamWriter($FoundFile, $false, (New-Object Text.UTF8Encoding $true))
    $w.WriteLine("path`tsize`tcreated_utc`tmodified_utc`tsaved_by")
    $State.TimedOut = $false; $State.Cut = $false; $State.Deadline = [DateTime]::UtcNow.AddSeconds([Math]::Max(180, $PathSeconds))
    foreach ($d in @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and "$($_.DriveType)" -eq 'Fixed' } | ForEach-Object { $_.Name.TrimEnd('\') })) {
        $cp = Get-Copier $d; if (-not $cp) { continue }
        foreach ($f in $cp.Look(@('.evtx', '.etl', '.log'), 100000, $BasePath)) { $FoundLogs++; $w.WriteLine("$($f.Source)`t$($f.Size)`t$($f.CreatedUtc)`t$($f.ModifiedUtc)`t$($f.Already)") }
    }
    $w.Close()
}
$LogsCut = $State.TimedOut -or $State.Cut
if ($State.Box) { $sealed = $State.Box.Files; $State.Box.Dispose(); $State.Box = $null; if (-not $sealed) { Remove-Item -LiteralPath $BoxFile -Force } }
if (-not $env:DFIR_ORCHESTRATED) { Remove-DfirShadows -LogFile $LogFile }

# -- Write it down ----------------------------------------------------------------------------------
$FileList = "$BasePath\Raw_Artifacts_Files_${env:COMPUTERNAME}_${Timestamp}.tsv"
$w = New-Object IO.StreamWriter($FileList, $false, (New-Object Text.UTF8Encoding $true)); $w.WriteLine("Group`tSource`tSavedAs`tSize`tCreatedUtc`tModifiedUtc`tAccessedUtc`tSHA256`tError")
$Total = 0; $Missed = 0; $LeftOut = 0; $noRoom = 0
foreach ($x in $Files) {
    $f = $x.File; if ($f.SavedAs) { $Total++ } elseif ($f.LeftOut) { $LeftOut++ } else { $Missed++; if ($f.Error -like '*limit per file*' -or $f.Error -like 'no room*') { $noRoom++ } }
    $w.WriteLine((@($x.Group, $f.Source, $f.SavedAs, $f.Size, $f.CreatedUtc, $f.ModifiedUtc, $f.AccessedUtc, $f.Sha256, $f.Error) -join "`t"))
}
$w.Close()
$Limits = @()
if (-not $Shadow) { $Limits += "Original files were read without a shadow copy$(if (-not $IsAdmin) { ' (no administrator rights)' }): files in use are missing." }
if ($noRoom) { $Limits += "$noRoom original file(s) were not copied because of the size limits. They are listed in $(Split-Path $FileList -Leaf)." }
if ($LeftOut) { $Limits += "$LeftOut file(s) that may hold passwords or keys were only listed. To collect them encrypted, see 'Files with passwords' in the README." }
if ($LogsCut) { $Limits += 'The search for other logs stopped at its limit, so its list is not complete.' }

$PathFile = $null; $Counts = [ordered]@{}
if ($Rows.Count) {
    foreach ($s in 'Collected', 'Partly', 'Failed', 'TooLarge', 'LeftOut', 'Empty', 'NotHere', 'NotAsked', 'Never', 'Manual') { $Counts[$s] = @($Rows | Where-Object { $_.Status -eq $s }).Count }
    $PathFile = "$BasePath\Path_List_${env:COMPUTERNAME}_${Timestamp}.json"
    [PSCustomObject]@{
        ChainOfCustody = [PSCustomObject]@{ CaseNumber = $CaseNum; Hostname = $env:COMPUTERNAME; CollectedAt = [DateTime]::UtcNow.ToString('o'); ToolVersion = $Global:DFIR_ToolVersion }
        ArtifactType = 'PathList'; ListSHA256 = (Get-FileHash -LiteralPath $ListFile -Algorithm SHA256).Hash; Priority = $MaxPriority; IsAdmin = $IsAdmin; Counts = $Counts
        OtherLogs = $(if ($FoundFile) { [PSCustomObject]@{ File = (Split-Path $FoundFile -Leaf); Found = $FoundLogs; Complete = -not $LogsCut } }); FileList = (Split-Path $FileList -Leaf); EarlierLists = $Earlier
        Paths = @($Rows | Select-Object Id, Priority, Path, What, Status, Files, Bytes, Elsewhere, Reason, Attack, Places)
    } | ConvertTo-Json -Depth 5 -Compress | Out-File -FilePath $PathFile -Encoding UTF8
}

[PSCustomObject]@{
    ChainOfCustody  = [PSCustomObject]@{ CaseNumber = $CaseNum; Hostname = $env:COMPUTERNAME; CollectedAt = [DateTime]::UtcNow.ToString('o'); ToolVersion = $Global:DFIR_ToolVersion }
    ArtifactType    = 'RawArtifacts'
    OutputDirectory = $OutDir
    ReadFrom        = $Method
    FilesCopied     = $Total
    SizeMB          = [Math]::Round($State.Bytes / 1MB, 1)
    FilesNotCopied  = $Missed
    FilesLeftOut    = $LeftOut
    Limits          = $Limits
    Groups          = $Groups
    PathCounts      = $(if ($Rows.Count) { $Counts })
    FileList        = Split-Path $FileList -Leaf
} | ConvertTo-Json -Depth 5 -Compress | Out-File -FilePath $JsonFile -Encoding UTF8
foreach ($f in @($JsonFile, $PathFile | Where-Object { $_ })) {
    [PSCustomObject]@{ FileName = $f; Hash = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash; Generated = [DateTime]::UtcNow.ToString('o') } |
        ConvertTo-Json | Out-File "$f.hash.json" -Encoding UTF8
}
if ($Rows.Count) { Write-Host "[+] Path list: $($Counts.Collected) collected, $($Counts.Partly) partly, $($Counts.Failed) failed, $($Counts.LeftOut) only listed (secrets), $($Counts.NotHere + $Counts.Empty) not on this computer" -ForegroundColor Cyan }
Write-Host "[+] Original files: $Total copied ($([Math]::Round($State.Bytes / 1MB)) MB), $Missed not copied | JSON: $JsonFile" -ForegroundColor Green
Write-Log 'Completed'
