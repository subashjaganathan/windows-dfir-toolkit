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

    Not copied: mail stores, saved passwords and keys. The Windows Search index can hold text of
    private files: it is copied only with DFIR_COPY_SEARCH=1.

    Limits: DFIR_RAW_MAXGB (all files, default 4), DFIR_RAW_FILEMB (one file, default 512).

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
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.5' }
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
$Budget  = [long]($(if ($env:DFIR_RAW_MAXGB) { [double]$env:DFIR_RAW_MAXGB } else { 4 }) * 1GB)
# Leave room for the rest of the collection.
try { $Budget = [Math]::Max(0, [Math]::Min($Budget, ([IO.DriveInfo][IO.Path]::GetPathRoot($BasePath)).AvailableFreeSpace - 2GB)) } catch {}

$Sys  = $env:SystemDrive.TrimEnd('\')
$Win  = $env:SystemRoot.Substring($Sys.Length).Trim('\')
$Data = $env:ProgramData.Substring([Math]::Min($Sys.Length, $env:ProgramData.Length)).Trim('\')
# Profiles come from the registry: they are not always below C:\Users.
$Homes = @(@(Get-DfirUserProfiles) | ForEach-Object { "$($_.Path)" } | Where-Object { $_ -like "$Sys\*" } | ForEach-Object { $_.Substring($Sys.Length).Trim('\') })
$Homes += "$Win\System32\config\systemprofile", "$Win\SysWOW64\config\systemprofile", "$Win\ServiceProfiles\LocalService", "$Win\ServiceProfiles\NetworkService"

# Group, patterns below the system drive, ending for files that could be started. ** = everything below.
# {U} is replaced by every profile. The order decides who gets room first.
$Plan = @(
    @{ N = 'Recycle Bin: names and dates'; P = '$Recycle.Bin\*\$I*' }
    @{ N = 'PowerShell history and saved work, all accounts'; P = '{U}\AppData\Roaming\Microsoft\Windows\PowerShell\**', '{U}\AppData\Local\Microsoft\Windows\PowerShell\ScheduledJobs\**', '{U}\AppData\Local\Microsoft_Corporation\**' }
    @{ N = 'Links and jump lists'; P = '{U}\AppData\Roaming\Microsoft\Windows\Recent\**', '{U}\AppData\Roaming\Microsoft\Office\Recent\*', '{U}\Desktop\*.lnk' }
    @{ N = 'Startup folders'; P = '{U}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\**', "$Data\Microsoft\Windows\Start Menu\Programs\Startup\**"; X = 1 }
    @{ N = 'Scheduled tasks'; P = "$Win\System32\Tasks\**", "$Win\SysWOW64\Tasks\**", "$Win\Tasks\*", "$Win\SchedLgU.txt" }
    @{ N = 'WMI repository'; P = "$Win\System32\wbem\Repository\**", "$Win\System32\wbem\AutoRecover\*" }
    @{ N = 'BITS download queue'; P = "$Data\Microsoft\Network\Downloader\*" }
    @{ N = 'Program launch and inventory records'; P = "$Win\appcompat\pca\*", "$Win\appcompat\Programs\**" }
    @{ N = 'Name lookup files'; P = "$Win\System32\drivers\etc\*" }
    @{ N = 'Group policy and its scripts'; P = "$Win\System32\GroupPolicy\**", "$Data\Microsoft\Group Policy\History\**" }
    @{ N = 'Defender logs, history and quarantine'; P = "$Data\Microsoft\Windows Defender\Support\*", "$Data\Microsoft\Windows Defender\Scans\History\Service\**", "$Data\Microsoft\Windows Defender\Quarantine\**" }
    @{ N = 'Firewall logs'; P = "$Win\System32\LogFiles\Firewall\*" }
    @{ N = 'Server user access logs (SUM)'; P = "$Win\System32\LogFiles\SUM\*" }
    @{ N = 'Web server logs'; P = 'inetpub\logs\LogFiles\**', "$Win\System32\LogFiles\HTTPERR\*" }
    @{ N = 'Settings files of services and spare registry copies'; P = "$Win\System32\config\RegBack\*", "$Win\ServiceProfiles\*\NTUSER.DAT*", "$Win\System32\config\systemprofile\NTUSER.DAT*", "$Win\System32\config\BBI*", "$Win\System32\config\DRIVERS*", "$Win\System32\config\ELAM*", 'System Volume Information\Syscache.hve*' }
    @{ N = 'Settings of Store apps'; P = '{U}\AppData\Local\Packages\*\Settings\settings.dat*', '{U}\AppData\Local\Packages\*\SystemAppData\Helium\*.dat*' }
    @{ N = 'Windows web cache'; P = '{U}\AppData\Local\Microsoft\Windows\WebCache\*' }
    @{ N = 'Notifications'; P = '{U}\AppData\Local\Microsoft\Windows\Notifications\*' }
    @{ N = 'Windows timeline'; P = '{U}\AppData\Local\ConnectedDevicesPlatform\**' }
    @{ N = 'Notepad tabs and Sticky Notes'; P = '{U}\AppData\Local\Packages\Microsoft.WindowsNotepad_*\LocalState\**', '{U}\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_*\LocalState\**', '{U}\AppData\Roaming\Microsoft\Sticky Notes\*' }
    @{ N = 'Remote desktop image cache and saved connections'; P = '{U}\AppData\Local\Microsoft\Terminal Server Client\Cache\*', '{U}\Documents\*.rdp', '{U}\Desktop\*.rdp', '{U}\Downloads\*.rdp' }
    @{ N = 'Remote-control tool logs'; P = "$Data\AnyDesk\*.trace", '{U}\AppData\Roaming\AnyDesk\*.trace', "$Data\AnyDesk\*.txt", '{U}\AppData\Roaming\AnyDesk\*.txt', 'Program Files*\TeamViewer\*.log', 'Program Files*\TeamViewer\Connections*.txt', '{U}\AppData\Roaming\TeamViewer\*.log', "$Data\RustDesk\log\**", '{U}\AppData\Roaming\RustDesk\log\**', "$Win\Temp\ScreenConnect\**" }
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
if ($env:DFIR_COPY_SEARCH -eq '1') { $Plan += @{ N = 'Search index'; P = "$Data\Microsoft\Search\Data\Applications\Windows\*" } }

$Shadow = if ($IsAdmin) { Get-DfirShadow -Volume $Sys -LogFile $LogFile }
$RootPath = if ($Shadow) { $Shadow.Device } else { "\\?\$Sys" }
$Method = if ($Shadow) { 'shadow copy' } else { 'live files (locked files cannot be copied)' }
Write-Log "Reading from: $Method | limit $([Math]::Round($Budget / 1GB, 1)) GB"

$Files = [System.Collections.Generic.List[object]]::new(); $Groups = [System.Collections.Generic.List[object]]::new(); $Seen = @{}
$Copier = New-Object HawkRaw.Copier($RootPath, $OutDir, $Sys)
foreach ($g in $Plan) {
    $new = @()
    try {
        foreach ($p in @($g.P)) {
            foreach ($q in $(if ($p.StartsWith('{U}')) { $Homes | ForEach-Object { $_ + $p.Substring(3) } } else { $p })) {
                if ($Seen[$q]) { continue }; $Seen[$q] = $true
                $new += $Copier.Copy($q, 20000, $(if ($g.Max) { [Math]::Min($g.Max, $FileMax) } else { $FileMax }), $Budget, $(if ($g.X) { '.evidence' } else { '' }))
            }
        }
    } catch { Write-Log "$($g.N): $($_.Exception.GetBaseException().Message)" 'WARN'; $new += [PSCustomObject]@{ Source = $g.N; Error = $_.Exception.GetBaseException().Message } }
    $ok = @($new | Where-Object { $_.SavedAs }); $bad = @($new | Where-Object { $_.Error })
    $mb = [Math]::Round((($ok | Measure-Object Size -Sum).Sum) / 1MB, 1)
    $Groups.Add([PSCustomObject]@{ Group = $g.N; Copied = $ok.Count; SizeMB = $mb; NotCopied = $bad.Count; Reasons = @($bad | Group-Object Error | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count))" }) })
    foreach ($f in $new) { $Files.Add([PSCustomObject]@{ Group = $g.N; Source = $f.Source; SavedAs = $f.SavedAs; Size = $f.Size; CreatedUtc = $f.CreatedUtc; ModifiedUtc = $f.ModifiedUtc; Error = $f.Error }) }
    Write-Log "$($g.N): $($ok.Count) copied, $mb MB, $($bad.Count) not copied"
}
if (-not $env:DFIR_ORCHESTRATED) { Remove-DfirShadows -LogFile $LogFile }

$Total = @($Files | Where-Object { $_.SavedAs }).Count; $Missed = @($Files | Where-Object { $_.Error }).Count
$Limits = @()
if (-not $Shadow) { $Limits += "Original files were read without a shadow copy$(if (-not $IsAdmin) { ' (no administrator rights)' }): files in use are missing." }
$noRoom = @($Files | Where-Object { $_.Error -like '*limit per file*' -or $_.Error -like 'no room*' }).Count
if ($noRoom) { $Limits += "$noRoom original file(s) were not copied because of the size limits. They are listed in Raw_Artifacts." }

[PSCustomObject]@{
    ChainOfCustody  = [PSCustomObject]@{ CaseNumber = $CaseNum; Hostname = $env:COMPUTERNAME; CollectedAt = [DateTime]::UtcNow.ToString('o'); ToolVersion = $Global:DFIR_ToolVersion }
    ArtifactType    = 'RawArtifacts'
    OutputDirectory = $OutDir
    ReadFrom        = $Method
    FilesCopied     = $Total
    SizeMB          = [Math]::Round($Copier.Bytes / 1MB, 1)
    FilesNotCopied  = $Missed
    Limits          = $Limits
    Groups          = $Groups
    Files           = $Files
} | ConvertTo-Json -Depth 5 -Compress | Out-File -FilePath $JsonFile -Encoding UTF8
[PSCustomObject]@{ FileName = $JsonFile; Hash = (Get-FileHash -LiteralPath $JsonFile -Algorithm SHA256).Hash; Generated = [DateTime]::UtcNow.ToString('o') } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8
Write-Host "[+] Original files: $Total copied ($([Math]::Round($Copier.Bytes / 1MB)) MB), $Missed not copied | JSON: $JsonFile" -ForegroundColor Green
Write-Log 'Completed'
