#Requires -Version 5.1
<#
.SYNOPSIS
    Reads which programs were on this machine, what they sent, and what happened to files.

.DESCRIPTION
    Reads evidence that this run has already copied, with the toolkit's own readers
    (Infrastructure\DFIR_Parsers.cs). No outside tool and no internet needed.

      Amcache      programs Windows took stock of: path, SHA-1, publisher (from the copied hive)
      ShimCache    programs Windows checked, newest first (from the copied SYSTEM hive, else live)
      Jump lists   files each user opened, when and how often
      SRUM         bytes each program sent and received, per user
      $MFT         new or deleted program files in places any user can write, with download address
      USN journal  program files created, renamed or deleted; mass renames as ransomware makes them

    What each time means is written next to it: most of these sources do not hold the time a
    program was started. Works on a finished collection as well (Analyze-Evidence.ps1).

.IR_PHASE
    Execution / Investigation

.MITRE_ATTCK
    T1204.002 - Malicious File
    T1486     - Data Encrypted for Impact
    T1567     - Exfiltration Over Web Service

.FORENSIC_SAFETY
    Reads copies. SRUM is repaired and read in a temporary copy; the collected copy is not changed.

.AUTHOR
    Subash J
#>
param([string]$EvidencePath = '')
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'

$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.0' }

$Offline   = [bool]$EvidencePath
$Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$BasePath  = if ($EvidencePath) { $EvidencePath } elseif ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { 'C:\IR_Collection' }
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$CaseInfo  = if ($Offline) { Get-DfirCaseInfo $BasePath } else { $null }
$Hostname  = if ($Offline) { $CaseInfo.SafeHost } else { $env:COMPUTERNAME }
$CaseNum   = if ($Offline) { $CaseInfo.CaseNumber } elseif ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
$DaysBack  = if ($env:DFIR_DAYS) { [int]$env:DFIR_DAYS } else { 30 }
$LogFile   = "$BasePath\Program_History_Execution.log"
$JsonFile  = "$BasePath\Program_History_${Hostname}_${Timestamp}.json"
function Write-Log { param([string]$M,[string]$L='INFO') Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Program history started | Case: $CaseNum | offline: $Offline"

if (-not ('HawkParse.Hive' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Parsers.cs') -ReferencedAssemblies System, System.Core -ErrorAction Stop
}

$Sources = [System.Collections.Generic.List[object]]::new()
function Add-Source([string]$Name, [bool]$Read, [int]$Count, [string]$Note = '', [string]$From = '') {
    $Sources.Add([PSCustomObject]@{ Source = $Name; Read = $Read; Entries = $Count; From = $From; Note = $Note })
    Write-Log "${Name}: read=$Read entries=$Count $Note" $(if ($Read) { 'INFO' } else { 'WARN' })
    Write-Host ("  [{0}] {1}: {2}" -f $(if ($Read) { '+' } else { '-' }), $Name, $(if ($Read) { "$Count entries" } else { $Note })) -ForegroundColor $(if ($Read) { 'Green' } else { 'Yellow' })
}
# Newest folder this run made with that name.
function Get-RunFolder([string]$Pattern) { Get-ChildItem $BasePath -Directory -Filter $Pattern -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1 }
# \Device\HarddiskVolume3\Users\x -> C:\Users\x. Offline the drive letter cannot be known: the common case is used.
$Devices = @{}
function ConvertTo-DrivePath([string]$Path) {
    if ($Path -notmatch '^\\Device\\HarddiskVolume\d+(?=\\)') { return $Path }
    $dev = $Matches[0]
    if (-not $Devices.ContainsKey($dev)) {
        $Devices[$dev] = 'C:'
        if (-not $Offline -and ('HawkProc.Image' -as [type])) { $l = [HawkProc.Image]::Drive($dev); if ($l) { $Devices[$dev] = $l } }
    }
    $Devices[$dev] + $Path.Substring($dev.Length)
}
if (-not $Offline) { $null = Get-DfirProcessImage $PID }      # loads the drive lookup

Write-Host '[*] Reading program history from the collected evidence...' -ForegroundColor Cyan
$Hives = Get-RunFolder 'RegistryHives_*'

# -- Amcache ---------------------------------------------------------------------------
$Amcache = [System.Collections.Generic.List[object]]::new()
$f = if ($Hives) { Join-Path $Hives.FullName 'Amcache.hve' }
if ($f -and (Test-Path -LiteralPath $f)) {
    try {
        $h = New-Object HawkParse.Hive $f
        $k = $h.Find('Root\InventoryApplicationFile')
        if ($k -ge 0) {
            foreach ($s in $h.SubKeys($k)) {
                $v = $h.Values($s)
                if (-not $v['LowerCaseLongPath']) { continue }
                $id = "$($v['FileId'])"
                $Amcache.Add([PSCustomObject]@{
                    Path = "$($v['LowerCaseLongPath'])"; Sha1 = $(if ($id -match '^0000([0-9a-f]{40})$') { $Matches[1] } else { '' })
                    Publisher = "$($v['Publisher'])"; Product = "$($v['ProductName'])"; Version = "$($v['Version'])"; Size = "$($v['Size'])"
                    RecordedUtc = $h.LastWrite($s) })
            }
        }
        Add-Source 'Amcache' $true $Amcache.Count "RecordedUtc is when Windows took stock of the file, not when it ran. Changes replayed from logs: $($h.LogEntriesApplied)" $f
    } catch { Add-Source 'Amcache' $false 0 "could not be read: $($_.Exception.GetBaseException().Message)" $f }
} else { Add-Source 'Amcache' $false 0 'not collected (needs administrator rights and the Registry phase)' }

# -- ShimCache ---------------------------------------------------------------------------
$Shim = @(); $f = if ($Hives) { Join-Path $Hives.FullName 'SYSTEM' }
try {
    $raw = $null; $from = ''
    if ($f -and (Test-Path -LiteralPath $f)) {
        $h = New-Object HawkParse.Hive $f; $from = $f
        $sel = $h.Values($h.Find('Select'))['Current']; if (-not $sel) { $sel = 1 }
        $k = $h.Find(('ControlSet{0:000}\Control\Session Manager\AppCompatCache' -f $sel))
        if ($k -ge 0) { $raw = $h.Values($k)['AppCompatCache'] }
    } elseif (-not $Offline) {
        $from = 'live registry'
        $raw = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache' -ErrorAction Stop).AppCompatCache
    }
    if ($raw) {
        $Shim = @([HawkParse.ShimCache]::Parse([byte[]]$raw))
        Add-Source 'ShimCache' ([bool]$Shim.Count) $Shim.Count $(if ($Shim.Count) { 'Order 1 is the newest. Being listed does not prove that it ran. Written at shutdown: programs since the last start are missing.' } else { 'this Windows version stores it in another layout' }) $from
    } else { Add-Source 'ShimCache' $false 0 'not collected' }
} catch { Add-Source 'ShimCache' $false 0 "could not be read: $($_.Exception.GetBaseException().Message)" }

# -- Jump lists (live machine only: they are small and stay in the profiles) ---------------------
$Jump = [System.Collections.Generic.List[object]]::new()
if (-not $Offline) {
    $bad = 0; $denied = @()
    foreach ($P in (Get-DfirUserProfiles)) {
        $dir = Join-Path $P.Path 'AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations'
        if (-not (Test-Path -LiteralPath $dir -ErrorAction SilentlyContinue)) { continue }
        try { $files = @(Get-ChildItem -LiteralPath $dir -Filter '*.automaticDestinations-ms' -Force -ErrorAction Stop) } catch { $denied += $P.Name; continue }
        foreach ($x in $files) {
            try {
                foreach ($e in [HawkParse.JumpList]::Parse($x.FullName)) {
                    $Jump.Add([PSCustomObject]@{ User = $P.Name; App = $x.BaseName; Path = $e.Path; LastOpenedUtc = $e.LastOpened; Count = $e.Count; FromComputer = $e.FromComputer })
                }
            } catch { $bad++ }
        }
    }
    Add-Source 'Jump lists' $true $Jump.Count "$(if ($bad) { "$bad file(s) could not be read. " })$(if ($denied) { "No access to: $($denied -join ', ')." })".Trim()
}

# -- SRUM ------------------------------------------------------------------------------------
$Srum = @(); $db = Get-RunFolder 'AppUsage_History_*'; $db = if ($db) { Join-Path $db.FullName 'SRUDB.dat' }
if ($db -and (Test-Path -LiteralPath $db)) {
    # Opening and repairing a database changes it, so this happens in a copy that is deleted afterwards.
    $tmp = Join-Path $BasePath ('_srum_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    try {
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        $copy = Join-Path $tmp 'SRUDB.dat'; Copy-Item -LiteralPath $db -Destination $copy -ErrorAction Stop
        try { $Srum = @([HawkParse.Srum]::Read($copy, $tmp)) }
        catch {
            # Copied while in use: normal. Windows' own repair tool makes the copy readable.
            $p = Start-Process "$env:SystemRoot\System32\esentutl.exe" -ArgumentList '/p', "`"$copy`"", '/o' -WorkingDirectory $tmp -WindowStyle Hidden -PassThru
            if (-not $p.WaitForExit(180000)) { $p.Kill(); throw 'the repair of the copy took longer than 3 minutes' }
            $Srum = @([HawkParse.Srum]::Read($copy, $tmp))
        }
        $names = @{}
        foreach ($r in $Srum) {
            if ($r.UserSid -and -not $names.ContainsKey($r.UserSid)) {
                $names[$r.UserSid] = $r.UserSid
                if (-not $Offline) { try { $names[$r.UserSid] = (New-Object Security.Principal.SecurityIdentifier $r.UserSid).Translate([Security.Principal.NTAccount]).Value } catch {} }
            }
        }
        $Srum = @($Srum | ForEach-Object {
            [PSCustomObject]@{ Program = ConvertTo-DrivePath $_.Program; User = $(if ($_.UserSid) { $names[$_.UserSid] } else { '' }); BytesSent = $_.Sent; BytesReceived = $_.Received
                               FirstUtc = $_.First; LastUtc = $_.Last; BusiestDay = $_.BusiestDay; BytesSentBusiestDay = $_.SentBusiestDay; Hours = $_.Hours; Signature = ''; Signer = '' } })
        # Who made the programs that sent the most? Only while they are still on this machine.
        if (-not $Offline) {
            foreach ($r in @($Srum | Where-Object { $_.BytesSentBusiestDay -ge 50MB -and $_.Program -match '^[A-Za-z]:\\' } | Select-Object -First 40)) {
                if (-not (Test-Path -LiteralPath $r.Program -PathType Leaf)) { $r.Signature = 'file is gone'; continue }
                $sig = Get-AuthenticodeSignature -LiteralPath $r.Program -ErrorAction SilentlyContinue
                $r.Signature = "$($sig.Status)"; $r.Signer = "$($sig.SignerCertificate.Subject)" -replace '^CN=("[^"]+"|[^,]+).*', '$1'
            }
        }
        Add-Source 'SRUM' $true $Srum.Count 'Network use per program, counted by Windows about once an hour. Usually the last 30 to 60 days.' $db
    } catch { Add-Source 'SRUM' $false 0 "could not be read: $($_.Exception.GetBaseException().Message)" $db }
    finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
} else { Add-Source 'SRUM' $false 0 'not collected (needs administrator rights)' }

# -- everything with a time ----------------------------------------------------------------------
# The lists for the timeline. "hawk case" puts them together with logs, programs and browser history.
$Times = Join-Path $BasePath "EventTimes_${Hostname}_$Timestamp"
function Add-TimeList([string]$Name, [string]$Target, [string]$From, [scriptblock]$Work, [string]$Note) {
    try {
        New-Item -ItemType Directory -Path $Times -Force | Out-Null
        $count = [int]@(& $Work $Target)[-1]
        Add-Source $Name $true $count $Note $From
    } catch { Add-Source $Name $false 0 "could not be written: $($_.Exception.GetBaseException().Message)" $From }
}

# -- $MFT and change journal ----------------------------------------------------------------------
$Files = [System.Collections.Generic.List[object]]::new(); $Journal = [System.Collections.Generic.List[object]]::new(); $Bursts = [System.Collections.Generic.List[object]]::new()
$MftDir = Get-RunFolder 'MFT_USN_*'; $since = [DateTime]::UtcNow.AddDays(-$DaysBack)
if ($Offline -and $CaseInfo) { try { $c = (Get-Item -LiteralPath $MftDir.FullName -ErrorAction Stop).CreationTimeUtc; if ($c -lt [DateTime]::UtcNow) { $since = $c.AddDays(-$DaysBack) } } catch {} }
$mfts = @(if ($MftDir) { Get-ChildItem -LiteralPath $MftDir.FullName -Filter '*_MFT' -File -ErrorAction SilentlyContinue })
foreach ($m in $mfts) {
    $drive = $m.Name.Substring(0, 1) + ':'
    try {
        $n = New-Object HawkParse.Ntfs
        $n.ReadMft($m.FullName, $since, 3000)
        foreach ($r in $n.Files) {
            $odd = $r.Created -and $r.NameCreated -and ([datetime]$r.NameCreated - [datetime]$r.Created).TotalDays -gt 1 -and $r.Created -match '\.0000000Z$'
            $Files.Add([PSCustomObject]@{ Path = $drive + $r.Path; CreatedUtc = $r.NameCreated; ShownCreatedUtc = $r.Created; ModifiedUtc = $r.Modified; Deleted = $r.Deleted; Size = $r.Size; DownloadedFrom = $r.FromUrl; TimesDisagree = [bool]$odd })
        }
        Add-Source "File table $drive" $true $n.Files.Count "$($n.Records) records read. Listed: program files made in the last $DaysBack days in places any user can write, or deleted.$(if ($n.FilesFound -gt $n.Files.Count) { " $($n.FilesFound) matched; the newest 25 of each folder are listed." })" $m.FullName
        Add-TimeList "All file times $drive" (Join-Path $Times "$($drive[0])_files.body.gz") $m.FullName {
            param($to) $n.WriteTimes($m.FullName, $drive, $to); $n.Listed
        } "Every file and folder in the file table, deleted ones too, with all four times.$(if ($n.Nameless) { " $($n.Nameless) entries have no name left." })"
        $j = $m.FullName -replace '_MFT$', '_UsnJrnl_J'
        if (Test-Path -LiteralPath $j) {
            $n.ReadJournal($j, $since, 3000)
            foreach ($r in $n.Journal) { $Journal.Add([PSCustomObject]@{ TimeUtc = $r.Time; Path = $drive + $r.Path; What = $r.What }) }
            foreach ($r in $n.Bursts) {
                $Bursts.Add([PSCustomObject]@{ Drive = $drive; Extension = $r.Extension; Files = $r.Files; Folders = $r.Folders; KindsOfFile = $r.KindsOfFile; FirstUtc = $r.First; LastUtc = $r.Last
                                               Example = $drive + $r.Example; NoteName = $r.NoteName; NoteFolders = $r.NoteFolders })
            }
            Add-Source "Change journal $drive" $true $n.JournalRecords "covers $($n.JournalFirst) to $($n.JournalLast)" $j
            Add-TimeList "All file changes $drive" (Join-Path $Times "$($drive[0])_changes.tsv.gz") $j { param($to) $n.WriteJournal($j, $drive, $to); $n.ChangesListed } 'Every finished change in the journal.'
        } else { Add-Source "Change journal $drive" $false 0 'not collected' }
    } catch { Add-Source "File table $drive" $false 0 "could not be read: $($_.Exception.GetBaseException().Message)" $m.FullName }
}
if (-not $mfts) {
    Add-Source 'File table and change journal' $false 0 'not collected (needs administrator rights and a full run)'
    if (-not $Offline) {
        $limit = if ($env:DFIR_WALK_SECONDS -match '^\d{1,5}$') { [int]$env:DFIR_WALK_SECONDS } else { 120 }; $stopped = ''
        $drive = $env:SystemDrive
        if ($limit) {
            Add-TimeList "File times $drive" (Join-Path $Times "$($drive[0])_files.body.gz") $drive { param($to) [HawkParse.Ntfs]::Walk($drive, $to, $limit, [ref]$script:stopped) } `
                'Read from the folders this user may open. Deleted files are missing: they are only in the file table.'
            if ($script:stopped) { $Sources[$Sources.Count - 1].Note += " Stopped after $limit seconds at $script:stopped; the folders after it are missing." }
        }
    }
}

# -- registry: when each key was last changed --------------------------------------------------------
$hiveFiles = @(if ($Hives) { Get-ChildItem -LiteralPath $Hives.FullName -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(SOFTWARE|SYSTEM|SAM|SECURITY|DEFAULT|Amcache\.hve)$|NTUSER|UsrClass' -and $_.Name -notmatch '(?i)\.(LOG\d?|json|blf|regtrans-ms)$' } })
if ($hiveFiles) {
    Add-TimeList 'All registry key times' (Join-Path $Times 'registry_keys.tsv.gz') $Hives.FullName {
        param($to) $w = [HawkParse.Ntfs]::Packed($to); $count = 0
        try { $w.Write("time`tkey`n"); foreach ($x in $hiveFiles) { try { $count += (New-Object HawkParse.Hive $x.FullName).WriteTimes($x.Name, $w) } catch { Write-Log "Key times of $($x.Name): $($_.Exception.GetBaseException().Message)" 'WARN' } } } finally { $w.Dispose() }
        $count
    } 'The last change of every key. Which value changed is not recorded by Windows.'
}

# -- output -------------------------------------------------------------------------------------
[PSCustomObject]@{
    ChainOfCustody = [PSCustomObject]@{ CaseNumber = $CaseNum; Hostname = $Hostname; CollectedAt = $(if ($Offline -and $MftDir) { $MftDir.CreationTimeUtc.ToString('o') } else { ([DateTime]::UtcNow).ToString('o') }); ToolVersion = $Global:DFIR_ToolVersion }
    ArtifactType   = 'ProgramHistory'
    DaysBack       = $DaysBack
    Sources        = $Sources
    Amcache        = $Amcache
    ShimCache      = @($Shim | ForEach-Object { [PSCustomObject]@{ Order = $_.Order; Path = $_.Path; FileModifiedUtc = $_.FileModified } })
    JumpLists      = $Jump
    NetworkUse     = $Srum
    ProgramFiles   = $Files
    FileChanges    = $Journal
    MassRenames    = $Bursts
} | ConvertTo-Json -Depth 5 -Compress | Out-File -FilePath $JsonFile -Encoding UTF8
[PSCustomObject]@{ FileName = $JsonFile; Hash = (Get-FileHash -LiteralPath $JsonFile -Algorithm SHA256).Hash; Generated = ([DateTime]::UtcNow).ToString('o') } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8
Write-Host "[+] Program history read | JSON: $JsonFile" -ForegroundColor Green
Write-Log 'Completed'
