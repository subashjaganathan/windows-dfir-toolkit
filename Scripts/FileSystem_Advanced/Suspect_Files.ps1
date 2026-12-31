#Requires -Version 5.1
<#
.SYNOPSIS
    Saves a copy of every program and script that deserves a malware check.

.DESCRIPTION
    A list of names is not enough: the attacker, the antivirus or an update can remove the file
    before anybody looks at it. This step saves the files themselves. It takes

      running        programs that run now, and scripts named in their command lines
      autostart      files named by run keys, services, tasks, start-up folders and other start places
      ran earlier    programs from the program history that are still there
      new            programs, scripts and documents with macros that came into the download and
                     temporary folders in the last 30 days

    and leaves out what has a valid signature, and programs without one in the normal program
    folders unless they run or start by themselves.

    The copies get the ending .suspect, so nobody starts one by accident. Nothing is opened or run.
    When the antivirus blocks a copy, the list says so: that is a result too.
    "hawk case FOLDER" checks the copies with the malware scanner.

    Limits: DFIR_SUSPECT_FILEMB (one file, default 50), DFIR_SUSPECT_MAXMB (all, default 1024),
    DFIR_SUSPECT_DAYS (default 30).

.IR_PHASE
    File System Forensics

.MITRE_ATTCK
    T1204.002 - Malicious File; T1547 - Boot or Logon Autostart Execution; T1036 - Masquerading

.FORENSIC_SAFETY
    Reads files only. Reading can change a file's last access time.

.AUTHOR
    Subash J
#>
param([string[]]$Folder)     # only look into these folders (for tests and mounted images)
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.0' }

$Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { 'C:\IR_Collection' }
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$BasePath  = (Get-Item -LiteralPath $BasePath).FullName.TrimEnd('\')
$CaseNum   = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
$LogFile   = "$BasePath\Suspect_Files_Execution.log"
$JsonFile  = "$BasePath\Suspect_Files_${env:COMPUTERNAME}_${Timestamp}.json"
$OutDir    = "$BasePath\SuspectFiles_$Timestamp"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
function Write-Log { param([string]$M, [string]$L = 'INFO') Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Suspect files started | Case: $CaseNum"

function Get-Limit([string]$Text, [int]$Default) { if ($Text -match '^\d{1,6}$') { [int]$Text } else { $Default } }
$FileMax = [long](Get-Limit $env:DFIR_SUSPECT_FILEMB 50) * 1MB
$Left    = [long](Get-Limit $env:DFIR_SUSPECT_MAXMB 1024) * 1MB
$Since   = [DateTime]::UtcNow.AddDays(-(Get-Limit $env:DFIR_SUSPECT_DAYS 30))
try { $Left = [Math]::Max(0, [Math]::Min($Left, ([IO.DriveInfo][IO.Path]::GetPathRoot($BasePath)).AvailableFreeSpace - 1GB)) } catch {}
$Toolkit = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..\..')).FullName.TrimEnd('\')

$Program = 'exe|dll|scr|sys|com|cpl|ocx|msi|xll'
$Script  = 'ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|py|jar|lnk|chm|sct|url|iqy'
$Paper   = 'docm|dotm|xlsm|xlsb|xltm|xlam|pptm|ppam|one|iso|img|vhdx?|rtf'
$PathRx  = [regex]"(?i)(?<![\w])[A-Z]:\\(?:[^\\/:*?`"<>|\r\n\t,;]+\\)*[^\\/:*?`"<>|\r\n\t,;]+?\.(?:$Program|$Script)(?![\w.])"
$OddRx   = '(?i)\\(AppData|Temp|Downloads|Desktop|Documents|Public|PerfLogs|ProgramData|\$Recycle\.Bin|Tasks|Music|Pictures|Videos)\\'

# -- What to look at -------------------------------------------------------------------------
$Look = [ordered]@{}                                            # path in small letters -> path and reasons
function Add-Look([string]$Path, [string]$Why) {
    if (-not $Path) { return }
    $p = $Path.Trim().Trim('"') -replace '^\\\\\?\\', '' -replace '^\\\?\?\\', ''
    if ($p -notmatch '^[A-Za-z]:\\' -or $p.StartsWith("$BasePath\", 'OrdinalIgnoreCase') -or $p.StartsWith("$Toolkit\", 'OrdinalIgnoreCase')) { return }
    $k = $p.ToLowerInvariant()
    if (-not $Look.Contains($k)) { $Look[$k] = [PSCustomObject]@{ Path = $p; Why = [System.Collections.Generic.List[string]]::new() } }
    if (-not $Look[$k].Why.Contains($Why)) { $Look[$k].Why.Add($Why) }
}
function Add-Text([string]$Text, [string]$Why) {
    if (-not $Text) { return }
    foreach ($m in $PathRx.Matches([Environment]::ExpandEnvironmentVariables($Text))) { Add-Look $m.Value $Why }
}
if (-not $Folder) {
    $Commands = @{}
    try { foreach ($p in Get-CimInstance Win32_Process -ErrorAction Stop) { $Commands[[int]$p.ProcessId] = $p } } catch { Write-Log "Process list: $($_.Exception.Message)" 'WARN' }
    foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
        $w = $Commands[$p.Id]
        Add-Look $(if ($w -and $w.ExecutablePath) { $w.ExecutablePath } else { Get-DfirProcessImage $p.Id }) 'running'
        if ($w) { Add-Text $w.CommandLine 'running' }
    }
    # The steps before this one have written down the start places and the program history.
    foreach ($source in @(@('autostart', @('Registry_RunKeys', 'RunKeys', 'Scheduled_Tasks', 'ScheduledTasks', 'Windows_Services', 'Services', 'Startup_Folder', 'StartupFolder', 'WMI_Persistence', 'WMI', 'Registry_Deep_Persistence', 'Forensic_Paths')),
                          @('ran earlier', @('Program_History', 'Registry_Execution_Artifacts')))) {
        foreach ($name in $source[1]) {
            foreach ($f in Get-ChildItem -LiteralPath $BasePath -Filter "$name*.json" -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*.hash.json' -and $_.Length -lt 200MB }) {
                try { Add-Text ([IO.File]::ReadAllText($f.FullName) -replace '\\\\', '\' -replace '\\u0026', '&' -replace '\\u0027', "'" -replace '\\"', '"') $source[0] } catch { Write-Log "$($f.Name): $($_.Exception.Message)" 'WARN' }
            }
        }
    }
    if (-not (Get-ChildItem -LiteralPath $BasePath -Filter '*Services*.json' -File -ErrorAction SilentlyContinue)) {
        foreach ($s in Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) { Add-Text $s.PathName 'autostart' }
    }
}
$Places = @(if ($Folder) { $Folder | ForEach-Object { @{ Path = $_; Depth = 8 } } } else {
    foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }) {
        @{ Path = "$($u.FullName)\Downloads"; Depth = 2 }; @{ Path = "$($u.FullName)\Desktop"; Depth = 1 }; @{ Path = "$($u.FullName)\AppData\Local\Temp"; Depth = 3 }
        @{ Path = "$($u.FullName)\AppData\Roaming"; Depth = 1 }; @{ Path = "$($u.FullName)\AppData\Local"; Depth = 1 }
        if ($u.Name -eq 'Public') { @{ Path = $u.FullName; Depth = 3 } }
    }
    @{ Path = $env:ProgramData; Depth = 1 }; @{ Path = "$env:windir\Temp"; Depth = 3 }; @{ Path = "$env:SystemDrive\PerfLogs"; Depth = 3 }; @{ Path = "$env:windir\Tasks"; Depth = 1 }
})
$Bulk = [System.Collections.Generic.List[object]]::new()
foreach ($place in $Places) {
    if (-not (Test-Path -LiteralPath $place.Path)) { continue }
    $scripts = @{}
    foreach ($f in Get-ChildItem -LiteralPath $place.Path -Recurse -Depth $place.Depth -File -Force -Attributes !ReparsePoint -ErrorAction SilentlyContinue) {
        $new = [DateTime]::Compare($(if ($f.CreationTimeUtc -gt $f.LastWriteTimeUtc) { $f.CreationTimeUtc } else { $f.LastWriteTimeUtc }), $Since) -gt 0
        if (-not $new) { continue }
        if ($f.Extension -match "^\.($Program|$Paper)$") { Add-Look $f.FullName 'new' }
        elseif ($f.Extension -match "^\.($Script)$") {
            $top = ($f.FullName.Substring($place.Path.TrimEnd('\').Length + 1) -split '\\')[0]
            if (-not $scripts.ContainsKey($top)) { $scripts[$top] = [System.Collections.Generic.List[object]]::new() }
            $scripts[$top].Add($f)
        }
    }
    # An unpacked program library holds hundreds of scripts. Of such a folder the first ones by depth are enough; the list names it.
    foreach ($top in $scripts.Keys) {
        $all = $scripts[$top]
        if ($all.Count -gt 60) {
            $Bulk.Add([PSCustomObject]@{ Folder = "$($place.Path.TrimEnd('\'))\$top"; Scripts = $all.Count; Taken = 20 })
            $all = @($all | Sort-Object { ($_.FullName -split '\\').Count }, LastWriteTimeUtc | Select-Object -First 20)
        }
        foreach ($f in $all) { Add-Look $f.FullName 'new' }
    }
}

# -- Judge and copy --------------------------------------------------------------------------
$Rows = [System.Collections.Generic.List[object]]::new(); $Have = @{}; $Signed = 0; $Normal = 0; $Missing = 0; $Saved = 0; $Limits = @()
# What runs or starts by itself first, then the newest.
$Order = @($Look.Values | Sort-Object { -[int]($_.Why -contains 'running') * 2 - [int]($_.Why -contains 'autostart') })
foreach ($c in $Order) {
    $f = Get-Item -LiteralPath $c.Path -Force -ErrorAction SilentlyContinue
    if (-not $f -or $f.PSIsContainer) { $Missing++; continue }
    if ($f.Attributes -band 0x400000) { continue }               # only in the cloud: reading it would download it
    $isProgram = $f.Extension -match "^\.($Program)$"
    $sig = $null; $signer = ''
    if ($isProgram -or $f.Extension -match '^\.(ps1|psm1|vbs|js|wsf)$') {
        try { $s = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop; $sig = "$($s.Status)"; if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject } } catch { $sig = 'Unknown' }
        if ($sig -eq 'Valid') { $Signed++; continue }
    }
    # Store apps carry one signature for the whole package, and Windows guards their folder.
    if ($f.FullName -like "$env:ProgramFiles\WindowsApps\*" -and $sig -ne 'HashMismatch') { $Normal++; continue }
    $odd = $f.FullName -match $OddRx -or $Folder
    $starts = $c.Why -contains 'running' -or $c.Why -contains 'autostart'
    if (-not $odd -and -not ($starts -and ($isProgram -or $f.FullName -notmatch '(?i)^[A-Z]:\\(Windows|Program Files)'))) { $Normal++; continue }
    $row = [PSCustomObject]@{ Path = $f.FullName; Why = @($c.Why); Size = $f.Length; CreatedUtc = $f.CreationTimeUtc.ToString('o'); ModifiedUtc = $f.LastWriteTimeUtc.ToString('o')
                              Signature = $sig; Signer = $signer; Owner = $null; Source = $null; SHA256 = $null; SavedAs = $null; State = '' }
    try { $row.Owner = (Get-Acl -LiteralPath $f.FullName -ErrorAction Stop).Owner } catch {}
    try { $row.Source = ((Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction Stop | Where-Object { $_ -match '^(HostUrl|ReferrerUrl|ZoneId)=' }) -join '; ') } catch {}
    if ($f.Length -gt $FileMax -or $f.Length -gt $Left) { $row.State = 'too large'; $Rows.Add($row); continue }
    try {
        # Shared reading: a running program is open. The hash is that of the bytes that were saved.
        $in = New-Object IO.FileStream($f.FullName, 'Open', 'Read', 'ReadWrite, Delete')
        try { $data = New-Object byte[] $in.Length; $n = 0; while ($n -lt $data.Length) { $r = $in.Read($data, $n, $data.Length - $n); if ($r -le 0) { break }; $n += $r } } finally { $in.Dispose() }
        $sha = [Security.Cryptography.SHA256]::Create(); $row.SHA256 = ([BitConverter]::ToString($sha.ComputeHash($data)) -replace '-').ToLowerInvariant(); $sha.Dispose()
        if ($Have[$row.SHA256]) { $row.SavedAs = $Have[$row.SHA256]; $row.State = 'same content as another one' }
        else {
            $name = "$($row.SHA256.Substring(0, 12))_$($f.Name -replace '[^\w.\-]', '_').suspect"
            [IO.File]::WriteAllBytes("$OutDir\$name", $data); $Left -= $f.Length
            if ((Get-Item -LiteralPath "$OutDir\$name" -ErrorAction Stop).Length -ne $data.Length) { throw 'The copy is not complete.' }
            $row.SavedAs = "$(Split-Path $OutDir -Leaf)\$name"; $Have[$row.SHA256] = $row.SavedAs; $row.State = 'saved'; $Saved++
        }
    } catch {
        $e = $_.Exception.GetBaseException()
        # 225 and 226: Windows says that the file holds a virus
        $row.State = if (($e.HResult -band 0xFFFF) -in 225, 226) { 'blocked by the antivirus' } else { "not read: $($e.Message)" }
        $row.SavedAs = $null
    }
    $Rows.Add($row)
}
# An antivirus can also remove a copy a moment after it was written.
Start-Sleep -Milliseconds 500
foreach ($r in $Rows | Where-Object { $_.State -eq 'saved' }) { if (-not (Test-Path -LiteralPath "$BasePath\$($r.SavedAs)")) { $r.State = 'removed by the antivirus'; $r.SavedAs = $null; $Saved-- } }
$Blocked = @($Rows | Where-Object { $_.State -match 'antivirus' }).Count
$Large = @($Rows | Where-Object { $_.State -eq 'too large' }).Count
if ($Large) { $Limits += "$Large file(s) were not saved because of their size." }
foreach ($b in $Bulk) { $Limits += "$($b.Folder) holds $($b.Scripts) new scripts. $($b.Taken) of them were taken." }
if ($Blocked) { $Limits += "$Blocked file(s) were blocked or removed by the antivirus of this computer. Look at them first." }

[PSCustomObject]@{
    ChainOfCustody  = [PSCustomObject]@{ CaseNumber = $CaseNum; Hostname = $env:COMPUTERNAME; CollectedAt = [DateTime]::UtcNow.ToString('o'); ToolVersion = $Global:DFIR_ToolVersion }
    ArtifactType    = 'SuspectFiles'
    OutputDirectory = $OutDir
    Meaning         = 'Files that deserve a check, not files that are proven bad. Many harmless programs have no signature.'
    Limits          = $Limits
    Looked          = $Look.Count; Saved = $Saved; ValidSignature = $Signed; NormalPlace = $Normal; NotThere = $Missing; Antivirus = $Blocked
    Files           = $Rows
} | ConvertTo-Json -Depth 5 -Compress | Out-File -FilePath $JsonFile -Encoding UTF8
[PSCustomObject]@{ FileName = $JsonFile; Hash = (Get-FileHash -LiteralPath $JsonFile -Algorithm SHA256).Hash; Generated = [DateTime]::UtcNow.ToString('o') } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8
Write-Host "[+] Suspect files done | $Saved saved of $($Look.Count) looked at, $Signed with a valid signature, $Blocked blocked by the antivirus | JSON: $JsonFile" -ForegroundColor Green
Write-Log "Completed: $Saved saved, $Signed signed, $Normal in a normal place, $Missing not there, $Blocked antivirus"
