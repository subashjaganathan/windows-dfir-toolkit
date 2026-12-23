#Requires -Version 5.1
<#
.SYNOPSIS
    Collects user activity and live state that the other collectors do not read.

.DESCRIPTION
    Recycle Bin      every deleted file of every user: old path, size, time of deletion
    Networks         networks this machine joined, first and last time
    Routes           the routing table (gone after a restart)
    Clipboard        what kind of content is there; text only if it is a command, path or link
    Program traces   MuiCache, compatibility list, last folder used per program (per user)
    Autostart state  autostart entries that were switched off, and when
    Remote desktop   saved .rdp files with the computer they lead to
    Downloads        addresses from which Windows fetched certificates and lists (also used by certutil)
    Defender log     programs named in detection lines of the MPLog text log
    Clock            time zone and time source: needed to read every other time correctly
    Search index     where it is and how large (not copied: it can hold private text of every user)

.IR_PHASE
    Execution / Investigation

.MITRE_ATTCK
    T1070.004 - File Deletion
    T1021.001 - Remote Desktop Protocol
    T1105     - Ingress Tool Transfer

.FORENSIC_SAFETY
    Read only.

.AUTHOR
    Subash J
#>
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'

$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.2' }

$Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { 'C:\IR_Collection' }
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$CaseNum   = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
$LogFile   = "$BasePath\Activity_Traces_Execution.log"
$JsonFile  = "$BasePath\Activity_Traces_${env:COMPUTERNAME}_${Timestamp}.json"
function Write-Log { param([string]$M, [string]$L = 'INFO') Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Activity traces started | Case: $CaseNum"
Write-Host '[*] Reading user activity and live state...' -ForegroundColor Cyan

$Sources  = [System.Collections.Generic.List[object]]::new()
$Findings = [System.Collections.Generic.List[object]]::new()
function Add-Source([string]$Name, [bool]$Read, [int]$Count, [string]$Note = '') {
    $Sources.Add([PSCustomObject]@{ Source = $Name; Read = $Read; Entries = $Count; Note = $Note })
    Write-Log "${Name}: read=$Read entries=$Count $Note" $(if ($Read) { 'INFO' } else { 'WARN' })
}
function Add-Finding([string]$Id, [string]$Severity, [string]$Title, [string]$Detail, [string[]]$Mitre, [string]$When, [string]$Next) {
    $Findings.Add([PSCustomObject]@{ RuleId = $Id; Severity = $Severity; Title = $Title; Detail = $Detail; MITRE = $Mitre; Category = 'Activity traces'; FirstSeenUtc = $When; Recommendation = $Next })
}
# Runs one source; a failure is written down and never stops the rest.
function Read-Source([string]$Name, [scriptblock]$Work, [string]$Note = '') {
    try { $r = @(& $Work); Add-Source $Name $true $r.Count $Note; , $r } catch { Add-Source $Name $false 0 "could not be read: $($_.Exception.GetBaseException().Message)"; , @() }
}
$Program = '(?i)\.(exe|dll|scr|com|ps1|bat|cmd|vbs|js|jse|wsf|hta|msi|lnk|iso|img|vhdx?|jar)$'
$People  = @(foreach ($p in (Get-DfirUserProfiles)) { $p })
$NameOf  = @{}; foreach ($p in $People) { if ($p.Sid) { $NameOf[$p.Sid] = $p.Name } }

# -- Recycle Bin: $I files hold version, size, time of deletion and the old path ----------------
function Read-RecycleRecord([string]$File) {
    $b = [IO.File]::ReadAllBytes($File)
    if ($b.Length -lt 28) { return }
    $ver = [BitConverter]::ToInt64($b, 0); $time = [BitConverter]::ToInt64($b, 16)
    $path = switch ($ver) {
        1 { [Text.Encoding]::Unicode.GetString($b, 24, [Math]::Min(520, $b.Length - 24)) }
        2 { $n = [BitConverter]::ToInt32($b, 24); if ($n -gt 0 -and $n -le 32768) { [Text.Encoding]::Unicode.GetString($b, 28, [Math]::Min(2 * $n, $b.Length - 28)) } }
    }
    if (-not $path) { return }
    [PSCustomObject]@{ Path = ($path -split "`0")[0]; Size = [BitConverter]::ToInt64($b, 8)
                       DeletedUtc = $(if ($time -gt 0 -and $time -lt 2650467743999999999) { [DateTime]::FromFileTimeUtc($time).ToString('o') } else { '' }) }
}
$denied = 0
$Recycle = Read-Source 'Recycle Bin' {
    foreach ($d in [IO.DriveInfo]::GetDrives()) {
        if (-not $d.IsReady -or $d.DriveType -notin 'Fixed', 'Removable') { continue }
        foreach ($s in (Get-ChildItem -LiteralPath (Join-Path $d.Name '$Recycle.Bin') -Directory -Force -ErrorAction SilentlyContinue)) {
            try { $files = @(Get-ChildItem -LiteralPath $s.FullName -Filter '$I*' -File -Force -ErrorAction Stop) } catch { $script:denied++; continue }
            foreach ($f in ($files | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 3000)) {
                $r = try { Read-RecycleRecord $f.FullName } catch { $null }
                if (-not $r) { continue }
                $body = Join-Path $s.FullName ('$R' + $f.Name.Substring(2))
                [PSCustomObject]@{ User = $(if ($NameOf[$s.Name]) { $NameOf[$s.Name] } else { $s.Name }); Path = $r.Path; Size = $r.Size; DeletedUtc = $r.DeletedUtc; StillInBin = (Test-Path -LiteralPath $body) }
            }
        }
    }
} 'Files deleted with Shift+Delete or by a command never get here. The change journal can show those.'
if ($denied) { Add-Source 'Recycle Bin of other users' $false 0 "$denied folder(s) need administrator rights" }
foreach ($r in ($Recycle | Where-Object { $_.Path -match $Program -and $_.Path -match '(?i)\\(Users\\Public|Windows\\Temp|AppData\\(Local\\Temp|Roaming)|ProgramData|PerfLogs)\\' -and $_.DeletedUtc -and ([DateTime]$_.DeletedUtc).ToUniversalTime() -gt [DateTime]::UtcNow.AddDays(-30) } | Select-Object -First 10)) {
    Add-Finding 'AT-BIN' 'MEDIUM' "$($r.User) deleted a program from an unusual place: $($r.Path)" "Size $($r.Size) bytes, still in the Recycle Bin: $($r.StillInBin)" @('T1070.004') $r.DeletedUtc 'Copy the file from the Recycle Bin and scan it before the bin is emptied.'
}

# -- Networks this machine joined -------------------------------------------------------------------
function ConvertFrom-SystemTime($Bytes) {
    if (-not $Bytes -or $Bytes.Length -lt 16) { return }
    $v = 0..7 | ForEach-Object { [BitConverter]::ToUInt16($Bytes, 2 * $_) }
    try { ([DateTime]::new($v[0], $v[1], $v[3], $v[4], $v[5], $v[6], [DateTimeKind]::Local)).ToUniversalTime().ToString('o') } catch {}
}
$Networks = Read-Source 'Networks joined' {
    $sig = @{}
    foreach ($k in (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\*' -ErrorAction SilentlyContinue)) {
        $v = Get-ItemProperty -LiteralPath $k.PSPath
        if ($v.ProfileGuid) { $sig[$v.ProfileGuid] = @($v.DefaultGatewayMac | ForEach-Object { '{0:X2}' -f $_ }) -join '-' }
    }
    foreach ($k in (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles' -ErrorAction Stop)) {
        $v = Get-ItemProperty -LiteralPath $k.PSPath
        [PSCustomObject]@{ Name = $v.ProfileName; Kind = $(switch ($v.NameType) { 6 { 'cable' } 71 { 'wireless' } 23 { 'VPN' } default { "type $($v.NameType)" } })
                           FirstJoinedUtc = "$(ConvertFrom-SystemTime $v.DateCreated)"; LastJoinedUtc = "$(ConvertFrom-SystemTime $v.DateLastConnected)"; GatewayMac = "$($sig[$k.PSChildName])" }
    }
} 'Windows writes these times in local time; they are converted with the time zone of today.'

$Routes = Read-Source 'Routing table' {
    Get-NetRoute -ErrorAction Stop | Where-Object { $_.DestinationPrefix -notmatch '^(ff|224\.|255\.|127\.|::1|fe80)' } |
        ForEach-Object { [PSCustomObject]@{ To = $_.DestinationPrefix; Via = $_.NextHop; Interface = $_.InterfaceAlias; Metric = $_.RouteMetric; Origin = "$($_.Protocol)" } }
}

$Clipboard = Read-Source 'Clipboard' {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    $o = [Windows.Forms.Clipboard]::GetDataObject()
    if ($o) {
        $t = if ($o.GetDataPresent('UnicodeText')) { [string]$o.GetData('UnicodeText') } else { '' }
        $show = $t -match '(?i)powershell|cmd(\.exe)?\s+/c|mshta|curl\s|https?://|\\\\[\w.-]+\\|[a-z]:\\'
        [PSCustomObject]@{ Formats = (@($o.GetFormats($false)) -join ', '); TextLength = $t.Length
                           Text = $(if ($show) { $t.Substring(0, [Math]::Min(1000, $t.Length)) } elseif ($t) { '[text that is no command, path or link: not saved]' } else { '' }) }
        if ($t -match '(?i)(powershell|pwsh|mshta|cmd(\.exe)?\s+/c).{0,300}(https?:|-e(nc|c)?\s|iex|hidden)') {
            Add-Finding 'AT-CLIP' 'HIGH' 'The clipboard holds a command that fetches or hides code' $t.Substring(0, [Math]::Min(400, $t.Length)) @('T1204.004') '' 'Ask the user which web page asked them to paste this. Check if it was run.'
        }
    }
} 'Only the session that runs the toolkit.'

# -- Per user ----------------------------------------------------------------------------------------------
$Users = @(Get-DfirUserHives | Where-Object { $_.Readable })
$Mui = Read-Source 'Programs started (MuiCache)' {
    foreach ($u in $Users) {
        if (-not $u.Classes) { continue }
        $key = Join-Path $u.Classes 'Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
        $k = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        foreach ($n in $k.GetValueNames()) { if ($n -match '^(.+\.\w{2,4})\.FriendlyAppName$') { [PSCustomObject]@{ User = $u.User; Path = $Matches[1]; Name = "$($k.GetValue($n))"; Company = "$($k.GetValue($Matches[1] + '.ApplicationCompany'))" } } }
    }
} 'Being listed means the program was started or shown at least once. No time is kept.'
$Compat = Read-Source 'Programs started (compatibility list)' {
    foreach ($u in $Users) {
        foreach ($sub in 'Store', 'Persisted') {
            $k = Get-Item -LiteralPath (Join-Path $u.Root "Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\$sub") -ErrorAction SilentlyContinue
            if ($k) { foreach ($n in $k.GetValueNames()) { if ($n -match '\\') { [PSCustomObject]@{ User = $u.User; Path = $n } } } }
        }
    }
} 'No time is kept.'
$LastUsed = Read-Source 'Last folder used per program' {
    foreach ($u in $Users) {
        $k = Get-Item -LiteralPath (Join-Path $u.Root 'Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU') -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        foreach ($n in $k.GetValueNames()) {
            $b = $k.GetValue($n)
            if ($n -match '^\d+$' -and $b -is [byte[]]) { [PSCustomObject]@{ User = $u.User; Program = ([Text.Encoding]::Unicode.GetString($b) -split "`0")[0]; KeyChangedUtc = "$(Get-DfirKeyTime $k.PSPath)" } }
        }
    }
} 'Program names from the open and save windows.'
$Approved = Read-Source 'Autostart entries switched on or off' {
    $roots = @([PSCustomObject]@{ User = 'all users'; Root = 'HKLM:\' }) + @($Users | ForEach-Object { [PSCustomObject]@{ User = $_.User; Root = $_.Root } })
    foreach ($r in $roots) {
        foreach ($sub in 'Run', 'Run32', 'StartupFolder') {
            $k = Get-Item -LiteralPath (Join-Path $r.Root "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$sub") -ErrorAction SilentlyContinue
            if (-not $k) { continue }
            foreach ($n in $k.GetValueNames()) {
                $b = $k.GetValue($n)
                if ($b -isnot [byte[]] -or $b.Length -lt 12) { continue }
                $t = [BitConverter]::ToInt64($b, 4)
                [PSCustomObject]@{ User = $r.User; List = $sub; Name = $n; SwitchedOff = [bool]($b[0] -band 1); SwitchedOffUtc = $(if ($t -gt 0 -and $t -lt 2650467743999999999) { [DateTime]::FromFileTimeUtc($t).ToString('o') } else { '' }) }
            }
        }
    }
}
$Seen = @{}
foreach ($m in @($Mui) + @($Compat)) {
    if ($m.Path -match '(?i)\\(Users\\Public|Windows\\Temp|PerfLogs|\$Recycle\.Bin)\\[^|]*\.(exe|scr|com|bat|cmd|ps1|vbs|js|hta)$' -and -not $Seen[$m.Path]) {
        $Seen[$m.Path] = 1
        Add-Finding 'AT-RAN' 'MEDIUM' "$($m.User) started a program from an unusual place: $($m.Path)" "Name shown: $($m.Name) $($m.Company)" @('T1204.002') '' 'Find the file and scan it. If it is gone, look for its name in the program history.'
    }
}

$Rdp = Read-Source 'Saved remote desktop files' {
    foreach ($p in $People) {
        foreach ($d in 'Desktop', 'Documents', 'Downloads') {
            foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $p.Path $d) -Filter '*.rdp' -File -Force -ErrorAction SilentlyContinue | Select-Object -First 50)) {
                $t = @(Get-Content -LiteralPath $f.FullName -TotalCount 200 -ErrorAction SilentlyContinue)
                $to = ($t | Where-Object { $_ -match '^full address:s:(.+)$' } | ForEach-Object { $Matches[1] } | Select-Object -First 1)
                $drives = [bool]($t -match '^drivestoredirect:s:.*[\w*]')
                $web = [bool](Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue)
                [PSCustomObject]@{ User = $p.Name; File = $f.FullName; Computer = "$to"; SharesDrives = $drives; FromInternet = $web; ModifiedUtc = $f.LastWriteTimeUtc.ToString('o') }
                if ($web -and $drives) {
                    Add-Finding 'AT-RDP' 'HIGH' "A remote desktop file from the internet shares this computer's drives with $to" "$($f.FullName), user $($p.Name)" @('T1566.001', 'T1219') $f.LastWriteTimeUtc.ToString('o') 'Ask the user where the file came from. Do not open it.'
                }
            }
        }
    }
}

# -- Downloads made by Windows itself (certutil -urlcache leaves the address here too) ----------------------
$Fetched = Read-Source 'Addresses fetched by Windows' {
    $dirs = @($People | ForEach-Object { [PSCustomObject]@{ User = $_.Name; Dir = (Join-Path $_.Path 'AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData') } })
    foreach ($s in 'System32\config\systemprofile', 'ServiceProfiles\NetworkService', 'ServiceProfiles\LocalService') { $dirs += [PSCustomObject]@{ User = (Split-Path $s -Leaf); Dir = (Join-Path $env:SystemRoot "$s\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData") } }
    foreach ($d in $dirs) {
        foreach ($f in (Get-ChildItem -LiteralPath $d.Dir -File -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 400)) {
            $t = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($f.FullName))
            if ($t -match '(?i)https?://[\x21-\x7e]+') {
                $url = $Matches[0]
                [PSCustomObject]@{ User = $d.User; Address = $url; FetchedUtc = $f.LastWriteTimeUtc.ToString('o') }
                if ($url -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|hta|zip|7z|rar|iso|msi|txt|b64|dat|bin)(\?|$)' -and $url -notmatch '(?i)^https?://([\w-]+\.)*(microsoft|windowsupdate|windows|digicert)\.com/') {
                    Add-Finding 'AT-CERT' 'HIGH' 'A Windows certificate tool downloaded a file that is no certificate' "$url, user $($d.User)" @('T1105') $f.LastWriteTimeUtc.ToString('o') 'Find the downloaded file, scan it, and search other machines for the same address.'
                }
            }
        }
    }
}

$MpLog = Read-Source 'Defender text log' {
    foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Support') -Filter 'MPLog-*.log' -Force -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 3)) {
        $n = 0
        # Shared access: Defender keeps this file open.
        $sr = [IO.StreamReader]::new([IO.FileStream]::new($f.FullName, 'Open', 'Read', 'ReadWrite, Delete'), $true)
        try {
            while ($null -ne ($l = $sr.ReadLine())) {
                if ($l -match 'DETECTION|DETECTIONEVENT|threatname|Threat Name' -and $n -lt 500) { $n++; [PSCustomObject]@{ File = $f.Name; Line = $l.Substring(0, [Math]::Min(400, $l.Length)) } }
            }
        } finally { $sr.Dispose() }
    }
}

$Clock = Read-Source 'Clock' {
    $z = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -ErrorAction Stop
    $n = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -ErrorAction SilentlyContinue
    [PSCustomObject]@{ TimeZone = $z.TimeZoneKeyName; MinutesFromUtc = -[BitConverter]::ToInt32([BitConverter]::GetBytes([long]$z.ActiveTimeBias), 0); TimeServer = $n.NtpServer; Type = $n.Type; UtcNow = [DateTime]::UtcNow.ToString('o') }
}
$Index = Read-Source 'Search index' {
    foreach ($f in 'Windows.edb', 'Windows.db') {
        $p = Join-Path $env:ProgramData "Microsoft\Search\Data\Applications\Windows\$f"
        $i = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if ($i) { [PSCustomObject]@{ Path = $p; SizeMB = [Math]::Round($i.Length / 1MB, 1); ModifiedUtc = $i.LastWriteTimeUtc.ToString('o') } }
    }
} 'Listed only. It can hold text of private files, so copy it only when the case needs it.'

[PSCustomObject]@{
    ChainOfCustody = [PSCustomObject]@{ CaseNumber = $CaseNum; Hostname = $env:COMPUTERNAME; CollectedAt = [DateTime]::UtcNow.ToString('o'); ToolVersion = $Global:DFIR_ToolVersion }
    ArtifactType   = 'ActivityTraces'
    Findings       = $Findings
    Sources        = $Sources
    UsersChecked   = @(Get-DfirUserCoverage)
    RecycleBin = $Recycle; Networks = $Networks; Routes = $Routes; Clipboard = $Clipboard; MuiCache = $Mui; CompatibilityList = $Compat
    LastFolderPrograms = $LastUsed; AutostartState = $Approved; RemoteDesktopFiles = $Rdp; FetchedAddresses = $Fetched; DefenderLog = $MpLog; Clock = $Clock; SearchIndex = $Index
} | ConvertTo-Json -Depth 5 -Compress | Out-File -FilePath $JsonFile -Encoding UTF8
[PSCustomObject]@{ FileName = $JsonFile; Hash = (Get-FileHash -LiteralPath $JsonFile -Algorithm SHA256).Hash; Generated = [DateTime]::UtcNow.ToString('o') } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8
Dismount-DfirUserHives | ForEach-Object { Write-Log "Temporary registry copy still loaded until restart: $_" }
Write-Host "[+] Activity traces read ($(@($Sources | Where-Object { $_.Read }).Count) of $($Sources.Count) sources) | JSON: $JsonFile" -ForegroundColor Green
Write-Log 'Completed'
