#Requires -Version 5.1
<#
.SYNOPSIS
    Evidence locations no other collector reads: user traces, hidden autostarts,
    remote-control tools and tunnels, SSH keys, crash dumps and newer Windows databases.

.DESCRIPTION
    Records where each artifact is, its times and SHA-256. Large or private databases
    (Recall, WebCache, Windows Search, notifications) are located and hashed, not opened.
    Small text artifacts (PCA launch list, PowerShell profiles, hosts, SSH keys, remote-tool
    connection logs) are included, because their content is the evidence.

    Registry traces are read for users whose hive is loaded (signed in). The hives of other
    users are saved by Registry_Hive_Export.

.IR_PHASE
    Identification / Collection

.MITRE_ATTCK
    T1219 Remote Access Tools, T1572 Protocol Tunneling, T1090 Proxy, T1037.001 Logon Script,
    T1546.002 Screensaver, T1546.013 PowerShell Profile, T1547.014 Active Setup,
    T1098.004 SSH Authorized Keys, T1204.002 Malicious File, T1565.001 Stored Data Manipulation

.FORENSIC_SAFETY
    Read-only. Files are opened with shared access and never followed through links.
#>

Set-StrictMode -Off
$ErrorActionPreference = "Continue"

$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.0' }
Import-Module (Join-Path $PSScriptRoot '..\Infrastructure\DFIR_RawAcquisition.psm1') -Force

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Hostname  = $env:COMPUTERNAME
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { "C:\IR_Collection" }
$CaseNum   = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$LogFile   = "$BasePath\Forensic_Paths_Execution.log"
$JsonFile  = "$BasePath\Forensic_Paths_${Hostname}_${Timestamp}.json"
function Write-Log { param([string]$M,[string]$L="INFO") Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Forensic path collection started"
Write-Host "[*] Checking user traces, hidden autostarts and remote-control tools..." -ForegroundColor Cyan

$IsAdmin  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$Files    = [System.Collections.Generic.List[object]]::new()
$Activity = [System.Collections.Generic.List[object]]::new()
$Autostart= [System.Collections.Generic.List[object]]::new()
$Remote   = [System.Collections.Generic.List[object]]::new()
$Findings = [System.Collections.Generic.List[object]]::new()
$MaxPer   = 200          # files recorded per location; more are counted
$HashMax  = 50MB
$Writable = '(?i)\\(appdata|temp|downloads|desktop|public|perflogs)\\|\\\$recycle\.bin\\|^[a-z]:\\programdata\\[^\\]+$'

function Add-Finding([string]$Rule,[string]$Sev,[string]$Title,[string]$Detail,[string[]]$Tech,[string]$Rec) {
    $Findings.Add([PSCustomObject]@{ RuleId=$Rule; Severity=$Sev; Title=$Title; Detail=$Detail; MITRE=$Tech
                                     Category='Forensic paths'; Recommendation=$Rec })
}
function ConvertTo-Utc($d) { if ($d) { ([DateTime]$d).ToUniversalTime().ToString('o') } else { $null } }
function ConvertFrom-FileTime([long]$v) { try { if ($v -gt 0) { [DateTime]::FromFileTimeUtc($v).ToString('o') } } catch {} }

# Text of a small file, opened so that a program using it is not disturbed. Tail when it is long.
function Read-SharedText([string]$Path,[int]$Max=65536) {
    try {
        $fs = [IO.File]::Open($Path,'Open','Read','ReadWrite,Delete')
        try {
            $start = [Math]::Max(0, $fs.Length - $Max)
            $bom = New-Object byte[] 2; [void]$fs.Read($bom,0,2)
            $enc = if ($bom[0] -eq 0xFF -and $bom[1] -eq 0xFE -or ($bom[0] -and -not $bom[1])) {     # AnyDesk writes UTF-16 without the mark
                [Text.Encoding]::Unicode } else { [Text.Encoding]::UTF8 }
            if ($enc -eq [Text.Encoding]::Unicode -and $start % 2) { $start++ }
            [void]$fs.Seek($start,'Begin')
            $sr = New-Object IO.StreamReader($fs,$enc,$true)
            $sr.ReadToEnd().TrimStart([char]0xFEFF)
        } finally { $fs.Dispose() }
    } catch { $null }
}

function Add-File([string]$Kind,[string]$Pattern,[string]$User='',[switch]$Text,[string]$Note='') {
    # @() keeps a single match countable; reparse points are recorded but never opened.
    $hits = @(Get-ChildItem -Path $Pattern -File -Force -ErrorAction SilentlyContinue)
    foreach ($f in ($hits | Select-Object -First $MaxPer)) {
        $isLink = [bool]($f.Attributes -band [IO.FileAttributes]::ReparsePoint)
        $hash = $null
        if (-not $isLink -and $f.Length -le $HashMax) {
            try {
                $fs = [IO.File]::Open($f.FullName,'Open','Read','ReadWrite,Delete')
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $hash = [BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-','') } finally { $fs.Dispose(); $sha.Dispose() }
            } catch {}
        }
        $body = if ($Text -and -not $isLink) { Read-SharedText $f.FullName }
        $row = [PSCustomObject]@{ Kind=$Kind; User=$User; Path=$f.FullName; SizeBytes=$f.Length
            CreatedUtc=ConvertTo-Utc $f.CreationTimeUtc; ModifiedUtc=ConvertTo-Utc $f.LastWriteTimeUtc
            SHA256=$hash; Content=$body
            Note=(@($Note, $(if ($isLink) { 'link, not followed' } elseif (-not $hash) { 'in use or over 50 MB: not hashed' })) | Where-Object { $_ }) -join '; ' }
        $Files.Add($row); $row
    }
    if ($hits.Count -gt $MaxPer) { Write-Log "$Kind : $($hits.Count) files, first $MaxPer recorded ($Pattern)" "WARN" }
}

# --- 1. Machine-wide files ------------------------------------------------------------
$Win = $env:SystemRoot; $PD = $env:ProgramData
$null = Add-File 'WMI repository' "$Win\System32\wbem\Repository\OBJECTS.DATA" -Note 'WMI autostarts survive here after removal'
$null = Add-File 'Windows Search index' "$PD\Microsoft\Search\Data\Applications\Windows\Windows.*db"
$null = Add-File 'Diagnostic event store' "$PD\Microsoft\Diagnosis\EventTranscript\EventTranscript.db"
$null = Add-File 'BITS queue' "$PD\Microsoft\Network\Downloader\qmgr*.d*"
$null = Add-File 'Crash dump' "$Win\MEMORY.DMP"
$null = Add-File 'Crash dump' "$Win\Minidump\*.dmp"
$null = Add-File 'Crash dump' "$Win\LiveKernelReports\*.dmp"
$null = Add-File 'Program compatibility (old)' "$Win\AppCompat\Programs\RecentFileCache.bcf"
$Pca  = @(Add-File 'Program launch list (PCA)' "$Win\appcompat\pca\Pca*.txt" -Text)
foreach ($p in $Pca) {
    if ($p.Path -notmatch 'AppLaunchDic') { continue }
    foreach ($line in ("$($p.Content)" -split "`r?`n")) {
        $x = $line.Split('|')
        if ($x.Count -ge 2 -and $x[0]) { $Activity.Add([PSCustomObject]@{ User=''; Kind='Program started (PCA)'; Item=$x[0]; TimeUtc=$x[1]; Detail='' }) }
    }
}

$HostsFile = @(Add-File 'Hosts file' "$Win\System32\drivers\etc\hosts" -Text)
foreach ($line in ("$($HostsFile[0].Content)" -split "`r?`n")) {
    if ($line -match '^\s*([0-9a-fA-F.:]+)\s+([^#]+)' ) {
        $to = $Matches[1]; $names = $Matches[2].Trim()
        $Autostart.Add([PSCustomObject]@{ User=''; Kind='Hosts entry'; Location=$HostsFile[0].Path; Value="$to $names" })
        if ($names -match '(?i)windowsupdate|update\.microsoft|defender|smartscreen|virustotal|kaspersky|symantec|mcafee|sophos|crowdstrike|sentinelone|malwarebytes|eset\.|avast|bitdefender') {
            Add-Finding 'FP-HOSTS' 'HIGH' "The hosts file redirects a security or update site: $names" "$line" @('T1565.001','T1685') 'Restore the hosts file and find out which program changed it.'
        }
    }
}

# --- 2. PowerShell profiles and SSH ---------------------------------------------------
$Risky = '(?i)downloadstring|downloadfile|invoke-webrequest|\biwr\b|invoke-expression|\biex\b|frombase64string|-enc(odedcommand)?\b|net\.webclient|start-bitstransfer'
function Add-Profile($Rows) {
    foreach ($r in $Rows) {
        $Autostart.Add([PSCustomObject]@{ User=$r.User; Kind='PowerShell profile'; Location=$r.Path; Value=$r.SHA256 })
        if ($r.Content -match $Risky) {
            Add-Finding 'FP-PSPROFILE' 'HIGH' "A PowerShell profile downloads or runs hidden code: $($r.Path)" "Matched: $($Matches[0])" @('T1546.013') 'Read the profile text in the evidence. It runs every time PowerShell starts.'
        }
    }
}
foreach ($p in "$Win\System32\WindowsPowerShell\v1.0","$Win\SysWOW64\WindowsPowerShell\v1.0","$env:ProgramFiles\PowerShell\7") {
    Add-Profile @(Add-File 'PowerShell profile' "$p\*profile.ps1" -Text)
}
function Add-SshKeys($Rows) {
    foreach ($r in $Rows) {
        foreach ($line in ("$($r.Content)" -split "`r?`n")) {
            if ($line -match '^\s*(?!#)\S') {
                $Autostart.Add([PSCustomObject]@{ User=$r.User; Kind='SSH key allowed to sign in'; Location=$r.Path; Value=$line.Trim() })
                Add-Finding 'FP-SSHKEY' 'MEDIUM' "An SSH key can sign in to this machine: $($r.Path)" $line.Trim() @('T1098.004') 'Ask the owner of the key. Remove keys that nobody knows.'
            }
        }
    }
}
Add-SshKeys @(Add-File 'SSH authorized keys' "$PD\ssh\administrators_authorized_keys" -Text)
$null = Add-File 'SSH server settings' "$PD\ssh\sshd_config" -Text

# --- 3. Every user profile on disk ----------------------------------------------------
$Profiles = @(Get-DfirUserProfiles)
if ($Profiles.Count -eq 1 -and $Profiles[0] -is [array]) { $Profiles = @($Profiles[0]) }
foreach ($u in $Profiles) {
    $L = Join-Path $u.Path 'AppData\Local'; $R = Join-Path $u.Path 'AppData\Roaming'; $n = $u.Name
    $null = Add-File 'Recall snapshot database' "$L\CoreAIPlatform.00\UKP\*\ukg.db" $n -Note 'screen history: sensitive, not opened'
    $null = Add-File 'Web cache database' "$L\Microsoft\Windows\WebCache\WebCacheV*.dat" $n
    $null = Add-File 'Notification database' "$L\Microsoft\Windows\Notifications\wpndatabase.db*" $n
    $null = Add-File 'Notepad unsaved tab' "$L\Packages\Microsoft.WindowsNotepad_*\LocalState\TabState\*.bin" $n
    $null = Add-File 'Sticky Notes' "$L\Packages\Microsoft.MicrosoftStickyNotes_*\LocalState\plum.sqlite*" $n
    $null = Add-File 'Thumbnail cache' "$L\Microsoft\Windows\Explorer\thumbcache_*.db" $n
    $null = Add-File 'Remote Desktop picture cache' "$L\Microsoft\Terminal Server Client\Cache\*" $n
    $null = Add-File 'Jump list' "$R\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms" $n
    $null = Add-File 'Jump list' "$R\Microsoft\Windows\Recent\CustomDestinations\*.customDestinations-ms" $n
    $null = Add-File 'Program crash dump' "$L\CrashDumps\*.dmp" $n
    $null = Add-File 'SSH known servers' (Join-Path $u.Path '.ssh\known_hosts*') $n -Text
    Add-SshKeys @(Add-File 'SSH authorized keys' (Join-Path $u.Path '.ssh\authorized_keys') $n -Text)
    foreach ($d in 'Documents','OneDrive\Documents') {
        foreach ($s in 'WindowsPowerShell','PowerShell') { Add-Profile @(Add-File 'PowerShell profile' (Join-Path $u.Path "$d\$s\*profile.ps1") $n -Text) }
    }
}

# --- 4. Registry traces of every user -------------------------------------------------
function Get-RegValues($Root,[string]$Path) {
    $k = $null
    try { $k = $Root.OpenSubKey($Path) } catch { return }
    if (-not $k) { return }
    try { foreach ($v in $k.GetValueNames()) { [PSCustomObject]@{ Name=$v; Value=$k.GetValue($v,$null,'DoNotExpandEnvironmentNames') } } } finally { $k.Dispose() }
}
function Get-RegSubKeys($Root,[string]$Path) {
    $k = $null
    try { $k = $Root.OpenSubKey($Path) } catch { return }
    if ($k) { try { $k.GetSubKeyNames() } finally { $k.Dispose() } }
}
$HKU = [Microsoft.Win32.Registry]::Users
$HKLM = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
foreach ($U in @(Get-DfirUserHives | Where-Object { $_.Readable })) {
    $sid = $U.Root -replace '^Registry::HKEY_USERS\\', ''   # key name below HKEY_USERS (a loaded copy for signed-out users)
    $n = $U.User
    $Act = { param($Kind,$Item,$Time,$Detail='') if ("$Item") { $Activity.Add([PSCustomObject]@{ User=$n; Kind=$Kind; Item="$Item"; TimeUtc=$Time; Detail="$Detail" }) } }
    $Ex  = "$sid\Software\Microsoft\Windows\CurrentVersion\Explorer"

    $when = @{}; foreach ($v in Get-RegValues $HKU "$sid\Software\Microsoft\Internet Explorer\TypedURLsTime") {
        if ($v.Value -is [byte[]] -and $v.Value.Length -ge 8) { $when[$v.Name] = ConvertFrom-FileTime ([BitConverter]::ToInt64($v.Value,0)) } }
    foreach ($v in Get-RegValues $HKU "$sid\Software\Microsoft\Internet Explorer\TypedURLs") { & $Act 'Address typed' $v.Value $when[$v.Name] }
    foreach ($v in Get-RegValues $HKU "$Ex\TypedPaths") { & $Act 'Folder path typed' $v.Value $null }
    foreach ($v in Get-RegValues $HKU "$Ex\WordWheelQuery") {
        if ($v.Name -match '^\d+$' -and $v.Value -is [byte[]]) { & $Act 'Explorer search' ([Text.Encoding]::Unicode.GetString($v.Value).TrimEnd([char]0)) $null } }
    foreach ($k in Get-RegSubKeys $HKU "$Ex\MountPoints2") { & $Act 'Drive or share used' ($k -replace '#','\') $null }
    foreach ($v in Get-RegValues $HKU "$Ex\FeatureUsage\AppSwitched") { & $Act 'Program used' $v.Name $null "switched to $($v.Value) time(s)" }
    foreach ($k in Get-RegSubKeys $HKU "$sid\Software\Microsoft\Terminal Server Client\Servers") {
        $hint = @(Get-RegValues $HKU "$sid\Software\Microsoft\Terminal Server Client\Servers\$k" | Where-Object { $_.Name -eq 'UsernameHint' })
        & $Act 'Remote Desktop to' $k $null $(if ($hint) { "as $($hint[0].Value)" }) }

    # Camera, microphone, location, screen: which program used it and when.
    $cs = "$sid\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
    foreach ($cap in Get-RegSubKeys $HKU $cs) {
        foreach ($base in "$cs\$cap","$cs\$cap\NonPackaged") {
            foreach ($app in Get-RegSubKeys $HKU $base) {
                if ($app -eq 'NonPackaged') { continue }
                $t = @{}; foreach ($v in Get-RegValues $HKU "$base\$app") { $t[$v.Name] = $v.Value }
                if ($t['LastUsedTimeStart']) { & $Act "Used $cap" ($app -replace '#','\') (ConvertFrom-FileTime $t['LastUsedTimeStart']) $(if ("$($t['LastUsedTimeStop'])" -eq '0') { 'still in use' }) }
            }
        }
    }
    foreach ($ver in Get-RegSubKeys $HKU "$sid\Software\Microsoft\Office") {
        foreach ($app in 'Word','Excel','PowerPoint','Access') {
            foreach ($v in Get-RegValues $HKU "$sid\Software\Microsoft\Office\$ver\$app\Security\Trusted Documents\TrustRecords") {
                if ($v.Value -isnot [byte[]] -or $v.Value.Length -lt 12) { continue }
                $macro = [BitConverter]::ToString($v.Value,$v.Value.Length-4) -eq 'FF-FF-FF-7F'
                & $Act 'Document trusted' $v.Name (ConvertFrom-FileTime ([BitConverter]::ToInt64($v.Value,0))) $(if ($macro) { 'macros turned on' } else { 'editing turned on' })
                if ($macro) {
                    $out = $v.Name -match '(?i)download|temp|inetcache|content\.outlook|https?:'
                    Add-Finding 'FP-MACRO' $(if ($out) { 'HIGH' } else { 'LOW' }) "$n turned on macros in a document: $($v.Name)" "Office $app, $ver" @('T1204.002') 'Scan this document with a malware scanner before opening it again.'
                }
            }
        }
    }
    foreach ($v in Get-RegValues $HKU "$sid\Environment") {
        if ($v.Name -eq 'UserInitMprLogonScript' -and $v.Value) {
            $Autostart.Add([PSCustomObject]@{ User=$n; Kind='Logon script'; Location=(Get-DfirRealKey "HKEY_USERS\$sid\Environment"); Value="$($v.Value)" })
            Add-Finding 'FP-LOGONSCRIPT' 'HIGH' "A hidden logon script runs for $n`: $($v.Value)" "UserInitMprLogonScript" @('T1037.001') 'Check the script. Normal software rarely uses this setting.' } }
    foreach ($v in Get-RegValues $HKU "$sid\Control Panel\Desktop") {
        if ($v.Name -eq 'SCRNSAVE.EXE' -and $v.Value) {
            $Autostart.Add([PSCustomObject]@{ User=$n; Kind='Screensaver'; Location=(Get-DfirRealKey "HKEY_USERS\$sid\Control Panel\Desktop"); Value="$($v.Value)" })
            if ($v.Value -match $Writable) { Add-Finding 'FP-SCREENSAVER' 'HIGH' "The screensaver of $n runs from a user folder: $($v.Value)" '' @('T1546.002') 'Check the file and its signature.' } } }
    foreach ($v in Get-RegValues $HKU "$sid\Software\Microsoft\Command Processor") {
        if ($v.Name -eq 'AutoRun' -and $v.Value) {
            $Autostart.Add([PSCustomObject]@{ User=$n; Kind='Command Prompt autorun'; Location=(Get-DfirRealKey "HKEY_USERS\$sid\Software\Microsoft\Command Processor"); Value="$($v.Value)" })
            Add-Finding 'FP-CMDAUTORUN' 'MEDIUM' "A command runs each time $n opens Command Prompt: $($v.Value)" '' @('T1546') 'Tools such as conda use this too. Check the command.' } }
}
foreach ($v in Get-RegValues $HKLM 'SOFTWARE\Microsoft\Command Processor') {
    if ($v.Name -eq 'AutoRun' -and $v.Value) {
        $Autostart.Add([PSCustomObject]@{ User=''; Kind='Command Prompt autorun'; Location='HKLM\SOFTWARE\Microsoft\Command Processor'; Value="$($v.Value)" })
        Add-Finding 'FP-CMDAUTORUN' 'MEDIUM' "A command runs each time anyone opens Command Prompt: $($v.Value)" '' @('T1546') 'Check the command.' } }
foreach ($root in 'SOFTWARE\Microsoft\Active Setup\Installed Components','SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components') {
    foreach ($k in Get-RegSubKeys $HKLM $root) {
        foreach ($v in Get-RegValues $HKLM "$root\$k") {
            if ($v.Name -eq 'StubPath' -and $v.Value) {
                $Autostart.Add([PSCustomObject]@{ User=''; Kind='Active Setup'; Location="HKLM\$root\$k"; Value="$($v.Value)" })
                if ($v.Value -match $Writable -or $v.Value -match $Risky) { Add-Finding 'FP-ACTIVESETUP' 'HIGH' "Active Setup starts a program from an unusual place: $($v.Value)" $k @('T1547.014') 'Check the file and remove the entry if nobody knows it.' } } } } }
foreach ($m in 'v4tov4','v4tov6','v6tov4','v6tov6') {
    foreach ($v in Get-RegValues $HKLM "SYSTEM\CurrentControlSet\Services\PortProxy\$m\tcp") {
        $Autostart.Add([PSCustomObject]@{ User=''; Kind='Port forward'; Location="PortProxy\$m"; Value="$($v.Name) -> $($v.Value)" })
        Add-Finding 'FP-PORTPROXY' 'MEDIUM' "This machine forwards network traffic: $($v.Name) to $($v.Value)" "netsh portproxy ($m)" @('T1090') 'Ask who set it up. Attackers use this to reach other machines.' } }

# --- 5. Remote-control tools and tunnels ----------------------------------------------
$Tools = @(
    @{ N='AnyDesk';          T='T1219'; P='anydesk';                       F="$PD\AnyDesk","{R}\AnyDesk";            Log="$PD\AnyDesk\connection_trace.txt","{R}\AnyDesk\connection_trace.txt" }
    @{ N='TeamViewer';       T='T1219'; P='teamviewer';                    F="$env:ProgramFiles\TeamViewer","${env:ProgramFiles(x86)}\TeamViewer","{R}\TeamViewer"; Log="$env:ProgramFiles\TeamViewer\Connections_incoming.txt","${env:ProgramFiles(x86)}\TeamViewer\Connections_incoming.txt" }
    @{ N='ScreenConnect';    T='T1219'; P='screenconnect|connectwisecontrol'; F="$env:ProgramFiles\ScreenConnect Client*","${env:ProgramFiles(x86)}\ScreenConnect Client*" }
    @{ N='RustDesk';         T='T1219'; P='rustdesk';                      F="$env:ProgramFiles\RustDesk","{R}\RustDesk" }
    @{ N='Splashtop';        T='T1219'; P='^splashtop|^srservice$|^srserver'; F="${env:ProgramFiles(x86)}\Splashtop\Splashtop Remote" }
    @{ N='Atera agent';      T='T1219'; P='ateraagent';                    F="$env:ProgramFiles\ATERA Networks","${env:ProgramFiles(x86)}\ATERA Networks" }
    @{ N='NetSupport';       T='T1219'; P='^client32$|netsupport';         F="${env:ProgramFiles(x86)}\NetSupport" }
    @{ N='Remote Utilities'; T='T1219'; P='^rutserv|^rfusclient';          F="${env:ProgramFiles(x86)}\Remote Utilities*" }
    @{ N='SimpleHelp';       T='T1219'; P='simplehelp|^remote access service$'; F="$PD\JWrapper-Remote Access" }
    @{ N='MeshCentral agent';T='T1219'; P='^mesh ?agent';                  F="$env:ProgramFiles\Mesh Agent" }
    @{ N='Chrome Remote Desktop'; T='T1219'; P='remoting_host|^chromoting'; F="${env:ProgramFiles(x86)}\Google\Chrome Remote Desktop" }
    @{ N='VNC server';       T='T1219'; P='vncserver|^winvnc|^tvnserver';  F="$env:ProgramFiles\TightVNC","$env:ProgramFiles\RealVNC","$env:ProgramFiles\uvnc bvba" }
    @{ N='Cloudflare tunnel';T='T1572'; P='^cloudflared';                  F="{H}\.cloudflared","$Win\System32\config\systemprofile\.cloudflared" }
    @{ N='ngrok';            T='T1572'; P='^ngrok';                        F="{L}\ngrok","{H}\.ngrok2" }
    @{ N='Tailscale';        T='T1572'; P='^tailscale';                    F="$PD\Tailscale" }
    @{ N='ZeroTier';         T='T1572'; P='^zerotier';                     F="$PD\ZeroTier" }
    @{ N='VS Code tunnel';   T='T1219'; P='^code-tunnel$';                 F="{H}\.vscode\cli\code_tunnel.json","{H}\.vscode-cli\code_tunnel.json" }
)
$Procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
$Svcs  = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
foreach ($t in $Tools) {
    $where = @()
    foreach ($p in $t.F) {
        $paths = if ($p -match '\{[RLH]\}') { foreach ($u in $Profiles) { $p.Replace('{R}',"$($u.Path)\AppData\Roaming").Replace('{L}',"$($u.Path)\AppData\Local").Replace('{H}',$u.Path) } } else { $p }
        foreach ($x in $paths) { $where += @(Get-Item -Path $x -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
    }
    $run = @($Procs | Where-Object { ([IO.Path]::GetFileNameWithoutExtension("$($_.Name)")) -match $t.P })
    $svc = @($Svcs  | Where-Object { $_.Name -match $t.P -or $_.DisplayName -match $t.P })
    if (-not ($where.Count + $run.Count + $svc.Count)) { continue }
    $exe = @($run | ForEach-Object { $_.ExecutablePath } | Where-Object { $_ } | Select-Object -Unique)
    $Remote.Add([PSCustomObject]@{ Tool=$t.N; Running=[bool]$run.Count; Service=(@($svc | ForEach-Object { "$($_.Name) ($($_.StartMode))" }) -join ', ')
        Programs=($exe -join ' | '); Folders=($where -join ' | ') })
    $odd = @($exe | Where-Object { $_ -match $Writable })
    $state = if ($run.Count) { 'running now' } elseif ($svc.Count) { 'installed as a service' } else { 'left traces' }
    Add-Finding 'FP-REMOTE' $(if ($odd.Count) { 'HIGH' } elseif ($run.Count -or $svc.Count) { 'MEDIUM' } else { 'LOW' }) `
        "$($t.N) is on this machine ($state)" (@($exe + $where) -join ' | ') @($t.T) "Ask if IT approved $($t.N). Attackers use normal remote-control tools to stay unnoticed."
    foreach ($l in @($t.Log | Where-Object { $_ })) {
        if ($l -match '\{R\}') { foreach ($u in $Profiles) { $null = Add-File "$($t.N) connection log" $l.Replace('{R}',"$($u.Path)\AppData\Roaming") $u.Name -Text } }
        else { $null = Add-File "$($t.N) connection log" $l -Text }
    }
}

# --- Output ---------------------------------------------------------------------------
$Evidence = [PSCustomObject]@{
    ChainOfCustody = [PSCustomObject]@{ CaseNumber=$CaseNum; Hostname=$Hostname; CollectedAt=([DateTime]::UtcNow).ToString("o"); ToolVersion=$Global:DFIR_ToolVersion; IsAdmin=$IsAdmin }
    ArtifactType   = "ForensicPaths"
    TotalFiles     = $Files.Count
    TotalFindings  = $Findings.Count
    Limits         = @(foreach ($C in @(Get-DfirUserCoverage | Where-Object { -not $_.Checked })) { "Registry traces of $($C.User) were not read: $($C.Note)." }; if (-not $IsAdmin) { "Not run as administrator: other users and protected folders were not read." })
    Findings       = $Findings
    RemoteAccess   = $Remote
    Autostart      = $Autostart
    UserActivity   = $Activity
    Data           = $Files
}
$Evidence | ConvertTo-Json -Depth 5 | Out-File -FilePath $JsonFile -Encoding UTF8
[PSCustomObject]@{ FileName=$JsonFile; Hash=(Get-FileHash -LiteralPath $JsonFile -Algorithm SHA256).Hash; Generated=([DateTime]::UtcNow).ToString("o") } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8
Write-Host "[+] Forensic paths: $($Files.Count) files, $($Activity.Count) user traces, $($Remote.Count) remote tool(s), $($Findings.Count) finding(s)" -ForegroundColor Green
Dismount-DfirUserHives | Out-Null
Write-Log "Completed: $($Files.Count) files, $($Activity.Count) traces, $($Findings.Count) findings"
