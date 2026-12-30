#Requires -Version 5.1
<#
.SYNOPSIS
    DFIR Toolkit - Shared Helper Module

.DESCRIPTION
    Common functions used by all DFIR collection scripts:
    privilege checking, logging, evidence envelope creation,
    SHA256 hashing, chain-of-custody stamping, and output helpers.

.AUTHOR
    Subash J

.VERSION
    2.0
#>

# -- Global Evidence Base Path --------------------------------------------------
# Honor DFIR_OUTPUT (set by the orchestrator's -OutputPath) so shared paths match per-script paths.
$Global:DFIR_BasePath    = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { "C:\IR_Collection" }
$Global:DFIR_CaseNumber  = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
$Global:DFIR_Investigator = if ($env:DFIR_INV) { $env:DFIR_INV } else { $env:USERNAME }
# Authoritative toolkit version - single source of truth. Scripts read $Global:DFIR_ToolVersion.
$Global:DFIR_ToolVersion = "1.5"

# -- Privilege Check ------------------------------------------------------------
function Test-AdminPrivilege {
    return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-AdminPrivilege {
    if (-not (Test-AdminPrivilege)) {
        # throw (not exit): scripts are dot-invoked by the orchestrator, which wraps each in
        # try/catch. exit would terminate the whole session and abort the entire collection.
        throw "This script requires Administrator privileges."
    }
}

# -- Directory Init -------------------------------------------------------------
function Initialize-EvidenceDirectory {
    param([string]$SubPath = "")
    $Path = if ($SubPath) { Join-Path $Global:DFIR_BasePath $SubPath } else { $Global:DFIR_BasePath }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    return $Path
}

# -- Logging --------------------------------------------------------------------
function Write-DFIRLog {
    param(
        [string]$LogFile,
        [string]$Message,
        [ValidateSet("INFO","WARN","ERROR")][string]$Level = "INFO"
    )
    $Entry = "$(Get-Date -Format o) [$Level] :: $Message"
    Add-Content -Path $LogFile -Value $Entry
    if ($Level -eq "WARN")  { Write-Warning $Message }
    if ($Level -eq "ERROR") { Write-Error   $Message }
}

# -- Chain of Custody Header ----------------------------------------------------
function New-ChainOfCustody {
    param([string]$ArtifactType, [string]$ScriptName)

    # NTP sync status
    $W32Status = (w32tm /query /status 2>&1) -join " "
    $NtpSource = if ($W32Status -match "Source:\s+(.+?)[\r\n]") { $Matches[1].Trim() } else { "Unknown" }
    $NtpOffset = if ($W32Status -match "Phase Offset:\s+(.+?)[\r\n]") { $Matches[1].Trim() } else { "Unknown" }

    return [PSCustomObject]@{
        CaseNumber      = $Global:DFIR_CaseNumber
        Investigator    = $Global:DFIR_Investigator
        Hostname        = $env:COMPUTERNAME
        Domain          = $env:USERDOMAIN
        CollectedAt     = ([DateTime]::UtcNow).ToString("o")
        CollectedAtUTC  = ([DateTime]::UtcNow).ToString("o")
        TimeZone        = [System.TimeZoneInfo]::Local.Id
        NTPSource       = $NtpSource
        NTPOffset       = $NtpOffset
        ArtifactType    = $ArtifactType
        ScriptName      = $ScriptName
        ToolVersion     = $Global:DFIR_ToolVersion
        OSVersion       = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
        IsAdmin         = (Test-AdminPrivilege)
    }
}

# -- Evidence Envelope ----------------------------------------------------------
function New-EvidenceEnvelope {
    param(
        [string]$ArtifactType,
        [string]$ScriptName,
        [object]$Data,
        [hashtable]$ExtraFields = @{}
    )
    $CoC = New-ChainOfCustody -ArtifactType $ArtifactType -ScriptName $ScriptName

    $Envelope = [ordered]@{
        ChainOfCustody = $CoC
        ArtifactType   = $ArtifactType
        EntryCount     = if ($Data -is [System.Collections.ICollection]) { $Data.Count } else { 1 }
        Data           = $Data
    }
    foreach ($Key in $ExtraFields.Keys) { $Envelope[$Key] = $ExtraFields[$Key] }
    return [PSCustomObject]$Envelope
}

# -- Write + Hash ---------------------------------------------------------------
function Export-EvidenceFile {
    param(
        [object]$Evidence,
        [string]$JsonFile,
        [string]$LogFile
    )
    $Evidence | ConvertTo-Json -Depth 10 | Out-File -FilePath $JsonFile -Encoding UTF8

    $Hash = Get-FileHash -Path $JsonFile -Algorithm SHA256
    $HashInfo = [PSCustomObject]@{
        FileName  = $JsonFile
        Algorithm = $Hash.Algorithm
        Hash      = $Hash.Hash
        Generated = (Get-Date).ToString("o")
        CaseNumber= $Global:DFIR_CaseNumber
    }
    $HashInfo | ConvertTo-Json | Out-File -FilePath "$JsonFile.hash.json" -Encoding UTF8

    if ($LogFile) { Write-DFIRLog -LogFile $LogFile -Message "Exported: $JsonFile (SHA256: $($Hash.Hash))" }
    return $Hash.Hash
}

# -- Standard output paths ------------------------------------------------------
function Get-OutputPaths {
    param([string]$ArtifactName)
    $Ts       = Get-Date -Format "yyyyMMdd_HHmmss"
    $Host_    = $env:COMPUTERNAME
    $Base     = $Global:DFIR_BasePath
    return @{
        JsonFile = "$Base\${ArtifactName}_${Host_}_${Ts}.json"
        LogFile  = "$Base\${ArtifactName}_Execution.log"
        HashFile = "$Base\${ArtifactName}_${Host_}_${Ts}.json.hash.json"
    }
}

# -- Which case is this evidence from? -------------------------------------------
# Analysis usually runs on another computer, so reports must take the machine name, case and
# investigator from the evidence and not from the computer they run on.
function Get-DfirCaseInfo {
    param([Parameter(Mandatory)][string]$Path)
    $info = @{ Hostname = $env:COMPUTERNAME; CaseNumber = $env:DFIR_CASE; Investigator = $env:DFIR_INV }
    $found = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $Path -Filter *.json -File -ErrorAction SilentlyContinue |
                     Where-Object { $_.Name -notmatch '\.hash\.json$|^IOC_|^Evidence_Verification_' } | Sort-Object LastWriteTimeUtc -Descending)) {
        try {
            # Every collector writes ChainOfCustody first, so the start of the file is enough.
            $fs = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite'); $buf = New-Object byte[] 8192
            try { $n = $fs.Read($buf, 0, $buf.Length) } finally { $fs.Dispose() }
            $head = [Text.Encoding]::UTF8.GetString($buf, 0, $n)
        } catch { continue }
        if ($head -notmatch '"ChainOfCustody"') { continue }
        foreach ($k in 'Hostname', 'CaseNumber', 'Investigator') {
            if (-not $found[$k] -and $head -match ('"' + $k + '"\s*:\s*("(?:[^"\\]|\\.)+")')) {
                try { $found[$k] = [string]($Matches[1] | ConvertFrom-Json) } catch {}
            }
        }
        if ($found['Hostname'] -and $found['CaseNumber'] -and $found['Investigator']) { break }
    }
    if ($found['Hostname']) { $info.Hostname = $found['Hostname'] }
    foreach ($k in 'CaseNumber', 'Investigator') { if (-not $info[$k]) { $info[$k] = $found[$k] } }
    if (-not $info.CaseNumber)   { $info.CaseNumber = "CASE-$(Get-Date -Format yyyyMMdd)" }
    if (-not $info.Investigator) { $info.Investigator = $env:USERNAME }
    # These become part of file names and HTML: keep plain characters only.
    $info.SafeHost = $info.Hostname -replace '[^\w.\-]', '_'
    $info
}

# A program worth a second look: not validly signed AND stored where any user can write.
# Either one alone is common on a healthy machine.
function Test-DfirOddProgram {
    param([string]$Path, [string]$SignatureStatus)
    ($SignatureStatus -in 'NotSigned', 'HashMismatch', 'NotTrusted') -and
        ($Path -match '(?i)\\(AppData|Temp|Downloads|Public|PerfLogs|ProgramData|\$Recycle\.Bin)\\')
}

function Get-DfirUserProfiles {
    <#
      User profiles from the registry ProfileList (authoritative: catches profiles
      redirected off C:\Users, renamed folders, domain / Entra ID accounts), plus
      anything else under %SystemDrive%\Users. Objects: Sid ($null if disk-only), Name, Path.
    #>
    $seen = @{}; $out = @()
    try {
        foreach ($k in (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop)) {
            $sid = $k.PSChildName
            if ($sid -notmatch '^S-1-5-21-|^S-1-12-1-') { continue }
            $img = (Get-ItemProperty -LiteralPath $k.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
            if (-not $img) { continue }
            $img = [Environment]::ExpandEnvironmentVariables($img)
            if ($seen.ContainsKey($img.ToLowerInvariant())) { continue }
            $seen[$img.ToLowerInvariant()] = $true
            $out += [pscustomobject]@{ Sid = $sid; Name = (Split-Path $img -Leaf); Path = $img }
        }
    } catch {}
    foreach ($u in (Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue)) {
        if ($seen.ContainsKey($u.FullName.ToLowerInvariant()) -or $u.Name -in 'Public', 'Default', 'Default User', 'All Users') { continue }
        $seen[$u.FullName.ToLowerInvariant()] = $true
        $out += [pscustomobject]@{ Sid = $null; Name = $u.Name; Path = $u.FullName }
    }
    # One object per profile. Handing the list over in one piece made @(...) and pipelines see all
    # profiles as one, so with two or more users their folders were joined into a name that does not exist.
    $out
}

# --- Settings of every user -------------------------------------------------------------
# HKCU is only the account that runs the toolkit. A responder signs in with their own admin
# account, so the settings of the person under attack must be read from HKEY_USERS.

function Get-DfirUserHives {
    <#
      One object per user of this computer:
        Sid, User, Profile, SignedIn, Readable, Reason
        Root     registry path of the user's settings (use it where HKCU: would be used)
        Classes  registry path of the user's Software\Classes
      Signed-in users are read live. For signed-out users a COPY of NTUSER.DAT (and
      UsrClass.dat) is loaded, never the original: loading a file changes it. The copies
      stay loaded for the whole run; Dismount-DfirUserHives unloads and deletes them.
      The first call in a run does the work, later calls reuse it.
    #>
    if ($Global:DFIR_UserHives -and -not @($Global:DFIR_UserHives | Where-Object { $_.Readable -and -not (Test-Path -LiteralPath $_.Root) })) {
        return $Global:DFIR_UserHives
    }
    $users   = [Microsoft.Win32.Registry]::Users
    $live    = @($users.GetSubKeyNames() | Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+$' })
    $isAdmin = Test-AdminPrivilege
    $list    = New-Object System.Collections.Generic.List[object]
    $done    = @{}
    $people  = @(foreach ($p in (Get-DfirUserProfiles)) { $p })
    foreach ($s in $live) { if (@($people | Where-Object { $_.Sid -eq $s }).Count -eq 0) { $people += [pscustomobject]@{ Sid = $s; Name = $s; Path = $null } } }

    foreach ($p in $people) {
        $h = [pscustomobject]@{ Sid = $p.Sid; User = $p.Name; Profile = $p.Path; SignedIn = $false; Readable = $false
                                Reason = ''; Root = ''; Classes = ''; Mounts = @(); WorkDir = '' }
        $list.Add($h)
        if ($p.Sid -and $live -contains $p.Sid) {
            $h.SignedIn = $true
            try {
                $k = $users.OpenSubKey("$($p.Sid)\Software"); if ($k) { $k.Dispose() } else { throw 'no Software key' }
                $h.Readable = $true; $h.Root = "Registry::HKEY_USERS\$($p.Sid)"; $h.Classes = "Registry::HKEY_USERS\$($p.Sid)_Classes"
            } catch { $h.Reason = if ($isAdmin) { "could not be opened: $($_.Exception.Message)" } else { 'administrator rights needed' } }
            continue
        }
        if (-not $isAdmin) { $h.Reason = 'signed out: administrator rights needed'; continue }
        $src = Join-Path $p.Path 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $src)) { $h.Reason = 'no saved settings file (NTUSER.DAT)'; continue }

        $tag = 'DFIR_' + $(if ($p.Sid) { $p.Sid } else { [guid]::NewGuid().ToString('N').Substring(0, 8) })
        # Work next to the evidence first: it is normally on another drive than the one under investigation.
        foreach ($base in @($env:DFIR_OUTPUT, $env:TEMP) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) {
            $dir = Join-Path $base ('_usersettings_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            try {
                New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
                $h.WorkDir = $dir
                foreach ($f in 'NTUSER.DAT', 'NTUSER.DAT.LOG1', 'NTUSER.DAT.LOG2') {
                    $x = Join-Path $p.Path $f
                    if (Test-Path -LiteralPath $x) { Copy-Item -LiteralPath $x -Destination (Join-Path $dir $f) -Force -ErrorAction Stop }
                }
                if (Mount-DfirHive $tag (Join-Path $dir 'NTUSER.DAT')) {
                    $h.Mounts += $tag; $h.Root = "Registry::HKEY_USERS\$tag"; $h.Readable = $true
                    $cls = Join-Path $p.Path 'AppData\Local\Microsoft\Windows\UsrClass.dat'
                    if (Test-Path -LiteralPath $cls) {
                        foreach ($e in '', '.LOG1', '.LOG2') { if (Test-Path -LiteralPath "$cls$e") { Copy-Item -LiteralPath "$cls$e" -Destination (Join-Path $dir "UsrClass.dat$e") -Force -ErrorAction SilentlyContinue } }
                        if (Mount-DfirHive "${tag}_Classes" (Join-Path $dir 'UsrClass.dat')) { $h.Mounts += "${tag}_Classes"; $h.Classes = "Registry::HKEY_USERS\${tag}_Classes" }
                    }
                    $h.Reason = 'signed out: read from a copy of the saved settings'
                    break
                }
                $h.Reason = "the saved settings file could not be loaded: $Global:DFIR_HiveError"
            } catch { $h.Reason = "the saved settings file could not be copied: $($_.Exception.Message)" }
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
            $h.WorkDir = ''
        }
    }
    $Global:DFIR_UserHives = $list.ToArray()
    $Global:DFIR_UserHives
}

function Mount-DfirHive {
    param([string]$Name, [string]$File)
    $said = & "$env:SystemRoot\System32\reg.exe" load "HKU\$Name" "$File" 2>&1
    $ok = $LASTEXITCODE -eq 0
    $Global:DFIR_HiveError = if ($ok) { '' } else { (@($said | ForEach-Object { "$_".Trim() } | Where-Object { $_ -and $_ -notlike '*RemoteException' }) -join ' ').Trim() }
    $ok
}

function Get-DfirProcessImage {
    <#
      Program path of a process, asked from the kernel by number, without opening the process.
      Works for protected processes (lsass with LSA protection, Defender), where the process
      list and WMI return nothing even to an administrator. $null when there is no file.
    #>
    param([int]$Id)
    try {
        if (-not ('HawkProc.Image' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System; using System.IO; using System.Text; using System.Runtime.InteropServices;
namespace HawkProc { public static class Image {
    [StructLayout(LayoutKind.Sequential)] struct Name { public ushort Length; public ushort Max; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] struct Query { public IntPtr Pid; public Name Image; }
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int what, ref Query q, int size, IntPtr used);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern uint QueryDosDevice(string drive, StringBuilder target, int max);
    public static string Get(int pid) {
        IntPtr buffer = Marshal.AllocHGlobal(65534);
        try {
            Query q = new Query(); q.Pid = (IntPtr)pid; q.Image.Max = 65534; q.Image.Buffer = buffer;
            if (NtQuerySystemInformation(88, ref q, Marshal.SizeOf(q), IntPtr.Zero) != 0 || q.Image.Length == 0) return null;
            string path = Marshal.PtrToStringUni(buffer, q.Image.Length / 2);
            foreach (string root in Directory.GetLogicalDrives()) {
                string device = Device(root);
                if (device != null && path.StartsWith(device + "\\", StringComparison.OrdinalIgnoreCase))
                    return root.Substring(0, 2) + path.Substring(device.Length);
            }
            return path.StartsWith("\\") ? path : null;
        } finally { Marshal.FreeHGlobal(buffer); }
    }
    static string Device(string root) {
        StringBuilder d = new StringBuilder(1024);
        return QueryDosDevice(root.Substring(0, 2), d, 1024) != 0 ? d.ToString() : null;
    }
    // \Device\HarddiskVolume3 -> C:
    public static string Drive(string device) {
        foreach (string root in Directory.GetLogicalDrives())
            if (string.Equals(Device(root), device, StringComparison.OrdinalIgnoreCase)) return root.Substring(0, 2);
        return null;
    }
} }
'@
        }
        [HawkProc.Image]::Get($Id)
    } catch { $null }
}

function Dismount-DfirUserHives {
    <# Unload and delete the copies. Under the orchestrator only its own call (-Force) does so.
       Returns the names that could not be unloaded (Windows drops them at the next restart). #>
    param([switch]$Force)
    if ($env:DFIR_ORCHESTRATED -and -not $Force) { return }
    $stuck = @()
    foreach ($h in @($Global:DFIR_UserHives | Where-Object { $_.Mounts.Count })) {
        foreach ($m in $h.Mounts) {
            $ok = $false
            for ($i = 0; $i -lt 8 -and -not $ok; $i++) {
                # Registry handles that PowerShell still holds block the unload.
                [GC]::Collect(); [GC]::WaitForPendingFinalizers()
                $null = & "$env:SystemRoot\System32\reg.exe" unload "HKU\$m" 2>&1
                $ok = $LASTEXITCODE -eq 0
                if (-not $ok) { Start-Sleep -Milliseconds 250 }
            }
            if (-not $ok) { $stuck += $m }
        }
        if ($h.WorkDir) { Remove-Item -LiteralPath $h.WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    $Global:DFIR_UserHives = $null
    $stuck
}

# Who was checked, for the evidence file: a user that could not be read must be visible.
function Get-DfirUserCoverage {
    @(Get-DfirUserHives | ForEach-Object { [pscustomobject]@{ User = $_.User; Sid = $_.Sid; SignedIn = $_.SignedIn; Checked = $_.Readable; Note = $_.Reason } })
}

# The real address of a key, whichever way it was reached.
function Get-DfirRealKey {
    param([string]$Path)
    $Path -replace '^(Microsoft\.PowerShell\.Core\\)?Registry::', '' -replace '^HKEY_USERS\\(DFIR_)?', 'HKU\' -replace '^HKEY_LOCAL_MACHINE\\', 'HKLM\' -replace '^HKEY_CURRENT_USER\\', 'HKCU\'
}

# %APPDATA% and friends must point to the folders of the user who owns the setting,
# not to those of the account that runs the toolkit.
function Expand-DfirUserPath {
    param([string]$Text, $User)
    if ($Text -notmatch '%') { return $Text }
    if ($User -and $User.Profile) {
        $own = [ordered]@{ LOCALAPPDATA = 'AppData\Local'; APPDATA = 'AppData\Roaming'; TEMP = 'AppData\Local\Temp'; TMP = 'AppData\Local\Temp'; USERPROFILE = ''; HOMEPATH = '' }
        foreach ($n in $own.Keys) {
            $to = if ($own[$n]) { Join-Path $User.Profile $own[$n] } else { $User.Profile }
            if ($n -eq 'HOMEPATH') { $to = $to -replace '^[A-Za-z]:', '' }
            $Text = [regex]::Replace($Text, "%$n%", $to.Replace('$', '$$'), 'IgnoreCase')
        }
        $Text = [regex]::Replace($Text, '%USERNAME%', "$($User.User)".Replace('$', '$$'), 'IgnoreCase')
    }
    [Environment]::ExpandEnvironmentVariables($Text)
}

# Last time anything in a registry key changed (UTC, ISO 8601), or $null.
function Get-DfirKeyTime {
    param([string]$Path)
    try {
        if (-not ('HawkReg.Info' -as [type])) {
            Add-Type -Namespace HawkReg -Name Info -ErrorAction Stop -MemberDefinition @"
[DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
public static extern int RegQueryInfoKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle k, System.IntPtr c, System.IntPtr cl, System.IntPtr r,
    System.IntPtr sk, System.IntPtr msk, System.IntPtr mcl, System.IntPtr v, System.IntPtr mvn, System.IntPtr mv, System.IntPtr sd, out long t);
"@
        }
        $k = Get-Item -LiteralPath $Path -ErrorAction Stop
        try {
            $t = [long]0; $z = [IntPtr]::Zero
            if ([HawkReg.Info]::RegQueryInfoKey($k.Handle, $z, $z, $z, $z, $z, $z, $z, $z, $z, $z, [ref]$t) -eq 0 -and $t -gt 0) { [DateTime]::FromFileTimeUtc($t).ToString('o') }
        } finally { $k.Dispose() }
    } catch { $null }
}

# --- Indicators ---------------------------------------------------------------------------

function Test-DfirPublicIp {
    # An address on the internet: not internal, local, shared, test or empty.
    param([string]$Address)
    $a = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$a)) { return $false }
    if ($a.AddressFamily -eq 'InterNetworkV6' -and $a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($a)) { return $false }
    $b = $a.GetAddressBytes()
    if ($b.Length -eq 4) {
        if ($Address -notmatch '^(::ffff:)?(\d{1,3}\.){3}\d{1,3}$') { return $false }
        return -not ($b[0] -in 0, 10, 127 -or $b[0] -ge 224 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or
                     ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or ($b[0] -eq 198 -and $b[1] -in 18, 19))
    }
    -not ($a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or $a.IsIPv6Multicast -or ($b[0] -band 0xFE) -eq 0xFC -or $a.Equals([Net.IPAddress]::IPv6Any))
}

function Test-DfirOwnScript {
    <#
      True when a logged script block is a piece of this toolkit, so the collection does not
      report itself. The whole text must be found, character for character, in a file of the
      toolkit folder. A name or a path proves nothing: anyone can copy those.
    #>
    param([string]$Text)
    if ($Text.Length -lt 200) { return $false }
    if (-not $Global:DFIR_OwnText) {
        $root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
        $files = @(Get-ChildItem $root -File -Filter *.ps1) + @(Get-ChildItem (Join-Path $root 'Scripts'), (Join-Path $root 'test') -Recurse -File -Include *.ps1, *.psm1 -ErrorAction SilentlyContinue)
        $Global:DFIR_OwnText = (@($files | ForEach-Object { try { [IO.File]::ReadAllText($_.FullName) } catch { '' } }) -join "`n").Replace("`r", '')
    }
    $Global:DFIR_OwnText.IndexOf($Text.Replace("`r", '').Trim(), [StringComparison]::Ordinal) -ge 0
}

function Get-DfirTextIndicators {
    # Public addresses, web links and their domains, and SHA256 values named in a text.
    # KnownIPv6: IPv6 addresses to look for; they cannot be told apart from "address:port" safely.
    param([string]$Text, [string[]]$KnownIPv6 = @())
    if (-not $Text) { return }
    $Text = $Text -replace '\[\.\]', '.' -replace '(?i)\bhxxp', 'http'
    $out = [ordered]@{}
    $add = { param($t, $v) if ($v) { $out["$t|$v".ToLowerInvariant()] = [pscustomobject]@{ Type = $t; Value = $v } } }
    foreach ($m in [regex]::Matches($Text, '(?i)\bhttps?://(?:[^\s/@''"<>]*@)?(\[[0-9a-f:]+\]|[^\s/:?#''"<>(){}|,;\]]+)[^\s''"<>(){}|]*')) {
        $server = $m.Groups[1].Value.Trim('[', ']', '.')
        $isIp = [Net.IPAddress]::TryParse($server, [ref]([Net.IPAddress]$null))
        if ($isIp) { if (-not (Test-DfirPublicIp $server)) { continue }; & $add 'IP' $server }
        elseif ($server -match '^[\w-]+(\.[\w-]+)+$' -and $server -notmatch '(?i)\.(local|lan|corp|internal|intranet|home|arpa|localdomain)$') { & $add 'Domain' $server.ToLowerInvariant() }
        else { continue }
        & $add 'URL' $m.Value.TrimEnd('.', ',', ';')
    }
    # Not a version number inside a path or after "v".
    foreach ($m in [regex]::Matches($Text, '(?<![\w.\\/-])(?:\d{1,3}\.){3}\d{1,3}(?![\w\\-]|\.\d)')) { if (Test-DfirPublicIp $m.Value) { & $add 'IP' $m.Value } }
    foreach ($k in $KnownIPv6) { if ($k -and $Text.IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and (Test-DfirPublicIp $k)) { & $add 'IP' $k } }
    foreach ($m in [regex]::Matches($Text, '(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])')) { & $add 'SHA256' $m.Value.ToUpperInvariant() }
    $out.Values
}

Export-ModuleMember -Function *
