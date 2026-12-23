#Requires -Version 5.1
<#
.SYNOPSIS
    Correlation engine - joins collected artifacts into attack CHAINS.

.DESCRIPTION
    The report's per-artifact checks flag single signals (an unsigned DLL, an
    encoded task). Real intrusions show up as converging signals across sources:
    a web server spawns cmd.exe, a downloaded binary is both running and
    persisted, failed logons from one IP are followed by a success from it.
    Rules C1 to C8 join at least two independent artifacts, so findings are
    corroborated rather than keyword hits, and each finding carries the
    evidence records it was built from.

      C1 Process lineage        server / Office parent -> shell or LOLBin child
                                (live process tree + Security 4688 history)
      C2 Process <-> network    LOLBin / unsigned / user-writable binary talking to a PUBLIC IP
      C3 Process <-> persistence binary running AND persisted, from a user-writable path or unsigned
      C4 MOTW <-> execution     Internet-zone (downloaded) file running or persisted
      C5 Logon sequence         failed logons from an IP followed by a SUCCESS from that IP
      C6 Account abuse          account created and added to a privileged group within 24 h
      C7 Remote logon <-> exec  remote logon, then that user runs a shell/LOLBin within 30 min
      C8 Ransomware preparation two or more of: Defender switched off, backups deleted, event log
                                cleared, within 24 h; names the account and the sign-in before it
      C9 Credential theft       commands and files that take passwords from memory, registry or domain
      C10 Lateral movement      a tool that runs commands on other machines, towards or from this one,
                                joined with the sign-ins around it
      C11 Data theft            files packed with a password, upload tools, large uploads (SRUM)
      C12 Mass encryption       many files of many kinds given the same new ending (change journal)

    C9 to C12 can start from one strong sign; confidence then says Medium. What they look for
    is in Infrastructure\attack_patterns.json.

    Output: Correlation_Findings_<host>_<ts>.json (ArtifactType CorrelationFindings),
    read by Generate_IR_Report.ps1. Runs offline on collected evidence only.

.IR_PHASE
    Analysis / Reporting

.AUTHOR
    Subash J

.VERSION
    1.1
#>
param([string]$EvidencePath = "")

Set-StrictMode -Off
$ErrorActionPreference = "Continue"

$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.3' }

$BasePath = if ($EvidencePath) { $EvidencePath } elseif ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { "C:\IR_Collection" }
$CaseInfo = Get-DfirCaseInfo $BasePath
$CaseNum  = $CaseInfo.CaseNumber
$Stamp    = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile  = Join-Path $BasePath "Correlation_Engine_Execution.log"
function Write-Log { param([string]$M,[string]$L="INFO") Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }

# --- load evidence (latest file per ArtifactType) ------------------------------------
$Evidence = @{}
$HostName = $CaseInfo.SafeHost
foreach ($f in @(Get-ChildItem $BasePath -Filter '*.json' -File -ErrorAction SilentlyContinue |
                 Where-Object { $_.Name -notmatch '\.hash\.json$|^Evidence_|^Correlation_Findings_|^Risk_Findings_|^IR_Report|^Collector_Footprint_' } |
                 Sort-Object LastWriteTime)) {
    try {
        $j = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json -ErrorAction Stop
        if ($j.ArtifactType) {
            $Evidence[$j.ArtifactType] = $j
        }
    } catch {}
}
Write-Log "Correlation started | evidence types loaded: $($Evidence.Count)"
function Rows($type, $prop = 'Data') { $e = $Evidence[$type]; if ($e -and $e.PSObject.Properties[$prop]) { @($e.$prop | Where-Object { $_ }) } else { @() } }

# --- helpers ------------------------------------------------------------------------
$Shells  = 'cmd.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe',
           'certutil.exe','bitsadmin.exe','msbuild.exe','installutil.exe','wmic.exe','msiexec.exe','hh.exe','forfiles.exe'
$Servers = 'w3wp.exe','httpd.exe','nginx.exe','tomcat.exe','tomcat9.exe','sqlservr.exe','java.exe','php-cgi.exe','umworkerprocess.exe','exchange.exe'
$Office  = 'winword.exe','excel.exe','powerpnt.exe','outlook.exe','onenote.exe','mspub.exe','msaccess.exe','visio.exe','acrord32.exe','acrobat.exe'
$UserWritable = '\\appdata\\','\\temp\\','\\downloads\\','\\users\\public\\','\\programdata\\','\\perflogs\\','\\windows\\tasks\\','\$recycle\.bin','\\desktop\\'

function Leaf([string]$p) { if (-not $p) { return '' }; $x = $p.Trim('"', ' ').Replace('/', '\'); ($x.Substring($x.LastIndexOf('\') + 1)).ToLowerInvariant() }
function Norm([string]$p) { if (-not $p) { return '' }; ([Environment]::ExpandEnvironmentVariables($p.Trim('"', ' '))).ToLowerInvariant() }
function Exe([string]$cmd) {
    # executable path from a command line / service ImagePath / task action
    if (-not $cmd) { return '' }
    $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
    if ($c.StartsWith('"')) { $e = $c.IndexOf('"', 1); if ($e -gt 1) { return $c.Substring(1, $e - 1).ToLowerInvariant() } }
    $m = [regex]::Match($c, '^(.+?\.(exe|dll|com|bat|cmd|ps1|vbs|js|hta|scr))(\s|,|$)', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value.ToLowerInvariant() }
    ($c -split '\s+')[0].ToLowerInvariant()
}
# Defender runs from ProgramData, in a folder only Windows itself can write to. A file there that is not
# signed is still reported.
$Guarded = '^[a-z]:\\programdata\\microsoft\\windows defender\\platform\\[\d.\-]+\\[^\\]+$'
function UserWritable([string]$p) { $n = Norm $p; if (-not $n -or $n -match $Guarded) { return $false }; foreach ($u in $UserWritable) { if ($n -match $u) { return $true } }; $false }
function Unsigned($sig) { "$sig" -in 'NotSigned','HashMismatch','NotTrusted','UnknownError' }
function IsPublic([string]$ip) {
    if (-not $ip -or $ip -in '0.0.0.0','::','127.0.0.1','::1','-') { return $false }
    $a = $null; if (-not [Net.IPAddress]::TryParse($ip.Trim(), [ref]$a)) { return $false }
    if ($a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($a)) { return $false }
    $b = $a.GetAddressBytes()
    if ($b.Length -eq 4) {
        return -not ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or
                     ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or $b[0] -ge 224 -or $b[0] -eq 0)
    }
    -not ($a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or $a.IsIPv6Multicast -or ($b[0] -band 0xFE) -eq 0xFC)
}
function ToUtc($t) { if (-not $t) { return $null }; try { ([datetime]::Parse("$t", [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal,AssumeUniversal')) } catch { $null } }

$Findings = [System.Collections.Generic.List[object]]::new()
$Seen = @{}
function Add-Finding {
    param([string]$Rule, [string]$Key, [string]$Title, [ValidateSet('CRITICAL','HIGH','MEDIUM')][string]$Severity,
          [string]$Confidence, [string[]]$MITRE, [string]$Summary, [object[]]$Evidence, $When = $null)
    if ($Seen.ContainsKey("$Rule|$Key")) { return }
    $Seen["$Rule|$Key"] = $true
    $Findings.Add([PSCustomObject]@{
        RuleId = $Rule; Title = $Title; Severity = $Severity; Confidence = $Confidence; MITRE = $MITRE
        Summary = $Summary; FirstSeenUtc = if ($When) { (ToUtc $When).ToString('o') } else { $null }
        Evidence = @($Evidence)
    })
}
function Ev($artifact, $detail) { [PSCustomObject]@{ Artifact = $artifact; Detail = "$detail" } }

# --- inputs --------------------------------------------------------------------------
$Procs   = Rows 'RunningProcesses'
$Conns   = Rows 'NetworkConnections'
$SecEvts = Rows 'SecurityEventLog'
$Zone    = Rows 'FileSystemArtifacts' 'ZoneIdentifiers'
$Persist = [System.Collections.Generic.List[object]]::new()
foreach ($r in Rows 'RegistryRunKeys')  { $Persist.Add([PSCustomObject]@{ Kind = 'Run key';        Name = "$($r.RegistryPath)\$($r.ValueName)"; Path = Exe $r.Command; Raw = $r.Command }) }
foreach ($r in Rows 'ScheduledTasks')   { $Persist.Add([PSCustomObject]@{ Kind = 'Scheduled task'; Name = "$($r.TaskPath)$($r.TaskName)"; Path = Exe $r.Command; Raw = "$($r.Command) $($r.Arguments)".Trim() }) }
foreach ($r in Rows 'WindowsServices')  { $Persist.Add([PSCustomObject]@{ Kind = 'Service';        Name = $r.ServiceName; Path = $(if ($r.ExecutablePath) { Norm $r.ExecutablePath } else { Exe $r.BinaryPath }); Raw = $r.BinaryPath; Sig = $r.SignatureStatus }) }
foreach ($r in Rows 'StartupFolder')    { $Persist.Add([PSCustomObject]@{ Kind = 'Startup folder'; Name = $r.FullPath; Path = $(if ($r.TargetPath) { Norm $r.TargetPath } else { Norm $r.FullPath }); Raw = "$($r.TargetPath) $($r.LnkArguments)".Trim() }) }
$Inputs = [ordered]@{
    RunningProcesses = $Procs.Count; NetworkConnections = $Conns.Count; SecurityEvents = $SecEvts.Count
    ZoneIdentifiers = $Zone.Count; PersistenceEntries = $Persist.Count
}
Write-Log ("inputs: " + (($Inputs.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' '))

$ProcByPid = @{}; foreach ($p in $Procs) { if ($null -ne $p.PID) { $ProcByPid[[int]$p.PID] = $p } }
$ProcPaths = @{}; foreach ($p in $Procs) { $n = Norm $p.ExecutablePath; if ($n) { $ProcPaths[$n] = $p } }
$PersistByPath = @{}; foreach ($x in $Persist) { if ($x.Path) { if (-not $PersistByPath[$x.Path]) { $PersistByPath[$x.Path] = @() }; $PersistByPath[$x.Path] += $x } }

# --- C1 process lineage ----------------------------------------------------------------
$lineage = @()
foreach ($p in $Procs) {
    $par = if ($null -ne $p.ParentPID -and -not $p.ParentIsStale) { $ProcByPid[[int]$p.ParentPID] } else { $null }
    $lineage += [PSCustomObject]@{ Child = Leaf $(if ($p.ExecutablePath) { $p.ExecutablePath } else { "$($p.ProcessName).exe" }); Parent = $(if ($par) { Leaf $(if ($par.ExecutablePath) { $par.ExecutablePath } else { "$($par.ProcessName).exe" }) } else { (Leaf "$($p.ParentName)") });
                                   Cmd = $p.CommandLine; Pid = $p.PID; When = $p.StartTime; Src = 'RunningProcesses' }
}
foreach ($e in ($SecEvts | Where-Object { $_.EventID -eq 4688 })) {
    $lineage += [PSCustomObject]@{ Child = Leaf $e.EventData.NewProcessName; Parent = Leaf $e.EventData.ParentProcessName
                                   Cmd = $e.EventData.CommandLine; Pid = $e.EventData.NewProcessId; When = $e.TimeCreated; Src = 'Security 4688' }
}
foreach ($l in $lineage) {
    if ($l.Child -notin $Shells) { continue }
    if ($l.Parent -in $Servers) {
        Add-Finding 'C1' "$($l.Parent)>$($l.Child)>$($l.Cmd)" "Server process $($l.Parent) spawned $($l.Child) (possible web shell)" 'CRITICAL' 'High' @('T1505.003','T1059') `
            "$($l.Parent) started $($l.Child): $($l.Cmd)" @((Ev $l.Src "parent $($l.Parent) -> child $($l.Child) pid $($l.Pid): $($l.Cmd)")) $l.When
    } elseif ($l.Parent -in $Office) {
        Add-Finding 'C1' "$($l.Parent)>$($l.Child)>$($l.Cmd)" "Office application $($l.Parent) spawned $($l.Child) (possible malicious document)" 'HIGH' 'High' @('T1204.002','T1059') `
            "$($l.Parent) started $($l.Child): $($l.Cmd)" @((Ev $l.Src "parent $($l.Parent) -> child $($l.Child) pid $($l.Pid): $($l.Cmd)")) $l.When
    }
}

# --- C2 process <-> network ------------------------------------------------------------
foreach ($grp in ($Conns | Where-Object { IsPublic $_.RemoteAddress } | Group-Object PID)) {
    $c0 = $grp.Group[0]
    $p = if ($c0.PID -ne $null) { $ProcByPid[[int]$c0.PID] } else { $null }
    $path = if ($p -and $p.ExecutablePath) { $p.ExecutablePath } else { $c0.ProcessPath }
    $leaf = Leaf $(if ($path -and $path -ne 'Access Denied') { $path } else { "$($c0.ProcessName).exe" })
    $why = @()
    $signedOk = $p -and "$($p.SignatureStatus)" -eq 'Valid'
    if ($leaf -in $Shells) { $why += "$leaf is a shell/LOLBin" }
    # Per-user installs of signed apps (Teams, Slack, VS Code, ...) live in AppData and talk to the
    # internet all day: a user-writable path only counts when the binary is not validly signed.
    if ((UserWritable $path) -and -not $signedOk) { $why += "runs from a user-writable path" }
    if ($p -and (Unsigned $p.SignatureStatus)) { $why += "binary is $($p.SignatureStatus)" }
    if (-not $why) { continue }
    $remotes = @($grp.Group | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } | Sort-Object -Unique)
    $sev = if ($why.Count -ge 2 -or $leaf -in $Shells) { 'HIGH' } else { 'MEDIUM' }
    $ev = @((Ev 'NetworkConnections' "pid $($c0.PID) $leaf -> $($remotes -join ', ')"))
    if ($p) { $ev += Ev 'RunningProcesses' "$($p.ExecutablePath) | signature $($p.SignatureStatus) $($p.Signer) | cmd: $($p.CommandLine)" }
    Add-Finding 'C2' "$($c0.PID)" "$leaf (pid $($c0.PID)) is talking to $($remotes.Count) public address(es)" $sev $(if ($p) { 'High' } else { 'Medium' }) @('T1071','T1105') `
        "$($why -join '; '). Remote: $($remotes -join ', ')" $ev $(if ($p) { $p.StartTime })
}

# Label only what was seen.
$KindTechnique = @{ 'Run key' = 'T1547.001'; 'Startup folder' = 'T1547.001'; 'Scheduled task' = 'T1053.005'; 'Service' = 'T1543.003' }

# --- C3 process <-> persistence ----------------------------------------------------------
foreach ($path in $PersistByPath.Keys) {
    if (-not $ProcPaths.ContainsKey($path)) { continue }
    $p = $ProcPaths[$path]
    $why = @()
    if (UserWritable $path) { $why += 'user-writable path' }
    if (Unsigned $p.SignatureStatus) { $why += "binary $($p.SignatureStatus)" }
    if (-not $why) { continue }
    $ps = $PersistByPath[$path]
    $ev = @((Ev 'RunningProcesses' "pid $($p.PID) $path | signature $($p.SignatureStatus) | cmd: $($p.CommandLine)"))
    $ev += $ps | ForEach-Object { Ev $_.Kind "$($_.Name) -> $($_.Raw)" }
    Add-Finding 'C3' $path "$(Leaf $path) is running AND persisted ($(@($ps.Kind | Sort-Object -Unique) -join ', '))" `
        $(if ($why.Count -ge 2) { 'HIGH' } else { 'MEDIUM' }) 'High' @($ps.Kind | Sort-Object -Unique | ForEach-Object { $KindTechnique[$_] }) "$($why -join '; ')" $ev $p.StartTime
}

# --- C4 Mark-of-the-Web <-> execution / persistence ---------------------------------------
foreach ($z in ($Zone | Where-Object { "$($_.ZoneID)" -in '3','4' })) {
    $n = Norm $z.FilePath
    $running = $ProcPaths[$n]; $pers = $PersistByPath[$n]
    if (-not $running -and -not $pers) { continue }
    $origin = @($z.HostUrl, $z.ReferrerUrl) | Where-Object { $_ } | Select-Object -First 1
    $ev = @((Ev 'Zone.Identifier' "$($z.FilePath) zone $($z.ZoneID) ($($z.ZoneLabel)) from $origin"))
    if ($running) { $ev += Ev 'RunningProcesses' "pid $($running.PID) signature $($running.SignatureStatus) cmd: $($running.CommandLine)" }
    if ($pers) { $ev += $pers | ForEach-Object { Ev $_.Kind "$($_.Name) -> $($_.Raw)" } }
    Add-Finding 'C4' $n "Downloaded file $(Leaf $n) is $(@($(if ($running) { 'running' }), $(if ($pers) { 'persisted' }) | Where-Object { $_ }) -join ' and ')" `
        $(if ($running -and $pers) { 'HIGH' } else { 'MEDIUM' }) 'High' @('T1204.002','T1105') "Internet-zone file (origin: $origin)" $ev $(if ($running) { $running.StartTime })
}

# --- C5 failed logons -> success from the same source -------------------------------------
$fails = @($SecEvts | Where-Object { $_.EventID -eq 4625 -and $_.EventData.IpAddress -and $_.EventData.IpAddress -notin '-','::1','127.0.0.1' })
$okays = @($SecEvts | Where-Object { $_.EventID -eq 4624 -and $_.EventData.IpAddress -and $_.EventData.LogonType -in '3','10' })
foreach ($g in ($fails | Group-Object { $_.EventData.IpAddress })) {
    if ($g.Count -lt 5) { continue }
    $lastFail = ($g.Group | ForEach-Object { ToUtc $_.TimeCreated } | Sort-Object | Select-Object -Last 1)
    $succ = @($okays | Where-Object { $_.EventData.IpAddress -eq $g.Name } | Where-Object { $t = ToUtc $_.TimeCreated; $t -and $t -ge $lastFail.AddHours(-1) -and $t -le $lastFail.AddHours(24) } |
              Sort-Object { ToUtc $_.TimeCreated })
    if (-not $succ) { continue }
    $users = @($g.Group | ForEach-Object { $_.EventData.TargetUserName } | Sort-Object -Unique)
    $s0 = $succ[0]
    Add-Finding 'C5' $g.Name "$($g.Count) failed logons from $($g.Name) followed by a SUCCESSFUL logon as $($s0.EventData.TargetUserName)" `
        $(if (IsPublic $g.Name) { 'CRITICAL' } else { 'HIGH' }) 'High' @('T1110','T1078') `
        "Targeted accounts: $($users -join ', '). Success: $($s0.Summary)" @(
            (Ev 'Security 4625' "$($g.Count) failures from $($g.Name), last at $($lastFail.ToString('o'))"),
            (Ev 'Security 4624' $s0.Summary)) $s0.TimeCreated
}

# --- C6 account created + added to a privileged group -------------------------------------
$created = @($SecEvts | Where-Object { $_.EventID -eq 4720 })
$adds = @($SecEvts | Where-Object { $_.EventID -in 4728,4732,4756 -and "$($_.EventData.TargetUserName)" -match 'Admin|Operators|Remote Desktop Users|Remote Management Users' })
foreach ($a in $adds) {
    $sid = "$($a.EventData.MemberSid)"
    $c = $created | Where-Object { $sid -and "$($_.EventData.TargetSid)" -eq $sid } | Select-Object -First 1
    if (-not $c) { continue }
    $dt = (ToUtc $a.TimeCreated) - (ToUtc $c.TimeCreated)
    if ([math]::Abs($dt.TotalHours) -gt 24) { continue }
    Add-Finding 'C6' $sid "Account $($c.EventData.TargetUserName) created and added to $($a.EventData.TargetUserName)" 'CRITICAL' 'High' @('T1136.001','T1098') `
        "Created by $($c.EventData.SubjectUserName); added by $($a.EventData.SubjectUserName) $([math]::Round($dt.TotalMinutes)) min later" @(
            (Ev 'Security 4720' $c.Summary), (Ev "Security $($a.EventID)" $a.Summary)) $c.TimeCreated
}

# --- C7 remote logon -> shell/LOLBin by the same user --------------------------------------
$remote = @($SecEvts | Where-Object { $_.EventID -eq 4624 -and $_.EventData.LogonType -in '3','10' -and $_.EventData.IpAddress -and
                                       $_.EventData.IpAddress -notin '-','::1','127.0.0.1' -and "$($_.EventData.TargetUserName)" -notmatch '\$$|^ANONYMOUS' })
if ($remote) {
    foreach ($l in ($lineage | Where-Object { $_.Child -in $Shells -and $_.When })) {
        $p = if ($l.Src -eq 'RunningProcesses') { $ProcByPid[[int]$l.Pid] } else { $null }
        $owner = if ($p -and $p.Owner) { ($p.Owner -split '\\')[-1] } else { $null }
        if (-not $owner) { continue }
        $t = ToUtc $l.When
        $hit = $remote | Where-Object { "$($_.EventData.TargetUserName)" -eq $owner -and ($lt = ToUtc $_.TimeCreated) -and $t -ge $lt -and ($t - $lt).TotalMinutes -le 30 } |
               Select-Object -Last 1
        if (-not $hit) { continue }
        Add-Finding 'C7' "$owner|$($l.Pid)" "Remote logon as $owner from $($hit.EventData.IpAddress), then $($l.Child) run by that user" `
            $(if (IsPublic $hit.EventData.IpAddress) { 'CRITICAL' } else { 'HIGH' }) 'Medium' @('T1021','T1059') `
            "$($hit.Summary) -> $($l.Child): $($l.Cmd)" @((Ev 'Security 4624' $hit.Summary), (Ev $l.Src "pid $($l.Pid) $($l.Child): $($l.Cmd)")) $hit.TimeCreated
    }
}

# --- C8 ransomware preparation -------------------------------------------------------------
# One of these alone happens in normal administration. Together, within a day, they are what
# most ransomware crews do just before they encrypt.
$prep = @(
    foreach ($r in Rows 'Defender_Scan_History' 'DefenderEvents') {
        if ($r.EventID -in 5001, 5010, 5012) { [PSCustomObject]@{ Kind = 'Defender switched off'; T = ToUtc $r.TimeCreated; Who = ''; Src = "Defender $($r.EventID)"; Text = "$($r.Message)"; Tech = 'T1685' } }
    }
    foreach ($r in Rows 'Backup_VSS_Deep' 'VSSDeletionCommands') {
        [PSCustomObject]@{ Kind = 'backups deleted'; T = ToUtc $r.TimeCreated; Who = "$($r.SubjectUser)"; Src = "Security $($r.EventID)"; Text = "$($r.CommandLine)"; Tech = 'T1490' }
    }
    foreach ($r in Rows 'AntiForensics' 'LogClearing') {
        [PSCustomObject]@{ Kind = 'event log cleared'; T = ToUtc $r.TimeCreated; Who = "$($r.ClearedBy)"; Src = "$($r.Log) $($r.EventID)"; Text = "$($r.Log) log cleared"; Tech = 'T1685.005' }
    }
) | Where-Object { $_.T } | Sort-Object T
$prep = @($prep); $i = 0
while ($i -lt $prep.Count) {
    $grp = @($prep | Select-Object -Skip $i | Where-Object { ($_.T - $prep[$i].T).TotalHours -le 24 })
    $kinds = @($grp.Kind | Select-Object -Unique)
    if ($kinds.Count -lt 2) { $i++; continue }
    $first = $grp[0].T
    $who = @($grp.Who | Where-Object { $_ -and $_ -ne '-' } | Sort-Object -Unique)
    $ev = @($grp | Select-Object -First 12 | ForEach-Object { Ev $_.Src "$($_.T.ToString('yyyy-MM-dd HH:mm:ss')) UTC$(if ($_.Who) { " by $($_.Who)" }): $($_.Text)" })
    $story = "$($kinds -join ', ') within $([math]::Ceiling(($grp[-1].T - $first).TotalMinutes)) minute(s)"
    if ($who) { $story += ". Account: $($who -join ', ')" }
    $short = @($who | ForEach-Object { ($_ -split '\\')[-1] })
    $made = $created | Where-Object { "$($_.EventData.TargetUserName)" -in $short } | Select-Object -First 1
    if ($made) { $story += ". That account was created at $((ToUtc $made.TimeCreated).ToString('yyyy-MM-dd HH:mm')) UTC by $($made.EventData.SubjectUserName)"; $ev += Ev 'Security 4720' $made.Summary }
    $actors = @($short) + @($made | ForEach-Object { "$($_.EventData.SubjectUserName)" }) | Where-Object { $_ }
    $before = $okays | Where-Object { "$($_.EventData.TargetUserName)" -in $actors -and ($t = ToUtc $_.TimeCreated) -and $t -le $first -and ($first - $t).TotalHours -le 24 } |
              Sort-Object { ToUtc $_.TimeCreated } | Select-Object -Last 1
    if ($before) { $story += ". Remote sign-in before it: $($before.EventData.TargetUserName) from $($before.EventData.IpAddress) at $((ToUtc $before.TimeCreated).ToString('yyyy-MM-dd HH:mm')) UTC"; $ev += Ev 'Security 4624' $before.Summary }
    Add-Finding 'C8' $first.ToString('o') "Signs of ransomware preparation: $($kinds -join ', ')" $(if ($kinds -contains 'backups deleted') { 'CRITICAL' } else { 'HIGH' }) `
        $(if ($kinds.Count -ge 3 -or $made -or $before) { 'High' } else { 'Medium' }) @($grp.Tech | Select-Object -Unique) $story $ev $first
    $i += $grp.Count
}

# --- commands and files the next rules read -------------------------------------------------
$Pat = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\Infrastructure\attack_patterns.json')) | ConvertFrom-Json
$Cmds = [System.Collections.Generic.List[object]]::new()
function Add-Cmd($text, $when, $who, $src) { if ($text) { $Cmds.Add([PSCustomObject]@{ Text = "$text"; T = ToUtc $when; Who = "$who"; Src = $src }) } }
foreach ($e in ($SecEvts | Where-Object { $_.EventID -eq 4688 })) { Add-Cmd $e.EventData.CommandLine $e.TimeCreated $e.EventData.SubjectUserName 'Security 4688' }
foreach ($p in $Procs) { Add-Cmd $p.CommandLine $p.StartTime $p.Owner 'RunningProcesses' }
foreach ($b in Rows 'PowerShellEventLog' 'ScriptBlockEvents') {
    # One script block can be a whole program: read it line by line, comments left out.
    if (Test-DfirOwnScript "$($b.ScriptText)") { continue }
    foreach ($line in ("$($b.ScriptText)" -split '\r?\n')) { if ($line.Length -le 2000 -and $line -notmatch '^\s*#') { Add-Cmd $line $b.TimeCreated $b.UserSID 'PowerShell 4104' } }
}
foreach ($h in Rows 'ExecutionHistory' 'PSHistory') { foreach ($line in @($h.SuspiciousCommands)) { Add-Cmd $line $null $h.UserProfile 'PowerShell history' } }
# This run copies registry files too: leave out commands that name one of the files it wrote.
$ownFiles = @(Rows 'RegistryHiveExport' | ForEach-Object { "$($_.OutputFile)" } | Where-Object { $_ })
if ($ownFiles) { $keep = @($Cmds | Where-Object { $t = $_.Text; -not ($ownFiles | Where-Object { $t.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) }); $Cmds.Clear(); foreach ($x in $keep) { $Cmds.Add($x) } }
$DiskFiles = @(
    Rows 'ProgramHistory' 'ProgramFiles' | ForEach-Object { [PSCustomObject]@{ Path = $_.Path; T = ToUtc $_.CreatedUtc; What = $(if ($_.Deleted) { 'created, now deleted' } else { 'created' }); Src = 'File table' } }
    Rows 'ProgramHistory' 'FileChanges'  | ForEach-Object { [PSCustomObject]@{ Path = $_.Path; T = ToUtc $_.TimeUtc; What = $_.What; Src = 'Change journal' } }
    Rows 'ProgramHistory' 'Amcache'      | ForEach-Object { [PSCustomObject]@{ Path = $_.Path; T = $null; What = "listed, SHA-1 $($_.Sha1)"; Src = 'Amcache' } }
    Rows 'ProgramHistory' 'ShimCache'    | ForEach-Object { [PSCustomObject]@{ Path = $_.Path; T = $null; What = 'listed'; Src = 'ShimCache' } }
)
function Find-Signs($commands, $files) {
    foreach ($p in @($commands)) {
        $re = [regex]::new($p.command, 'IgnoreCase')
        foreach ($c in $Cmds) { $m = $re.Match($c.Text); if ($m.Success) { [PSCustomObject]@{ Kind = $p.kind; Tech = $p.technique; T = $c.T; Who = $c.Who; Src = $c.Src; Text = $c.Text; To = $m.Groups['to'].Value } } }
    }
    foreach ($p in @($files)) {
        foreach ($f in $DiskFiles) {
            if ((Leaf $f.Path) -notmatch $p.name -or ($p.not_path -and $f.Path -match $p.not_path)) { continue }
            [PSCustomObject]@{ Kind = $p.kind; Tech = $p.technique; T = $f.T; Who = ''; Src = $f.Src; Text = "$($f.Path) ($($f.What))"; To = '' }
        }
    }
}
# SRUM knows only the day or hour: a command with an exact time comes first.
function Get-First($signs) { $t = @($signs | Where-Object { $_.T } | Sort-Object { $_.Src -eq 'SRUM' }, T); if ($t) { $t[0].T } }
function Get-SignEvidence($signs) {
    $seen = @{}
    foreach ($s in @($signs | Sort-Object { if ($_.T) { $_.T } else { [datetime]::MaxValue } })) {
        $text = "$($s.Text)"; if ($seen[$text]) { continue }; $seen[$text] = $true; if ($seen.Count -gt 15) { break }
        Ev $s.Src "$(if ($s.T) { $s.T.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' } else { 'time not recorded' })$(if ($s.Who) { " by $($s.Who)" }): $($text.Substring(0, [Math]::Min(300, $text.Length)))"
    }
}

# --- C9 credential theft --------------------------------------------------------------------
$signs = @(Find-Signs $Pat.credentials $Pat.credential_files)
if ($signs) {
    $kinds = @($signs.Kind | Select-Object -Unique); $who = @($signs.Who | Where-Object { $_ } | Sort-Object -Unique)
    $both = @($signs | Where-Object { $_.Src -match 'Security|Running|PowerShell' }).Count -and @($signs | Where-Object { $_.Src -match 'File|Change|Amcache|Shim' }).Count
    Add-Finding 'C9' 'all' "Signs of password theft: $($kinds -join ', ')" $(if ($both -or $kinds.Count -ge 2) { 'CRITICAL' } else { 'HIGH' }) $(if ($both -or $kinds.Count -ge 2) { 'High' } else { 'Medium' }) `
        @($signs.Tech | Select-Object -Unique) "$($kinds -join '; ').$(if ($who) { " Account: $($who -join ', ')." }) Treat every account that signed in to this machine as known to the attacker." (Get-SignEvidence $signs) (Get-First $signs)
}

# --- C10 lateral movement ---------------------------------------------------------------------
# Out of this machine: remote commands, and one account signing in to several machines.
$signs = @(Find-Signs $Pat.remote_commands @() | Where-Object { $_.To -and $_.To -notin 'localhost', '127.0.0.1', '.', $HostName })
foreach ($g in ($SecEvts | Where-Object { $_.EventID -eq 4648 -and $_.EventData.TargetServerName -and $_.EventData.TargetServerName -notin 'localhost', '-', $HostName -and "$($_.EventData.SubjectUserName)" -notmatch '\$$' } |
                Group-Object { "$($_.EventData.SubjectUserName)|$((ToUtc $_.TimeCreated).ToString('yyyy-MM-dd HH'))" })) {
    if (@($g.Group | ForEach-Object { $_.EventData.TargetServerName } | Sort-Object -Unique).Count -lt 3) { continue }
    $signs += $g.Group | ForEach-Object { [PSCustomObject]@{ Kind = 'sign-ins to several machines'; Tech = 'T1078'; T = ToUtc $_.TimeCreated; Who = $_.EventData.SubjectUserName; Src = 'Security 4648'; Text = $_.Summary; To = $_.EventData.TargetServerName } }
}
if ($signs) {
    $to = @($signs.To | ForEach-Object { $_ -split ',' } | Sort-Object -Unique); $kinds = @($signs.Kind | Select-Object -Unique); $who = @($signs.Who | Where-Object { $_ } | Sort-Object -Unique)
    $strong = $to.Count -ge 2 -or $kinds.Count -ge 2
    Add-Finding 'C10' 'out' "From this machine to $($to.Count) other machine(s): $($kinds -join ', ')" $(if ($strong) { 'HIGH' } else { 'MEDIUM' }) $(if ($strong) { 'High' } else { 'Medium' }) @($signs.Tech | Select-Object -Unique) `
        "Machines reached: $(($to | Select-Object -First 15) -join ', ').$(if ($who) { " Account: $($who -join ', ')." }) Administrators also use these tools: ask who did this. If nobody did, check those machines next." (Get-SignEvidence $signs) (Get-First $signs)
}
# Into this machine: a remote-command service was installed, plus the network sign-in just before it.
$svc = @(
    foreach ($e in @($Evidence['SystemApplicationEventLog'].EventGroups.System | Where-Object { $_.EventID -eq 7045 -and "$($_.Message)" -match $Pat.remote_service.text })) { [PSCustomObject]@{ T = ToUtc $e.TimeCreated; Src = 'System 7045'; Text = $e.Message } }
    foreach ($e in @($SecEvts | Where-Object { $_.EventID -in 7045, 4697 -and "$($_.EventData.ServiceName) $($_.EventData.ImagePath) $($_.EventData.ServiceFileName)" -match $Pat.remote_service.text })) { [PSCustomObject]@{ T = ToUtc $e.TimeCreated; Src = "Security $($e.EventID)"; Text = $(if ($e.Summary) { $e.Summary } else { "$($e.EventData.ServiceName) $($e.EventData.ServiceFileName)" }) } }
    foreach ($f in $DiskFiles) { if ($f.T -and (Leaf $f.Path) -match '^(psexesvc|paexec)' -and $f.What -match '^created') { [PSCustomObject]@{ T = $f.T; Src = $f.Src; Text = "$($f.Path) ($($f.What))" } } }
) | Where-Object { $_.T } | Sort-Object T
$svc = @($svc)
if ($svc) {
    $ev = @(Get-SignEvidence @($svc | ForEach-Object { [PSCustomObject]@{ T = $_.T; Who = ''; Src = $_.Src; Text = $_.Text } }))
    $from = @(foreach ($s in $svc) {
        $okays | Where-Object { $_.EventData.LogonType -eq '3' -and $_.EventData.IpAddress -notin '-', '::1', '127.0.0.1' -and ($t = ToUtc $_.TimeCreated) -and ($s.T - $t).TotalMinutes -ge -1 -and ($s.T - $t).TotalMinutes -le 5 } | Select-Object -Last 1
    })
    $src = @($from | ForEach-Object { "$($_.EventData.TargetUserName) from $($_.EventData.IpAddress)" } | Sort-Object -Unique)
    foreach ($x in ($from | Select-Object -First 5)) { $ev += Ev 'Security 4624' $x.Summary }
    Add-Finding 'C10' 'in' "Commands were run on this machine from another one$(if ($src) { ": $($src -join ', ')" })" 'HIGH' $(if ($src) { 'High' } else { 'Medium' }) @('T1569.002', 'T1021.002') `
        "A service that runs commands for a remote user was set up.$(if ($src) { " Sign-in just before it: $($src -join ', '). Check that machine next." } else { ' No matching network sign-in was found in the evidence.' })" $ev $svc[0].T
}

# --- C11 data theft -----------------------------------------------------------------------------
$signs = @(Find-Signs $Pat.theft $Pat.theft_files)
$makers = @{}; foreach ($a in Rows 'ProgramHistory' 'Amcache') { if ($a.Publisher) { $makers[(Norm $a.Path)] = $a.Publisher } }
foreach ($n in Rows 'ProgramHistory' 'NetworkUse') {
    $tool = (Leaf $n.Program) -match '^(rclone|mega|winscp|azcopy|curl)'
    if ([long]$n.BytesSentBusiestDay -lt 200MB -or -not ($tool -or ((UserWritable $n.Program) -and -not $makers[(Norm $n.Program)]))) { continue }
    if (-not $tool -and "$($n.Signature)" -eq 'Valid') { continue }      # a signed program installed for one user
    $signs += [PSCustomObject]@{ Kind = 'large upload by an unusual program'; Tech = 'T1048'; T = $(if ("$($n.FirstUtc)" -like "$($n.BusiestDay)*" -and "$($n.FirstUtc)" -notmatch 'T00:00:00') { ToUtc $n.FirstUtc } else { $null }); Who = $n.User; Src = 'SRUM'; To = ''
                                 Text = "$($n.Program) sent $([math]::Round($n.BytesSentBusiestDay / 1MB)) MB on $($n.BusiestDay) ($([math]::Round($n.BytesSent / 1MB)) MB in all)$(if ($n.Signature) { "; signature: $($n.Signature)" })" }
}
if ($signs) {
    $kinds = @($signs.Kind | Select-Object -Unique); $who = @($signs.Who | Where-Object { $_ } | Sort-Object -Unique); $up = @($signs | Where-Object { $_.Src -eq 'SRUM' })
    Add-Finding 'C11' 'all' "Signs of data leaving this machine: $($kinds -join ', ')" $(if ($up -and $kinds.Count -ge 2) { 'CRITICAL' } elseif ($kinds.Count -ge 2) { 'HIGH' } else { 'MEDIUM' }) $(if ($kinds.Count -ge 2) { 'High' } else { 'Medium' }) @($signs.Tech | Select-Object -Unique) `
        "$($kinds -join '; ').$(if ($up) { " $($up[0].Text)." })$(if ($who) { " Account: $($who -join ', ')." }) What was sent is not recorded here: check the firewall or proxy for the destination." (Get-SignEvidence $signs) (Get-First $signs)
}

# --- C12 mass encryption --------------------------------------------------------------------------
foreach ($b in Rows 'ProgramHistory' 'MassRenames') {
    if ([int]$b.KindsOfFile -lt 4 -or (-not $b.NoteName -and "$($b.Extension)" -in $Pat.harmless_endings)) { continue }
    $sure = $b.NoteName -or ([int]$b.Files -ge 300 -and [int]$b.KindsOfFile -ge 6)
    Add-Finding 'C12' "$($b.Drive)$($b.Extension)" "$($b.Files) files were renamed to end in $($b.Extension)$(if ($b.NoteName) { ", with the note $($b.NoteName)" })" $(if ($sure) { 'CRITICAL' } else { 'HIGH' }) $(if ($b.NoteName) { 'High' } else { 'Medium' }) @('T1486') `
        "$($b.Files) files of $($b.KindsOfFile) kinds in $($b.Folders) folders on $($b.Drive), from $($b.FirstUtc) to $($b.LastUtc). This is what ransomware does while it encrypts.$(if ($b.NoteName) { " The same note was put in $($b.NoteFolders) of those folders." })" `
        @((Ev 'Change journal' "example: $($b.Example)"), (Ev 'Change journal' "first $($b.FirstUtc), last $($b.LastUtc)")) $b.FirstUtc
}

# --- output -------------------------------------------------------------------------------
$order = @{ CRITICAL = 0; HIGH = 1; MEDIUM = 2 }
$sorted = @($Findings | Sort-Object { $order[$_.Severity] }, FirstSeenUtc)
$JsonFile = Join-Path $BasePath "Correlation_Findings_${HostName}_${Stamp}.json"
[PSCustomObject]@{
    ChainOfCustody = [PSCustomObject]@{ CaseNumber = $CaseNum; Hostname = $HostName; CollectedAt = ([DateTime]::UtcNow).ToString('o'); ToolVersion = $Global:DFIR_ToolVersion }
    ArtifactType   = 'CorrelationFindings'
    RulesEvaluated = @('C1 process lineage','C2 process-network','C3 process-persistence','C4 MOTW-execution','C5 failed-then-successful logon','C6 account created + privileged group','C7 remote logon -> shell','C8 ransomware preparation','C9 credential theft','C10 lateral movement','C11 data theft','C12 mass encryption')
    Inputs         = [PSCustomObject]$Inputs
    FindingCount   = $sorted.Count
    Findings       = $sorted
} | ConvertTo-Json -Depth 6 | Out-File -FilePath $JsonFile -Encoding UTF8
$h = (Get-FileHash -LiteralPath $JsonFile -Algorithm SHA256).Hash
[PSCustomObject]@{ FileName = $JsonFile; Hash = $h; Generated = ([DateTime]::UtcNow).ToString('o') } | ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8
Write-Log "Correlation complete: $($sorted.Count) finding(s)"
Write-Host ("[+] Correlation: {0} finding(s) ({1})" -f $sorted.Count, (($sorted | Group-Object Severity | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', ')) -ForegroundColor $(if ($sorted.Count) { 'Yellow' } else { 'Green' })
