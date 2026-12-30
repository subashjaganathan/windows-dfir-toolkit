#Requires -Version 5.1
<#
.SYNOPSIS
    First snapshot: open connections, signed-in sessions, neighbours, routes, clipboard and clock.

.DESCRIPTION
    Runs before everything else and takes a few seconds. Connections and sessions can end at any
    moment, and copying the memory takes minutes. NIST SP 800-86 (5.2.1.3) therefore puts network
    connections first and login sessions second, before the memory; RFC 3227 (2.1) names the routing
    table and the ARP cache among the first things to save.
    Other steps read the same places again later with more detail (program paths, owners). Comparing
    the two shows what closed in between.

.IR_PHASE
    Live Response

.MITRE_ATTCK
    T1049 - System Network Connections Discovery (evidence of)

.FORENSIC_SAFETY
    Read only.

.AUTHOR
    Subash J
#>
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.0' }

$Taken     = [DateTime]::UtcNow
$Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { 'C:\IR_Collection' }
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$CaseNum   = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
$LogFile   = "$BasePath\Live_State_Execution.log"
$JsonFile  = "$BasePath\Live_State_${env:COMPUTERNAME}_${Timestamp}.json"
function Write-Log { param([string]$M, [string]$L = 'INFO') Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Host '[*] First snapshot: connections, sessions, routes...' -ForegroundColor Cyan

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$Sources = [System.Collections.Generic.List[object]]::new()
function Read-Live([string]$Name, [scriptblock]$Read) {
    $rows = @(); $ok = $true; $note = ''; $at = [DateTime]::UtcNow
    try { $rows = @(& $Read) } catch { $ok = $false; $note = $_.Exception.GetBaseException().Message }
    $Sources.Add([PSCustomObject]@{ Source = $Name; Read = $ok; Entries = $rows.Count; ReadAtUtc = $at.ToString('o'); Note = $note })
    Write-Log "${Name}: read=$ok entries=$($rows.Count) $note" $(if ($ok) { 'INFO' } else { 'WARN' })
    $rows
}

$Names = @{}; foreach ($p in [Diagnostics.Process]::GetProcesses()) { $Names[[int]$p.Id] = $p.ProcessName }
$Tcp = @(Read-Live 'TCP connections' { Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; RemoteAddress = $_.RemoteAddress; RemotePort = $_.RemotePort; State = "$($_.State)"; PID = $_.OwningProcess; Process = $Names[[int]$_.OwningProcess] } } })
$Udp = @(Read-Live 'UDP ports' { Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; PID = $_.OwningProcess; Process = $Names[[int]$_.OwningProcess] } } })
$Sessions = @(Read-Live 'Signed-in users' {
    # Every signed-in user has a shell of their own, on every edition of Windows.
    Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop | ForEach-Object {
        $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
        [PSCustomObject]@{ User = $(if ($o.User) { "$($o.Domain)\$($o.User)" } else { 'not shown to this account' }); SessionId = $_.SessionId; Since = $(if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') }) } } })
$Quser = "$env:SystemRoot\System32\quser.exe"      # not part of the Home editions
$QuserText = if (Test-Path -LiteralPath $Quser) { (& $Quser 2>&1 | Out-String).Trim() } else { '' }
$Shares = @(); $OpenFiles = @()
if ($IsAdmin) {
    $Shares = @(Read-Live 'Users connected to shares' { Get-SmbSession -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ Client = $_.ClientComputerName; User = $_.ClientUserName; OpenFiles = $_.NumOpens; SecondsConnected = $_.SecondsExists } } })
    $OpenFiles = @(Read-Live 'Files opened over the network' { Get-SmbOpenFile -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ Path = $_.Path; Client = $_.ClientComputerName; User = $_.ClientUserName } } })
}
$Arp = @(Read-Live 'Neighbours (ARP)' { Get-NetNeighbor -ErrorAction Stop | Where-Object { $_.State -ne 'Permanent' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00-?){6}$' } | ForEach-Object {
    [PSCustomObject]@{ Address = $_.IPAddress; Mac = $_.LinkLayerAddress; State = "$($_.State)" } } })
$Routes = @(Read-Live 'Routing table' { Get-NetRoute -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ To = $_.DestinationPrefix; Via = $_.NextHop; Interface = $_.InterfaceAlias; Metric = $_.RouteMetric } } })
$Dns = @(Read-Live 'Names looked up (DNS cache)' { Get-DnsClientCache -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ Name = $_.Entry; Type = "$($_.Type)"; Data = $_.Data; SecondsLeft = $_.TimeToLive } } })
$Drives = @(Read-Live 'Connections to other computers (shares)' {
    Get-SmbConnection -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ Drive = ''; Share = "\\$($_.ServerName)\$($_.ShareName)"; User = $_.UserName; Credential = $_.Credential; Dialect = $_.Dialect } }
    Get-CimInstance Win32_NetworkConnection -ErrorAction SilentlyContinue | ForEach-Object { [PSCustomObject]@{ Drive = $_.LocalName; Share = $_.RemoteName; User = $_.UserName; Credential = ''; Dialect = '' } } })
$Shared = @(Read-Live 'Folders shared by this computer' { Get-CimInstance Win32_Share -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Path = $_.Path; Description = $_.Description } } })
$Drivers = @(Read-Live 'Drivers' { Get-CimInstance Win32_SystemDriver -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; DisplayName = $_.DisplayName; State = $_.State; StartMode = $_.StartMode; Path = $_.PathName } } })
$Startup = @(Read-Live 'Startup commands' { Get-CimInstance Win32_StartupCommand -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Command = $_.Command; Location = $_.Location; User = $_.User } } })
$KerberosSessions = ''
if ($IsAdmin -and (Test-Path -LiteralPath "$env:SystemRoot\System32\klist.exe")) { $KerberosSessions = (& "$env:SystemRoot\System32\klist.exe" sessions 2>&1 | Out-String).Trim() }
$Clock = @(Read-Live 'Clock' {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    [PSCustomObject]@{ Utc = [DateTime]::UtcNow.ToString('o'); Local = [DateTime]::Now.ToString('o'); TimeZone = [TimeZoneInfo]::Local.Id; StartedUtc = $os.LastBootUpTime.ToUniversalTime().ToString('o') } })

[PSCustomObject]@{
    ChainOfCustody = [PSCustomObject]@{ CaseNumber = $CaseNum; Hostname = $env:COMPUTERNAME; CollectedAt = $Taken.ToString('o'); ToolVersion = $Global:DFIR_ToolVersion; IsAdmin = $IsAdmin }
    ArtifactType   = 'LiveState'
    Note           = 'Taken before anything else. The detailed steps read these places again a little later.'
    Sources        = $Sources
    TcpConnections = $Tcp; UdpPorts = $Udp; SignedInUsers = $Sessions; SessionList = $QuserText
    ShareSessions  = $Shares; ShareOpenFiles = $OpenFiles; Neighbours = $Arp; Routes = $Routes; Clock = $Clock
    DnsCache = $Dns; ShareConnections = $Drives; SharedFolders = $Shared; Drivers = $Drivers; StartupCommands = $Startup; KerberosSessions = $KerberosSessions
} | ConvertTo-Json -Depth 5 -Compress | Out-File -FilePath $JsonFile -Encoding UTF8
[PSCustomObject]@{ FileName = $JsonFile; Hash = (Get-FileHash -LiteralPath $JsonFile -Algorithm SHA256).Hash; Generated = [DateTime]::UtcNow.ToString('o') } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8
Write-Host "[+] First snapshot: $($Tcp.Count) TCP connections, $($Sessions.Count) signed-in session(s) | JSON: $JsonFile" -ForegroundColor Green
Write-Log 'Completed'
