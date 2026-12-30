<#
.SYNOPSIS
    Collects local users and group memberships for DFIR investigations.

.DESCRIPTION
    Enumerates local user accounts and local group memberships to
    identify unauthorized accounts, privilege escalation, and
    persistence via valid accounts.

.IR_PHASE
    Privilege Escalation / Persistence / Investigation

.MITRE_ATTCK
    T1136.001 - Create Account: Local Account
    T1078    - Valid Accounts
    T1564.002 - Hide Artifacts: Hidden Users
    T1068    - Privilege Escalation
    T1021.001 - Remote Services: RDP

.FORENSIC_SAFETY
    Read-only, forensic-safe

.OUTPUT
    JSON evidence file + SHA256 hash
    Execution log

.AUTHOR
    DFIR Toolkit

.VERSION
    1.1
#>

Set-StrictMode -Off
$ErrorActionPreference = "Continue"


# --- Shared toolkit module: single source of truth for version + base paths ---
$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.4' }

# =========================
# Privilege Awareness
# =========================
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# =========================
# Environment / Paths
# =========================
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Hostname  = $env:COMPUTERNAME
$CaseNum   = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { "C:\IR_Collection" }
$LogFile   = "$BasePath\Local_Users_Groups_Execution.log"

New-Item -ItemType Directory -Path $BasePath -Force | Out-Null

function Write-Log {
    param([string]$Message)
    Add-Content -Path $LogFile -Value "$(Get-Date -Format o) :: $Message"
}

Write-Log "Local users and groups collection started"
Write-Log "Administrator privileges: $IsAdmin"

if (-not $IsAdmin) {
    Write-Warning "[!] Administrator privileges recommended for full user and group visibility."
}

# =========================
# Local User Collection
# FIX: Added AccountExpires, PasswordLastSet, UserMayChangePassword, AccountSource
# =========================
Write-Host "[*] Collecting local users..." -ForegroundColor Cyan
Write-Log "Enumerating local users"

$Users = Get-LocalUser -ErrorAction SilentlyContinue

$UserData = foreach ($User in $Users) {
    [PSCustomObject]@{
        Hostname             = $Hostname
        CollectionTime       = ([DateTime]::UtcNow).ToString("o")
        UserName             = $User.Name
        FullName             = $User.FullName
        Description          = $User.Description
        Enabled              = $User.Enabled
        PasswordRequired     = $User.PasswordRequired
        PasswordChangeable   = $User.UserMayChangePassword      # FIX: added
        PasswordLastSet      = if ($User.PasswordLastSet) { $User.PasswordLastSet.ToString("o") } else { $null }
        PasswordExpires      = if ($User.PasswordExpires) { $User.PasswordExpires.ToString("o") } else { $null }
        AccountExpires       = if ($User.AccountExpires) { $User.AccountExpires.ToString("o") } else { $null }  # FIX
        LastLogon            = if ($User.LastLogon) { $User.LastLogon.ToString("o") } else { $null }
        SID                  = $User.SID.Value
        PrincipalSource      = $User.PrincipalSource.ToString()  # FIX: Local vs AzureAD vs MicrosoftAccount
    }
}

Write-Log "Local users collected: $($UserData.Count)"

# =========================
# Local Group Collection
# FIX: v1.0 stored Members as an array mixed with an error string - inconsistent type.
#      Now consistently stored as array; errors recorded in MemberEnumError field.
# =========================
Write-Host "[*] Collecting local groups..." -ForegroundColor Cyan
Write-Log "Enumerating local groups"

$Groups = Get-LocalGroup -ErrorAction SilentlyContinue

$GroupData = foreach ($Group in $Groups) {

    $MemberList  = @()
    $MemberError = $null

    try {
        $MemberList = @(Get-LocalGroupMember -Group $Group.Name -ErrorAction Stop |
            Select-Object -Property Name, ObjectClass, PrincipalSource, SID)
    } catch {
        $MemberError = $_.Exception.Message
        Write-Log "WARNING: Could not enumerate members of '$($Group.Name)': $_"
    }

    [PSCustomObject]@{
        Hostname         = $Hostname
        CollectionTime   = ([DateTime]::UtcNow).ToString("o")
        GroupName        = $Group.Name
        Description      = $Group.Description
        SID              = $Group.SID.Value                       # FIX: added group SID
        PrincipalSource  = $Group.PrincipalSource.ToString()
        MemberCount      = $MemberList.Count
        Members          = $MemberList
        MemberEnumError  = $MemberError
    }
}

Write-Log "Local groups collected: $($GroupData.Count)"

# =========================
# Hidden accounts
# Read from the account list itself, so a cleared Security log does not hide them.
# =========================
function Get-HiddenAccountFinding($Users, [string[]]$HiddenNames, [string[]]$AdminSids) {
    foreach ($u in @($Users | Where-Object { $_ })) {
        $name = "$($u.UserName)"; $why = @(); $strong = $false
        $admin = $AdminSids -contains "$($u.SID)"; $listed = $HiddenNames -contains $name
        # Windows 7 to 10 made HomeGroupUser$ itself, for home file sharing
        if ($name.EndsWith('$') -and ($name -ne 'HomeGroupUser$' -or $admin)) { $strong = $true; $why += 'its name ends in $, which leaves it out of the "net user" list' }
        if ($name -ne $name.Trim()) { $strong = $true; $why += 'its name begins or ends with a space, so it looks like another account' }
        if ($listed) { $why += 'a registry setting hides it from the sign-in screen'; if ($admin) { $strong = $true } }
        if (-not $why.Count) { continue }
        $on = if ($u.Enabled) { 'enabled' } else { 'disabled' }
        [PSCustomObject]@{
            RuleId = 'LU-HIDDEN'; Severity = $(if ($strong) { 'HIGH' } else { 'MEDIUM' }); Category = 'Local accounts'
            Title  = "Hidden user account: '$name'"
            Detail = "The account is $on$(if ($admin) { ' and is an administrator' }): $($why -join '; '). Password last set: $(if ($u.PasswordLastSet) { $u.PasswordLastSet } else { 'never' }). Last sign-in: $(if ($u.LastLogon) { $u.LastLogon } else { 'none recorded' }). SID $($u.SID)."
            MITRE  = @('T1564.002', 'T1136.001')
            FirstSeenUtc   = $(if ($u.PasswordLastSet) { ([DateTimeOffset]::Parse($u.PasswordLastSet, [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime.ToString('o') })
            Recommendation = 'Ask the owner of the computer who made this account. Some programs hide their own service account. If nobody knows it, disable it and check what it was used for.'
        }
    }
}
$HiddenKey   = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
$HiddenNames = @()
$k = Get-Item -LiteralPath $HiddenKey -ErrorAction SilentlyContinue
if ($k) { $HiddenNames = @($k.GetValueNames() | Where-Object { "$($k.GetValue($_))" -eq '0' }) }
$AdminSids = @($GroupData | Where-Object { $_.SID -eq 'S-1-5-32-544' } | ForEach-Object { $_.Members } | Where-Object { $_ } | ForEach-Object { "$($_.SID)" })
$Findings  = @(Get-HiddenAccountFinding $UserData $HiddenNames $AdminSids)
Write-Log "Hidden accounts: $($Findings.Count)"

# =========================
# Unified Evidence Schema
# =========================
$JsonFile = "$BasePath\Local_Users_Groups_${Hostname}_${Timestamp}.json"
$HashFile = "$JsonFile.hash.json"

$Evidence = [PSCustomObject]@{
    ChainOfCustody = [PSCustomObject]@{ CaseNumber=$CaseNum; Hostname=$Hostname; CollectedAt=([DateTime]::UtcNow).ToString("o"); ToolVersion=$Global:DFIR_ToolVersion }
    ArtifactType = "LocalUsersAndGroups"
    Hostname     = $Hostname
    CollectedAt  = ([DateTime]::UtcNow).ToString("o")
    ToolVersion=$Global:DFIR_ToolVersion
    UserCount    = $UserData.Count
    GroupCount   = $GroupData.Count
    Users        = @($UserData)
    Groups       = @($GroupData)
    HiddenFromSignIn = $HiddenNames
    Findings     = $Findings
}

$Evidence | ConvertTo-Json -Depth 6 |
    Out-File -FilePath $JsonFile -Encoding UTF8

Write-Log "Local users and groups exported to JSON"

# =========================
# Evidence Integrity
# =========================
$Hash = Get-FileHash -Path $JsonFile -Algorithm SHA256

[PSCustomObject]@{
    FileName  = $JsonFile
    Algorithm = $Hash.Algorithm
    Hash      = $Hash.Hash
    Generated = ([DateTime]::UtcNow).ToString("o")
} | ConvertTo-Json | Out-File -FilePath $HashFile -Encoding UTF8

Write-Log "SHA256 hash generated"

Write-Host "[+] Local users and groups collection completed" -ForegroundColor Green
Write-Host "    Users : $($UserData.Count) | Groups: $($GroupData.Count) | Hidden accounts: $($Findings.Count)"  -ForegroundColor Cyan
Write-Host "[+] JSON Output  : $JsonFile"  -ForegroundColor Green
Write-Host "[+] Hash Output  : $HashFile"  -ForegroundColor Green
Write-Host "[+] Execution Log: $LogFile"   -ForegroundColor Green

Write-Log "Script execution completed"
