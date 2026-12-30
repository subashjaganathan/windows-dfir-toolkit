#Requires -Version 5.1
<#
.SYNOPSIS
    Opens the encrypted file with passwords and keys (Sensitive_Files_*.tar.enc) on the analysis computer.
.DESCRIPTION
    Writes a normal .tar file beside it, or to -OutFile. Use an encrypted disk for the result and delete
    it after the case. The same on any computer with OpenSSL:
      openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -in FILE.tar.enc -out FILE.tar
.EXAMPLE
    .\Open-SensitiveFiles.ps1 E:\Evidence\CASE1\Sensitive_Files_PC1_20260101_120000.tar.enc
#>
param([Parameter(Mandatory)][string]$Path, [string]$OutFile = '')
$ErrorActionPreference = 'Stop'
$Path = (Get-Item -LiteralPath $Path).FullName
if (-not $OutFile) { $OutFile = $Path -replace '\.enc$', '' }
if ($OutFile -eq $Path) { throw 'Give another name with -OutFile.' }
if (-not ('HawkRaw.SealedTar' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot '..\Scripts\Infrastructure\DFIR_Raw.cs') }
$Password = if ($env:DFIR_SECRETS_PASSWORD) { $env:DFIR_SECRETS_PASSWORD } else { (New-Object Management.Automation.PSCredential('x', (Read-Host 'Password' -AsSecureString))).GetNetworkCredential().Password }
$OutFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
try { [HawkRaw.SealedTar]::Open($Path, $OutFile, $Password) }
catch { Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue; throw "It could not be opened. The password is wrong or the file is damaged. ($($_.Exception.GetBaseException().Message))" }
Write-Host "[+] Opened: $OutFile. List it with: tar -tvf `"$OutFile`"" -ForegroundColor Green
