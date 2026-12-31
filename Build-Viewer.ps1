#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the viewer of a finished collection: OPEN-RESULT.html, to look at everything that was collected.

.DESCRIPTION
    The collection does this by itself at its end. Run it on your own computer when the collection ran with
    -NoViewer, or to see more days of file times in the timeline.

    The evidence is only read. The page and its folder Hawk_View belong together. It opens in Edge, Chrome,
    Firefox or Safari without internet, server or installation.

.EXAMPLE
    .\Build-Viewer.ps1 D:\Evidence\CASE-1_PC1_20261231T100000Z

.EXAMPLE
    .\Build-Viewer.ps1 D:\Evidence\CASE-1_PC1_20261231T100000Z -OutputPath D:\Work\PC1 -Days 90
#>
param(
    [Parameter(Mandatory, Position = 0)][string]$Path,
    [string]$OutputPath = '',
    [ValidateRange(1, 3650)][int]$Days = 30
)
$ErrorActionPreference = 'Stop'
try {
    $Root = (Resolve-Path -LiteralPath $Path).ProviderPath
    $Target = if ($OutputPath) { (New-Item -ItemType Directory -Path $OutputPath -Force).FullName } else { $Root }
    $Folder = Join-Path $Target 'Hawk_View'
    $Page = Join-Path $PSScriptRoot 'Tools\hawk_view.html'
    if (-not (Test-Path -LiteralPath $Page)) { throw 'Tools\hawk_view.html is missing. Use a complete copy of the toolkit.' }
    if (Test-Path -LiteralPath $Folder) {
        $Other = @(Get-ChildItem -LiteralPath $Folder -Force | Where-Object { $_.Name -notmatch '^(index|p|t\d+|a\d+_\d+)\.hawk$|^hawk-view-' })
        if ($Other.Count) { throw "$Folder holds files of something else. Nothing was changed." }
        Remove-Item -LiteralPath $Folder -Recurse -Force
    }
    try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch {}
    Add-Type -Path (Join-Path $PSScriptRoot 'Scripts\Infrastructure\DFIR_View.cs') -ReferencedAssemblies System, System.Core, System.Xml, System.Web.Extensions
    $Clock = [Diagnostics.Stopwatch]::StartNew()
    try { [HawkView.View]::Build($Root, $Folder, $Days, [Action[string]] { param($t) Write-Host "    $t" }) }
    catch { if (Test-Path -LiteralPath $Folder) { Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue }; throw }
    Copy-Item -LiteralPath $Page -Destination (Join-Path $Target 'OPEN-RESULT.html') -Force
    Write-Host "    Ready in $([int]$Clock.Elapsed.TotalSeconds) seconds: $(Join-Path $Target 'OPEN-RESULT.html')"
    exit 0
} catch {
    $E = $_.Exception; while ($E.InnerException) { $E = $E.InnerException }
    Write-Host "[!] The viewer was not built: $($E.Message)" -ForegroundColor Red
    exit 1
}
