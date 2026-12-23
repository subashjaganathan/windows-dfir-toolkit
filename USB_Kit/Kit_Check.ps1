# Shared by Start-Hawk.ps1 (on the stick) and Check-UsbKit.ps1 (on your own PC).
# Compares every file of the kit with KIT-MANIFEST.sha256. Files are only read, never opened or run.
Set-StrictMode -Version 2.0

function Get-KitFile([string]$Root) {
    # All files under Root as relative path + full path. Links and mount points are reported, not followed.
    $Root = $Root.TrimEnd('\')
    $Stack = New-Object System.Collections.Generic.Stack[string]
    $Stack.Push($Root + '\')
    while ($Stack.Count) {
        $Dir = $Stack.Pop()
        try { $Items = @((New-Object IO.DirectoryInfo $Dir).GetFileSystemInfos()) }
        catch {
            [PSCustomObject]@{ Rel = $Dir.Substring($Root.Length + 1).Replace('\', '/'); Full = $Dir; Kind = 'Unreadable' }
            continue
        }
        foreach ($I in $Items) {
            $Rel = $I.FullName.Substring($Root.Length + 1).Replace('\', '/')
            if ($I.Attributes -band [IO.FileAttributes]::ReparsePoint) { [PSCustomObject]@{ Rel = $Rel; Full = $I.FullName; Kind = 'Link' }; continue }
            if ($I -is [IO.DirectoryInfo]) {
                if ($Rel -eq 'Evidence') { continue }                       # looked at separately
                if ($Rel -eq 'System Volume Information') { continue }      # Windows makes this on every drive
                $Stack.Push($I.FullName)
            } else { [PSCustomObject]@{ Rel = $Rel; Full = $I.FullName; Kind = 'File' } }
        }
    }
}

function Get-Sha256([string]$Path) {
    $S = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try { $H = [Security.Cryptography.SHA256]::Create(); ([BitConverter]::ToString($H.ComputeHash($S)) -replace '-').ToLowerInvariant() } finally { $S.Dispose() }
}

function Test-Kit([string]$Root) {
    $Root = $Root.TrimEnd('\')
    $ManifestPath = "$Root\KIT-MANIFEST.sha256"
    $R = [PSCustomObject]@{ KitId = ''; Checked = 0; Changed = @(); Missing = @(); Added = @(); Ok = $false }
    if (-not (Test-Path -LiteralPath $ManifestPath)) { $R.Missing = @('KIT-MANIFEST.sha256'); return $R }
    $R.KitId = Get-Sha256 $ManifestPath
    $Want = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($L in [IO.File]::ReadAllLines($ManifestPath)) { if ($L -match '^([0-9a-f]{64})  (.+)$') { $Want[$Matches[2]] = $Matches[1] } }
    $Changed = @(); $Added = @(); $Seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($F in Get-KitFile $Root) {
        if ($F.Rel -eq 'KIT-MANIFEST.sha256' -or $F.Rel -eq 'HAWK-EVIDENCE.txt') { continue }
        if ($F.Kind -ne 'File' -or -not $Want.ContainsKey($F.Rel)) { $Added += $F.Rel; continue }
        [void]$Seen.Add($F.Rel); $R.Checked++
        try { $H = Get-Sha256 $F.Full } catch { $H = 'unreadable' }
        if ($H -ne $Want[$F.Rel]) { $Changed += $F.Rel }
    }
    $R.Changed = $Changed; $R.Added = $Added
    $R.Missing = @($Want.Keys | Where-Object { -not $Seen.Contains($_) })
    $R.Ok = $Want.Count -gt 0 -and -not ($R.Changed.Count + $R.Added.Count + $R.Missing.Count)
    $R
}

function Show-KitResult($R) {
    foreach ($Pair in @('Changed', 'CHANGED'), @('Missing', 'MISSING'), @('Added', 'ADDED  ')) {
        $List = @($R.($Pair[0]))
        $List | Select-Object -First 15 | ForEach-Object { Write-Host "    $($Pair[1])  $_" -ForegroundColor Red }
        if ($List.Count -gt 15) { Write-Host "    ... and $($List.Count - 15) more" -ForegroundColor Red }
    }
}
