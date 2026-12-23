<#
.SYNOPSIS
    Activity_Traces.ps1 against planted files and the live system: what was planted must be
    found with the right path and time, and ordinary items must stay quiet. Changes nothing
    outside its own folder.
    Exit code = number of failed assertions.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'
$Root = Resolve-Path (Join-Path $PSScriptRoot '..')
$fail = 0
function Assert($name, [bool]$cond, $detail = '') {
    if ($cond) { Write-Host "  [PASS] $name" -ForegroundColor Green } else { Write-Host "  [FAIL] $name $detail" -ForegroundColor Red; $script:fail++ }
}
$work = Join-Path ([IO.Path]::GetTempPath()) ('dfir_act_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $work | Out-Null
$script = Join-Path $Root 'Scripts\FileSystem_Advanced\Activity_Traces.ps1'
try {
    # The two readers, taken from the script itself, against records with known content
    $ast = [Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$null)
    foreach ($f in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Read-RecycleRecord', 'ConvertFrom-SystemTime' }, $true)) { . ([scriptblock]::Create($f.Extent.Text)) }
    $t = [DateTime]::new(2026, 12, 1, 9, 30, 0, [DateTimeKind]::Utc)
    $path = 'C:\Users\Public\' + [char]0x0B85 + ' tool.exe'
    $head = [BitConverter]::GetBytes([long]2) + [BitConverter]::GetBytes([long]12345) + [BitConverter]::GetBytes($t.ToFileTimeUtc())
    [IO.File]::WriteAllBytes("$work\v2", [byte[]]($head + [BitConverter]::GetBytes([int]($path.Length + 1)) + [Text.Encoding]::Unicode.GetBytes($path + "`0")))
    $r = Read-RecycleRecord "$work\v2"
    Assert 'Recycle Bin record, Windows 10 and later' ($r.Path -ceq $path -and $r.Size -eq 12345 -and $r.DeletedUtc -like '2026-12-01T09:30:00*') "$r"
    $old = New-Object byte[] 520; $p = [Text.Encoding]::Unicode.GetBytes('D:\old.doc'); [Array]::Copy($p, $old, $p.Length)
    [IO.File]::WriteAllBytes("$work\v1", [byte[]]([BitConverter]::GetBytes([long]1) + $head[8..23] + $old))
    Assert 'Recycle Bin record, Windows 7 and 8' ((Read-RecycleRecord "$work\v1").Path -ceq 'D:\old.doc')
    $bad = 0
    foreach ($b in @(, [byte[]]@()), (, [byte[]](1..27)), (, [byte[]]($head + [byte[]](255, 255, 255, 127))), (, [byte[]]($head + [byte[]](255, 255, 255, 255) + [byte[]](1..40)))) {
        [IO.File]::WriteAllBytes("$work\bad", [byte[]]$b[0])
        try { if (Read-RecycleRecord "$work\bad") { $bad++ } } catch { $bad++ }
    }
    Assert 'damaged Recycle Bin records are skipped' ($bad -eq 0) "($bad)"
    $local = [DateTime]::new(2026, 12, 1, 9, 30, 5, [DateTimeKind]::Local)
    $st = [byte[]](@(2026, 12, 2, 1, 9, 30, 5, 0) | ForEach-Object { [BitConverter]::GetBytes([uint16]$_) })
    Assert 'network time: local time becomes UTC' ((ConvertFrom-SystemTime $st) -eq $local.ToUniversalTime().ToString('o')) (ConvertFrom-SystemTime $st)
    Assert 'network time: an empty value gives nothing' (-not (ConvertFrom-SystemTime (New-Object byte[] 16)))

    # A real run
    $env:DFIR_OUTPUT = "$work\out"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script *> "$work\run.txt"
    $env:DFIR_OUTPUT = $null
    $j = Get-ChildItem "$work\out" -Filter 'Activity_Traces_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
    Assert 'real run wrote its evidence' ($null -ne $j) (Get-Content "$work\run.txt" -Raw)
    $raw = Get-Content $j.FullName -Raw; $d = $raw | ConvertFrom-Json
    Assert 'every source reports read or the reason why not' (@($d.Sources).Count -ge 13 -and -not @($d.Sources | Where-Object { -not $_.Read -and -not $_.Note }))
    Assert 'no empty values written as {}' (-not $raw.Contains(':{}'))
    $want = @(Get-NetRoute | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } | ForEach-Object NextHop | Sort-Object -Unique)
    $got  = @($d.Routes | Where-Object { $_.To -eq '0.0.0.0/0' } | ForEach-Object Via | Sort-Object -Unique)
    Assert 'default route is the one Windows reports' (($want -join ',') -eq ($got -join ',')) "($($got -join ',') / $($want -join ','))"
    Assert 'clock: minutes from UTC are right' ($d.Clock.MinutesFromUtc -eq [TimeZoneInfo]::Local.GetUtcOffset([DateTime]::Now).TotalMinutes) "($($d.Clock.MinutesFromUtc))"
    Assert 'hash file matches' ((Get-Content "$($j.FullName).hash.json" -Raw | ConvertFrom-Json).Hash -eq (Get-FileHash $j.FullName).Hash)
} catch { Assert 'test ran to the end' $false "$_ $($_.ScriptStackTrace)" }
finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host "  activity traces: $(if ($fail) { "$fail FAILED" } else { 'all checks passed' })" -ForegroundColor $(if ($fail) { 'Red' } else { 'Green' })
exit $fail
