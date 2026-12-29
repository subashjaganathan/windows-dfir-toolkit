<#
.SYNOPSIS
    Community log rules: known attack events are found, ordinary events are not, the event logs of
    this machine are read completely, and the C# and Python versions give the same matches.
    Exit code = number of failed assertions.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$fail = 0
function Assert($name, [bool]$cond, $detail = '') {
    if ($cond) { Write-Host "  [PASS] $name" -ForegroundColor Green } else { Write-Host "  [FAIL] $name $detail" -ForegroundColor Red; $script:fail++ }
}
$work = Join-Path ([IO.Path]::GetTempPath()) ('dfir_log_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $work | Out-Null
$sec = 'Microsoft-Windows-Security-Auditing'; $sys = 'Microsoft-Windows-Sysmon'; $sysLog = 'Microsoft-Windows-Sysmon/Operational'
$n = 0
function New-EventXml([string]$Provider, [string]$Channel, [int]$Id, [hashtable]$Data, [string]$Time = '2026-12-01T10:00:00.0000000Z', [string]$Computer = 'PC1') {
    $script:n++
    $d = foreach ($k in $Data.Keys) { "<Data Name='$k'>$([Security.SecurityElement]::Escape("$($Data[$k])"))</Data>" }
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='$Provider'/><EventID>$Id</EventID><TimeCreated SystemTime='$Time'/><EventRecordID>$($script:n)</EventRecordID><Channel>$Channel</Channel><Computer>$Computer</Computer></System><EventData>$($d -join '')</EventData></Event>"
}
try {
    Add-Type -Path (Join-Path $Root 'Scripts\Infrastructure\DFIR_LogRules.cs') -ReferencedAssemblies System, System.Core, System.Xml, System.Web.Extensions -ErrorAction Stop
    $rules = New-Object HawkLogs.RuleSet (Join-Path $Root 'Tools\hawk_rules.json.gz'), 'low'
    Assert 'at least 2,500 Windows rules load' ($rules.Count -ge 2500) "($($rules.Count))"

    $attack = @(
        New-EventXml $sys $sysLog 1 @{ Image = 'C:\Windows\System32\vssadmin.exe'; OriginalFileName = 'VSSADMIN.EXE'; CommandLine = 'vssadmin.exe delete shadows /all /quiet'; ParentImage = 'C:\Windows\System32\cmd.exe'; User = 'PC1\a' }
        New-EventXml $sec 'Security' 4688 @{ NewProcessName = 'C:\Windows\System32\vssadmin.exe'; CommandLine = 'vssadmin delete shadows /all'; ParentProcessName = 'C:\Windows\System32\cmd.exe'; SubjectUserName = 'a'; SubjectDomainName = 'PC2'; NewProcessId = '0x10'; ProcessId = '0x20'; MandatoryLabel = 'S-1-16-12288' } '2026-12-01T10:05:00.0000000Z' 'PC2'
        New-EventXml 'Microsoft-Windows-Eventlog' 'Security' 1102 @{ SubjectUserName = 'a' } '2026-12-01T10:10:00.0000000Z'
        New-EventXml 'Service Control Manager' 'System' 7045 @{ ServiceName = 'x'; ImagePath = '%COMSPEC% /c echo x > \\.\pipe\x'; ServiceType = 'user mode service'; StartType = 'demand start'; AccountName = 'LocalSystem' } '2026-12-01T10:20:00.0000000Z'
    )
    $quiet = @(
        New-EventXml $sys $sysLog 1 @{ Image = 'C:\Windows\System32\notepad.exe'; CommandLine = 'notepad.exe C:\Users\a\notes.txt'; ParentImage = 'C:\Windows\explorer.exe'; User = 'PC1\a' }
        New-EventXml $sec 'Security' 4624 @{ TargetUserName = 'a'; LogonType = '2'; IpAddress = '127.0.0.1'; LogonProcessName = 'User32 '; AuthenticationPackageName = 'Negotiate' }
        New-EventXml 'Service Control Manager' 'System' 7036 @{ param1 = 'Windows Update'; param2 = 'running' }
        '<Event><broken'
    )
    $h = New-Object HawkLogs.Hunt $rules, ''
    $h.RunXml('attack.evtx', [string[]]$attack)
    $t = @($h.Hits | ForEach-Object { "$($_.Computer)|$($_.Rule.Title)" })
    foreach ($pc in 'PC1', 'PC2') { Assert "backup deletion found on $pc (Sysmon and Security log)" (@($t | Where-Object { $_ -like "$pc|*Shadow Cop*" }).Count -ge 1) ($t -join '; ') }
    Assert 'cleared log found' (@($t | Where-Object { $_ -like '*Eventlog Cleared*' }).Count -ge 1) ($t -join '; ')
    Assert 'service that starts a shell found' (@($t | Where-Object { $_ -like '*Service*' }).Count -ge 1) ($t -join '; ')
    Assert 'time of the event is kept' (@($h.Hits | Where-Object { $_.Rule.Title -like '*Eventlog Cleared*' })[0].First -eq '2026-12-01T10:10:00.0000000Z')
    $q = New-Object HawkLogs.Hunt $rules, ''
    $q.RunXml('quiet.evtx', [string[]]$quiet)
    Assert 'ordinary events match nothing' (-not @($q.Hits).Count) (@($q.Hits | ForEach-Object { $_.Rule.Title }) -join '; ')
    Assert 'a damaged record is counted, not hidden' ("$($q.Problems)" -match '1 damaged') "$($q.Problems)"
    $long = 'function Get-X { ' + ('$a = 1; ' * 40) + ' vssadmin delete shadows }'
    $own = New-Object HawkLogs.Hunt $rules, "before $long after"
    $own.RunXml('own.evtx', [string[]]@(New-EventXml 'Microsoft-Windows-PowerShell' 'Microsoft-Windows-PowerShell/Operational' 4104 @{ ScriptBlockText = $long }))
    Assert 'the toolkit does not report its own scripts' ($own.OwnBlocks -eq 1 -and -not @($own.Hits).Count)

    # Real logs: every record read, same matches in both versions
    New-Item -ItemType Directory "$work\evtx" | Out-Null
    & wevtutil.exe epl System "$work\evtx\System.evtx" 2>$null
    & wevtutil.exe epl Application "$work\evtx\Application.evtx" 2>$null
    if (-not (Test-Path "$work\evtx\System.evtx")) { Write-Host '  [SKIP] this account may not copy event logs' -ForegroundColor Yellow }
    else {
        $env:DFIR_OUTPUT = "$work\out"
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Scripts\ThreatHunting\Log_Rules.ps1') -LogPath "$work\evtx" *> "$work\run.txt"
        $env:DFIR_OUTPUT = $null
        $docs = @(Get-ChildItem "$work\out" -Recurse -Filter 'Log_Rules_*.json' | Where-Object { $_.Name -notlike '*.hash.json' })
        Assert 'real run wrote its evidence' ($docs.Count -ge 1) (Get-Content "$work\run.txt" -Raw)
        $read = 0; $mine = @{}
        foreach ($f in $docs) {
            $d = Get-Content $f.FullName -Raw | ConvertFrom-Json; $read += $d.EventsRead
            foreach ($r in @($d.Findings | Where-Object { $_.SigmaId })) { $mine["$($d.ChainOfCustody.Hostname)|$($r.SigmaId)"] = $r.Count }
            Assert "hash file matches ($($f.Directory.Name))" ((Get-Content "$($f.FullName).hash.json" -Raw | ConvertFrom-Json).Hash -eq (Get-FileHash $f.FullName).Hash)
        }
        $want = 0; foreach ($f in Get-ChildItem "$work\evtx") { $want += (Get-WinEvent -Path $f.FullName -ErrorAction SilentlyContinue | Measure-Object).Count }
        Assert 'every record was read' ($read -eq $want) "($read of $want)"
        $py = Get-Command py.exe, python.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($py) {
            & $py.Source -I (Join-Path $Root 'Tools\hawk_core.py') logs "$work\evtx" -o "$work\py" *> "$work\py.txt"
            $theirs = @{}
            foreach ($f in Get-ChildItem "$work\py" -Recurse -Filter *.json) {
                $d = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json
                foreach ($r in @($d.Findings | Where-Object { $_.SigmaId })) { $theirs["$($d.ChainOfCustody.Hostname)|$($r.SigmaId)"] = $r.Count }
            }
            $diff = @(@($mine.Keys) + @($theirs.Keys) | Sort-Object -Unique | Where-Object { $mine[$_] -ne $theirs[$_] })
            Assert "Python and C# give the same matches ($($mine.Count))" (-not $diff.Count) ($diff -join '; ')
        } else { Write-Host '  [SKIP] comparison with the Python version: no Python here' -ForegroundColor Yellow }
    }
    [IO.File]::WriteAllText("$work\evtx\bad.evtx", 'not a log')
    $b = New-Object HawkLogs.Hunt $rules, ''; $b.Run([string[]]@("$work\evtx\bad.evtx"), 1)
    Assert 'a file that is not a log is named as a problem' (@($b.Problems).Count -eq 1 -and -not $b.Files.Count) "$($b.Problems)"
} catch { Assert 'test ran to the end' $false "$_ $($_.ScriptStackTrace)" }
finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host "  log rules: $(if ($fail) { "$fail FAILED" } else { 'all checks passed' })" -ForegroundColor $(if ($fail) { 'Red' } else { 'Green' })
exit $fail
