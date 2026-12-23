<#
.SYNOPSIS
    Correlation-engine test: synthetic evidence with one attack chain per rule PLUS
    benign look-alikes that must NOT fire. Exit code = number of failed assertions.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("dfir_corr_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $tmp | Out-Null
$fail = 0
function Assert($name, [bool]$ok, $detail = '') {
    if ($ok) { Write-Host "  [PASS] $name" -ForegroundColor Green } else { Write-Host "  [FAIL] $name $detail" -ForegroundColor Red; $script:fail++ }
}
function Put($type, $obj) {
    $obj | Add-Member -NotePropertyName ArtifactType -NotePropertyValue $type -Force
    $obj | Add-Member -NotePropertyName ChainOfCustody -NotePropertyValue ([pscustomobject]@{ Hostname = 'TESTHOST'; ToolVersion = '1.1' }) -Force
    $obj | ConvertTo-Json -Depth 8 | Out-File (Join-Path $tmp "$type`_TESTHOST_20260101_000000.json") -Encoding UTF8
}
function P($procId, $name, $path, $ppid, $cmd, $sig = 'Valid', $owner = 'CORP\svc', $start = '2026-06-01T10:00:00Z') {
    [pscustomobject]@{ PID = $procId; ProcessName = $name; ExecutablePath = $path; ParentPID = $ppid; ParentName = $null; ParentIsStale = $false
                       CommandLine = $cmd; SignatureStatus = $sig; Signer = $null; Owner = $owner; StartTime = $start }
}
function E($id, $t, $data, $summary = '') { [pscustomobject]@{ EventID = $id; TimeCreated = $t; Summary = $summary; EventData = [pscustomobject]$data } }

# processes: attack chains + benign look-alikes
Put 'RunningProcesses' ([pscustomobject]@{ Data = @(
    (P 100 'w3wp'     'C:\Windows\System32\inetsrv\w3wp.exe' 4 'w3wp.exe -ap DefaultAppPool')
    (P 101 'cmd'      'C:\Windows\System32\cmd.exe' 100 'cmd /c whoami')                                          # C1 web shell
    (P 200 'WINWORD'  'C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE' 4 'winword invoice.docm' 'Valid' 'CORP\jdoe')
    (P 201 'powershell' 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' 200 'powershell -w hidden -enc AAA' 'Valid' 'CORP\jdoe')   # C1 + C2
    (P 300 'updater'  'C:\Users\jdoe\AppData\Roaming\upd\updater.exe' 4 'updater.exe' 'NotSigned' 'CORP\jdoe')  # C2 + C3 + C4
    (P 400 'explorer' 'C:\Windows\explorer.exe' 4 'explorer.exe' 'Valid' 'CORP\alice')
    (P 401 'cmd'      'C:\Windows\System32\cmd.exe' 400 'cmd.exe' 'Valid' 'CORP\alice')                             # benign: explorer->cmd
    (P 500 'svchost'  'C:\Windows\System32\svchost.exe' 4 'svchost -k netsvcs')                                   # benign: signed, private IP
    (P 600 'agent'    'C:\Program Files\Vendor\agent.exe' 4 'agent.exe')                                          # benign: persisted, signed, Program Files
    (P 700 'cmd'      'C:\Windows\System32\cmd.exe' 4 'cmd /c net user' 'Valid' 'CORP\bob' '2026-06-01T12:10:00Z') # C7 (after bob's RDP logon)
    (P 800 'Teams'    'C:\Users\jdoe\AppData\Local\Microsoft\Teams\current\Teams.exe' 4 'Teams.exe' 'Valid' 'CORP\jdoe') # benign: signed per-user app
) })
Put 'NetworkConnections' ([pscustomobject]@{ Data = @(
    [pscustomobject]@{ PID = 201; ProcessName = 'powershell'; ProcessPath = ''; RemoteAddress = '203.0.113.50'; RemotePort = 443; State = 'Established' }
    [pscustomobject]@{ PID = 300; ProcessName = 'updater';    ProcessPath = ''; RemoteAddress = '198.51.100.7'; RemotePort = 8080; State = 'Established' }
    [pscustomobject]@{ PID = 500; ProcessName = 'svchost';    ProcessPath = ''; RemoteAddress = '10.0.0.5';     RemotePort = 445; State = 'Established' }
    [pscustomobject]@{ PID = 600; ProcessName = 'agent';      ProcessPath = ''; RemoteAddress = '203.0.113.9';  RemotePort = 443; State = 'Established' }
    [pscustomobject]@{ PID = 800; ProcessName = 'Teams';      ProcessPath = ''; RemoteAddress = '52.112.0.10';  RemotePort = 443; State = 'Established' }
) })
Put 'RegistryRunKeys' ([pscustomobject]@{ Data = @(
    [pscustomobject]@{ RegistryPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; ValueName = 'upd'; Command = '"C:\Users\jdoe\AppData\Roaming\upd\updater.exe" /silent' }
) })
Put 'WindowsServices' ([pscustomobject]@{ Data = @(
    [pscustomobject]@{ ServiceName = 'VendorAgent'; BinaryPath = '"C:\Program Files\Vendor\agent.exe"'; ExecutablePath = 'C:\Program Files\Vendor\agent.exe'; SignatureStatus = 'Valid' }
) })
Put 'FileSystemArtifacts' ([pscustomobject]@{ ZoneIdentifiers = @(
    [pscustomobject]@{ FilePath = 'C:\Users\jdoe\AppData\Roaming\upd\updater.exe'; ZoneID = '3'; ZoneLabel = 'Internet'; ReferrerUrl = ''; HostUrl = 'https://evil.example/updater.exe' }
) })
$ev = @()
1..8 | ForEach-Object { $ev += E 4625 ("2026-06-01T09:0{0}:00Z" -f $_) @{ IpAddress = '203.0.113.66'; TargetUserName = "admin$_"; LogonType = '3' } }
$ev += E 4624 '2026-06-01T09:20:00Z' @{ IpAddress = '203.0.113.66'; TargetUserName = 'svc_backup'; LogonType = '3' } 'Logon CORP\svc_backup (type 3) from 203.0.113.66'   # C5
1..8 | ForEach-Object { $ev += E 4625 ("2026-06-01T08:0{0}:00Z" -f $_) @{ IpAddress = '10.1.1.1'; TargetUserName = 'carol'; LogonType = '3' } }  # benign: no success
$ev += E 4720 '2026-06-01T11:00:00Z' @{ TargetUserName = 'backdoor'; TargetSid = 'S-1-5-21-1-1009'; SubjectUserName = 'jdoe' } 'User Account Created: backdoor'
$ev += E 4732 '2026-06-01T11:05:00Z' @{ TargetUserName = 'Administrators'; MemberSid = 'S-1-5-21-1-1009'; SubjectUserName = 'jdoe' } 'added to Administrators'   # C6
$ev += E 4720 '2026-06-01T11:00:00Z' @{ TargetUserName = 'newhire'; TargetSid = 'S-1-5-21-1-1010'; SubjectUserName = 'hr' } 'User Account Created: newhire'
$ev += E 4732 '2026-06-01T11:05:00Z' @{ TargetUserName = 'Users'; MemberSid = 'S-1-5-21-1-1010'; SubjectUserName = 'hr' } 'added to Users'                    # benign
$ev += E 4624 '2026-06-01T12:00:00Z' @{ IpAddress = '10.9.9.9'; TargetUserName = 'bob'; LogonType = '10' } 'Logon CORP\bob (type 10 RemoteInteractive (RDP)) from 10.9.9.9'  # C7
Put 'SecurityEventLog' ([pscustomobject]@{ Data = $ev })

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Scripts\Reporting\Correlation_Engine.ps1') -EvidencePath $tmp *> $null
$out = Get-ChildItem $tmp -Filter 'Correlation_Findings_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
Assert 'engine wrote Correlation_Findings JSON' ($null -ne $out)
$f = if ($out) { @((Get-Content $out.FullName -Raw | ConvertFrom-Json).Findings) } else { @() }
function Has($rule, $pattern) { @($f | Where-Object { $_.RuleId -eq $rule -and "$($_.Title) $($_.Summary)" -match $pattern }).Count -gt 0 }

Assert 'C1 web shell: w3wp -> cmd (CRITICAL)'          (@($f | Where-Object { $_.RuleId -eq 'C1' -and $_.Title -match 'w3wp' -and $_.Severity -eq 'CRITICAL' }).Count -eq 1)
Assert 'C1 malicious doc: winword -> powershell'        (Has 'C1' 'winword.*powershell')
Assert 'C2 powershell to public IP'                     (Has 'C2' 'powershell.*203\.0\.113\.50')
Assert 'C2 user-writable unsigned updater to public IP' (Has 'C2' 'updater.*198\.51\.100\.7')
Assert 'C3 updater running AND persisted (Run key)'     (Has 'C3' 'updater')
Assert 'C4 downloaded updater running and persisted'    (@($f | Where-Object { $_.RuleId -eq 'C4' -and $_.Title -match 'running and persisted' -and $_.Severity -eq 'HIGH' }).Count -eq 1)
Assert 'C5 failed logons then success (public -> CRITICAL)' (@($f | Where-Object { $_.RuleId -eq 'C5' -and $_.Title -match '203\.0\.113\.66' -and $_.Severity -eq 'CRITICAL' }).Count -eq 1)
Assert 'C6 backdoor created + Administrators'           (Has 'C6' 'backdoor.*Administrators')
Assert 'C7 RDP logon by bob then cmd'                   (Has 'C7' 'bob.*cmd')
# benign look-alikes
Assert 'no finding for explorer -> cmd'                 (-not (@($f | Where-Object { $_.RuleId -eq 'C1' -and $_.Title -match 'explorer' }).Count))
Assert 'no finding for signed svchost on private IP'    (-not (Has 'C2' 'svchost'))
Assert 'no finding for signed per-user app (Teams in AppData) online' (-not (Has 'C2' 'teams'))
Assert 'no finding for signed Program Files agent'      (-not (@($f | Where-Object { "$($_.Title)" -match 'agent' }).Count))
Assert 'no finding for failures without success (10.1.1.1)' (-not (Has 'C5' '10\.1\.1\.1'))
Assert 'no finding for newhire added to Users'          (-not (Has 'C6' 'newhire'))
Assert 'every finding carries evidence records'         (@($f | Where-Object { @($_.Evidence).Count -lt 1 }).Count -eq 0)

# --- C8 on its own evidence: a full chain, and the same acts alone or days apart ---
function Prep([string]$name, $defender, $kills, $clears, $security = @()) {
    $script:tmp = Join-Path $base $name; New-Item -ItemType Directory -Force $tmp | Out-Null
    Put 'Defender_Scan_History' ([pscustomobject]@{ DefenderEvents = @($defender) })
    Put 'Backup_VSS_Deep' ([pscustomobject]@{ VSSDeletionCommands = @($kills) })
    Put 'AntiForensics' ([pscustomobject]@{ LogClearing = @($clears) })
    Put 'SecurityEventLog' ([pscustomobject]@{ Data = @($security) })
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Scripts\Reporting\Correlation_Engine.ps1') -EvidencePath $tmp *> $null
    $o = Get-ChildItem $tmp -Filter 'Correlation_Findings_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
    @((Get-Content $o.FullName -Raw | ConvertFrom-Json).Findings | Where-Object { $_.RuleId -eq 'C8' })
}
$base = $tmp
$off  = [pscustomobject]@{ EventID = 5001; TimeCreated = '2026-06-01T11:28:00+05:30'; Message = 'Real-time protection disabled' }   # 05:58 UTC
$tune = [pscustomobject]@{ EventID = 5007; TimeCreated = '2026-06-01T06:00:00Z'; Message = 'configuration changed' }
$kill = [pscustomobject]@{ EventID = 4688; TimeCreated = '2026-06-01T06:02:00Z'; CommandLine = '(backup delete command)'; SubjectUser = 'svc_x' }
$late = [pscustomobject]@{ EventID = 4688; TimeCreated = '2026-06-04T06:02:00Z'; CommandLine = '(backup delete command)'; SubjectUser = 'admin' }
$wipe = [pscustomobject]@{ EventID = 1102; TimeCreated = '2026-06-01T06:40:00Z'; Log = 'Security'; ClearedBy = 'CORP\svc_x' }
$sec  = @((E 4624 '2026-06-01T05:14:00Z' @{ IpAddress = '198.51.100.9'; TargetUserName = 'itadmin'; LogonType = '10' } 'Logon itadmin from 198.51.100.9'),
          (E 4720 '2026-06-01T05:21:00Z' @{ TargetUserName = 'svc_x'; TargetSid = 'S-1-5-21-1-1'; SubjectUserName = 'itadmin' } 'User Account Created: svc_x'))
$c8 = @(Prep 'full' $off $kill $wipe $sec)
Assert 'C8 Defender off + backups deleted + log cleared (CRITICAL, once)' ($c8.Count -eq 1 -and $c8[0].Severity -eq 'CRITICAL' -and $c8[0].FirstSeenUtc -like '2026-06-01T05:58*')
Assert 'C8 names the account, who made it, and the sign-in before it' ($c8[0].Summary -match 'svc_x.*created at 2026-06-01 05:21 UTC by itadmin.*itadmin from 198\.51\.100\.9')
Assert 'C8 is HIGH without deleted backups' (@(Prep 'nobackup' $off @() $wipe)[0].Severity -eq 'HIGH')
Assert 'no C8 for one of these alone' (-not @(Prep 'alone' @() @($kill, $late) @()).Count)
Assert 'no C8 for acts three days apart' (-not @(Prep 'apart' $off $late @()).Count)
Assert 'no C8 for a Defender setting change' (-not @(Prep 'tune' $tune $kill @()).Count)

# --- C9 to C12, each with a look-alike that must stay quiet ---
function Run([string]$name, [hashtable]$evidence, [string]$rule) {
    $script:tmp = Join-Path $base $name; New-Item -ItemType Directory -Force $tmp | Out-Null
    foreach ($k in $evidence.Keys) { Put $k ([pscustomobject]$evidence[$k]) }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Scripts\Reporting\Correlation_Engine.ps1') -EvidencePath $tmp *> $null
    $o = Get-ChildItem $tmp -Filter 'Correlation_Findings_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
    @((Get-Content $o.FullName -Raw | ConvertFrom-Json).Findings | Where-Object { $_.RuleId -eq $rule })
}
function Cmd($t, $text, $who = 'svc_x') { E 4688 $t @{ NewProcessName = 'C:\x.exe'; ParentProcessName = 'C:\y.exe'; CommandLine = $text; SubjectUserName = $who } }
$sam = 'reg save HK' + 'LM\SAM C:\Users\Public\s.hiv'
$dump = 'procdump64.exe -ma ls' + 'ass.exe C:\Users\Public\o.dmp'
$x = @(Run 'cred' @{ SecurityEventLog = @{ Data = @((Cmd '2026-06-01T06:00:00Z' $dump), (Cmd '2026-06-01T06:05:00Z' $sam)) }
                    ProgramHistory = @{ FileChanges = @([pscustomobject]@{ TimeUtc = '2026-06-01T06:00:09Z'; Path = 'C:\Users\Public\lsass.dmp'; What = 'created' }) } } 'C9')
Assert 'C9 password theft: commands and file (CRITICAL, once, first time, account)' ($x.Count -eq 1 -and $x[0].Severity -eq 'CRITICAL' -and $x[0].FirstSeenUtc -like '2026-06-01T06:00:00*' -and $x[0].Summary -match 'svc_x' -and @($x[0].MITRE) -contains 'T1003.001' -and @($x[0].MITRE) -contains 'T1003.002')
$x = @(Run 'credown' @{ SecurityEventLog = @{ Data = @((Cmd '2026-06-01T06:00:00Z' 'reg save HKLM\SOFTWARE D:\bk.hiv'), (Cmd '2026-06-01T06:05:00Z' ('reg save HK' + 'LM\SAM "D:\case\RegistryHives_A_1\SAM" /y')), (Cmd '2026-06-01T06:06:00Z' 'procdump -ma notepad.exe')) }
                       RegistryHiveExport = @{ Data = @([pscustomobject]@{ OutputFile = 'D:\case\RegistryHives_A_1\SAM' }) }
                       ProgramHistory = @{ ProgramFiles = @([pscustomobject]@{ Path = 'C:\Windows\NTDS\ntds.dit'; CreatedUtc = '2026-06-01T06:00:09Z' }) } } 'C9')
Assert 'no C9 for the toolkit''s own registry copy, a normal backup, or the real domain database' (-not $x.Count)

$x = @(Run 'latout' @{ SecurityEventLog = @{ Data = @((Cmd '2026-06-01T07:00:00Z' 'PsExec64.exe -accepteula \\FILES01 -s cmd'), (Cmd '2026-06-01T07:05:00Z' 'wmic /node:DC01 process call create x.exe')) } } 'C10')
Assert 'C10 out: names both machines (HIGH)' ($x.Count -eq 1 -and $x[0].Severity -eq 'HIGH' -and $x[0].Summary -match 'DC01, FILES01')
$svc = [pscustomobject]@{ TimeCreated = '2026-06-01T07:10:05Z'; EventID = 7045; Message = 'A service was installed in the system. Service Name: PSEXESVC Service File Name: %SystemRoot%\PSEXESVC.exe' }
$x = @(Run 'latin' @{ SecurityEventLog = @{ Data = @((E 4624 '2026-06-01T07:10:01Z' @{ IpAddress = '10.20.0.17'; TargetUserName = 'itadmin'; LogonType = '3' } 'Logon itadmin (type 3) from 10.20.0.17')) }
                     SystemApplicationEventLog = @{ EventGroups = [pscustomobject]@{ System = @($svc) } } } 'C10')
Assert 'C10 in: names the account and the machine it came from' ($x.Count -eq 1 -and $x[0].Title -match 'itadmin from 10\.20\.0\.17')
$svc2 = [pscustomobject]@{ TimeCreated = '2026-06-01T07:10:05Z'; EventID = 7045; Message = 'Service Name: Printer Helper Service File Name: C:\Program Files\P\p.exe' }
$x = @(Run 'latno' @{ SecurityEventLog = @{ Data = @((Cmd '2026-06-01T07:00:00Z' 'sc query spooler'), (Cmd '2026-06-01T07:00:00Z' 'net use Z: \\files01\team'), (Cmd '2026-06-01T07:01:00Z' 'schtasks /query')) }
                     SystemApplicationEventLog = @{ EventGroups = [pscustomobject]@{ System = @($svc2) } } } 'C10')
Assert 'no C10 for a team share, a normal service, a task list' (-not $x.Count)

$big = [pscustomobject]@{ Program = 'C:\Users\meena\AppData\Roaming\rc\up.exe'; User = 'CORP\svc_x'; BytesSent = 5GB; BusiestDay = '2026-06-01'; BytesSentBusiestDay = 4GB; Signature = 'NotSigned' }
$ok1 = [pscustomobject]@{ Program = 'C:\Users\meena\AppData\Local\Teams\Teams.exe'; User = 'CORP\meena'; BytesSent = 5GB; BusiestDay = '2026-06-01'; BytesSentBusiestDay = 4GB; Signature = 'Valid' }
$ok2 = [pscustomobject]@{ Program = 'C:\Program Files\Backup\b.exe'; User = 'S-1-5-18'; BytesSent = 90GB; BusiestDay = '2026-06-01'; BytesSentBusiestDay = 9GB; Signature = 'Valid' }
$x = @(Run 'theft' @{ SecurityEventLog = @{ Data = @((Cmd '2026-06-01T05:40:00Z' '7z.exe a -pS3cret C:\Users\Public\f.7z D:\Finance')) }; ProgramHistory = @{ NetworkUse = @($ok2, $big, $ok1) } } 'C11')
Assert 'C11 packed with a password + large upload (CRITICAL, says how much)' ($x.Count -eq 1 -and $x[0].Severity -eq 'CRITICAL' -and $x[0].Summary -match 'sent 4096 MB on 2026-06-01' -and @($x[0].Evidence).Count -eq 2) ($x | ConvertTo-Json -Depth 5)
$x = @(Run 'theftno' @{ SecurityEventLog = @{ Data = @((Cmd '2026-06-01T05:40:00Z' '7z.exe a C:\b.7z D:\Docs'), (Cmd '2026-06-01T05:40:00Z' 'curl https://example.com/a.zip -o a.zip')) }; ProgramHistory = @{ NetworkUse = @($ok1, $ok2) } } 'C11')
Assert 'no C11 for signed programs, a plain archive, a download' (-not $x.Count)

$ren = [pscustomobject]@{ Drive = 'C:'; Extension = '.locked'; Files = 4120; Folders = 61; KindsOfFile = 14; FirstUtc = '2026-06-01T06:10:00Z'; LastUtc = '2026-06-01T06:29:00Z'; Example = 'C:\Users\m\a.xlsx.locked'; NoteName = 'READ_ME.txt'; NoteFolders = 60 }
$bak = [pscustomobject]@{ Drive = 'C:'; Extension = '.bak'; Files = 900; Folders = 9; KindsOfFile = 9; FirstUtc = '2026-06-01T06:10:00Z'; LastUtc = '2026-06-01T06:29:00Z'; Example = 'C:\a.xml.bak'; NoteName = $null }
$one = [pscustomobject]@{ Drive = 'C:'; Extension = '.done'; Files = 900; Folders = 2; KindsOfFile = 1; FirstUtc = '2026-06-01T06:10:00Z'; LastUtc = '2026-06-01T06:29:00Z'; Example = 'C:\1.csv.done'; NoteName = $null }
$x = @(Run 'enc' @{ ProgramHistory = @{ MassRenames = @($ren, $bak, $one) } } 'C12')
Assert 'C12 mass encryption with a note (CRITICAL); backup and batch renames stay quiet' ($x.Count -eq 1 -and $x[0].Severity -eq 'CRITICAL' -and $x[0].Title -match '4120.*\.locked.*READ_ME')
$tmp = $base

Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ("  correlation: {0} finding(s), {1}" -f $f.Count, $(if ($fail) { "$fail FAILED" } else { 'all assertions passed' })) -ForegroundColor ($(if ($fail) { 'Red' } else { 'Green' }))
exit $fail
