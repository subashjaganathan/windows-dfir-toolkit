<#
.SYNOPSIS
    REAL end-to-end collection on this host - requires Administrator.
    Runs in CI on GitHub's Windows runners (which are elevated); locally it skips
    unless run from an elevated prompt.

      1. Script path: Run_IR_Collection.ps1 -Phase EventLogs and -Phase Registry for
         real (Security .evtx, registry hives), move the evidence, Verify-Evidence.
      2. Exe path: Build-Exe.ps1, run dist\HawkWindowsCollector.exe non-interactively
         with an -OutputPath containing spaces; exit code, manifest, verification.
      3. Constrained Language Mode: orchestrator must refuse with exit 4.
    Exit code = number of failed assertions.
#>
[CmdletBinding()]
param([string]$ResultPath)   # optional: write the results here, and the run logs beside it when something fails
$ErrorActionPreference = 'Continue'
$Root = Resolve-Path (Join-Path $PSScriptRoot '..')

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
if (-not $isAdmin) {
    if ($env:CI) { Write-Host '[FAIL] CI runner is not elevated' -ForegroundColor Red; exit 1 }
    Write-Host '[SKIP] Test-ElevatedCollection needs an elevated prompt (runs in CI).' -ForegroundColor Yellow; exit 0
}

$fail = 0
function Assert($name, [bool]$cond, $detail = '') {
    if ($cond) { Write-Host "  [PASS] $name" -ForegroundColor Green }
    else { Write-Host "  [FAIL] $name $detail" -ForegroundColor Red; $script:fail++ }
}
function Get-Manifest($dir) {
    Get-ChildItem $dir -Filter 'Evidence_Manifest_*.json' -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
}
function Test-Verify($manifest) {
    $o = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Scripts\Reporting\Verify-Evidence.ps1') -ManifestPath $manifest 2>&1 | Out-String
    @{ Ok = ($LASTEXITCODE -eq 0 -and $o -match 'RESULT: VERIFIED'); Out = $o }
}

$work = Join-Path ([IO.Path]::GetPathRoot("$Root")) ("tk_elev_" + [guid]::NewGuid().ToString('N').Substring(0, 6))
$sid  = 'S-1-5-21-1111111111-2222222222-3333333333-5150'   # made-up account for test 1b
$pl   = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
function Clear-TestTraces {
    # Only things this test makes: its made-up account, its loaded copy, its own folders.
    if (Test-Path 'Registry::HKEY_USERS\HawkVictim') { [GC]::Collect(); & reg.exe unload HKU\HawkVictim *> $null }
    if (Test-Path $pl) { Remove-Item $pl -Recurse -Force -ErrorAction SilentlyContinue }
    Get-ChildItem ([IO.Path]::GetPathRoot("$Root")) -Directory -Filter 'tk_elev_*' -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^tk_elev_[0-9a-f]{6}$' } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}
Clear-TestTraces   # left by a run that was closed half way
if ($ResultPath) { Start-Transcript -Path $ResultPath -Force | Out-Null }
New-Item -ItemType Directory -Force $work | Out-Null
# It will hold copies of password hives and logs: administrators and the system only.
& icacls.exe $work /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
Assert 'work folder closed to ordinary users' ($LASTEXITCODE -eq 0 -and -not @((Get-Acl $work).Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-32-544', 'S-1-5-18' }).Count)
$runner = Join-Path $Root 'Run_IR_Collection.ps1'
$shadowsBefore = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue | ForEach-Object ID)
try {

# --- 1. script path ------------------------------------------------------------------
foreach ($phase in 'EventLogs', 'Registry', 'FileSystem_Advanced', 'Execution', 'Network', 'Activity_Traces', 'Raw_Artifacts') {
    Write-Host "`n=== 1. Run_IR_Collection.ps1 -Phase $phase (elevated, real) ===" -ForegroundColor Cyan
    $out = Join-Path $work "out_$phase"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runner -OutputPath $out -Phase $phase *> (Join-Path $work "$phase.log")
    $rc = $LASTEXITCODE
    Assert "$phase phase exit 0" ($rc -eq 0) "(exit $rc; log tail: $((Get-Content (Join-Path $work "$phase.log") -Tail 5) -join ' | '))"
    $m = Get-Manifest $out
    Assert "$phase manifest written" ($null -ne $m)
    Assert "$phase evidence package sealed" (@(Get-ChildItem $out -Filter 'Evidence_Package_*.zip' -ErrorAction SilentlyContinue).Count -eq 1)
    if ($phase -eq 'EventLogs') {
        $j = Get-ChildItem $out -Filter 'EventLogs_Raw_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
        $sec = if ($j) { (Get-Content $j.FullName -Raw | ConvertFrom-Json).ExportResults | Where-Object { $_.LogName -eq 'Security' } }
        Assert 'Security.evtx exported (in-process API)' ($sec -and $sec.CopyStatus -eq 'Success' -and $sec.SHA256) "($($sec.CopyStatus))"
        Assert 'raw EVTX snapshot ran FIRST in the phase' ((Select-String -Path (Join-Path $work "$phase.log") -Pattern 'Phase: EventLogs_Raw' -SimpleMatch | Select-Object -First 1).LineNumber -lt
            (Select-String -Path (Join-Path $work "$phase.log") -Pattern 'Running: Security_EventLog' -SimpleMatch | Select-Object -First 1).LineNumber)
    }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Test-OutputQuality.ps1') -EvidencePath $out -Quiet
    Assert "$phase evidence quality audit (no silent data loss)" ($LASTEXITCODE -eq 0) "($LASTEXITCODE check(s) failed)"
    if ($phase -eq 'Registry') {
        $j = Get-ChildItem $out -Filter 'Registry_Hive_Export_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
        $r = if ($j) { Get-Content $j.FullName -Raw | ConvertFrom-Json }
        $sys = if ($r) { $r.Results | Where-Object { $_.HiveName -eq 'SYSTEM' } }
        Assert 'SYSTEM hive is a RAW VSS copy (not reg save re-serialized)' ($sys -and $sys.Exported -and $sys.Method -like 'VSS*') "($($sys.Method))"
        Assert 'SYSTEM hive transaction logs (.LOG1/.LOG2) collected' (@($sys.TransactionLogs).Count -ge 1) "($(@($sys.TransactionLogs).Count))"
        Assert 'Amcache.hve acquired' (@($r.Results | Where-Object { $_.HiveName -eq 'Amcache.hve' -and $_.Exported }).Count -eq 1)
        Assert 'at least one NTUSER.DAT acquired' (@($r.Results | Where-Object { $_.HiveName -like 'NTUSER.DAT*' -and $_.Exported }).Count -ge 1)
    }
    if ($phase -eq 'FileSystem_Advanced') {
        $j = Get-ChildItem $out -Filter 'MFT_USN_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
        $c = if ($j) { (Get-Content $j.FullName -Raw | ConvertFrom-Json).VolumeResults | Where-Object { $_.Drive -eq $env:SystemDrive } }
        Assert 'raw $MFT extracted from the system volume' ($c -and $c.MFTCopied -and $c.MFTSizeBytes -gt 1MB) "($($c.Error))"
        Assert 'raw $LogFile extracted' ($c -and $c.LogFileCopied) "($($c.Error))"
        $mftFile = if ($c) { $c.MFTPath }
        if ($mftFile -and (Test-Path $mftFile)) {
            $fs = [IO.File]::OpenRead($mftFile); $sig = New-Object byte[] 4; [void]$fs.Read($sig, 0, 4); $fs.Close()
            Assert '$MFT starts with a FILE record' ([Text.Encoding]::ASCII.GetString($sig) -eq 'FILE')
        }
    }
    if ($phase -eq 'FileSystem_Advanced' -or $phase -eq 'Registry') {
        Assert "$phase removed the shadow copy it created" ((Select-String -Path (Join-Path $work "$phase.log") -Pattern 'Removed \d+ shadow copy' -Quiet) -and
            -not (Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue | Where-Object { $_.ID -notin $shadowsBefore }))
    }
    if ($phase -eq 'Raw_Artifacts') {
        $j = Get-ChildItem $out -Filter 'Raw_Artifacts_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
        $a = if ($j) { Get-Content $j.FullName -Raw | ConvertFrom-Json }
        Assert 'original files are read from a shadow copy' ($a -and $a.ReadFrom -eq 'shadow copy') "($($a.ReadFrom))"
        $a.Groups | ForEach-Object { Write-Host "    $($_.Group): $($_.Copied) copied, $($_.SizeMB) MB, $($_.NotCopied) not: $($_.Reasons -join '; ')" }
        foreach ($g in 'WMI repository', 'Scheduled tasks', 'Device install logs', 'Settings files of services and spare registry copies', 'Name lookup files') {
            Assert "original files: $g" (($a.Groups | Where-Object Group -eq $g).Copied -gt 0)
        }
        $list = @(if ($a) { Import-Csv (Join-Path $out $a.FileList) -Delimiter "`t" })
        Assert 'no file was refused to an administrator' ($list.Count -gt 0 -and -not ($list | Where-Object { $_.Error -match 'denied|being used' })) "($(@($list | Where-Object { $_.Error -match 'denied|being used' } | Select-Object -First 3 | ForEach-Object { "$($_.Source): $($_.Error)" }) -join '; '))"
    }
    if ($phase -eq 'Execution') {
        $j = Get-ChildItem $out -Filter 'Running_Processes_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
        $p = if ($j) { @((Get-Content $j.FullName -Raw | ConvertFrom-Json).Data) } else { @() }
        Assert 'processes carry command lines (WMI join)' (@($p | Where-Object CommandLine).Count -gt ($p.Count / 2)) "($(@($p | Where-Object CommandLine).Count)/$($p.Count))"
        Assert 'protected processes keep an image path (lsass)' (@($p | Where-Object { $_.ProcessName -eq 'lsass' -and $_.ExecutablePath -like '*lsass.exe' }).Count -eq 1)
    }
    if ($phase -eq 'Activity_Traces') {
        $j = Get-ChildItem $out -Filter 'Activity_Traces_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
        $a = if ($j) { Get-Content $j.FullName -Raw | ConvertFrom-Json }
        $bad = @($a.Sources | Where-Object { -not $_.Read -and $_.Source -notin 'Defender text log', 'Clipboard' })
        Assert 'activity: an administrator can read every source' ($a -and -not $bad) (@($bad | ForEach-Object { "$($_.Source): $($_.Note)" }) -join '; ')
        Assert 'activity: routes and clock are there' (@($a.Routes).Count -gt 0 -and $a.Clock.TimeZone)
    }
    if ($phase -eq 'Network') {
        $j = Get-ChildItem $out -Filter 'Network_Connections_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
        $n = if ($j) { @((Get-Content $j.FullName -Raw | ConvertFrom-Json).Data) } else { @() }
        Assert 'connections attributed to processes (not Unknown)' ($n.Count -and @($n | Where-Object { $_.ProcessName -ne 'Unknown' }).Count -eq $n.Count) "($(@($n | Where-Object { $_.ProcessName -ne 'Unknown' }).Count)/$($n.Count))"
    }
    if ($phase -eq 'EventLogs') {
        $j = Get-ChildItem $out -Filter 'Security_EventLog_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
        $s = if ($j) { @((Get-Content $j.FullName -Raw | ConvertFrom-Json).Data | Where-Object { $_.EventID -eq 4624 }) } else { @() }
        Assert '4624 logons parsed with structured fields (TargetUserName, LogonType)' ($s.Count -and $s[0].EventData.TargetUserName -and $s[0].EventData.LogonType) "($($s.Count) events)"
    }
    if ($m) {
        $moved = Join-Path $work "moved_$phase"
        Move-Item $out $moved
        $v = Test-Verify (Get-Manifest $moved).FullName
        Assert "$phase evidence VERIFIED after moving it (custody transfer)" $v.Ok "($(($v.Out -split "`n" | Select-String 'RESULT|MISSING|MISMATCH' | Select-Object -First 3) -join ' | '))"
    }
}

# --- 1b. a user who is signed out ------------------------------------------------------
Write-Host "`n=== 1b. autostart entry of a signed-out user (real saved settings file) ===" -ForegroundColor Cyan
$home2 = Join-Path $work 'profile_of_victim'
New-Item -ItemType Directory -Force $home2 | Out-Null
$ntu = Join-Path $home2 'NTUSER.DAT'
try {
    Copy-Item (Join-Path $env:SystemDrive 'Users\Default\NTUSER.DAT') $ntu -Force
    & reg.exe load HKU\HawkVictim $ntu | Out-Null
    & reg.exe add 'HKU\HawkVictim\Software\Microsoft\Windows\CurrentVersion\Run' /v HawkPlanted /t REG_EXPAND_SZ /d '%APPDATA%\planted\evil.exe' /f | Out-Null
    $planted = $LASTEXITCODE -eq 0
    & reg.exe unload HKU\HawkVictim | Out-Null
    # Fails when started by a packaged (Store-style) app: Windows does not let those load settings files.
    Assert 'test entry planted (start this test from a normal administrator window)' $planted
    New-Item $pl -Force | Out-Null; New-ItemProperty $pl -Name ProfileImagePath -Value $home2 -PropertyType ExpandString -Force | Out-Null
    $before = (Get-FileHash $ntu -Algorithm SHA256).Hash
    $out = Join-Path $work 'out_victim'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runner -OutputPath $out -Phase Persistence *> (Join-Path $work 'victim.log')
    Assert 'Persistence phase exit 0' ($LASTEXITCODE -eq 0) "(exit $LASTEXITCODE)"
    $j = Get-ChildItem $out -Filter 'Registry_RunKeys_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
    $r = if ($j) { Get-Content $j.FullName -Raw | ConvertFrom-Json }
    $hit = @($r.Data | Where-Object { $_.ValueName -eq 'HawkPlanted' })
    Assert 'autostart entry of the signed-out user found' ($hit.Count -eq 1 -and $hit[0].User -eq 'profile_of_victim' -and $hit[0].RegistryPath -like "HKU\$sid\*") "($($hit.Count); users: $(($r.UsersChecked | ForEach-Object { "$($_.User)=$($_.Checked) $($_.Note)" }) -join ' | '))"
    Assert 'path belongs to that user' ($hit -and $hit[0].Command -eq "$home2\AppData\Roaming\planted\evil.exe") "($($hit[0].Command))"
    Assert 'the original settings file is unchanged' ((Get-FileHash $ntu -Algorithm SHA256).Hash -eq $before)
    Assert 'no copy stays loaded' (@([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -like 'DFIR_*' }).Count -eq 0)
    Assert 'no copy stays on disk' (@(Get-ChildItem $out, $env:TEMP -Filter '_usersettings_*' -Directory -ErrorAction SilentlyContinue).Count -eq 0)
} catch {
    # A crash is a failure too. Without this the summary below would say that all is well.
    $fail++; Write-Host "  [FAIL] the test itself stopped: $_ ($($_.InvocationInfo.ScriptLineNumber))" -ForegroundColor Red
} finally {
    & reg.exe unload HKU\HawkVictim 2>&1 | Out-Null
    Remove-Item $pl -Recurse -Force -ErrorAction SilentlyContinue
}

# --- 1c. files deleted by Windows itself ------------------------------------------------
Write-Host "`n=== 1c. deleted files on a real NTFS disk ===" -ForegroundColor Cyan
# Windows tells an SSD or a virtual disk to wipe deleted space (TRIM). Both cases are tested: with the wipe
# switched off the content must come back, with it on the tool must never call a file whole that is not.
$trimWas = "$(& fsutil.exe behavior query DisableDeleteNotify NTFS)"
$trimWas = if ($trimWas -match 'NTFS DisableDeleteNotify = (\d)') { $Matches[1] } else { '0' }
$dlFree = $dl = 'CDEFGHIJKLMNOPQRSTUVWXYZ'.ToCharArray() | Where-Object { -not (Test-Path "$($_):\") -and $_ -gt 'G' } | Select-Object -Last 1
foreach ($wipe in $false, $true) {
$name = if ($wipe) { 'wipe on' } else { 'wipe off' }; $dl = $dlFree; $vhd = Join-Path $work "disk_$wipe.vhd"
& fsutil.exe behavior set DisableDeleteNotify NTFS $(if ($wipe) { 0 } else { 1 }) | Out-Null
function Invoke-Diskpart([string[]]$Lines) { $s = Join-Path $work 'dp.txt'; $Lines | Out-File $s -Encoding ascii; & diskpart.exe /s $s | Out-String }
try {
    $dp = Invoke-Diskpart "create vdisk file=`"$vhd`" maximum=200 type=fixed", "select vdisk file=`"$vhd`"", 'attach vdisk', 'create partition primary', 'format fs=ntfs label=HAWKTEST quick', "assign letter=$dl"
    Assert 'test disk ready' (Test-Path "$($dl):\") $dp
    $dir = "$($dl):\Users\eve\Downloads"; New-Item -ItemType Directory -Force $dir | Out-Null
    $rnd = New-Object Random 5; $want = @{}
    foreach ($n in @{ N = 'tool.exe'; S = 700000 }, @{ N = 'data.zip'; S = 3000000 }, @{ N = 'note.ps1'; S = 300 }) {
        $b = New-Object byte[] $n.S; $rnd.NextBytes($b); $m2 = @{ '.exe' = 'MZ'; '.zip' = 'PK'; '.ps1' = '##' }[[IO.Path]::GetExtension($n.N)]; $b[0] = [byte]$m2[0]; $b[1] = [byte]$m2[1]
        [IO.File]::WriteAllBytes("$dir\$($n.N)", $b); $want[$n.N] = (Get-FileHash "$dir\$($n.N)" -Algorithm SHA256).Hash
    }
    'stays' | Out-File "$($dl):\keep.txt"; Write-VolumeCache -DriveLetter $dl
    & cmd.exe /c rd /s /q "$($dl):\Users"; Write-VolumeCache -DriveLetter $dl
    if ($wipe) { Optimize-Volume -DriveLetter $dl -ReTrim -ErrorAction SilentlyContinue; Start-Sleep 3 }
    $out = Join-Path $work "out_deleted_$wipe"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runner -OutputPath $out -Phase Deleted_Files *> (Join-Path $work 'deleted.log')
    Assert 'Deleted_Files phase exit 0' ($LASTEXITCODE -eq 0) "(exit $LASTEXITCODE)"
    $j = Get-ChildItem $out -Filter 'Deleted_Files_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
    $d = if ($j) { Get-Content $j.FullName -Raw | ConvertFrom-Json }
    $d.Volumes | ForEach-Object { Write-Host "    $($_.Volume) $($_.Deleted) deleted, $($_.Whole) whole, $($_.Part) part, $($_.Gone) gone, $($_.NotTried) not tried, $($_.NameOnly) name only. $($_.Note)" }
    foreach ($n in $want.Keys) {
        $f = $d.Files | Where-Object { $_.Path -eq "$dir\$n" } | Select-Object -First 1
        Assert "deleted by Windows, found with its path: $n" ($null -ne $f)
        if ($wipe) {
            Write-Host "    ${n}: $($f.State) $($f.Note)"
            Assert "${name}: nothing false about $n" ($f.State -ne 'whole' -or $f.SHA256 -eq $want[$n])
        } else { Assert "${name}: content recovered: $n" ($f.State -eq 'whole' -and $f.SHA256 -eq $want[$n]) "($($f.State): $($f.Note))" }
    }
    Assert 'a file that is still there is not listed' (-not ($d.Files | Where-Object Path -eq "$($dl):\keep.txt"))
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Tools\Disk_Image.ps1') -Source "$($dl):" -OutputPath (Join-Path $work "image_$wipe") *> (Join-Path $work 'image.log')
    Assert 'image of a mounted volume made and checked' ($LASTEXITCODE -eq 0 -and (Get-Content (Join-Path $work 'image.log') -Raw) -match 'image matches')
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Tools\Disk_Image.ps1') -Source "$($dl):" -OutputPath "$($dl):\x" *> (Join-Path $work 'image2.log')
    Assert 'an image is never written to the disk it is made of' ($LASTEXITCODE -ne 0 -and -not (Get-ChildItem "$($dl):\x" -Filter *.dd -ErrorAction SilentlyContinue))
} catch {
    # A crash is a failure too. Without this the summary below would say that all is well.
    $fail++; Write-Host "  [FAIL] the test itself stopped: $_ ($($_.InvocationInfo.ScriptLineNumber))" -ForegroundColor Red
} finally { & fsutil.exe behavior set DisableDeleteNotify NTFS $trimWas | Out-Null; [void](Invoke-Diskpart "select vdisk file=`"$vhd`"", 'detach vdisk') }
}

# --- 1d. files deleted from the running Windows ------------------------------------------
# Windows gives the entry of a deleted file to the next new file. A collector that writes temporary files to
# the system drive destroys the newest evidence, as an earlier version did.
if (-not $work.StartsWith($env:SystemDrive, [StringComparison]::OrdinalIgnoreCase)) {
    # Another program can take the entries first. The names must be there every time, the content is measured.
    foreach ($try in 1..3) {
        $dir = "$env:SystemDrive\Users\Public\hawkdel$try"; New-Item -ItemType Directory -Force $dir | Out-Null
        foreach ($k in 1..20) { $b = New-Object byte[] 50000; $rnd.NextBytes($b); [IO.File]::WriteAllBytes("$dir\new$k.bin", $b) }
        Write-VolumeCache -DriveLetter $env:SystemDrive[0]
        & cmd.exe /c rd /s /q $dir; Write-VolumeCache -DriveLetter $env:SystemDrive[0]
        $out = Join-Path $work "out_deleted_c$try"
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runner -OutputPath $out -Phase Deleted_Files *> (Join-Path $work 'deleted_c.log')
        $csv = Get-ChildItem $out -Recurse -Filter '*_deleted_files.csv' | Where-Object Name -like "$($env:SystemDrive[0])_*" | Select-Object -First 1
        $all = @(Import-Csv -LiteralPath $csv.FullName); $mine = @($all | Where-Object Path -like "*\hawkdel$try\new*")
        $mine | Group-Object State | ForEach-Object { Write-Host "    try ${try}: $($_.Count) $($_.Name)" }
        Assert "try ${try}: all 20 files deleted just before are listed with their folder" (@($mine.Path | Sort-Object -Unique).Count -eq 20 -and $mine.Count -eq 20) "($($mine.Count) of 20)"
    }
    Assert 'no compiler files of the collector on the system drive' (-not ($all | Where-Object { $_.Path -match '\\Temp\\([a-z0-9_]{8})\\\1\.(cmdline|dll|out)$' -and ([DateTime]$(if ($_.CreatedUtc) { $_.CreatedUtc } else { $_.ChangedUtc })).ToUniversalTime() -gt (Get-Item $out).CreationTimeUtc }))
    Assert 'temporary folder is removed' (-not (Test-Path "$out\_tmp"))
} else { Write-Host '  [SKIP] deleted files of the running Windows: the test folder is on the system drive' -ForegroundColor Yellow }

# --- 2. exe path -------------------------------------------------------------------
Write-Host "`n=== 2. HawkWindowsCollector.exe (non-interactive) ===" -ForegroundColor Cyan
Push-Location $Root
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Build\Build-Exe.ps1') -NoSign | Out-Null
Pop-Location
$exe = Join-Path $Root 'dist\HawkWindowsCollector.exe'
Assert 'exe built' (Test-Path $exe)
$exeDir = Join-Path $work 'usb'; New-Item -ItemType Directory -Force $exeDir | Out-Null
Copy-Item $exe $exeDir
$out2 = Join-Path $work 'out exe with spaces'
$p = Start-Process -FilePath (Join-Path $exeDir 'HawkWindowsCollector.exe') -ArgumentList @('-OutputPath', "`"$out2`"", '-Phase', 'Network') -Wait -PassThru -NoNewWindow
Assert 'exe exit 0 (orchestrator code passed through)' ($p.ExitCode -eq 0) "(exit $($p.ExitCode))"
$m2 = Get-Manifest $out2
Assert 'exe: manifest in -OutputPath (path with spaces)' ($null -ne $m2)
Assert 'exe: extracted toolkit removed afterwards' (@(Get-ChildItem $exeDir -Directory -Filter 'DFIR_Toolkit_*').Count -eq 0)
if ($m2) { $v = Test-Verify $m2.FullName; Assert 'exe: evidence VERIFIED' $v.Ok }

# --- 3. Constrained Language Mode --------------------------------------------------------
Write-Host "`n=== 3. Constrained Language Mode refusal ===" -ForegroundColor Cyan
$out3 = Join-Path $work 'out_clm'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "`$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '$runner' -OutputPath '$out3' -Phase Network; exit `$LASTEXITCODE" *> $null
Assert 'CLM: exit 4' ($LASTEXITCODE -eq 4) "(exit $LASTEXITCODE)"
Assert 'CLM: nothing written' (-not (Test-Path $out3))

$done = $true
} catch {
    # A crash is a failure too. Without this the summary below would say that all is well.
    $fail++; Write-Host "  [FAIL] the test itself stopped: $_ ($($_.InvocationInfo.ScriptLineNumber))" -ForegroundColor Red
} finally {
    if (-not $done) { Write-Host '  [FAIL] the test stopped before the end' -ForegroundColor Red; $fail++ }
    if ($fail -and $ResultPath) {
        $logs = "$ResultPath.logs"; New-Item -ItemType Directory -Force $logs | Out-Null
        Get-ChildItem $work -Filter *.log -File | ForEach-Object { [IO.File]::WriteAllText((Join-Path $logs $_.Name), [IO.File]::ReadAllText($_.FullName)) }
    }
    Clear-TestTraces
    if ((Test-Path $work) -or (Test-Path $pl)) { Write-Host "  [FAIL] left behind: $work or the made-up account key" -ForegroundColor Red; $fail++ }
    else { Write-Host '  [PASS] nothing left behind' -ForegroundColor Green }
}
Write-Host ("`n=== elevated collection: {0} ===" -f $(if ($fail) { "$fail FAILED" } else { 'ALL PASS' })) -ForegroundColor ($(if ($fail) { 'Red' } else { 'Green' }))
if ($ResultPath) { Stop-Transcript | Out-Null }
exit $fail
