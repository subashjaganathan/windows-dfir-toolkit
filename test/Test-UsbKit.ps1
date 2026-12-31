# The USB kit: making it, and noticing every way in which malware could change it.
# Works in a temporary folder. Memory tools are played by nothing: the kit is made without them.
param([Parameter(Mandatory)][string]$LinuxToolkit)
$ErrorActionPreference = 'Stop'
$Kit = Join-Path (Split-Path $PSScriptRoot -Parent) 'USB_Kit'
$T = Join-Path ([IO.Path]::GetTempPath()) "hawkusb_$([Guid]::NewGuid().ToString('N').Substring(0,8))"
[void](New-Item -ItemType Directory $T)
$script:Fail = 0
function Is([string]$Name, $Want, $Got) { if ("$Want" -eq "$Got") { "  [PASS] $Name" } else { "  [FAIL] ${Name}: expected '$Want', got '$Got'"; $script:Fail++ } }
function Run([string]$File, [string[]]$A) {
    $ErrorActionPreference = 'Continue'
    $script:Text = (& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $File @A 2>&1 | Out-String)
    $LASTEXITCODE
}
function Set-Text([string]$P, [string]$V) { if (Test-Path -LiteralPath $P) { (Get-Item -LiteralPath $P -Force).IsReadOnly = $false }; [IO.File]::WriteAllText($P, $V) }
try {
    $S = "$T\stick"; $E = "$T\evidence"; $R = "$T\records"
    $Check = "$Kit\Check-UsbKit.ps1"; $Start = "$S\Kit\Start-Hawk.ps1"
    Is 'kit is made' 0 (Run "$Kit\Make-UsbKit.ps1" @('-Target', $S, '-EvidenceDrive', $E, '-LinuxToolkit', $LinuxToolkit, '-RecordFolder', $R))
    Is 'own PC: fresh kit is fine' 0 (Run $Check @('-Target', $S, '-EvidenceDrive', $E, '-RecordFolder', $R))
    Is 'stick: fresh kit is fine' 0 (Run $Start @('-CheckOnly', '-Unattended'))
    # Every file that belongs to the toolkits must be on the stick (the log rules once were not).
    foreach ($P in @(@{ From = (Split-Path $Kit -Parent); To = 'Windows'; Parts = @('Scripts', 'Tools', 'IOCs') }, @{ From = (Resolve-Path -LiteralPath $LinuxToolkit).Path; To = 'Linux'; Parts = @('Scripts', 'Tools', 'Reports') })) {
        $Want = @(& git -C $P.From ls-files -- $P.Parts)
        Is "$($P.To): files are listed" True ($Want.Count -gt 20)
        Is "$($P.To): no file was left behind" '' (@($Want | Where-Object { -not (Test-Path -LiteralPath "$S\Kit\$($P.To)\$_") }) -join ', ')
    }
    # Without the Linux toolkit: a kit for Windows only.
    Is 'a kit for Windows only is made' 0 (Run "$Kit\Make-UsbKit.ps1" @('-Target', "$T\win", '-RecordFolder', $R))
    Is '... and is fine' '0 0' "$(Run "$T\win\Kit\Start-Hawk.ps1" @('-CheckOnly', '-Unattended')) $(Run $Check @('-Target', "$T\win", '-RecordFolder', $R))"
    Is '... with nothing for Linux' 'False False False' "$(Test-Path "$T\win\start-linux.sh") $(Test-Path "$T\win\Kit\Linux") $([IO.File]::ReadAllText("$T\win\READ-ME-FIRST.txt") -match 'linux')"
    Is '... and the instructions are whole' True ([IO.File]::ReadAllText("$T\win\READ-ME-FIRST.txt") -match '(?s)WINDOWS.*click Yes\..*-Text\s+CHOOSE.*THE KIT ID')
    Is 'a used stick is refused' 1 (Run "$Kit\Make-UsbKit.ps1" @('-Target', $S, '-LinuxToolkit', $LinuxToolkit, '-RecordFolder', $R))
    [void](New-Item -ItemType Directory "$T\bad"); 'x' | Out-File "$T\bad\avml"
    Is 'an unknown memory tool is refused' 1 (Run "$Kit\Make-UsbKit.ps1" @('-Target', "$T\s2", '-LinuxToolkit', $LinuxToolkit, '-RecordFolder', $R, '-MemoryTools', "$T\bad"))
    Is '... before anything is written' 0 @(Get-ChildItem "$T\s2" -Force).Count
    Is 'evidence on the Windows drive is refused' 11 (Run $Start @('-Unattended', '-NoAdmin', '-Case', 'T', '-Investigator', 't', '-Mode', 'quick', '-Evidence', "$env:SystemDrive\hawk_must_not_exist"))
    Is '... and not created' False (Test-Path "$env:SystemDrive\hawk_must_not_exist")

    # What malware does to USB sticks. Each case is undone before the next.
    $F = "$S\Kit\Windows\Run_IR_Collection.ps1"; $Old = [IO.File]::ReadAllText($F)
    Set-Text $F ($Old + "`r`n# changed")
    Is 'changed file: stick refuses to run' 10 (Run $Start @('-Unattended', '-NoAdmin', '-Case', 'T', '-Investigator', 't', '-Mode', 'quick'))
    Is '... and names it' True ($Text -match 'CHANGED\s+Kit/Windows/Run_IR_Collection\.ps1')
    # Changing the list as well fools the stick, but not the record on the own PC.
    . "$Kit\Kit_Check.ps1"
    $M = "$S\KIT-MANIFEST.sha256"; $OldM = [IO.File]::ReadAllText($M)
    $NewSum = Get-Sha256 $F
    Set-Text $M ($OldM -replace '(?m)^[0-9a-f]{64}(?=  Kit/Windows/Run_IR_Collection\.ps1$)', $NewSum)
    Is 'file and list changed together: own PC notices' 1 (Run $Check @('-Target', $S, '-RecordFolder', $R))
    Is '... because the ID is unknown' True ($Text -match 'No record')
    Set-Text $F $Old; Set-Text $M $OldM
    foreach ($N in 'autorun.inf', 'Kit\Windows\Tools\version.dll', '$RECYCLE.BIN\a.exe', 'Photos.lnk') {
        $P = "$S\$N"; [void][IO.Directory]::CreateDirectory((Split-Path $P -Parent)); [IO.File]::WriteAllText($P, 'x')
        [IO.File]::SetAttributes($P, 'Hidden,System')
        Is "added and hidden: $N, stick refuses" 10 (Run $Start @('-CheckOnly', '-Unattended'))
        Is "added and hidden: $N, own PC notices" 1 (Run $Check @('-Target', $S, '-RecordFolder', $R))
        [IO.File]::SetAttributes($P, 'Normal'); [IO.File]::Delete($P)
    }
    $P = "$S\Kit\Linux\collect.sh"; $Old = [IO.File]::ReadAllText($P); (Get-Item $P).IsReadOnly = $false; [IO.File]::Delete($P)
    Is 'missing file is noticed' 10 (Run $Start @('-CheckOnly', '-Unattended'))
    [IO.File]::WriteAllText($P, $Old)
    Is 'put back: fine again' 0 (Run $Check @('-Target', $S, '-RecordFolder', $R))

    [IO.File]::WriteAllText("$E\Evidence\case.json", '{}')
    Is 'evidence drive with plain evidence is fine' 0 (Run $Check @('-EvidenceDrive', $E))
    [IO.File]::WriteAllText("$E\Evidence\photo.jpg", 'MZ not a picture'); [IO.File]::WriteAllText("$E\Evidence.lnk", 'x')
    Is 'evidence drive: hidden program and shortcut are reported' 1 (Run $Check @('-EvidenceDrive', $E))
    Is '... both by name' True ($Text -match 'photo\.jpg' -and $Text -match 'Evidence\.lnk')
} finally {
    Get-ChildItem -LiteralPath $T -Recurse -File -Force | ForEach-Object { $_.Attributes = 'Normal' }
    Remove-Item -LiteralPath $T -Recurse -Force
}
if ($Fail) { "USB kit: $Fail FAILED"; exit 1 } else { 'USB kit: ALL PASS'; exit 0 }
