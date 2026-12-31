# The start window: its rules, and a whole collection by mouse and keyboard with small stand-ins for the collectors.
# Needs a signed-in desktop for the second part. Works in a temporary folder that is not on the Windows drive, if there is one.
param([string]$WorkRoot = '')
$ErrorActionPreference = 'Stop'
$Top = Split-Path $PSScriptRoot -Parent
$script:Fail = 0
function Is([string]$Name, $Want, $Got) { if ("$Want" -eq "$Got") { "  [PASS] $Name" } else { "  [FAIL] ${Name}: expected '$Want', got '$Got'"; $script:Fail++ } }
. "$Top\USB_Kit\Hawk_Window.ps1"

$P = [PSCustomObject]@{ Path = 'E:\Evidence'; FreeGB = 100; Format = 'exFAT'; Outside = $true }
$Fat = [PSCustomObject]@{ Path = 'E:\Evidence'; FreeGB = 100; Format = 'FAT32'; Outside = $true }
Is 'ready when all is given' '' (Get-StartProblem 'full' 'C1' 'Me' $P $false '' '' $true 16)
Is 'a case number is needed' True ((Get-StartProblem 'full' ' ' 'Me' $P $false '' '' $true 16) -match 'case number')
Is '... but not to collect missing items' '' (Get-StartProblem 'again' '' 'Me' $P $false '' '' $true 16)
Is 'a name is needed' True ((Get-StartProblem 'full' 'C1' '' $P $false '' '' $true 16) -match 'your name')
Is 'a place is needed' True ((Get-StartProblem 'full' 'C1' 'Me' $null $false '' '' $true 16) -match 'where to save')
Is 'quotation marks are refused' True ((Get-StartProblem 'full' 'C" -Mode' 'Me' $P $false '' '' $true 16) -match 'Quotation')
Is 'memory needs rights' True ((Get-StartProblem 'memory' 'C1' 'Me' $P $false '' '' $false 16) -match 'administrator')
Is 'memory does not fit on FAT32' True ((Get-StartProblem 'memory' 'C1' 'Me' $Fat $false '' '' $true 16) -match 'FAT32')
Is 'memory needs room' True ((Get-StartProblem 'everything' 'C1' 'Me' $P $false '' '' $true 256) -match 'needs about')
Is 'a short password is refused' True ((Get-StartProblem 'full' 'C1' 'Me' $P $true 'short' 'short' $true 16) -match '12 characters')
Is 'different passwords are refused' True ((Get-StartProblem 'full' 'C1' 'Me' $P $true 'aaaaaaaaaaaa' 'aaaaaaaaaaaA' $true 16) -match 'differ')
Is 'a folder that ends with \ is quoted right' '"E:\my folder\\"' (ConvertTo-Argument 'E:\my folder\')
Is 'the Windows drive is never offered' 0 @(Get-EvidencePlace 'X:\Evidence' "$env:SystemRoot\x" | Where-Object { $_.Path -like "$($env:SystemDrive)*" }).Count
Is 'the page is valid' True ([bool]([xml]$HawkXaml).Window)

$Other = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -in 'Fixed', 'Removable' -and $_.Name.TrimEnd('\') -ne $env:SystemDrive -and $_.AvailableFreeSpace -gt 5GB })
if (-not $WorkRoot -and $Other.Count) { $WorkRoot = $Other[0].Name }
if (-not (Test-HawkWindow) -or -not $WorkRoot) {
    '  [SKIP] the window itself: this needs a signed-in desktop and a second drive'
    if ($Fail) { "Window: $Fail FAILED"; exit 1 } else { 'Window: ALL PASS'; exit 0 }
}

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$AE = [Windows.Automation.AutomationElement]; $TS = [Windows.Automation.TreeScope]
function Part($W, [string]$Id) { $W.FindFirst($TS::Descendants, (New-Object Windows.Automation.PropertyCondition $AE::AutomationIdProperty, $Id)) }
function Word($W, [string]$Id) { $e = Part $W $Id; if ($e) { $e.Current.Name } }
function Fill($W, [string]$Id, [string]$V) { (Part $W $Id).GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($V) }
function Push($W, [string]$Id) { (Part $W $Id).GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() }
function Choose($W, [string]$Id) { (Part $W $Id).GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select() }
function Until([scriptblock]$Test, [int]$Sec) { $c = [Diagnostics.Stopwatch]::StartNew(); while ($c.Elapsed.TotalSeconds -lt $Sec) { $r = & $Test; if ($r) { return $r }; Start-Sleep -Milliseconds 200 } }
Add-Type -Namespace HawkTest -Name User -MemberDefinition '[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);'
# A message box: 2 = OK, 6 = Yes, in every language
function Answer($Box, [string]$Id) { $b = Until { Part $Box $Id } 5; [void][HawkTest.User]::PostMessage([IntPtr]$b.Current.NativeWindowHandle, 0xF5, [IntPtr]::Zero, [IntPtr]::Zero) }
function Windows-Of([int]$Id) { $AE::RootElement.FindAll($TS::Children, (New-Object Windows.Automation.PropertyCondition $AE::ProcessIdProperty, $Id)) }

# The message box of the window. Windows lists it below the window or beside it.
function Message-Of($W, [int]$Id) {
    $Box = New-Object Windows.Automation.PropertyCondition $AE::ClassNameProperty, '#32770'
    $m = $W.FindFirst($TS::Children, $Box); if ($m) { return $m }
    foreach ($x in Windows-Of $Id) { if ($x.Current.ClassName -eq '#32770') { return $x } }
}

$T = Join-Path $WorkRoot "hawkwindow_$([Guid]::NewGuid().ToString('N').Substring(0,8))"
$App = $null
try {
    # A copy of the toolkit whose collectors only write one small file each.
    [void](New-Item -ItemType Directory "$T\kit\Scripts" -Force)
    Copy-Item "$Top\Run_IR_Collection.ps1", "$Top\Build-Viewer.ps1" "$T\kit"; Copy-Item "$Top\USB_Kit", "$Top\Tools", "$Top\IOCs" "$T\kit" -Recurse
    foreach ($f in Get-ChildItem "$Top\Scripts" -Recurse -File) {
        $to = "$T\kit\Scripts" + $f.FullName.Substring("$Top\Scripts".Length); [void][IO.Directory]::CreateDirectory((Split-Path $to))
        if ($f.FullName -match '\\Scripts\\(Infrastructure|Reporting)\\' -or $f.Extension -ne '.ps1') { [IO.File]::Copy($f.FullName, $to) }
        else { [IO.File]::WriteAllText($to, "Start-Sleep -Milliseconds 250`r`n@{ ArtifactType = '$($f.BaseName)'; Rows = 1 } | ConvertTo-Json | Out-File `"`$env:DFIR_OUTPUT\$($f.BaseName)_x`$([Guid]::NewGuid().ToString('N')).json`" -Encoding UTF8`r`n") }
    }
    [IO.File]::WriteAllText("$T\kit\Scripts\Network\ARP_Entries.ps1", "throw 'made to fail'")
    $App = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$T\kit\USB_Kit\Start-Hawk.ps1`" -NoAdmin -Evidence `"$T\my evidence`"" -PassThru -WindowStyle Minimized
    [void]$App.Handle      # keeps the exit code readable
    $W = Until { foreach ($w in Windows-Of $App.Id) { if (Part $w 'Start') { return $w } } } 60
    Is 'the window opens' True ([bool]$W)
    if (-not $W) { throw 'no window' }
    Is '... at normal size' True (Until { $W.Current.BoundingRectangle.Width -gt 600 } 10)
    Is '... and cannot start without a case' False (Part $W 'Start').Current.IsEnabled
    $Rights = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Is '... and says whether it has administrator rights' $(if ($Rights) { 'Yes' } else { 'No' }) (Word $W 'Admin')
    Fill $W 'CaseBox' 'Case 7/A'; Fill $W 'NameBox' 'Test Analyst'; Choose $W 'quick'
    Is 'start is possible now' True (Until { (Part $W 'Start').Current.IsEnabled } 10)
    Push $W 'Start'
    Is 'the steps are counted' True (Until { (Word $W 'Count') -match '^([3-9]|\d\d) of \d+ steps' } 90)
    # Closing is refused while it runs.
    $W.GetCurrentPattern([Windows.Automation.WindowPattern]::Pattern).Close()
    $Note = Until { (Message-Of $W $App.Id) } 10
    Is 'closing is refused while it runs' True ([bool]$Note)
    Answer $Note '2'; [void](Until { -not (Message-Of $W $App.Id) } 5)
    # Stop after this step: the window asks once more.
    Push $W 'Stop'
    $Note = Until { (Message-Of $W $App.Id) } 10
    Answer $Note '6'
    Is 'a stopped collection ends properly' 'The collection was stopped.' (Until { Word $W 'Head' } 180)
    $One = @(Get-ChildItem -LiteralPath "$T\my evidence" -Directory)
    Is '... in one folder named after the case' True ($One.Count -eq 1 -and $One[0].Name -like "Case_7_A_$($env:COMPUTERNAME)_*")
    Is '... sealed, with a report and without leftovers' '1 1 1 0' "$(@(Get-ChildItem $One[0].FullName -Filter 'Evidence_Manifest_*.json' | Where-Object Name -notlike '*.hash.json').Count) $(@(Get-ChildItem $One[0].FullName -Filter 'Evidence_Package_*.zip').Count) $(@(Get-ChildItem $One[0].FullName -Filter 'COLLECTION_REPORT_*.html').Count) $(@(Get-ChildItem $One[0].FullName -Filter '_*' -Force).Count)"
    $Foot = Get-ChildItem $One[0].FullName -Filter 'Collector_Footprint_*.json' | Select-Object -First 1 | ForEach-Object { [IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json }
    Is '... and says that the window started it' "start window (process $($App.Id))" $Foot.StartedFrom
    # The rest, from the same window.
    Push $W 'More'
    Is 'the page to look at everything is offered, and made' 'On True' "$((Part $W 'Viewer').GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Current.ToggleState) $(Test-Path -LiteralPath "$($One[0].FullName)\OPEN-RESULT.html")"
    (Part $W 'Viewer').GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Toggle()
    Is 'missing items are chosen by themselves' True (Until { $r = Part $W 'again'; $r -and $r.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected } 10)
    Push $W 'Start'
    [void](Until { -not (Part $W 'Head') } 20)
    Is 'the rest is collected, the failure is shown' '1 item could not be collected.' (Until { Word $W 'Head' } 240)
    Is '... with its name' True ([bool]$W.FindFirst($TS::Descendants, (New-Object Windows.Automation.PropertyCondition $AE::NameProperty, 'Neighbours on the network')))
    Is '... in a second folder' 2 @(Get-ChildItem -LiteralPath "$T\my evidence" -Directory).Count
    Is '... without the page, as chosen' 1 @(Get-ChildItem -LiteralPath "$T\my evidence" -Recurse -Filter 'OPEN-RESULT.html').Count
    Push $W 'Close'
    Is 'the window closes with the code of the collection' 'True 2' "$($App.WaitForExit(15000)) $($App.ExitCode)"
} catch { "  [FAIL] the test itself stopped: $_ (line $($_.InvocationInfo.ScriptLineNumber))"; $script:Fail++ }
finally {
    if ($App -and -not $App.HasExited) { taskkill.exe /T /F /PID $App.Id | Out-Null }
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $T -Recurse -Force -ErrorAction SilentlyContinue
}
if ($Fail) { "Window: $Fail FAILED"; exit 1 } else { 'Window: ALL PASS'; exit 0 }
