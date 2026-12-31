<#
.SYNOPSIS
    Suspect_Files.ps1 against planted harmless files: what deserves a check is saved unchanged and
    cannot be started by accident, signed, old and ordinary files stay out.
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
$work = Join-Path ([IO.Path]::GetTempPath()) ('dfir_sus_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$case = "$work\case"; $in = "$work\Downloads"
New-Item -ItemType Directory -Force $case, $in | Out-Null
$keep = $env:DFIR_OUTPUT; $env:DFIR_OUTPUT = $case
try {
    [IO.File]::WriteAllText("$in\hello.ps1", 'Write-Output "hello"')
    [IO.File]::WriteAllText("$in\again.ps1", 'Write-Output "hello"')
    [IO.File]::WriteAllText("$in\notes.txt", 'only text')
    [IO.File]::WriteAllText("$in\old.ps1", 'Write-Output "old"')
    [IO.File]::SetCreationTimeUtc("$in\old.ps1", [DateTime]::UtcNow.AddDays(-90)); [IO.File]::SetLastWriteTimeUtc("$in\old.ps1", [DateTime]::UtcNow.AddDays(-90))
    [IO.File]::WriteAllBytes("$in\big.dll", (New-Object byte[] (2MB)))
    Copy-Item "$env:windir\System32\whoami.exe" "$in\signed.exe"
    $env:DFIR_SUSPECT_FILEMB = '1'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Scripts\FileSystem_Advanced\Suspect_Files.ps1') -Folder $in *> "$work\out.txt"
    $o = Get-ChildItem $case -Filter 'Suspect_Files_*.json' | Where-Object { $_.Name -notlike '*.hash.json' } | Select-Object -First 1
    Assert 'a list was written' ([bool]$o) (Get-Content "$work\out.txt" -Raw)
    $d = [IO.File]::ReadAllText($o.FullName) | ConvertFrom-Json
    $by = @{}; foreach ($f in $d.Files) { $by[(Split-Path $f.Path -Leaf)] = $f }
    $h = $by['hello.ps1']
    Assert 'a new script is saved' ([bool]$h -and [bool]$h.SavedAs) "$($h.State)"
    Assert 'the copy is the same file' ((Get-FileHash "$case\$($h.SavedAs)").Hash -eq (Get-FileHash "$in\hello.ps1").Hash -and $h.SHA256 -eq (Get-FileHash "$in\hello.ps1").Hash.ToLower())
    Assert 'no copy can be started by a double click' (-not (Get-ChildItem $d.OutputDirectory -File | Where-Object { $_.Extension -ne '.suspect' }))
    Assert 'the same content is saved once' ($by['again.ps1'].SavedAs -eq $h.SavedAs -and @(Get-ChildItem $d.OutputDirectory -File).Count -eq 1)
    Assert 'a file with a valid signature stays out' (-not $by['signed.exe'] -and $d.ValidSignature -eq 1)
    Assert 'text and old files stay out' (-not $by['notes.txt'] -and -not $by['old.ps1'])
    Assert 'a file over the limit is named, not hidden' ($by['big.dll'].State -eq 'too large' -and "$($d.Limits)" -match 'size')
} finally {
    $env:DFIR_OUTPUT = $keep; Remove-Item Env:\DFIR_SUSPECT_FILEMB -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
exit $fail
