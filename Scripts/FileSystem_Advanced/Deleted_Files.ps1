#Requires -Version 5.1
<#
.SYNOPSIS
    Lists deleted files on every fixed NTFS volume and recovers the content that is still there.

.DESCRIPTION
    Deleting a file only marks its entry and its space as free. Until Windows uses them again the
    entry gives the old name, folder, size and times, and the space still holds the content.

    Programs, scripts, documents and archives are tried first, newest first. Each file gets a state:
      whole          every part of its space is still free
      part           some of its space belongs to other files now; that part is filled with zeros
      overwritten    nothing usable is left. An SSD usually erases deleted files within minutes
      not recovered  the entry does not say enough (many pieces, compressed, encrypted)
      not tried      over the limits
    Free space can have been used and freed again, so "whole" is a strong hint, not proof. When the
    kind of file allows it, the start of the content is compared with the file type.

    Recovered files get the ending .deleted so that nobody starts one by accident. An antivirus may
    remove one while it is saved: the list says so.

    Limits: DFIR_RECOVER_MAXGB (all, default 2), DFIR_RECOVER_FILEMB (one file, default 100),
    DFIR_RECOVER_FILES (number, default 5000). DFIR_RECOVER=0 lists only.
    On the volume that holds the output nothing is saved, because saving would overwrite other
    deleted files there. DFIR_RECOVER_SAME_VOLUME=1 overrides that.

.IR_PHASE
    File System Forensics

.MITRE_ATTCK
    T1070.004 - File Deletion

.FORENSIC_SAFETY
    Reads the volume only.

.AUTHOR
    Subash J
#>
param([string]$ImagePath)    # a raw image of one NTFS volume instead of this computer
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.0' }
Import-Module (Join-Path $PSScriptRoot '..\Infrastructure\DFIR_RawAcquisition.psm1') -Force -ErrorAction Stop
if (-not ('HawkRaw.Deleted' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Raw.cs') -ErrorAction Stop }

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin -and -not $ImagePath) { throw 'Deleted_Files requires Administrator (raw volume reads).' }

$Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { 'C:\IR_Collection' }
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$BasePath  = (Get-Item -LiteralPath $BasePath).FullName.TrimEnd('\')
$CaseNum   = if ($env:DFIR_CASE) { $env:DFIR_CASE } else { "CASE-$(Get-Date -Format yyyyMMdd)" }
$LogFile   = "$BasePath\Deleted_Files_Execution.log"
$JsonFile  = "$BasePath\Deleted_Files_${env:COMPUTERNAME}_${Timestamp}.json"
$OutDir    = "$BasePath\DeletedFiles_$Timestamp"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
function Write-Log { param([string]$M, [string]$L = 'INFO') Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "Deleted files started | Case: $CaseNum"

$FileMax = [long]$(if ($env:DFIR_RECOVER_FILEMB) { $env:DFIR_RECOVER_FILEMB } else { 100 }) * 1MB
$Left    = [long]($(if ($env:DFIR_RECOVER_MAXGB) { [double]$env:DFIR_RECOVER_MAXGB } else { 2 }) * 1GB)
$Count   = [int]$(if ($env:DFIR_RECOVER_FILES) { $env:DFIR_RECOVER_FILES } else { 5000 })
try { $Left = [Math]::Max(0, [Math]::Min($Left, ([IO.DriveInfo][IO.Path]::GetPathRoot($BasePath)).AvailableFreeSpace - 2GB)) } catch {}
$OutputDrive = [IO.Path]::GetPathRoot($BasePath).TrimEnd('\').ToUpperInvariant()

$Targets = if ($ImagePath) { @([PSCustomObject]@{ Name = $ImagePath; Device = $ImagePath; Tag = 'image' }) } else {
    @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.FileSystem -eq 'NTFS' -and $_.DriveLetter -and $_.DriveType -eq 'Fixed' } |
        ForEach-Object { [PSCustomObject]@{ Name = "$($_.DriveLetter):"; Device = "\\.\$($_.DriveLetter):"; Tag = "$($_.DriveLetter)" } })
}
$Volumes = [System.Collections.Generic.List[object]]::new(); $Listed = [System.Collections.Generic.List[object]]::new(); $Limits = @()
foreach ($t in $Targets) {
    Write-Host "[*] $($t.Name) looking for deleted files..." -ForegroundColor Cyan
    $v = [PSCustomObject]@{ Volume = $t.Name; Deleted = 0; Whole = 0; Part = 0; Gone = 0; NotTried = 0; NameOnly = 0; SavedMB = 0; List = $null; Note = '' }
    $mft = "$OutDir\$($t.Tag)_mft.tmp"; $usn = "$OutDir\$($t.Tag)_usn.tmp"
    try {
        $keep = if ($env:DFIR_RECOVER -eq '0') { $v.Note = 'listed only (DFIR_RECOVER=0)'; 0 }
            elseif (-not $ImagePath -and $t.Name.ToUpperInvariant() -eq $OutputDrive -and $env:DFIR_RECOVER_SAME_VOLUME -ne '1') { $v.Note = 'listed only: the evidence is saved on this volume, and saving more would overwrite deleted files. Collect to another drive to recover them'; 0 }
            else { $Count }
        # The live file table, not the one in the shadow copy: the free space must belong to the same moment.
        [void][DfirRawNtfs]::ExtractSystemFile($t.Device, 0, $mft)
        $dir = "$OutDir\$($t.Tag)"; New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $d = New-Object HawkRaw.Deleted
        try { if ([DfirRawNtfs]::ExtractUsnJournal($t.Device, $mft, $usn) -gt 0) { $d.Journal = $usn } } catch { Write-Log "$($t.Name): change journal not read: $($_.Exception.GetBaseException().Message)" 'WARN' }
        $d.Run($t.Device, $mft, $dir, $FileMax, $Left, $keep)
        $v.List = "$OutDir\$($t.Tag)_deleted_files.csv"; $d.WriteCsv($v.List)
        $Left -= $d.BytesSaved
        $v.Deleted = $d.Files.Count; $v.NameOnly = $d.NameOnly; $v.Whole = $d.Whole; $v.Part = $d.Part; $v.Gone = $d.Gone; $v.NotTried = $d.NotTried; $v.SavedMB = [Math]::Round($d.BytesSaved / 1MB, 1)
        $n = $names = 0
        foreach ($f in $d.Files) {
            # The CSV has every file. Here: what was saved, and the first of the others.
            if ($f.State -eq 'name only') { if ($names++ -ge 2000) { continue } }
            elseif (-not $f.SavedAs -and $n++ -ge 5000) { continue }
            $Listed.Add([PSCustomObject]@{ Path = $(if ($ImagePath) { $f.Path } else { $t.Name + $f.Path }); Size = $f.Size; State = $f.State; Note = $f.Note; CreatedUtc = $f.CreatedUtc; ModifiedUtc = $f.ModifiedUtc; ChangedUtc = $f.ChangedUtc; SavedAs = [string]$(if ($f.SavedAs) { "$($t.Tag)\$($f.SavedAs)" }); SHA256 = $f.Sha256 })
        }
        $d = $null; [GC]::Collect()
        if ($v.Note) { $Limits += "Deleted files on $($t.Name) were $($v.Note)." }
    } catch { $v.Note = "failed: $($_.Exception.GetBaseException().Message)"; $Limits += "Deleted files on $($t.Name) could not be read: $($_.Exception.GetBaseException().Message)" }
    finally { Remove-Item -LiteralPath $mft, $usn -Force -ErrorAction SilentlyContinue }
    Write-Log "$($t.Name): $($v.Deleted) deleted, $($v.Whole) whole, $($v.Part) part, $($v.Gone) gone, $($v.NotTried) not tried, $($v.NameOnly) name only, $($v.SavedMB) MB $($v.Note)"
    Write-Host "  [+] $($v.Deleted) deleted files listed, $($v.Whole) recovered whole, $($v.Part) in part $($v.Note)" -ForegroundColor Green
    $Volumes.Add($v)
}

[PSCustomObject]@{
    ChainOfCustody  = [PSCustomObject]@{ CaseNumber = $CaseNum; Hostname = $env:COMPUTERNAME; CollectedAt = [DateTime]::UtcNow.ToString('o'); ToolVersion = $Global:DFIR_ToolVersion }
    ArtifactType    = 'DeletedFiles'
    OutputDirectory = $OutDir
    Meaning         = 'ChangedUtc is the last recorded change of the entry, close to the time of deletion but not the same. A whole file had all of its space still free; it can hold later data if the space was used in between.'
    Limits          = $Limits
    Volumes         = $Volumes
    Files           = $Listed
} | ConvertTo-Json -Depth 5 -Compress | Out-File -FilePath $JsonFile -Encoding UTF8
[PSCustomObject]@{ FileName = $JsonFile; Hash = (Get-FileHash -LiteralPath $JsonFile -Algorithm SHA256).Hash; Generated = [DateTime]::UtcNow.ToString('o') } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8
Write-Host "[+] Deleted files done | JSON: $JsonFile" -ForegroundColor Green
Write-Log 'Completed'
