<#
.SYNOPSIS
    The collection report and "collect again", with a copy of the toolkit in which one step is broken.
    Needs no administrator rights and changes nothing outside its own folder. Exit code = number of failed assertions.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'
$Root = "$(Resolve-Path (Join-Path $PSScriptRoot '..'))"
$fail = 0
function Assert($name, [bool]$cond, $detail = '') {
    if ($cond) { Write-Host "  [PASS] $name" -ForegroundColor Green } else { Write-Host "  [FAIL] $name $detail" -ForegroundColor Red; $script:fail++ }
}
$work = Join-Path ([IO.Path]::GetTempPath()) ('dfir_cr_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force "$work\kit" | Out-Null
$oldOut = $env:DFIR_OUTPUT
Import-Module "$Root\Scripts\Infrastructure\Collection_Report.psm1" -Force
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
function Run([string[]]$a) { & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$work\kit\Run_IR_Collection.ps1" @a *> "$work\last.log"; $LASTEXITCODE }
function State($r, $id) { ($r.Items | Where-Object Id -eq $id).Status }
try {
    # -- The order of volatility --
    $tree = [Management.Automation.Language.Parser]::ParseFile("$Root\Run_IR_Collection.ps1", [ref]$null, [ref]$null)
    $plan = $tree.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$ExecutionPlan' }, $true)
    $table = $plan.Right.Find({ param($n) $n -is [Management.Automation.Language.HashtableAst] }, $true)
    $order = @($table.KeyValuePairs | ForEach-Object { $_.Item2.FindAll({ param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { Split-Path $_.Value -Leaf } })
    $stages = @($order | ForEach-Object { Get-CollectionStage $_ } | Where-Object { $_ -ne 6 })
    Assert 'the plan was read' ($order.Count -gt 60) "($($order.Count) steps)"
    Assert 'what disappears first is taken first (NIST SP 800-86, RFC 3227)' ((@($stages) -join ',') -eq (@($stages | Sort-Object) -join ',')) "($($stages -join ','))"
    Assert 'connections and sessions come before the memory' ($order[0] -eq 'Live_State' -and $order[1] -eq 'RAM_Dump')
    $missing = @($order | Where-Object { -not (Get-ChildItem "$Root\Scripts", "$Root\Tools" -Recurse -Filter "$_.ps1") })
    Assert 'every step has its script' (-not $missing.Count) "($($missing -join ', '))"

    # -- Faults seen on a real computer --
    $dollar = @(Get-ChildItem "$Root\Scripts" -Recurse -Filter *.ps1 | Select-String -SimpleMatch '"\$$"')
    Assert 'computer accounts are recognised without an error' (-not $dollar.Count -and 'PC01$' -match '\$$' -and 'anna' -notmatch '\$$') "($($dollar -join '; '))"
    $users = & (Import-Module "$Root\Scripts\Infrastructure\DFIR_Common.psm1" -Force -PassThru) {
        function Get-ChildItem { param([Parameter(Position = 0)]$Path, [switch]$Directory)
            if ("$Path" -like 'HKLM:*') { return }
            foreach ($n in 'anna', 'bert', 'carl') { [PSCustomObject]@{ Name = $n; FullName = "C:\Users\$n" } } }
        @(Get-DfirUserProfiles)
    }
    Assert 'several users stay several users' (@($users).Count -eq 3 -and @($users | ForEach-Object { "$($_.Path)" })[1] -eq 'C:\Users\bert') "($(@($users).Count))"

    # -- A run with one broken step --
    foreach ($d in 'Scripts', 'Tools', 'IOCs') { if (Test-Path "$Root\$d") { Copy-Item "$Root\$d" "$work\kit\$d" -Recurse } }
    Copy-Item "$Root\Run_IR_Collection.ps1" "$work\kit\"
    $arp = "$work\kit\Scripts\Network\ARP_Entries.ps1"; $good = [IO.File]::ReadAllText($arp)
    [IO.File]::WriteAllText($arp, "throw 'broken <b>on purpose</b>'")
    [IO.File]::WriteAllBytes("$work\small.img", (New-Object byte[] 1048576))
    $c = Run @('-OutputPath', "$work\one", '-Phase', 'Network', '-CaseNumber', 'CASE 1')
    $r = Read-CollectionReport "$work\one"
    Assert 'a run with a broken step says so' ($c -eq 2) "(exit $c)"
    Assert 'the broken step is Failed, after a second try' ((State $r 'ARP_Entries') -eq 'Failed' -and ($r.Items | Where-Object Id -eq 'ARP_Entries').Attempts -eq 2) "($(State $r 'ARP_Entries'))"
    Assert 'the others were collected' ((State $r 'DNS_Cache') -in 'Collected', 'Partly') "($(State $r 'DNS_Cache'))"
    Assert 'what nobody asked for is Skipped, not Failed' ((State $r 'Prefetch_Files') -eq 'Skipped' -or (State $r 'RAM_Dump') -eq 'Skipped')
    Assert 'every item of the plan is in the report' (-not @($order | Where-Object { $_ -notin $r.Items.Id }).Count) "($(@($order | Where-Object { $_ -notin $r.Items.Id }) -join ', '))"
    $page = @(Get-ChildItem "$work\one" -Filter 'COLLECTION_REPORT_*.html'); $html = [IO.File]::ReadAllText($page[0].FullName)
    Assert 'the page gives the reason, as text and never as code' ($html -match 'broken &lt;b&gt;on purpose' -and $html -notmatch 'broken <b>')
    Assert 'the page tells how to collect it again' ($html -match '-Recollect')
    Assert 'long notes do not squeeze the names of the items' ($html -match '<h2>All items</h2><table><colgroup>')
    $twice = [PSCustomObject]@{ ArtifactType = 'DeletedFiles'; Volumes = @([PSCustomObject]@{ Volume = 'E:'; Note = 'listed only: same disk' }, [PSCustomObject]@{ Volume = 'F:'; Note = 'another note' }); Limits = @('Deleted files on E: were listed only: same disk.') }
    $said = @(& (Get-Module Collection_Report) { param($d) Get-ArtifactReason $d } $twice)
    Assert 'a note is given once, and no other note is lost' ($said.Count -eq 2 -and @($said.Text -match 'same disk').Count -eq 1 -and @($said.Text -match 'F: another note').Count -eq 1) "($($said.Text -join ' | '))"
    $man = @(Get-ChildItem "$work\one" -Filter 'Evidence_Manifest_*.json' | Where-Object Name -notlike '*.hash.json')
    Assert 'the report is sealed with the evidence' ([IO.File]::ReadAllText($man[0].FullName) -match 'COLLECTION_REPORT_')
    $ir = @(Get-ChildItem "$work\one" -Filter '*.json' | Where-Object Name -like 'Collection_Report_*.json')
    Assert 'its limits reach the analysis' ("$($r.Limits)" -match 'Not collected: .*broken')
    $before = @(Get-ChildItem "$work\one" -File | Get-FileHash | ForEach-Object Hash) -join ''

    # -- Fixed, and collected again --
    [IO.File]::WriteAllText($arp, $good)
    $c = Run @('-Recollect', "$work\one", '-OutputPath', "$work\two")
    $q = Read-CollectionReport "$work\two"
    Assert 'collect again works' ($c -in 0, 2 -and (State $q 'ARP_Entries') -in 'Collected', 'Partly') "(exit $c, $(State $q 'ARP_Entries'))"
    Assert 'what was fine is not collected again' (($q.Items | Where-Object Id -eq 'DNS_Cache').From -eq 'first collection')
    Assert 'the case number is kept' ($q.ChainOfCustody.CaseNumber -eq $r.ChainOfCustody.CaseNumber) "($($q.ChainOfCustody.CaseNumber))"
    Assert 'the first evidence is unchanged' ((@(Get-ChildItem "$work\one" -File | Get-FileHash | ForEach-Object Hash) -join '') -eq $before)
    New-Item -ItemType Directory -Force "$work\halt" | Out-Null; [IO.File]::WriteAllText("$work\halt\_stop", 'x')
    $c = Run @('-OutputPath', "$work\halt", '-Phase', 'Network', '-CaseNumber', 'CASE 1')
    $h = Read-CollectionReport "$work\halt"
    Assert 'a stop on request is recorded and sealed' ($c -eq 2 -and (State $h 'DNS_Cache') -eq 'NotStarted' -and @(Get-ChildItem "$work\halt" -Filter 'Evidence_Manifest_*.json').Count -and -not (Test-Path "$work\halt\_stop")) "(exit $c, $(State $h 'DNS_Cache'))"
    Assert 'collecting into the sealed folder is refused' ((Run @('-Recollect', "$work\one", '-OutputPath', "$work\one")) -eq 1)
    Assert 'a folder without a report is refused' ((Run @('-Recollect', "$work\kit")) -eq 1)
    $other = (Get-ChildItem "$work\one" -Filter 'Collection_Report_*.json' | Where-Object Name -notlike '*.hash.json')[0]
    New-Item -ItemType Directory "$work\far" | Out-Null
    [IO.File]::WriteAllText("$work\far\$($other.Name)", [IO.File]::ReadAllText($other.FullName).Replace("`"$env:COMPUTERNAME`"", '"OTHER-PC"'))
    Assert 'the collection of another computer is refused' ((Run @('-Recollect', "$work\far")) -eq 1)

    # -- Windows does not answer --
    [IO.File]::WriteAllText($arp, "Get-CimInstance -Query `"SELECT * FROM CIM_DataFile WHERE Extension='zzq'`" -ErrorAction SilentlyContinue`r`n" + $good)
    $env:DFIR_QUERY_SECONDS = '1'
    try { $c = Run @('-Recollect', "$work\one", '-OutputPath', "$work\late") } finally { Remove-Item Env:\DFIR_QUERY_SECONDS }
    $l = (Read-CollectionReport "$work\late").Items | Where-Object Id -eq 'ARP_Entries'
    Assert 'a query without an answer ends, and the report says so' ($l.Status -eq 'Partly' -and "$($l.Reasons.Text)" -match 'did not answer') "(exit $c, $($l.Status), $($l.Reasons.Text))"
    [IO.File]::WriteAllText($arp, $good)

    # -- An interrupted run, and an image --
    New-Item -ItemType Directory "$work\cut" | Out-Null
    $r.Items | Where-Object Id -eq 'DNS_Cache' | ForEach-Object { $_.Status = 'NotStarted' }
    $r | ConvertTo-Json -Depth 7 | Out-File "$work\cut\_collection_progress.state" -Encoding UTF8
    Assert 'an interrupted run can be continued' ('DNS_Cache' -in @(Get-CollectionGap (Read-CollectionReport "$work\cut")))
    $c = Run @('-OutputPath', "$work\img", '-Phase', 'Live_State', '-DiskImage', "$work\small.img")
    $m = Read-CollectionReport "$work\img"
    $dd = @(Get-ChildItem "$work\img" -Recurse -Filter '*.dd')
    Assert 'an image is made on request and is identical' ((State $m 'Disk_Image') -eq 'Collected' -and $dd.Count -eq 1 -and (Get-FileHash $dd[0].FullName).Hash -eq (Get-FileHash "$work\small.img").Hash) "(exit $c, $(State $m 'Disk_Image'), $(($m.Items | Where-Object Id -eq 'Disk_Image').Reasons.Text))"
    $live = Get-ChildItem "$work\img" -Filter 'Live_State_*.json' | Where-Object Name -notlike '*.hash.json' | ForEach-Object { [IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json }
    Assert 'the first snapshot has connections, routes and the clock' (@($live.TcpConnections).Count -gt 0 -and @($live.Routes).Count -gt 0 -and $live.Clock.StartedUtc)
} catch {
    # A crash is a failure too. Without this the summary below would say that all is well.
    $fail++; Write-Host "  [FAIL] the test itself stopped: $_ ($($_.InvocationInfo.ScriptLineNumber))" -ForegroundColor Red
} finally {
    $env:DFIR_OUTPUT = $oldOut
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($fail) { Write-Host "Collection report: $fail FAILED" -ForegroundColor Red; Get-Content "$work\last.log" -Tail 5 -ErrorAction SilentlyContinue } else { Write-Host 'Collection report: ALL PASS' -ForegroundColor Green }
exit $fail
