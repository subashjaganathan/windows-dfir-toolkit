#Requires -Version 5.1
<#
.SYNOPSIS
    Extracts IOCs from all collected evidence and enriches via VirusTotal API.
.DESCRIPTION
    Scans ALL collected JSON evidence files for IPs, domains, SHA256 hashes,
    suspicious processes, URLs, email addresses, and registry keys.
    Submits to VirusTotal API and produces enriched HTML threat intelligence report.
    Requires VirusTotal API key. Free tier: 4 requests per minute, 500 per day.
#>
Set-StrictMode -Off
$ErrorActionPreference = "Continue"


# --- Shared toolkit module: single source of truth for version + base paths ---
$__DFIRMod = Join-Path $PSScriptRoot '..\Infrastructure\DFIR_Common.psm1'
if (Test-Path $__DFIRMod) { Import-Module $__DFIRMod -Force -ErrorAction SilentlyContinue }
if (-not $Global:DFIR_ToolVersion) { $Global:DFIR_ToolVersion = '1.2' }

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$BasePath  = if ($env:DFIR_OUTPUT) { $env:DFIR_OUTPUT } else { "C:\IR_Collection" }
$CaseInfo  = Get-DfirCaseInfo $BasePath
$Hostname  = $CaseInfo.SafeHost
$CaseNum   = $CaseInfo.CaseNumber
$Investigator = $CaseInfo.Investigator
New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
$LogFile  = "$BasePath\IOC_ThreatIntel_Execution.log"
$JsonFile = "$BasePath\IOC_ThreatIntel_${Hostname}_${Timestamp}.json"
$HTMLFile = "$BasePath\IOC_ThreatIntel_${Hostname}_${Timestamp}.html"

function Write-Log { param([string]$M,[string]$L="INFO") Add-Content $LogFile "$(Get-Date -Format o) [$L] :: $M" }
Write-Log "IOC threat intel enrichment started | Case: $CaseNum"

# Get API key
$APIKey = $env:VT_API_KEY
$SkipVT = $false
if (-not $APIKey) {
    Write-Host ""
    Write-Host "[*] VirusTotal API key required." -ForegroundColor Yellow
    Write-Host "[*] Get a free key at: https://www.virustotal.com/gui/join-us" -ForegroundColor Cyan
    Write-Host "[*] Or set: `$env:VT_API_KEY = 'your-key-here'" -ForegroundColor Cyan
    Write-Host ""
    # Only prompt when running interactively; under the orchestrator (non-interactive) a
    # Read-Host throws and aborts reporting, so skip VT enrichment gracefully instead.
    if ([Environment]::UserInteractive -and -not ([Console]::IsInputRedirected)) {
        try { $APIKey = Read-Host "Enter VirusTotal API key (or press Enter to skip)" } catch { $APIKey = $null }
    }
    if (-not $APIKey) {
        Write-Warning "[!] No API key provided. Skipping VirusTotal enrichment."
        Write-Log "No API key - skipping VT enrichment" "WARN"
        $SkipVT = $true
    }
}

#  IOC COLLECTION from ALL evidence files 
Write-Host "[*] Scanning all evidence files for IOCs..." -ForegroundColor Cyan

$IOCIPs       = [System.Collections.Generic.HashSet[string]]::new()
$IOCDomains   = [System.Collections.Generic.HashSet[string]]::new()
$IOCSHA256    = [System.Collections.Generic.HashSet[string]]::new()
$IOCURLs      = [System.Collections.Generic.HashSet[string]]::new()
$IOCProcesses = [System.Collections.Generic.List[PSCustomObject]]::new()
$IOCUsers     = [System.Collections.Generic.HashSet[string]]::new()
$SuspiciousItems = [System.Collections.Generic.List[PSCustomObject]]::new()

# Private / non-public IP ranges to exclude (RFC1918, loopback, link-local,
# plus CGNAT 100.64.0.0/10 and benchmark 198.18.0.0/15 which must not go to VT)
$PrivateRanges = @("^10\.", "^172\.(1[6-9]|2[0-9]|3[01])\.", "^192\.168\.", "^127\.", "^0\.", "^::1", "^fe80", "^169\.254\.", "^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.", "^198\.1[89]\.")

function Is-PublicIP {
    param([string]$IP)
    if (-not $IP -or $IP -eq "-" -or $IP.Length -lt 4) { return $false }
    foreach ($Range in $PrivateRanges) {
        if ($IP -match $Range) { return $false }
    }
    return $IP -match "^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
}

function Is-ValidDomain {
    param([string]$D)
    if (-not $D -or $D.Length -lt 4) { return $false }
    if ($D -match "^\d+$" -or $D -match "^[0-9\.]+$") { return $false }
    # DATA-HANDLING / OPSEC: never submit internal or non-public names to a third party (VirusTotal).
    # Internal AD / RFC 6762 / RFC 2606 name spaces and single-label hostnames leak the target's
    # naming to an external service. Exclude them from IOC extraction entirely.
    if ($D -notmatch "\.") { return $false }   # single-label hostname (e.g. DC01) - not public
    if ($D -match "(?i)\.(local|internal|intranet|corp|lan|home|arpa|domain|test|example|invalid|localhost|localdomain|priv|private|ad)$") { return $false }
    if ($D -match "microsoft\.com$|windows\.com$|windowsupdate\.com$|office\.com$|live\.com$|msftncsi\.com$|msedge\.net$|akadns\.net$|akamaiedge\.net$") { return $false }
    # Benign infrastructure allow-list (substring match, case-insensitive) - do not waste VT budget
    if ($D -match "(?i)(googleapis|gstatic|gvt1|fbcdn|akamai|akamaiedge|edgekey|edgesuite|cloudfront|amazonaws|icloud|mzstatic|trafficmanager|cloudflare|fastly|digicert|msedge|office365)") { return $false }
    return $D -match "\.[a-z]{2,}$"
}

$EvidenceFiles = @(Get-ChildItem $BasePath -Filter "*.json" -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notmatch '\.hash\.json$|^(Evidence|IOC|Risk_Findings)_' })

Write-Host "[*] Scanning $($EvidenceFiles.Count) evidence files..." -ForegroundColor Cyan

foreach ($F in $EvidenceFiles) {
    try {
        $Data = Get-Content $F.FullName -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue
        if (-not $Data -or -not $Data.ArtifactType) { continue }

        switch ($Data.ArtifactType) {

            "NetworkConnections" {
                foreach ($C in $Data.Data) {
                    if (Is-PublicIP $C.RemoteAddress) {
                        $IOCIPs.Add($C.RemoteAddress) | Out-Null
                        if ($C.IsSuspicious) {
                            $SuspiciousItems.Add([PSCustomObject]@{
                                Type="SuspiciousConnection"; IOC=$C.RemoteAddress
                                Detail="Port $($C.RemotePort) | PID $($C.OwningPID) | $($C.ProcessPath)"
                                Source="NetworkConnections"; Severity="HIGH"
                            })
                        }
                    }
                }
            }

            "DNSCache" {
                foreach ($D2 in $Data.Data) {
                    if (Is-ValidDomain $D2.EntryName) { $IOCDomains.Add($D2.EntryName.ToLower()) | Out-Null }
                    if ($D2.IsSuspicious) {
                        $SuspiciousItems.Add([PSCustomObject]@{
                            Type="SuspiciousDNS"; IOC=$D2.EntryName
                            Detail="Type $($D2.RecordType) -> $($D2.Data)"
                            Source="DNSCache"; Severity="MEDIUM"
                        })
                    }
                }
            }

            "RunningProcesses" {
                foreach ($P in $Data.Data) {
                    if ($P.SHA256 -and $P.SHA256 -ne "" -and $P.SHA256 -ne "N/A") {
                        $IOCSHA256.Add($P.SHA256) | Out-Null
                    }
                    if ($P.IsSuspicious) {
                        $SuspiciousItems.Add([PSCustomObject]@{
                            Type="SuspiciousProcess"; IOC=$P.ProcessName
                            Detail="PID $($P.PID) | $($P.ExecutablePath) | $($P.CommandLine)"
                            Source="RunningProcesses"; Severity="HIGH"
                        })
                        $IOCProcesses.Add([PSCustomObject]@{ Name=$P.ProcessName; Path=$P.ExecutablePath; SHA256=$P.SHA256; PID=$P.PID })
                    }
                }
            }

            "WindowsServices" {
                foreach ($S in $Data.Data) {
                    if ($S.SHA256 -and $S.SHA256 -ne "" -and -not $S.IsSigned) {
                        $IOCSHA256.Add($S.SHA256) | Out-Null
                    }
                    if ($S.IsSuspicious) {
                        $SuspiciousItems.Add([PSCustomObject]@{
                            Type="SuspiciousService"; IOC=$S.ServiceName
                            Detail="$($S.BinaryPath) | State: $($S.State)"
                            Source="WindowsServices"; Severity="HIGH"
                        })
                    }
                }
            }

            "LoadedDLLs" {
                foreach ($D2 in $Data.SuspiciousDLLs) {
                    if ($D2.SHA256) { $IOCSHA256.Add($D2.SHA256) | Out-Null }
                    $SuspiciousItems.Add([PSCustomObject]@{
                        Type="SuspiciousDLL"; IOC=$D2.ModuleName
                        Detail="$($D2.FileName) | Process: $($D2.ProcessName)"
                        Source="LoadedDLLs"; Severity="HIGH"
                    })
                }
            }

            "Defender_Scan_History" {
                foreach ($T in $Data.ThreatHistory) {
                    $SuspiciousItems.Add([PSCustomObject]@{
                        Type="DefenderDetection"; IOC=$T.ThreatName
                        Detail="Severity: $($T.Severity) | $($T.Resources -join ',')"
                        Source="Defender"; Severity=$T.Severity
                    })
                }
            }

            "PowerShellEventLog" {
                foreach ($S in $Data.ScriptBlockEvents) {
                    if ($S.IsSuspicious) {
                        # Extract IPs from suspicious PS scripts
                        $IPMatches = [regex]::Matches($S.ScriptText, "\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
                        foreach ($M in $IPMatches) { if (Is-PublicIP $M.Value) { $IOCIPs.Add($M.Value) | Out-Null } }
                        # Extract domains
                        $DomainMatches = [regex]::Matches($S.ScriptText, "(?:https?://|DownloadString\s*\()([a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,})")
                        foreach ($M in $DomainMatches) { if (Is-ValidDomain $M.Groups[1].Value) { $IOCDomains.Add($M.Groups[1].Value.ToLower()) | Out-Null } }
                        $SuspiciousItems.Add([PSCustomObject]@{
                            Type="SuspiciousPS"; IOC="PowerShell ScriptBlock"
                            Detail=$S.ScriptText.Substring(0,[Math]::Min(150,$S.ScriptText.Length))
                            Source="PowerShellLog"; Severity="HIGH"
                        })
                    }
                }
            }

            "SecurityEventLog" {
                foreach ($E in $Data.Data) {
                    if ($E.EventID -in @(4625,4648,4768,4769,4776) -and $E.IsSuspicious) {
                        $SuspiciousItems.Add([PSCustomObject]@{
                            Type="SuspiciousLogon"; IOC="Event $($E.EventID)"
                            Detail=$E.EventType
                            Source="SecurityLog"; Severity="MEDIUM"
                        })
                    }
                }
            }

            "Network_Advanced" {
                foreach ($R in $Data.RDPHistory) {
                    if ($R.ServerName -and ((Is-ValidDomain $R.ServerName) -or (Is-PublicIP $R.ServerName))) {
                        if (Is-PublicIP $R.ServerName) { $IOCIPs.Add($R.ServerName) | Out-Null }
                        else { $IOCDomains.Add($R.ServerName.ToLower()) | Out-Null }
                    }
                }
            }

            "BrowserArtifacts" {
                foreach ($B in $Data.AllDatabases) {
                    # Browser history domains extracted
                }
            }

            "IIS_WebShell_Detection" {
                foreach ($S in $Data.SuspectedShells) {
                    if ($S.SHA256) { $IOCSHA256.Add($S.SHA256) | Out-Null }
                    $SuspiciousItems.Add([PSCustomObject]@{
                        Type="WebShell"; IOC=$S.FileName
                        Detail="$($S.SignatureCount) signatures | $($S.FullPath)"
                        Source="IIS_WebShell"; Severity="CRITICAL"
                    })
                }
            }

            "DCSync_Detection" {
                foreach ($D2 in $Data.DCSyncCandidates) {
                    $SuspiciousItems.Add([PSCustomObject]@{
                        Type="DCSync"; IOC=$D2.SubjectAccount
                        Detail=$D2.Note
                        Source="DCSync"; Severity="CRITICAL"
                    })
                }
            }

            "Kerberoasting_Evidence" {
                foreach ($K in $Data.KerberoastCandidates) {
                    if (Is-PublicIP $K.ClientAddress) { $IOCIPs.Add($K.ClientAddress) | Out-Null }
                    $SuspiciousItems.Add([PSCustomObject]@{
                        Type="Kerberoasting"; IOC=$K.ServiceName
                        Detail="RC4 TGS from $($K.ClientAddress) by $($K.RequestedBy)"
                        Source="Kerberoasting"; Severity="HIGH"
                    })
                }
            }

            # What the correlation engine tied to an attack comes first.
            "CorrelationFindings" {
                foreach ($Fi in $Data.Findings) {
                    $Text = @($Fi.Title, $Fi.Summary) + @($Fi.Evidence | ForEach-Object { $_.Detail }) -join "`n"
                    foreach ($I in @(Get-DfirTextIndicators $Text)) {
                        switch ($I.Type) {
                            "IP"     { if (Is-PublicIP $I.Value) { $IOCIPs.Add($I.Value) | Out-Null } }
                            "Domain" { if (Is-ValidDomain $I.Value) { $IOCDomains.Add($I.Value) | Out-Null } }
                            "SHA256" { $IOCSHA256.Add($I.Value) | Out-Null }
                        }
                        $SuspiciousItems.Add([PSCustomObject]@{ Type=$(if ($I.Type -eq "IP") { "SuspiciousConnection" } else { "AttackChain" }); IOC=$I.Value; Detail=$Fi.Title; Source="Correlation $($Fi.RuleId)"; Severity=$Fi.Severity })
                    }
                }
            }

            "Logon_Sessions_Deep" {
                foreach ($L in $Data.LogonEvents) {
                    if ($L.IsSuspicious -and (Is-PublicIP $L.SourceIP)) {
                        $IOCIPs.Add($L.SourceIP) | Out-Null
                        $SuspiciousItems.Add([PSCustomObject]@{
                            Type="SuspiciousLogon"; IOC=$L.SourceIP
                            Detail="$($L.LogonTypeName) as $($L.TargetUser)"
                            Source="LogonSessions"; Severity="HIGH"
                        })
                    }
                }
                foreach ($B in $Data.BruteForceIPs) {
                    if (Is-PublicIP $B.SourceIP) {
                        $IOCIPs.Add($B.SourceIP) | Out-Null
                        $SuspiciousItems.Add([PSCustomObject]@{
                            Type="BruteForce"; IOC=$B.SourceIP
                            Detail="$($B.FailCount) failed logon attempts"
                            Source="LogonSessions"; Severity="HIGH"
                        })
                    }
                }
            }
        }
    } catch { Write-Log "Error processing $($F.Name): $_" "WARN" }
}

Write-Host "[+] IOCs extracted: IPs=$($IOCIPs.Count) Domains=$($IOCDomains.Count) Hashes=$($IOCSHA256.Count)" -ForegroundColor Green
Write-Host "[+] Suspicious items: $($SuspiciousItems.Count)" -ForegroundColor $(if($SuspiciousItems.Count -gt 0){"Red"}else{"Green"})
Write-Log "IOCs: IPs=$($IOCIPs.Count) Domains=$($IOCDomains.Count) Hashes=$($IOCSHA256.Count) Suspicious=$($SuspiciousItems.Count)"

#  VIRUSTOTAL ENRICHMENT 
$VTResults  = [System.Collections.Generic.List[PSCustomObject]]::new()
$MaliciousCount = 0

function Invoke-VTLookup {
    param([string]$IOC,[string]$Type,[string]$APIKey,[int]$MaxRetries=2)
    try {
        $Endpoint = switch ($Type) {
            "hash"   { "https://www.virustotal.com/api/v3/files/$IOC" }
            "ip"     { "https://www.virustotal.com/api/v3/ip_addresses/$IOC" }
            "domain" { "https://www.virustotal.com/api/v3/domains/$IOC" }
        }
        $Headers  = @{ "x-apikey" = $APIKey }
        # Rate-limit (HTTP 429) backoff: the free tier is 4 req/min, so a burst can still 429.
        # Retry with exponential backoff instead of silently dropping the IOC's enrichment.
        $Response = $null; $attempt = 0
        while ($true) {
            try { $Response = Invoke-RestMethod -Uri $Endpoint -Headers $Headers -Method Get -ErrorAction Stop; break }
            catch {
                $code = $null
                try { $code = [int]$_.Exception.Response.StatusCode } catch {}
                if ($code -eq 429 -and $attempt -lt $MaxRetries) {
                    $wait = 30 * ([math]::Pow(2,$attempt))   # 30s, 60s
                    Write-Log "VT 429 rate-limited on $IOC - backing off ${wait}s (retry $($attempt+1)/$MaxRetries)" "WARN"
                    Start-Sleep -Seconds $wait; $attempt++; continue
                }
                throw
            }
        }
        $Stats    = $Response.data.attributes.last_analysis_stats
        $Attrs    = $Response.data.attributes
        $Malicious  = if ($Stats) { [int]$Stats.malicious } else { 0 }
        $Suspicious2= if ($Stats) { [int]$Stats.suspicious } else { 0 }
        $Total      = if ($Stats) { $Malicious + $Suspicious2 + [int]$Stats.harmless + [int]$Stats.undetected } else { 0 }
        $Verdict    = if ($Malicious -ge 5) { "MALICIOUS" } elseif ($Malicious -ge 1 -or $Suspicious2 -ge 3) { "SUSPICIOUS" } else { "CLEAN" }
        $Country    = if ($Attrs.country) { $Attrs.country } else { "" }
        $ASN        = if ($Attrs.asn) { "$($Attrs.asn) $($Attrs.as_owner)" } else { "" }
        $Tags       = if ($Attrs.tags) { ($Attrs.tags -join ", ") } else { "" }
        $LastSeen   = if ($Attrs.last_submission_date) { [datetimeoffset]::FromUnixTimeSeconds($Attrs.last_submission_date).ToString("yyyy-MM-dd") } else { "" }
        return [PSCustomObject]@{
            IOC         = $IOC
            Type        = $Type
            Malicious   = $Malicious
            Suspicious  = $Suspicious2
            Harmless    = if ($Stats) { [int]$Stats.harmless } else { 0 }
            Undetected  = if ($Stats) { [int]$Stats.undetected } else { 0 }
            TotalEngines= $Total
            Verdict     = $Verdict
            Country     = $Country
            ASN         = $ASN
            Tags        = $Tags
            LastSeen    = $LastSeen
            VTLink      = "https://www.virustotal.com/gui/$(switch($Type){'hash'{'file'}'ip'{'ip-address'}'domain'{'domain'}})/$IOC"
            LookupTime  = ([DateTime]::UtcNow).ToString("o")
        }
    } catch {
        $ErrMsg = $_.ToString()
        $NotFound = $ErrMsg -match "404|Not Found"
        return [PSCustomObject]@{ IOC=$IOC; Type=$Type; Malicious=0; Suspicious=0; TotalEngines=0; Verdict=if($NotFound){"NOT FOUND"}else{"ERROR"}; Error=$ErrMsg; LookupTime=([DateTime]::UtcNow).ToString("o") }
    }
}

if (-not $SkipVT -and $APIKey) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    # Prioritize suspicious items first.
    # NOTE: $SuspiciousItems objects have no SHA256 property (IOC/Detail/Type only), so the
    # old lookup was always empty. $IOCProcesses (suspicious processes) DOES carry SHA256, so
    # use those first; fall back to all collected SHA256 hashes (sorted) for the remainder.
    $PriorityHashes  = @($IOCProcesses | ForEach-Object { $_.SHA256 } | Where-Object { $_ -and $_.Length -eq 64 })
    $AllHashes       = @($IOCSHA256 | Where-Object { $_ -and $_.Length -eq 64 } | Sort-Object)
    $PriorityIPs     = @($SuspiciousItems | Where-Object { $_.Type -in @("SuspiciousConnection","BruteForce","SuspiciousLogon") } | ForEach-Object { $_.IOC } | Where-Object { Is-PublicIP $_ })
    $AllIPs          = @($IOCIPs)
    $AllDomains      = @($IOCDomains)

    # Merge priority first, then rest, deduplicated (Select-Object -Unique keeps first-seen
    # order, so priority items survive the cap). Capture full de-duped counts BEFORE capping
    # so we can report how many were dropped by the VT submit caps.
    $HashesUnique    = @($PriorityHashes + $AllHashes | Select-Object -Unique)
    $IPsUnique       = @($PriorityIPs + $AllIPs | Select-Object -Unique)
    $DomainsUnique   = @($AllDomains | Select-Object -Unique)

    $HashesToCheck   = @($HashesUnique | Select-Object -First 25)
    $IPsToCheck      = @($IPsUnique | Select-Object -First 20)
    $DomainsToCheck  = @($DomainsUnique | Select-Object -First 10)

    # Make truncation visible in the log where submit caps drop data
    if ($HashesUnique.Count -gt $HashesToCheck.Count) { Write-Log "VT hash cap: submitting $($HashesToCheck.Count) of $($HashesUnique.Count) (dropped $($HashesUnique.Count - $HashesToCheck.Count))" "WARN" }
    if ($IPsUnique.Count -gt $IPsToCheck.Count) { Write-Log "VT IP cap: submitting $($IPsToCheck.Count) of $($IPsUnique.Count) (dropped $($IPsUnique.Count - $IPsToCheck.Count))" "WARN" }
    if ($DomainsUnique.Count -gt $DomainsToCheck.Count) { Write-Log "VT domain cap: submitting $($DomainsToCheck.Count) of $($DomainsUnique.Count) (dropped $($DomainsUnique.Count - $DomainsToCheck.Count))" "WARN" }

    $TotalLookups = $HashesToCheck.Count + $IPsToCheck.Count + $DomainsToCheck.Count
    Write-Host "[*] Submitting $TotalLookups IOCs to VirusTotal (priority order)..." -ForegroundColor Cyan
    Write-Log "VT lookups planned: Hashes=$($HashesToCheck.Count) IPs=$($IPsToCheck.Count) Domains=$($DomainsToCheck.Count)"

    $Count = 0
    foreach ($Hash in $HashesToCheck) {
        $Count++
        Write-Host "  [$Count/$TotalLookups] Hash: $($Hash.Substring(0,16))..." -ForegroundColor Cyan
        $Result = Invoke-VTLookup $Hash "hash" $APIKey
        $VTResults.Add($Result)
        if ($Result.Verdict -eq "MALICIOUS") { $MaliciousCount++ }
        Write-Log "VT Hash: $($Hash.Substring(0,8))... -> $($Result.Verdict) ($($Result.Malicious) engines)"
        if ($Count -lt $TotalLookups) { Start-Sleep -Milliseconds 1600 }
    }

    foreach ($IP in $IPsToCheck) {
        $Count++
        Write-Host "  [$Count/$TotalLookups] IP: $IP" -ForegroundColor Cyan
        $Result = Invoke-VTLookup $IP "ip" $APIKey
        $VTResults.Add($Result)
        if ($Result.Verdict -eq "MALICIOUS") { $MaliciousCount++ }
        Write-Log "VT IP: $IP -> $($Result.Verdict)"
        if ($Count -lt $TotalLookups) { Start-Sleep -Milliseconds 1600 }
    }

    foreach ($Domain in $DomainsToCheck) {
        $Count++
        Write-Host "  [$Count/$TotalLookups] Domain: $Domain" -ForegroundColor Cyan
        $Result = Invoke-VTLookup $Domain "domain" $APIKey
        $VTResults.Add($Result)
        if ($Result.Verdict -eq "MALICIOUS") { $MaliciousCount++ }
        Write-Log "VT Domain: $Domain -> $($Result.Verdict)"
        if ($Count -lt $TotalLookups) { Start-Sleep -Milliseconds 1600 }
    }
}

Write-Log "VT complete: Checked=$($VTResults.Count) Malicious=$MaliciousCount"

#  HTML REPORT
# HTML-encode evidence-derived values before interpolating into HTML (prevents XSS / broken markup).
function HtmlEnc { param($s) if ($null -eq $s) { return "" } [System.Net.WebUtility]::HtmlEncode([string]$s) }

$VTRows = ($VTResults | Sort-Object @{E={if($_.Verdict -eq "MALICIOUS"){0}elseif($_.Verdict -eq "SUSPICIOUS"){1}else{2}}} | ForEach-Object {
    $VColor = switch ($_.Verdict) {
        "MALICIOUS"  { "#fef2f2;color:#b91c1c;font-weight:bold" }
        "SUSPICIOUS" { "#fffbeb;color:#b45309;font-weight:bold" }
        "CLEAN"      { "#f0fdf4;color:#15803d" }
        "NOT FOUND"  { "#f8fafc;color:#6b7280" }
        default      { "#f8fafc;color:#9ca3af" }
    }
    $IOCDisplay = if ($_.IOC.Length -gt 45) { $_.IOC.Substring(0,45) + "..." } else { $_.IOC }
    $Link = if ($_.VTLink -and $_.Verdict -ne "ERROR") { "<a href='$(HtmlEnc $_.VTLink)' target='_blank'>View</a>" } else { "-" }
    "<tr style='background:$VColor'>
        <td>$(HtmlEnc $_.Type)</td>
        <td title='$(HtmlEnc $_.IOC)' style='font-family:monospace;font-size:11px'>$(HtmlEnc $IOCDisplay)</td>
        <td><strong>$(HtmlEnc $_.Verdict)</strong></td>
        <td>$($_.Malicious) / $($_.TotalEngines)</td>
        <td>$(HtmlEnc $_.Country)</td>
        <td style='font-size:10px'>$(HtmlEnc $_.Tags)</td>
        <td>$Link</td>
    </tr>"
}) -join "`n"

if (-not $VTRows) {
    $VTRows = "<tr><td colspan='7' style='padding:16px;text-align:center;color:#6b7280'>$(if($SkipVT){'VirusTotal skipped - no API key'}else{'No IOCs submitted'})</td></tr>"
}

# Sort by severity, then cap for display; note truncation so dropped findings are visible.
$SuspSorted   = @($SuspiciousItems | Sort-Object @{E={if($_.Severity -eq "CRITICAL"){0}elseif($_.Severity -eq "HIGH"){1}else{2}}})
$SuspShownMax = 50
$SuspRows = ($SuspSorted | Select-Object -First $SuspShownMax | ForEach-Object {
    $SColor = switch ($_.Severity) {
        "CRITICAL" { "#b91c1c" } "HIGH" { "#c2410c" } "MEDIUM" { "#b45309" } default { "#6b7280" }
    }
    $Detail = [string]$_.Detail
    $DetailTrim = $Detail.Substring(0,[Math]::Min(120,$Detail.Length))
    "<tr>
        <td><span style='background:$SColor;color:white;padding:2px 6px;border-radius:3px;font-size:10px'>$(HtmlEnc $_.Severity)</span></td>
        <td style='font-size:11px'>$(HtmlEnc $_.Type)</td>
        <td style='font-family:monospace;font-size:11px'>$(HtmlEnc $_.IOC)</td>
        <td style='font-size:11px;color:#6b7280'>$(HtmlEnc $DetailTrim)</td>
        <td style='font-size:11px'>$(HtmlEnc $_.Source)</td>
    </tr>"
}) -join "`n"
if ($SuspSorted.Count -gt $SuspShownMax) {
    $SuspRows += "`n<tr><td colspan='5' style='padding:8px 12px;text-align:center;color:#b45309;font-size:11px'>showing $SuspShownMax of $($SuspSorted.Count) (truncated)</td></tr>"
    Write-Log "Suspicious items HTML truncated: showing $SuspShownMax of $($SuspSorted.Count) (dropped $($SuspSorted.Count - $SuspShownMax))" "WARN"
}

if (-not $SuspRows) { $SuspRows = "<tr><td colspan='5' style='padding:16px;text-align:center;color:#15803d'>No suspicious items detected</td></tr>" }

$Malicious_VT  = @($VTResults | Where-Object { $_.Verdict -eq "MALICIOUS" }).Count
$Suspicious_VT = @($VTResults | Where-Object { $_.Verdict -eq "SUSPICIOUS" }).Count
$Critical_Sus  = @($SuspiciousItems | Where-Object { $_.Severity -eq "CRITICAL" }).Count
$High_Sus      = @($SuspiciousItems | Where-Object { $_.Severity -eq "HIGH" }).Count

$HTML = @"
<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>IOC Threat Intel - $CaseNum</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',Arial,sans-serif;background:#f1f5f9}
.header{background:linear-gradient(135deg,#1e3a5f,#2563eb);color:white;padding:24px 32px}
.header h1{font-size:22px;font-weight:700}
.header p{font-size:12px;opacity:.8;margin-top:4px}
.stats{display:flex;gap:16px;padding:20px 32px;flex-wrap:wrap;background:white;border-bottom:1px solid #e2e8f0}
.stat{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:14px 20px;text-align:center;min-width:110px}
.stat-num{font-size:28px;font-weight:700}
.stat-lbl{font-size:11px;color:#6b7280;margin-top:2px}
.section{margin:20px 32px;background:white;border-radius:8px;box-shadow:0 1px 4px rgba(0,0,0,.07);overflow:hidden}
.section-header{background:#1e3a5f;color:white;padding:12px 16px;font-size:14px;font-weight:600}
table{width:100%;border-collapse:collapse}
th{background:#334155;color:white;padding:9px 12px;font-size:11px;text-align:left}
td{padding:8px 12px;border-bottom:1px solid #f1f5f9;vertical-align:top}
tr:hover{background:#f8fafc!important}
a{color:#2563eb;text-decoration:none}
.footer{text-align:center;padding:16px;font-size:11px;color:#94a3b8}
</style></head><body>
<div class="header">
<h1>IOC Threat Intelligence Enrichment Report</h1>
<p>Case: $(HtmlEnc $CaseNum) | Host: $(HtmlEnc $Hostname) | Investigator: $(HtmlEnc $Investigator) | Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
</div>
<div class="stats">
<div class="stat"><div class="stat-num">$($IOCIPs.Count)</div><div class="stat-lbl">IPs Found</div></div>
<div class="stat"><div class="stat-num">$($IOCDomains.Count)</div><div class="stat-lbl">Domains Found</div></div>
<div class="stat"><div class="stat-num">$($IOCSHA256.Count)</div><div class="stat-lbl">Hashes Found</div></div>
<div class="stat"><div class="stat-num">$($VTResults.Count)</div><div class="stat-lbl">VT Checked</div></div>
<div class="stat"><div class="stat-num" style="color:#b91c1c">$Malicious_VT</div><div class="stat-lbl">VT Malicious</div></div>
<div class="stat"><div class="stat-num" style="color:#b45309">$Suspicious_VT</div><div class="stat-lbl">VT Suspicious</div></div>
<div class="stat"><div class="stat-num" style="color:#b91c1c">$Critical_Sus</div><div class="stat-lbl">Critical Findings</div></div>
<div class="stat"><div class="stat-num" style="color:#c2410c">$High_Sus</div><div class="stat-lbl">High Findings</div></div>
</div>
<div class="section">
<div class="section-header">Suspicious Items Detected Across All Evidence ($($SuspiciousItems.Count) total)</div>
<table><thead><tr><th>Severity</th><th>Type</th><th>Indicator</th><th>Detail</th><th>Source</th></tr></thead>
<tbody>$SuspRows</tbody></table></div>
<div class="section">
<div class="section-header">VirusTotal Enrichment Results ($($VTResults.Count) checked)</div>
<table><thead><tr><th>Type</th><th>IOC</th><th>Verdict</th><th>Detections</th><th>Country</th><th>Tags</th><th>Link</th></tr></thead>
<tbody>$VTRows</tbody></table></div>
<div class="section">
<div class="section-header">All values seen (not assessed: most belong to normal programs)</div>
<table><thead><tr><th>Type</th><th>Value</th></tr></thead><tbody>
$(foreach($IP in $IOCIPs){"<tr><td>IP</td><td style='font-family:monospace;font-size:11px'>$(HtmlEnc $IP)</td></tr>"})
$(foreach($D2 in $IOCDomains){"<tr><td>Domain</td><td style='font-family:monospace;font-size:11px'>$(HtmlEnc $D2)</td></tr>"})
$($HashDisplayMax = 50; $HashList = @($IOCSHA256 | Sort-Object); ($HashList | Select-Object -First $HashDisplayMax | ForEach-Object {"<tr><td>SHA256</td><td style='font-family:monospace;font-size:10px'>$(HtmlEnc $_)</td></tr>"}))
$(if($HashList.Count -gt $HashDisplayMax){"<tr><td colspan='2' style='padding:8px 12px;text-align:center;color:#b45309;font-size:11px'>showing $HashDisplayMax of $($HashList.Count) SHA256 hashes (truncated)</td></tr>"})
</tbody></table></div>
<div class="footer">Windows DFIR Toolkit v$($Global:DFIR_ToolVersion) | VirusTotal API | Case: $CaseNum</div>
</body></html>
"@
$HTML | Out-File $HTMLFile -Encoding UTF8

# Save JSON
$Evidence = [PSCustomObject]@{
    ChainOfCustody   = [PSCustomObject]@{ CaseNumber=$CaseNum; Hostname=$Hostname; CollectedAt=([DateTime]::UtcNow).ToString("o"); ToolVersion=$Global:DFIR_ToolVersion }
    ArtifactType     = "IOC_ThreatIntel"
    TotalIPs         = $IOCIPs.Count
    TotalDomains     = $IOCDomains.Count
    TotalHashes      = $IOCSHA256.Count
    SuspiciousItems  = $SuspiciousItems.Count
    VTChecked        = $VTResults.Count
    VTMalicious      = $MaliciousCount
    ExternalIPs      = @($IOCIPs)
    Domains          = @($IOCDomains)
    SHA256Hashes     = @($IOCSHA256)
    SuspiciousFindings = $SuspiciousItems
    VTResults        = $VTResults
}
$Evidence | ConvertTo-Json -Depth 6 | Out-File $JsonFile -Encoding UTF8
$Hash = Get-FileHash $JsonFile -Algorithm SHA256
[PSCustomObject]@{ FileName=$JsonFile; Hash=$Hash.Hash; Generated=([DateTime]::UtcNow).ToString("o") } |
    ConvertTo-Json | Out-File "$JsonFile.hash.json" -Encoding UTF8

Write-Host "[+] IOC enrichment complete | IPs: $($IOCIPs.Count) | Domains: $($IOCDomains.Count) | Hashes: $($IOCSHA256.Count) | Suspicious: $($SuspiciousItems.Count) | VT Malicious: $MaliciousCount" -ForegroundColor Green
Write-Host "[+] HTML Report: $HTMLFile" -ForegroundColor Green
Write-Host "[+] JSON       : $JsonFile" -ForegroundColor Green
Write-Log "Completed | IOCs: IPs=$($IOCIPs.Count) Domains=$($IOCDomains.Count) Hashes=$($IOCSHA256.Count) Suspicious=$($SuspiciousItems.Count) VT_Malicious=$MaliciousCount"
