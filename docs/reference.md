# Windows DFIR Toolkit: reference

Script list, coverage tables, output layout and troubleshooting. Start with the [README](../README.md) if you are new to the toolkit.

- [Technical Architecture](#technical-architecture)
- [Run Commands](#run-commands)
- [Complete Script Reference](#complete-script-reference)
- [Volatile Data Coverage](#volatile-data-coverage)
- [Non-Volatile Data Coverage](#non-volatile-data-coverage)
- [Order of Volatility](#order-of-volatility)
- [Standards](#standards)
- [AI Attack Detection](#ai-attack-detection)
- [MITRE ATT&CK Coverage](#mitre-attck-coverage)
- [Output Structure](#output-structure)
- [Evidence Integrity](#evidence-integrity)
- [Platform Compatibility](#platform-compatibility)
- [Post-Collection Analysis](#post-collection-analysis)
- [Enterprise Deployment](#enterprise-deployment)
- [Troubleshooting](#troubleshooting)
- [Known Issues and Workarounds](#known-issues-and-workarounds)
- [USB Kit](#usb-kit)
- [Download Integrity & Code Signing](#download-integrity--code-signing)
- [Acknowledgements](#acknowledgements)

## Technical Architecture

### Design Principles

```
Native API first        : CIM/WMI, .NET framework, COM objects, registry
Zero dependencies       : No external modules, no third-party libraries
Atomic writes           : No partial evidence files ever written
Parallel-safe           : Each script is fully independent
Fail-safe execution     : One script failure never stops the rest
Read-only by default    : Disk/registry/event artifacts never modified; live-response
                          actions (memory driver, packet-capture trace, opt-in AV exclusion)
                          are the only state changes and are explicit
```

### Performance Engineering

- Pre-built hashtables for O(1) process lookups instead of O(n) loops
- Single WMI call for process table shared across scripts
- SHA256 hash cache to avoid recomputing the same binary
- Generic List over array concatenation for large datasets
- Event log FilterHashtable queries instead of post-filter Where-Object
- Depth-limited, files-only scans scoped to staging/document folders (ADS, Mark-of-the-Web,
  macro documents, AI model files) instead of unbounded full-profile recursion

### Evidence Integrity Pipeline

```
Collection -> SHA256 hash -> .hash.json file -> Evidence manifest -> Manifest hash
```

Every artifact file receives an individual SHA256 hash stored in a companion `.hash.json` file. A master evidence manifest aggregates all file hashes and is itself SHA256 hashed, creating a tamper-evident chain.

### OS-Aware Collection

The toolkit auto-detects the operating system at runtime and adapts:

| Feature | Workstation Mode | Server Mode |
|---------|-----------------|-------------|
| Prefetch | Collected | Fallback to RecentFileCache |
| Browser history | Chrome, Edge, Firefox | IIS access logs |
| SRUM database | Full collection | Full collection |
| File share events | Not applicable | Events 4663, 5140, 5145 |
| DFS replication | Not applicable | Collected |

## Run Commands

### Full Collection

```powershell
.\Run_IR_Collection.ps1
```

### Save to External Drive (USB / Hard Disk)

```powershell
# Save directly to USB drive
.\Run_IR_Collection.ps1 -OutputPath "E:\IR_Collection"

# Save to external hard disk
.\Run_IR_Collection.ps1 -OutputPath "D:\Cases\IR-2026-001"

# Save to network share
.\Run_IR_Collection.ps1 -OutputPath "\\FileServer\IR\Cases\IR-2026-001"
```

### With Case Metadata

```powershell
$env:DFIR_CASE = "IR-2026-001"
$env:DFIR_INV  = "InvestigatorName"
$env:DFIR_DAYS = "30"
.\Run_IR_Collection.ps1
```

### Triage Profile

```powershell
.\Run_IR_Collection.ps1 -Profile Triage
```

A fast first look: running processes, network state, event logs, persistence, accounts,
lateral movement and defence status, the registry files, `$MFT` and priority 1 of the path list, plus
the reports. It leaves out the RAM image, pagefile, loaded DLLs, browsers and packet capture, so follow up with a full
run if the host turns out to matter. `-Phase` takes priority over `-Profile`.

### Single Phase

```powershell
.\Run_IR_Collection.ps1 -Phase System
.\Run_IR_Collection.ps1 -Phase Network
.\Run_IR_Collection.ps1 -Phase EventLogs
.\Run_IR_Collection.ps1 -Phase Persistence
.\Run_IR_Collection.ps1 -Phase Memory
.\Run_IR_Collection.ps1 -Phase Execution
.\Run_IR_Collection.ps1 -Phase FileSystem
.\Run_IR_Collection.ps1 -Phase Credentials
.\Run_IR_Collection.ps1 -Phase ActiveDirectory
.\Run_IR_Collection.ps1 -Phase ThreatHunting
.\Run_IR_Collection.ps1 -Phase Reporting
.\Run_IR_Collection.ps1 -Phase NetCapture
```

### Skip Specific Modules

```powershell
# Skip heavy modules for quick triage
.\Run_IR_Collection.ps1 -Skip Loaded_DLLs,RAM_Dump,Browser

# Skip browser and WSL
.\Run_IR_Collection.ps1 -Skip Browser,WSL_HyperV
```

### Single Script Directly

```powershell
# Run any individual script standalone
.\Scripts\Network\Network_Connections.ps1
.\Scripts\Memory\RAM_Dump.ps1
.\Scripts\EventLogs\Security_EventLog.ps1
.\Scripts\Reporting\Generate_IR_Report.ps1
```

### IOC Enrichment with VirusTotal

```powershell
$env:VT_API_KEY = "your-virustotal-api-key"
.\Scripts\Reporting\IOC_ThreatIntel.ps1
```

### Network Packet Capture

```powershell
# Default 5 minute capture
.\Scripts\Network\Network_Packet_Capture.ps1

# Custom duration
.\Scripts\Network\Network_Packet_Capture.ps1 -Duration 600 -MaxSizeMB 1000
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| DFIR_OUTPUT | Output directory path | `<toolkit drive>\IR_Collection` when the toolkit runs from external media, else `C:\IR_Collection` |
| DFIR_ALLOW_DOWNLOAD | Set to `1` to let RAM_Dump / Packet_Capture download WinPmem / etl2pcapng from GitHub on the target (outbound traffic) | 0 (no downloads) |
| DFIR_CASE | Case number for chain of custody | CASE-YYYYMMDD-HHMMSS |
| DFIR_INV | Investigator name | Current Windows username |
| DFIR_DAYS | Event log lookback days | 30 |
| VT_API_KEY | VirusTotal API key | None (lookup is skipped) |
| DFIR_WINPMEM_SHA256 | Known-good WinPmem hash to pin/verify before RAM capture | None (unverified, warns) |
| DFIR_RECOVER | Set to `0` to list deleted files without recovering them | 1 |
| DFIR_RECOVER_MAXGB / _FILEMB / _FILES | Limits for recovered files: total GB, MB per file, number of files | 2 / 100 / 5000 |
| DFIR_RECOVER_SAME_VOLUME | Set to `1` to recover also from the volume the evidence is written to. This can overwrite other deleted files | 0 |
| DFIR_RAW_MAXGB / DFIR_RAW_FILEMB | Limits for original files: total GB, MB per file | 4 / 512 |
| DFIR_COPY_SEARCH | Set to `1` to copy the Windows Search database (private text of every user) | 0 |
| DFIR_COPY_PAGEFILE | Set to `1` to raw-capture pagefile/hiberfil/swapfile via VSS (large) | 0 (metadata only) |
| DFIR_ADD_AV_EXCLUSION | Set to `1` to auto-add a Defender exclusion (modifies state) | 0 (guidance only) |
| DFIR_PACKAGE | Set to `0` to skip sealing the evidence ZIP | 1 (package) |
| DFIR_PACKAGE_MAXMB | Per-file size ceiling for ZIP embedding | 1024 |

### Exit codes, unattended runs and locked-down hosts

`Run_IR_Collection.ps1` and `HawkWindowsCollector.exe` return the same exit code, so EDR live
response, PsExec or a scheduled task can tell what happened without reading the console:

| Exit code | Meaning |
|-----------|---------|
| 0 | All scripts completed, evidence package sealed |
| 2 | One or more scripts failed - partial collection (see the manifest's ScriptResults) |
| 3 | Evidence packaging failed (files and manifest are still on disk) |
| 4 | PowerShell is in Constrained Language Mode (AppLocker/WDAC) - nothing collected |

On hosts where AppLocker/WDAC enforces Constrained Language Mode on unsigned scripts, the
toolkit refuses to run (exit 4) instead of silently collecting a fraction of the evidence.
Sign the scripts with a certificate the host policy trusts, or add a policy exception.

A `Tools\` folder placed **beside the exe** at IR time (e.g. `winpmem_mini_x64.exe`) overrides
the tools bundled at build time.

Raw `.evtx` files (Security, PowerShell, Sysmon, ...) are snapshotted right after RAM/pagefile
capture, before the rest of the run, and exported in-process (no `wevtutil.exe` child
processes) - the toolkit's own activity is logged into these circular logs, so they are
captured before it can push out older entries.

## Complete Script Reference

### System (2 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| System_Info | OS version, hardware, uptime, NTP sync, network adapters, domain role | Establish case baseline, verify clock accuracy | Unauthorized system changes, VM detection |
| Patch_Level | Installed hotfixes, update history, pending critical patches | Identify unpatched vulnerabilities, determine exploit entry point | CVE exploitation, EternalBlue, PrintNightmare, ZeroLogon |

### Network (5 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| ARP_Entries | ARP cache, IP to MAC mappings | Identify rogue devices, detect network impersonation | ARP spoofing, MITM, rogue gateway |
| DNS_Cache | Recently resolved domains, record types, TTL | Identify C2 domains, DGA patterns | C2 beaconing, DNS tunneling, DGA malware |
| Network_Connections | All TCP/UDP connections with owning process and path | Identify active C2 channels, unauthorized listeners | Reverse shells, C2 beacons, backdoors, exfiltration |
| Network_Advanced | WiFi profiles, RDP history, proxy config, clipboard history | Physical location history, credential exposure | WiFi theft, RDP brute force, proxy-based C2 |
| Network_Packet_Capture | Live kernel-level network capture via netsh, auto-converted to PCAP | Capture active C2 traffic, exfiltration in progress | All network-based attacks, live C2 communication |

**Packet Capture Method:**
Uses `netsh trace start capture=yes` with no explicit ETW providers. Specifying providers switches netsh into event-logging mode and suppresses actual packet capture, so the toolkit deliberately omits them to capture real packets. The trace status is verified as Running before the capture window begins, and if netsh cannot start a packet capture on the host, the script skips the wait and records metadata instead of hanging.

**PCAP Conversion Methods (in priority order):**
1. pktmon etl2pcap (built-in Windows 10 2004+)
2. etl2pcapng from `Tools\` (downloaded from Microsoft GitHub only with `DFIR_ALLOW_DOWNLOAD=1`)
3. ETL file retained for manual conversion if both methods fail

### Event Logs (4 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Security_EventLog | 39 event types including logon, account management, process creation, Kerberos | Reconstruct attacker timeline, identify compromised accounts | Pass-the-hash, credential stuffing, lateral movement |
| System_EventLog | Service installs, driver loads, crashes, Defender, RDP, BITS, AppLocker | Detect malicious service installation, defender tampering | Service persistence, driver rootkits, ransomware |
| PowerShell_EventLog | Script block logs, module logs, obfuscated commands, PS history | Reconstruct attacker PowerShell commands, fileless malware | PowerShell Empire, Cobalt Strike, AMSI bypass |
| EventLogs_Raw_Export | 29 raw EVTX files for offline analysis | Independent verification, SIEM import, Hayabusa analysis | All event-based attacks |

### Persistence (6 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Registry_RunKeys | 11 registry auto-start locations | Identify malware auto-start mechanisms | Malware persistence, RAT installation |
| Scheduled_Tasks | All tasks with command, trigger, privilege, last run | Identify attacker-created tasks | Task-based persistence, SYSTEM privilege abuse |
| Windows_Services | All services with binary path, hash, signature | Detect malicious services | Service persistence, PSExec artifacts |
| Startup_Folder | User and system startup folder items | Identify startup malware | Malware persistence, RAT startup |
| WMI_Persistence | WMI event filters, CommandLine and ActiveScript consumers | Detect fileless WMI persistence | WMI backdoors, APT persistence, Cobalt Strike |
| Scheduled_Task_XML | Raw XML of every scheduled task | Find obfuscated commands invisible in parsed output | Encoded task payloads, hidden persistence |

### Registry (4 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Registry_Execution_Artifacts | BAM, UserAssist, ShimCache, MRU lists | Prove execution of deleted files | Anti-forensics, deleted tool execution |
| Registry_Deep_Persistence | IFEO, SSP, AppCert DLLs, Port Monitors, Time Providers, Shellbags | Find advanced persistence missed by standard tools | Accessibility backdoors, DLL hijacking, credential capture |
| GPO_Cache_Scripts | Applied GPO logon scripts from SYSVOL cache | Detect attacker-modified group policy scripts | GPO abuse, domain-wide persistence |
| Registry_Hive_Export | Raw SYSTEM, SOFTWARE, Amcache, and per-user NTUSER/UsrClass hives | Enable offline parsing with RegRipper/Registry Explorer | Registry-based persistence, credential theft, anti-forensics |

### Defense Evasion (4 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Firewall_Rules | All firewall rules, per-profile state | Identify rules added to allow C2 traffic | Firewall bypass, C2 allowlisting |
| AV_EDR_Status | All registered AV products, Defender status, quarantine, 14 EDR agents | Determine if protection was disabled before attack | AV tampering, EDR bypass, pre-ransomware disabling |
| Defender_Scan_History | Full detection timeline, quarantine items, disabled events | Reconstruct what Defender saw and when | AV evasion, partial detection, missed threats |
| Anti_Forensics | Event-log clearing (1102/104), disabled log channels, PowerShell-logging/Defender/AMSI tampering, USN journal deletion, prefetch disablement, audit-policy changes | Detect attempts to destroy evidence and blind detection | Log clearing, logging tamper, anti-forensics (T1070, T1685) |

### Privilege (2 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Local_Users_Groups | All accounts, group memberships, last logon, SID | Identify backdoor accounts, unauthorized admin additions | Account creation persistence, privilege escalation |
| Logon_Sessions_Deep | All logon sessions with source IP, auth type, duration, brute force detection | Map who logged in from where and when | Unauthorized access, credential reuse, pass-the-hash |

### Credentials (2 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Credential_Artifacts | CredMgr, Kerberos tickets, LSASS PPL state, WDigest, DPAPI keys | Assess credential exposure risk | Credential dumping, pass-the-hash, Mimikatz |
| LSA_Secrets_Metadata | Service account credential metadata, cached domain credential count | Identify stored credentials attackers can extract offline | LSA secrets dumping, offline registry attacks |

### Certificates (1 script)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Certificate_Store | All certificate stores, rogue root detection, expired certs with private keys | Detect rogue CAs installed for MITM | SSL interception, malicious code signing, trust poisoning |

### Memory (4 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Named_Pipes | All named pipes with C2 framework pattern matching | Detect active C2 frameworks communicating via pipes | Cobalt Strike, Metasploit, Sliver, PSExec |
| Loaded_DLLs | All DLLs per process with hash, signature, load path | Detect injected or hijacked DLLs | DLL injection, DLL hijacking, process hollowing |
| RAM_Dump | Full physical memory capture via WinPmem (optional hash-pin via DFIR_WINPMEM_SHA256) | Extract decrypted malware, credentials, encryption keys | Fileless malware, injected shellcode, ransomware keys |
| Pagefile_Hiberfil | pagefile/hiberfil/swapfile config + metadata; optional VSS raw capture (DFIR_COPY_PAGEFILE=1) | RAM-capture fallback; recover paged-out secrets and a full hibernation memory image | Fileless malware, credentials paged to disk, anti-memory-forensics |

### Execution (5 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Running_Processes | All processes with parent PID, command line, hash, signature | Identify malicious processes, masquerading | Process injection, hollow processes, C2 agents |
| Collect_Prefetch | All prefetch files with timestamps and hash | Prove execution of deleted files | Anti-forensics, deleted tool execution |
| SRUM_PowerShell_History | SRUM database, PS command history, Windows Timeline | Long-term execution and network activity reconstruction | Slow and low attacks, historical C2 activity |
| Program_History | Reads what other scripts copied: Amcache, ShimCache, SRUM network use, jump lists, the file table and the change journal. Saves the times of all files, file changes and registry keys in `EventTimes_*` | Prove that a program was there and what it sent, also after it was deleted | Deleted tools, large uploads, mass encryption |
| PS_Transcript_Collection | Full PowerShell session transcripts if transcription enabled | Complete record of every PS command during attack | All PS-based attacks with full output |

### File System (6 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| FileSystem_Artifacts | LNK files, malware drops, ADS, Zone.Identifier | Reconstruct user activity, detect hidden payloads | Phishing file execution, hidden payload delivery |
| MFT_USN_Collection | MFT, USN Journal, LogFile from all NTFS volumes | Prove file existence after deletion | Anti-forensics, file deletion cover-up, ransomware |
| Raw_Artifacts | Original files behind the findings, read from a shadow copy: scheduled tasks, WMI repository, jump lists and LNK files, browser history, service settings, install logs, name lookup files. Files that could be started get the ending `.evidence` | Examine the originals with any other tool | All |
| Suspect_Files | Copies of programs, scripts and documents without a valid signature that run, start by themselves, ran earlier or came in within 30 days, with the ending `.suspect` | `hawk case` checks them for malware | Dropped tools, fake updates, macro documents |
| Deleted_Files | Deleted files of every NTFS volume with path, size and time. Content is recovered while its space is free, and gets the ending `.deleted` | Get back removed tools and data | Anti-forensics, deleted malware, removed archives |
| Forensic_Paths | Typed addresses, drives and shares used, RDP targets, camera / microphone use, trusted Office documents, PCA launch list, jump lists, Notepad tabs, Recall and Search databases (located, not opened), PowerShell profiles, SSH keys, hosts file, port forwards, crash dumps, remote-control tools and tunnels | See what a user did, find autostarts and remote access that other lists miss | Remote-tool abuse, macro documents, hidden logon scripts, traffic forwarding |

| Activity_Traces | Recycle Bin, networks joined, routes, clipboard, MuiCache, compatibility list, switched-off autostarts, `.rdp` files, addresses fetched by Windows, Defender text log, time zone | What a user did and deleted, and how to read every other time | Deleted tools, certutil downloads, pasted commands, hostile RDP files |

**How `$MFT`, `$LogFile` and `$UsnJrnl:$J` are acquired:** these NTFS metafiles cannot be
opened through normal file APIs (Copy-Item, robocopy /B and esentutl all fail on them). The
toolkit takes a **fresh shadow copy** of each fixed NTFS volume and reads the metafiles with
**raw cluster reads** from the shadow device, following each file's own `$DATA` run list
(`Scripts\Infrastructure\DFIR_RawAcquisition.psm1`). The sparse (purged) prefix of `$J` is
skipped. The volume holding the evidence output is skipped. A file so fragmented that its
`$DATA` lives in an `$ATTRIBUTE_LIST` extension record is reported as such (acquire it from a
disk image).

**How registry hives are acquired:** from the same fresh shadow copy, byte-for-byte, **with
their `.LOG1`/`.LOG2` transaction logs** (SYSTEM, SOFTWARE, DEFAULT, Amcache,
and NTUSER/UsrClass for every ProfileList profile). A raw copy keeps deleted keys/values in
free cells and lets Registry Explorer / RECmd replay a dirty hive. Only if no shadow can be
created does the toolkit fall back to `reg save`, and those files are labelled
`reg save (re-serialized)` because they lack deleted keys, slack and transaction logs.

**Shadow-copy footprint:** one shadow per volume per run, shared by the scripts that need it,
removed at the end of the run; the IDs are recorded in the manifest (`ShadowCopiesCreated`).
| Backup_VSS_Deep | Shadow copy inventory, VSS deletion events, backup history | Detect ransomware preparation, backup deletion evidence | Ransomware, vssadmin delete shadows, data destruction |
| AppX_UWP_Apps | Windows Store apps, sideloaded packages, developer mode state | Detect malicious store apps, unauthorized packages | Malicious UWP apps, sideloaded malware |

### USB and Devices (1 script)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| USB_Device_History | Every USB ever connected, serial numbers, kernel drivers, WER crash dumps | Detect unauthorized data exfiltration via physical media | USB exfiltration, BadUSB, malicious device insertion |

### Lateral Movement (1 script)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Lateral_Movement | SMB sessions, shares, RDP config, WinRM, PSExec traces, hosts file | Reconstruct attacker movement between systems | SMB lateral movement, RDP hijacking, PsExec, Impacket |

### Threat Hunting (4 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| ThreatHunting | COM hijacks, LOLBAS hits, Defender exclusions, UAC, PATH hijacking | Proactive hunting across multiple attack surfaces | Living-off-the-land, COM hijacking, UAC bypass |
| IIS_WebShell_Detection | Recently modified web files in IIS wwwroot with signature matching | Identify web shells for persistent server access | Web shell installation, ProxyShell, ProxyLogon |
| Log_Rules | 2,700+ community (Sigma) attack rules on every collected event log | Find known attack steps in Security, Sysmon, PowerShell, Defender, System and other logs | Named attack tools and techniques, each with time, computer, record number and rule author |
| AI_Attack_Detection | Local LLM tools, AI model files, high-entropy PS scripts, prompt injection, AI-assisted credential attacks, AI API DNS entries | Detect AI-assisted attacks and unauthorized AI tool usage | AI-generated malware, LLM-assisted attacks, prompt injection, AI credential stuffing |

### Browser (1 script)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Browser_Artifacts | Chrome/Edge/Firefox history DBs, extensions with permissions | Reconstruct web activity, identify malicious extensions | Phishing, credential harvesting, malicious downloads |

### Email and Office (2 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Email_Office_Artifacts | Outlook PST/OST, macro settings, trusted locations, Jump Lists | Identify phishing delivery, malicious macro execution | Spear phishing, macro malware, VBA exploitation |
| Office365_Exchange | Inbox rules, auto-forward config, Outlook accounts, BEC risk indicators | Detect Business Email Compromise, unauthorized forwarding | BEC, inbox rule persistence, mail exfiltration |

### Cloud (1 script)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Cloud_Artifacts | OneDrive, Teams, Azure/AWS/GCP credential artifacts | Detect cloud-based exfiltration, exposed credentials | Data exfiltration via cloud, credential theft, token abuse |

### Virtualization (1 script)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| WSL_HyperV_Artifacts | WSL distros, bash history, Hyper-V VMs, Docker containers | Detect attackers hiding activity inside VMs or WSL | VM-based AV evasion, WSL malware hiding, container escape |

### Platform Security (2 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| TPM_SecureBoot_BitLocker | TPM, Secure Boot, BitLocker, Device Guard, VBS, HVCI | Assess platform integrity, detect firmware tampering | Bootkit, firmware implants, BitLocker ransomware |
| WindowsHello_ModernAuth | Azure AD join, Hello PIN/biometric, NGC keys, MSA accounts | Detect unauthorized authentication mechanism changes | Credential provider backdoor, AAD account takeover |

### Active Directory (4 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| ActiveDirectory_Artifacts | Domain controllers, GPOs, Kerberos config, domain sessions | Assess domain security posture, detect policy abuse | GPO abuse, Kerberos attacks, domain enumeration |
| LAPS_Status | LAPS deployment, password rotation policy, local admin password age | Identify machines sharing same local admin password | Lateral movement via shared credentials, pass-the-hash at scale |
| Kerberoasting_Evidence | Event 4769 RC4 TGS requests, burst analysis, AS-REP roasting, AD SPNs | Identify accounts vulnerable to offline password cracking | Kerberoasting, service account credential theft |
| DCSync_Detection | Event 4662 replication GUIDs, DCSync candidates, PS tool signatures, AD ACLs | Detect accounts performing unauthorized domain replication | DCSync, Golden Ticket creation, Mimikatz dcsync |

### Application (1 script)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| SQL_Server_Artifacts | SQL instances, error logs, xp_cmdshell events, firewall exposure, service accounts | Detect SQL injection exploitation, command execution via SQL | SQL injection, xp_cmdshell abuse, SQL lateral movement |

### Reporting (4 scripts)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Generate_IR_Report | Reads all evidence JSONs, produces risk-scored HTML report | Deliver professional findings to management, legal, or client | Summary across all detected attack techniques |
| Timeline_Builder | Merges all artifact timestamps into unified MACB timeline | Answer what happened and when across all evidence | Attack chain reconstruction, dwell time analysis |
| Verify-Evidence | Re-hashes every file in the manifest and checks the manifest's own hash | Prove an evidence set is unchanged since collection (integrity at handoff / in court) | Evidence tampering, corruption, incomplete transfer |

**Timeline Features:**
- Severity levels: CRITICAL, HIGH, MEDIUM, INFO
- Search and filter by severity and category
- All artifact types mapped with verified field names
- First and last event timestamps shown
- Top categories summary panel
- Handles both string and DateTime objects from JSON
| IOC_ThreatIntel | Submits hashes, IPs, domains to VirusTotal API | Instantly flag known malware without manual lookup | Known malware identification, threat actor attribution |

**IOC Collection - Scans ALL 60 evidence files for:**
- External IPs from network connections, logon events, brute force
- Domains from DNS cache, PS scripts, RDP history
- SHA256 hashes from processes, services, DLLs, web shells
- Suspicious items from Defender, DCSync, Kerberoasting, web shells

**VT Submission - Priority order:**
1. Suspicious process and DLL hashes first
2. Brute force and C2 IPs next
3. Remaining hashes and domains last

### Infrastructure (1 script)

| Script | Data Collected | Investigation Use | Attacks Detected |
|--------|---------------|-------------------|-----------------|
| Autoruns_Master_Summary | Aggregates all persistence artifacts into one unified view | Single-pane view of everything that auto-executes | All persistence mechanisms in one place for rapid triage |

## Volatile Data Coverage

Volatile data exists only in live system memory and is lost on reboot. The toolkit collects it first, see [Order of Volatility](#order-of-volatility). "Read" means the values are taken apart and checked by rules. "Copied" means the raw file is saved for another tool.

| # | Volatile Artifact | Script | Coverage |
|---|------------------|--------|---------|
| 1 | Running processes with command lines | Running_Processes | Full |
| 2 | Active network connections | Network_Connections | Full |
| 3 | ARP cache | ARP_Entries | Full |
| 4 | DNS resolver cache | DNS_Cache | Full |
| 5 | Logged on users | System_Info | Full |
| 6 | Open SMB files and sessions | Lateral_Movement | Full |
| 7 | Named pipes | Named_Pipes | Full |
| 8 | Loaded DLLs per process | Loaded_DLLs | Full |
| 9 | Kerberos ticket cache | Credential_Artifacts | Full |
| 10 | Live RAM contents | RAM_Dump | Copied (needs WinPmem). `hawk.ps1 memory` examines it with Volatility 3 |
| 11 | Live network traffic | Network_Packet_Capture | Full |
| 12 | Clipboard history files | Network_Advanced | Full |
| 13 | Active logon sessions | Logon_Sessions_Deep | Full |
| 14 | Live scheduled task states | Scheduled_Tasks | Full |
| 15 | Active service states | Windows_Services | Full |
| 16 | Routing table | Live_State, Activity_Traces | Full |
| 17 | Current clipboard | Activity_Traces | Kind of content; text only when it is a command, path or link |

## Non-Volatile Data Coverage

Non-volatile data persists across reboots and is stored on disk or in the registry.

### Registry Artifacts

| # | Artifact | Script |
|---|----------|--------|
| 1 | Run / RunOnce keys (11 paths) | Registry_RunKeys |
| 2 | Scheduled task definitions | Scheduled_Tasks |
| 3 | Service configurations | Windows_Services |
| 4 | WMI event subscriptions | WMI_Persistence |
| 5 | IFEO / AppCert / SSP / AppInit DLLs | Registry_Deep_Persistence |
| 6 | BAM / UserAssist | Registry_Execution_Artifacts |
| 6a | ShimCache and Amcache, every program with path and SHA-1 | Program_History |
| 6b | MuiCache, compatibility list, networks joined, switched-off autostarts, time zone | Activity_Traces |
| 7 | GPO cache scripts | GPO_Cache_Scripts |
| 8 | LSA secrets metadata | LSA_Secrets_Metadata |
| 9 | Shellbags | Registry_Deep_Persistence |
| 10 | MRU lists | Registry_Execution_Artifacts |
| 11 | Netsh helpers / KnownDLLs / Port Monitors | Registry_Deep_Persistence |

### File System Artifacts

| # | Artifact | Script |
|---|----------|--------|
| 12 | MFT (Master File Table) | MFT_USN_Collection copies, Program_History reads |
| 13 | USN Change Journal | MFT_USN_Collection copies, Program_History reads |
| 14 | Prefetch files | Collect_Prefetch |
| 15 | LNK recently opened files | FileSystem_Artifacts |
| 16 | Alternate Data Streams | FileSystem_Artifacts |
| 17 | Zone.Identifier (Mark of the Web) | FileSystem_Artifacts |
| 18 | Recycle Bin: old path, size, user, time of deletion | Activity_Traces |
| 19 | Volume Shadow Copies | Backup_VSS_Deep |
| 20 | NTDS.dit location | NTDS_Location |
| 21 | Web shell files | IIS_WebShell_Detection |
| 22 | PowerShell transcript files | PS_Transcript_Collection |
| 23 | AppX / UWP packages | AppX_UWP_Apps |
| 56 | Deleted files: list, and content where the space is still free | Deleted_Files |
| 57 | Original files behind the findings | Raw_Artifacts |

### Event Log Artifacts

| # | Artifact | Script |
|---|----------|--------|
| 24 | Security event log | Security_EventLog |
| 25 | System event log | System_EventLog |
| 26 | PowerShell event log | PowerShell_EventLog |
| 27 | Raw EVTX files (every channel that has records) | EventLogs_Raw_Export |
| 28 | Defender detection history | Defender_Scan_History |

### User Activity Artifacts

| # | Artifact | Script |
|---|----------|--------|
| 29 | Browser history databases | Browser_Artifacts |
| 30 | SRUM database (60 days) | SRUM_PowerShell_History copies, Program_History reads network use |
| 31 | Windows Timeline | SRUM_PowerShell_History |
| 32 | Jump Lists | Program_History |
| 33 | PowerShell command history | SRUM_PowerShell_History |
| 34 | Outlook PST / OST files | Email_Office_Artifacts |
| 35 | Office macro-enabled files | Email_Office_Artifacts |

### Hardware and Device Artifacts

| # | Artifact | Script |
|---|----------|--------|
| 36 | USB device history | USB_Device_History |
| 37 | Kernel drivers | USB_Device_History |
| 38 | WER crash dumps | USB_Device_History |
| 39 | TPM and Secure Boot state | TPM_SecureBoot_BitLocker |
| 40 | BitLocker status | TPM_SecureBoot_BitLocker |

### Network Artifacts

| # | Artifact | Script |
|---|----------|--------|
| 41 | WiFi profiles | Network_Advanced |
| 42 | RDP saved connections and bitmap cache | Network_Advanced |
| 43 | Firewall rules | Firewall_Rules |
| 44 | Hosts file | Lateral_Movement |
| 45 | Proxy settings | Network_Advanced |

### Credential and Certificate Artifacts

| # | Artifact | Script |
|---|----------|--------|
| 46 | Certificate stores | Certificate_Store |
| 47 | Windows Credential Manager | Credential_Artifacts |
| 48 | DPAPI key file locations | Credential_Artifacts |
| 49 | WDigest plaintext flag | Credential_Artifacts |
| 50 | Autologon registry settings | Credential_Artifacts |

### Cloud and Modern Artifacts

| # | Artifact | Script |
|---|----------|--------|
| 51 | OneDrive and Teams files | Cloud_Artifacts |
| 52 | Azure / AWS / GCP token caches | Cloud_Artifacts |
| 53 | WSL bash history | WSL_HyperV_Artifacts |
| 54 | Hyper-V VM inventory | WSL_HyperV_Artifacts |
| 55 | Windows Hello and AAD join | WindowsHello_ModernAuth |

### What is copied but not read, or not collected

No tool collects everything. Know these gaps before you say "nothing was found":

| Evidence | State | What to use |
|----------|-------|-------------|
| `$LogFile` | Copied, not read | LogFileParser, or a full disk image |
| Search index (`Windows.edb` / `Windows.db`) | Place and size only: it can hold private text of every user | Copy it when the case needs it |
| Content of deleted files | The name, folder and time stay in the change journal for a while. Content is recovered on NTFS while the space is free. Not on the disk that holds the evidence. An SSD usually erases it soon | Write to an external drive, collect early |
| Unallocated space without a file table entry, file slack | Not collected | `Tools\Disk_Image.ps1`, then PhotoRec or Autopsy |
| Mail content, Teams and OneDrive content | Files are listed, content is not read | Microsoft 365 audit log and eDiscovery |
| Passwords and keys (LSA secrets, DPAPI, browser logins) | Only noted as present, never extracted | On purpose |
| Firmware | Secure Boot and TPM state only | CHIPSEC |
| Logs that Windows was not set to write (process creation, script blocks) | Cannot be recovered | Turn them on: the report says which were off |

## Order of Volatility

What disappears first is taken first. NIST SP 800-86 (5.2.1.3) gives this order for live data: network connections, login
sessions, memory, running processes, open files, network configuration, system time. RFC 3227 (2.1) names the routing
table, ARP cache, process table and memory before temporary files and the disk.

| Step | What | Scripts |
|---|---|---|
| 1 | Connections, signed-in sessions, neighbours, routes, clock (seconds) | Live_State |
| 2 | Memory (minutes) | RAM_Dump |
| 3 | Running programs and network state in detail | Network_Connections, DNS_Cache, ARP_Entries, Running_Processes, Named_Pipes, Loaded_DLLs, Network_Advanced |
| 4 | Event logs, because Windows overwrites the oldest entries | EventLogs_Raw_Export |
| 5 | Disk: deleted files first, then registry, files, accounts and history | Deleted_Files and all others |
| 6 | Recording of live traffic. It looks forward in time, so its place loses nothing | Network_Packet_Capture |
| 7 | Full image, only with `-DiskImage` | Disk_Image |

The collection report shows when each step began. `test\Test-CollectionReport.ps1` fails if the order is changed.
The memory copy starts after the first snapshot, because connections can close during the minutes it takes.

## Standards

What the guidelines ask for, and what the toolkit does about it. This is not a certificate, and following a guideline
also depends on the person who runs the collection.

| Guideline | It asks for | In the toolkit | Left to you |
|---|---|---|---|
| NIST SP 800-86 | Volatile data first, in a set order; hashes; a record of what was done | Steps above, SHA-256 manifest, log of every step, collection report | The decision to shut down or not; written procedures |
| RFC 3227 | Order of volatility; do not trust programs on the system; record clock drift; work on copies | Steps above, clock and time source recorded, `Verify-Evidence.ps1`. Uses the PowerShell of the examined computer | Chain of custody on paper, safe storage |
| NIST SP 800-61 | Evidence for the analysis of an incident | Findings, timeline, indicators, summary | Containment, recovery, lessons learned |
| MITRE ATT&CK | Common names for techniques | Technique IDs on findings | Judging each finding |

Findings in the summary also link to related **NIST CSF 2.0** outcomes and **NIST SP 800-53 Rev. 5**
controls. That mapping is our own guidance for follow-up, not proof of compliance.

## AI Attack Detection

The toolkit includes a dedicated AI attack detection module (AI_Attack_Detection.ps1) that identifies both AI-assisted malicious activity and unauthorized AI tool usage on Windows endpoints.

### What It Detects

| Detection Module | What It Finds | Severity |
|-----------------|---------------|---------|
| Local LLM Runtime | Ollama, LM Studio, GPT4All, LlamaCPP running as live processes | Context-dependent |
| LLM Installation | Tool installation folders, config files, registry keys | Context-dependent |
| AI Model Files | .gguf .ggml .safetensors model files on disk | Context-dependent |
| High-Entropy Scripts | AI-generated or obfuscated PowerShell with anomalous entropy | HIGH |
| GPT Comment Patterns | LLM-style comments such as step-by-step or explanatory patterns | HIGH |
| Python AI Packages | transformers, langchain, openai, torch installed | Context-dependent |
| Prompt Injection | Injection patterns in recent files | HIGH |
| AI Credential Attacks | High-velocity brute force, password spray with AI-generated lists | CRITICAL |
| AI API DNS Entries | openai.com, anthropic.com, huggingface.co in DNS cache | Context-dependent |
| DGA Domain Patterns | AI-generated domain names with high consonant ratio | MEDIUM |

### Context-Aware Classification

The script does not blindly flag all AI activity as malicious. It uses machine context to separate legitimate from suspicious:

```
Developer Workstation + Ollama installed   = INFO  (likely legitimate)
Production Server     + Ollama installed   = HIGH  (investigate)
Domain Controller     + AI model files     = HIGH  (investigate)
Any machine           + High entropy PS    = HIGH  (always suspicious)
Any machine           + Prompt injection   = HIGH  (always suspicious)
Any machine           + 500 failed logons  = CRITICAL (always malicious)
```

### Output Classification

Every finding is sorted into one of three buckets:

```
Definitely Malicious  AI-generated PS scripts, prompt injection, brute force
Needs Human Review    LLM tools, model files, AI API access
Informational         Developer tools on known developer machines
```

### Why AI Attacks Are Different

Traditional malware uses static signatures. AI-generated attacks change the payload on every generation, which makes signatures useless. They produce polymorphic PowerShell that varies per execution, generate convincing phishing that bypasses human detection, and automate credential attacks with AI-generated username lists. This toolkit detects the effects and artifacts of these attacks at the endpoint level regardless of how the payload was generated.

### MITRE ATT&CK Mapping for AI Attacks

| Technique | ID | Detection |
|-----------|-----|-----------|
| PowerShell obfuscation | T1059.001 | High entropy script block analysis |
| Credential stuffing | T1110.003 | Velocity analysis of failed logons |
| DGA C2 domains | T1568.002 | Consonant ratio analysis of DNS cache |
| Software supply chain | T1588 | AI package and model file inventory |
| Prompt injection | T1566 | Pattern matching in recent files |
| Impair defenses | T1685 | AMSI-related PowerShell pattern detection |

## MITRE ATT&CK Coverage

| Tactic | Techniques Covered | Scripts |
|--------|-------------------|---------|
| Initial Access | T1566 Phishing artifacts | Browser_Artifacts, Email_Office_Artifacts |
| Execution | T1059.001 PowerShell, T1059.003 CMD, T1204 User Execution | PS_EventLog, Running_Processes, Prefetch |
| Persistence | T1547.001 Run Keys, T1053.005 Tasks, T1543.003 Services, T1546.003 WMI | Registry_RunKeys, Scheduled_Tasks, Windows_Services, WMI_Persistence |
| Privilege Escalation | T1078 Valid Accounts, T1548 UAC Bypass, T1134 Token Manipulation | Local_Users_Groups, ThreatHunting, Credential_Artifacts |
| Defense Evasion | T1685 Impair Defenses, T1027 Obfuscation, T1574 DLL Hijack, T1036 Masquerade | Firewall_Rules, AV_EDR_Status, Loaded_DLLs, ThreatHunting |
| Credential Access | T1003 LSASS, T1555 Credential Store, T1558 Kerberos, T1552 Unsecured Creds | RAM_Dump, Credential_Artifacts, Kerberoasting_Evidence |
| Discovery | T1082 System Info, T1049 Connections, T1057 Processes, T1083 Files | System_Info, Network_Connections, Running_Processes |
| Lateral Movement | T1021.001 RDP, T1021.002 SMB, T1021.006 WinRM, T1570 Tool Transfer | Lateral_Movement, Network_Advanced |
| Collection | T1074 Staged Data, T1113 Screenshot, T1217 Browser History | FileSystem_Artifacts, Browser_Artifacts, USB_Device_History |
| Command and Control | T1071 App Layer, T1571 Non-Standard Port, T1572 Protocol Tunneling | Network_Connections, Named_Pipes, DNS_Cache |
| Exfiltration | T1052.001 USB, T1567.002 Cloud Storage, T1041 C2 Channel | USB_Device_History, Cloud_Artifacts, Network_Connections |
| Impact | T1486 Ransomware, T1490 Inhibit Recovery | TPM_SecureBoot_BitLocker, Backup_VSS_Deep |

## Output Structure

All output is saved to `IR_Collection\` on the drive the toolkit runs from (e.g. `E:\IR_Collection\`
when run from a USB, including via the `.exe`, which now unpacks beside itself), or
`C:\IR_Collection\` when the toolkit itself is on the system drive. Override with `-OutputPath`.

```
C:\IR_Collection\
    SUMMARY_CASE.txt                      (plain-language result: read this first)
    Risk_Findings_HOSTNAME_TIMESTAMP.json (findings behind the report, read by hawk.ps1)
    System_Info_HOSTNAME_TIMESTAMP.json
    System_Info_HOSTNAME_TIMESTAMP.json.hash.json
    Network_Connections_HOSTNAME_TIMESTAMP.json
    Network_Connections_HOSTNAME_TIMESTAMP.json.hash.json
    ... (one .json + one .hash.json per script)

    Prefetch_HOSTNAME_TIMESTAMP\          (prefetch .pf files)
    EventLogs_Raw_HOSTNAME_TIMESTAMP\     (raw .evtx files)
    ScheduledTask_XML_HOSTNAME_TIMESTAMP\ (raw task XML files)
    WebShell_Suspects_HOSTNAME_TIMESTAMP\ (copied suspect files)
    PS_Transcripts_HOSTNAME_TIMESTAMP\    (copied transcript files)
    NetCapture_HOSTNAME_TIMESTAMP\        (ETL and PCAP files)
    RAM_HOSTNAME_TIMESTAMP\               (memory dump .raw file)

    Report_TIMESTAMP\
        IR_Report_HOSTNAME_TIMESTAMP.html    (main HTML report)
        IR_Summary_HOSTNAME_TIMESTAMP.txt    (text summary)
        IOC_HOSTNAME_TIMESTAMP.json          (IOC export)
        IOC_HOSTNAME_TIMESTAMP.csv           (SIEM-ready CSV)

    Timeline_TIMESTAMP\
        Timeline_HOSTNAME_TIMESTAMP.html     (searchable timeline)
        Timeline_HOSTNAME_TIMESTAMP.csv      (timeline CSV)

    IOC_ThreatIntel_HOSTNAME_TIMESTAMP.html  (VirusTotal results)
    Evidence_Manifest_TIMESTAMP.json         (master file index)
    Evidence_Manifest_TIMESTAMP.json.hash.json
    MasterRun_TIMESTAMP.log                  (full execution log)
```

### File Types

| Extension | Description |
|-----------|-------------|
| .json | Structured evidence with embedded chain of custody |
| .hash.json | SHA256 integrity proof for each evidence file |
| Evidence_Manifest | Master index of all files with hashes and timestamps |
| MasterRun.log | Complete execution log with timings and errors |
| IR_Report.html | Professional HTML incident response report |
| Timeline.html | Interactive searchable forensic event timeline |
| IOC*.csv | SIEM-ready IOC file for Splunk, Sentinel, and Elastic import |

## Evidence Integrity

Every artifact produced by this toolkit includes the following integrity measures:

```
SHA256 hash per artifact file
SHA256 of the evidence manifest
Independent re-verification tool (Verify-Evidence.ps1) that re-hashes the whole set vs the manifest
NTP stratum-level clock verification
ISO 8601 timestamps (newer artifacts are UTC; some legacy scripts still emit local time + offset)
Investigator identity bound to every record
Case number embedded in chain-of-custody metadata
Tool version recorded per artifact
Read-only by default (live-response actions are explicit and opt-in where they change state)
Collector footprint artifact (the tool's own PID/process/files) so tool noise can be excluded
```

### Re-verifying an Evidence Set

Prove that a collected evidence package is byte-for-byte unchanged since collection (run this on
the analyst workstation, not the target):

```powershell
.\Scripts\Reporting\Verify-Evidence.ps1                      # newest manifest under C:\IR_Collection
.\Scripts\Reporting\Verify-Evidence.ps1 -ManifestPath D:\Case\Evidence_Manifest_20260708_101500.json
```

It re-hashes every file the manifest lists, checks the manifest's own hash against its
`.hash.json` sidecar, and writes `Evidence_Verification_<time>.json` with a per-file MATCH /
MISMATCH / MISSING verdict. Exit code is non-zero if verification fails.

### Forensic Limitations (read before relying on this in a case)

Honesty about what a live PowerShell collector can and cannot guarantee:

- **Live collection perturbs the target.** Running the toolkit spawns processes, writes files,
  and generates event-log/registry entries. This is inherent to live response. The
  `Collector_Footprint_*.json` artifact records the tool's own PID, process, and output paths so
  an analyst can separate tool noise from attacker activity.
- **Output is written to disk.** By default output goes to `IR_Collection` on the toolkit's own
  drive (normally the IR USB); only if the toolkit sits on the system drive does it fall back to
  `C:\IR_Collection`, which consumes free space and can overwrite unallocated space - the
  collector logs a warning in that case. **Prefer external media** (`-OutputPath E:\...`).
- **RAM-dump hashes prove post-acquisition integrity, not reproducibility.** Memory changes
  constantly; a RAM image can never be re-acquired to the same hash. The hash proves the dump
  has not changed *since* capture.
- **EVTX hashes are of the `wevtutil` export, not the byte-image of the live log file.**
  `wevtutil epl` re-serializes the log into a logically equivalent copy; the SHA256 covers that
  copy.
- **MACB timestamps from live enumeration are `$STANDARD_INFORMATION`-based** and are trivially
  forgeable (timestomping). For tamper-resistant `$FILE_NAME` timestamps, parse the collected
  `$MFT` offline.
- **The acquisition tool (WinPmem) is only *verified* if you pin it.** Set
  `DFIR_WINPMEM_SHA256` to a known-good hash to refuse a tampered/MITM'd binary; otherwise the
  recorded hash proves only *what ran*, not that it is trusted. Pre-stage WinPmem in `Tools\`
  for air-gapped/verified acquisition (auto-download at IR time requires `DFIR_ALLOW_DOWNLOAD=1`).
- **Collect on the target, analyze offline.** VirusTotal enrichment (needs `VT_API_KEY`) and tool
  auto-download (needs `DFIR_ALLOW_DOWNLOAD=1`) are the only features that generate outbound
  traffic from the endpoint; both are off unless you enable them. On a live intrusion, copy the sealed evidence off
  the host and run the dedicated offline analyzer on a clean analyst workstation instead of
  reporting on the target:

  ```powershell
  # On the analyst workstation, against the copied evidence directory:
  $env:VT_API_KEY = "..."          # optional, for VirusTotal enrichment
  .\Analyze-Evidence.ps1 -EvidencePath D:\Cases\IR-2026-001\evidence
  ```

  `Analyze-Evidence.ps1` collects nothing from the local machine - it verifies evidence integrity
  first (via `Verify-Evidence.ps1`), then runs the IOC-match, IR-report, timeline, and VirusTotal
  pipeline against the supplied evidence set. This keeps enrichment traffic and report generation
  off the box under investigation.

### Chain of Custody Format

Every JSON evidence file contains:

```json
{
  "ChainOfCustody": {
    "CaseNumber"    : "IR-2026-001",
    "Investigator"  : "InvestigatorName",
    "Hostname"      : "HOSTNAME",
    "CollectedAt"   : "2026-05-28T10:30:00.000Z",
    "NTPSource"     : "time.windows.com",
    "NTPOffset"     : "0.002s",
    "ToolVersion"   : "1.0"
  }
}
```

## Platform Compatibility

| Category | Win10 | Win11 | Server 2016 | Server 2019 | Server 2022 |
|----------|-------|-------|-------------|-------------|-------------|
| System | Full | Full | Full | Full | Full |
| Network | Full | Full | Full | Full | Full |
| Event Logs | Full | Full | Full | Full | Full |
| Persistence | Full | Full | Full | Full | Full |
| Registry | Full | Full | Full | Full | Full |
| Memory / RAM | Full | Full | Full | Full | Full |
| Execution | Full | Full | Partial | Full | Full |
| File System | Full | Full | Full | Full | Full |
| Browser | Full | Full | IIS Logs | IIS Logs | IIS Logs |
| Active Directory | Full | Full | Full | Full | Full |
| Cloud | Full | Full | Partial | Partial | Partial |
| Reporting | Full | Full | Full | Full | Full |

Note: Prefetch is disabled by default on Server OS. The script auto-detects and falls back to RecentFileCache.

## Post-Collection Analysis

### Recommended Tools

| Artifact | Tool | Source |
|----------|------|--------|
| MFT / UsnJrnl | MFTECmd.exe | EricZimmerman.github.io |
| Prefetch | PECmd.exe | EricZimmerman.github.io |
| Jump Lists | JLECmd.exe | EricZimmerman.github.io |
| Shellbags | ShellBagsExplorer | EricZimmerman.github.io |
| EVTX files | EvtxECmd.exe | EricZimmerman.github.io |
| EVTX hunting | Hayabusa | github.com/Yamato-Security |
| AmCache | AmcacheParser.exe | EricZimmerman.github.io |
| ShimCache | AppCompatCacheParser | EricZimmerman.github.io |
| SRUM Database | srum-dump | github.com/MarkBaggett |
| RAM Dump | Volatility 3 | github.com/volatilityfoundation |
| Registry Hives | Registry Explorer | EricZimmerman.github.io |
| SQLite DBs | DB Browser for SQLite | sqlitebrowser.org |
| Recycle Bin | RBCmd.exe | EricZimmerman.github.io |

### Volatility 3 Quick Commands

```bash
vol.py -f RAM.raw windows.pslist        # Running processes
vol.py -f RAM.raw windows.netscan       # Network connections
vol.py -f RAM.raw windows.malfind       # Injected code regions
vol.py -f RAM.raw windows.cmdline       # Process command lines
vol.py -f RAM.raw windows.dlllist       # Loaded DLLs per process
vol.py -f RAM.raw windows.hashdump      # Password hashes
```

### PCAP Analysis in Wireshark

```
Open file: C:\IR_Collection\NetCapture_*\capture_*.pcap

Useful filters:
  !(ip.dst == 10.0.0.0/8)              External traffic only
  dns                                   DNS queries
  tcp.flags.syn == 1 && tcp.flags.ack == 0  New connections
  tcp.port == 4444 or tcp.port == 8080  Common C2 ports
  http.request.method == "POST"         Data exfiltration
```

## Enterprise Deployment

### Group Policy Deployment

```powershell
# Create GPO startup script pointing to:
\\fileserver\DFIR\Run_IR_Collection.ps1
```

### SCCM / Intune

Package the toolkit as a Win32 app with the following install command:

```powershell
powershell.exe -ExecutionPolicy Bypass -File Run_IR_Collection.ps1
```

### Offline / Air-Gapped Networks

All scripts operate fully offline. The only features requiring internet are:

- WinPmem auto-download - opt-in via `DFIR_ALLOW_DOWNLOAD=1` (otherwise place in Tools\)
- etl2pcapng auto-download - opt-in via `DFIR_ALLOW_DOWNLOAD=1` (otherwise place in Tools\)
- VirusTotal IOC enrichment (skipped automatically if no API key)
- `hawk.ps1 ... --ai` (off unless you add it)

### Signed Script Deployment

For environments requiring signed scripts:

```powershell
# Sign all scripts with your code signing certificate
Get-ChildItem -Recurse -Filter "*.ps1" | ForEach-Object {
    Set-AuthenticodeSignature $_.FullName -Certificate $cert
}
```

## Troubleshooting

### Script blocked by Antivirus

```powershell
Add-MpPreference -ExclusionPath "C:\path\to\dfir-toolkit"
# Remove after collection:
Remove-MpPreference -ExclusionPath "C:\path\to\dfir-toolkit"
```

### Execution Policy Error

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
```

### Access Denied Errors

Run PowerShell as Administrator. Right-click PowerShell and select Run as Administrator.

### PSScriptRoot Empty

Run as a file, not by pasting into the console:

```powershell
# Correct
cd "C:\path\to\dfir-toolkit"
.\Run_IR_Collection.ps1

# Incorrect - do not paste script content into console
```

### WinPmem Not Found

Option A  -  Auto-download (requires internet; generates outbound traffic from the target):
`$env:DFIR_ALLOW_DOWNLOAD = "1"; .\Scripts\Memory\RAM_Dump.ps1`

Option B  -  Manual:
Download `winpmem_mini_x64.exe` from github.com/Velocidex/WinPmem/releases and place in `Tools\` folder.

### Loaded_DLLs Takes Too Long

```powershell
.\Run_IR_Collection.ps1 -Skip Loaded_DLLs
```

### VirusTotal Rate Limit

Free tier is limited to 4 requests per minute and 500 per day. The script auto-throttles. Wait and retry if the limit is hit. Upgrade at virustotal.com for higher limits.

### SRUM_PowerShell_History Blocked by Antivirus

Run this once before executing the toolkit:

```powershell
Add-MpPreference -ExclusionPath "C:\path\to\dfir-toolkit"
Add-MpPreference -ExclusionProcess "powershell.exe"
```

### Insufficient Disk Space for RAM Dump

Disk space required equals RAM size multiplied by 1.1. Free space on the target drive or redirect output path before running.

## Known Issues and Workarounds

| Issue | Cause | Workaround |
|-------|-------|-----------|
| SRUM_PowerShell_History AV blocked | Defender heuristic on SRUM code | Run `Add-MpPreference -ExclusionProcess "powershell.exe"` before toolkit |
| MFT 0/N collected | No shadow copy could be created (VSS service disabled, no space), or `$MFT` is in an `$ATTRIBUTE_LIST` (extremely fragmented) | The per-volume `Error` field in `MFT_USN_*.json` says which; acquire from a disk image (FTK Imager) |
| PCAP 0 MB | netsh NDIS packet capture disabled at OS level on some builds/VMs | Capture method fixed to use capture=yes without providers; if still empty, host's netsh capture is OS-disabled - use Wireshark/tshark instead |
| PowerShell_EventLog OutOfMemory | High JSON serialization depth on large event sets, plus loading all events at once | Resolved - events streamed with a hard cap and JSON serialized at reduced depth with a suspicious-only fallback; full text preserved in raw EVTX export |
| Timeline 0 events | $Host reserved-variable collision in event builder | Resolved - parameter renamed and timezone-aware parsing added; produces full timeline |

## USB Kit

One stick with this toolkit, the [Linux toolkit](https://github.com/subashjaganathan/linux-dfir-toolkit) and the
memory tools. Nothing is installed on the machine under investigation.

**Make it, on your own clean PC.** Use two drives: one for the tools, ideally with a physical write-protect switch,
and one for the evidence. Format both first as exFAT or NTFS. The script never formats or deletes.

```powershell
.\USB_Kit\Make-UsbKit.ps1 -Target E:\ -EvidenceDrive F:\ -LinuxToolkit D:\linux-dfir-toolkit -GetMemoryTools
```

Write the Kit ID it shows on a label. `-GetMemoryTools` downloads WinPmem and AVML from their makers on your PC and
accepts only the versions with the known SHA-256.

**Use it.** Windows: double-click `START-WINDOWS.cmd` (a window; `-Text` asks in the console). Linux: `sudo bash /path/to/stick/start-linux.sh`.
The kit checks every one of its files, finds the evidence drive, asks for case, name and depth, collects, and checks
itself again. It refuses to run when a file was changed, added or removed, and it refuses to save to a disk of the machine.

**After every job, on your own PC:**

```powershell
.\USB_Kit\Check-UsbKit.ps1 -Target E:\ -EvidenceDrive F:\
```

It compares the stick with the record made on your PC, so it also notices when malware changed a file and the list on
the stick together. It lists programs, shortcuts and hidden files on the evidence drive without opening them.

| What can happen | What protects you |
|---|---|
| Malware changes or adds files on the tools stick | A write-protect switch prevents it. Without one it is detected, not prevented |
| Malware changes files and the list too | The record on your own PC and the Kit ID on the label |
| Malware copies itself to the evidence drive | Listed by `Check-UsbKit.ps1`. Open evidence in a virtual machine |
| The stick starts something by itself on your PC | Nothing in the kit does. Current Windows does not run `autorun.inf` from sticks |
| Malware in the kernel lies to every program | Not solved by any tool that runs on that machine. Take memory and a disk image |
| Changed firmware in the stick itself | Not detectable here. Do not reuse a stick after a serious case |

Use a new or freshly formatted kit for each client. FAT32 cannot hold a memory copy over 4 GB.

## Download Integrity & Code Signing

**Verify what you downloaded before you run it on a target.** Every release ships
`SHA256SUMS.txt`. Confirm the hash matches before use:

```powershell
# Compare the printed hash with SHA256SUMS.txt from the release
Get-FileHash .\HawkWindowsCollector.exe -Algorithm SHA256

# Or verify the source zip
Get-FileHash .\windows-dfir-toolkit-v1.0.zip -Algorithm SHA256
```

The authoritative SHA256 for each artifact is published in
`SHA256SUMS.txt` on the [Releases page](https://github.com/subashjaganathan/windows-dfir-toolkit/releases).
If the hash does not match, do not run it.

### About the signature (the release exe is unsigned)

The `HawkWindowsCollector.exe` in a release is built by GitHub Actions from the tagged commit and is
**not signed**. A self-signed signature would only suggest a trust it does not give. Consequences:

- **Windows SmartScreen may warn** ("Windows protected your PC") the first time it runs. This is
  expected for any unsigned/self-signed binary, not a sign of tampering. To proceed on a host you
  trust: **More info -> Run anyway** (after you have verified the SHA256).
- The PowerShell scripts themselves are plain text — you can (and should) read them before running.
  Nothing is obfuscated.

**For an exe without SmartScreen warnings**, rebuild and sign it with a CA-issued code-signing
certificate on your own machine (the source is identical — you are just signing it yourself):

```powershell
.\Build\Build-Exe.ps1 -SignThumbprint <your-code-signing-cert-thumbprint>
```

Options for a trusted certificate: **Microsoft Azure Trusted Signing** (low-cost, CA-backed),
or an **OV/EV code-signing certificate** from a CA such as Sectigo, DigiCert, or SSL.com (EV
certificates earn SmartScreen trust immediately). Prefer running the plain PowerShell scripts
directly if you would rather not deal with signing at all.

## Acknowledgements

- Eric Zimmerman for his suite of forensic tools referenced in post-collection analysis
- Velocidex for WinPmem used in live RAM capture
- Microsoft for etl2pcapng used in network capture conversion
- The DFIR and blue team community for continuous research and knowledge sharing

---

*Windows DFIR Toolkit v1.0  -  Professional incident response evidence collection for Windows endpoints.*
*Free. Open Source. No dependencies. Independently verifiable output.*
