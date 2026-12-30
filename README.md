# Windows DFIR Toolkit

[![CI](https://github.com/subashjaganathan/windows-dfir-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/subashjaganathan/windows-dfir-toolkit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/subashjaganathan/windows-dfir-toolkit)](https://github.com/subashjaganathan/windows-dfir-toolkit/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A PowerShell toolkit for investigating a Windows machine that may have been compromised. It collects volatile
and stored evidence in one run, checks it for signs of an attack, and writes a report an analyst can work from.

It runs on the PowerShell 5.1 that ships with Windows. There is no agent, no server and nothing to install, and it
works without an internet connection.

## Contents

- [What it does](#what-it-does)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Running a collection](#running-a-collection)
- [Reading the results](#reading-the-results)
- [Working with finished cases](#working-with-finished-cases)
- [Community log rules](#community-log-rules)
- [USB kit](#usb-kit)
- [Evidence handling](#evidence-handling)
- [Limitations](#limitations)
- [Comparison with other tools](#comparison-with-other-tools)
- [Documentation](#documentation)

## What it does

A run has three stages.

**Collect.** Evidence is taken in order of volatility, as NIST SP 800-86 and RFC 3227 advise: connections and signed-in
sessions first, then memory, running programs, event logs, and last the disk with registry, files and user activity. Among the sources are Prefetch, Amcache, SRUM,
`$MFT` and the USN journal, scheduled tasks, services, WMI subscriptions, browser history, USB history, Defender
history, and Active Directory data on domain controllers.

**Analyse.** Event logs are checked against more than 2,700 Sigma rules. Findings from different sources are then
linked, for example a running process with the autostart entry that launches it, or failed logons with the successful
one that followed.
Findings carry MITRE ATT&CK technique IDs.

**Report.** You get an HTML report, a timeline, a list of indicators and a short summary in plain language. Every
evidence file is hashed with SHA-256 and listed in a manifest.

It is meant for incident responders, SOC analysts and forensic examiners who need a dependable first look at a
single machine.

## Requirements

| | |
|---|---|
| Operating system | Windows 10 (1607 or later), Windows 11, Windows Server 2016, 2019 or 2022 |
| PowerShell | 5.1, included with Windows |
| Rights | Local administrator. Use a domain administrator account to collect full Active Directory data |
| Disk space | 2 GB, or the size of the RAM plus 10 GB when capturing memory |

Two optional programs extend a collection. Put them in the `Tools` folder before you start:
[WinPmem](https://github.com/Velocidex/WinPmem/releases) for memory capture and
[etl2pcapng](https://github.com/microsoft/etl2pcapng/releases) for converting packet captures.

## Quick start

1. Download `windows-dfir-toolkit-v1.5.zip` and `SHA256SUMS.txt` from the
   [releases page](https://github.com/subashjaganathan/windows-dfir-toolkit/releases) and compare the hash:

   ```powershell
   Get-FileHash .\windows-dfir-toolkit-v1.5.zip -Algorithm SHA256
   ```

2. Extract it, preferably to an external drive so that nothing is written to the disk under investigation.

3. Open PowerShell as administrator in that folder and run:

   ```powershell
   Set-ExecutionPolicy Bypass -Scope Process -Force
   $env:DFIR_CASE = "IR-2026-001"
   $env:DFIR_INV  = "Your Name"
   .\Run_IR_Collection.ps1 -OutputPath "E:\IR-2026-001"
   ```

4. Open `SUMMARY_IR-2026-001.txt` in the output folder first, then the HTML report.

A full run usually takes 15 to 20 minutes, longer on a slow machine or with a memory image.

If you prefer a single file, the release also contains `HawkWindowsCollector.exe`, which runs the same collection.
It is not code-signed, so SmartScreen may warn. Check its hash before use.

## Running a collection

```powershell
# Fast first look: processes, network, event logs, persistence, accounts
.\Run_IR_Collection.ps1 -Profile Triage

# Full, plus large and slow places such as mail stores
.\Run_IR_Collection.ps1 -Profile Everything

# Also files with passwords and keys, in one encrypted file (asks for a password)
.\Run_IR_Collection.ps1 -SealSensitive

# One area only
.\Run_IR_Collection.ps1 -Phase Persistence

# Everything except the slow parts
.\Run_IR_Collection.ps1 -Skip RAM_Dump,Loaded_DLLs,Browser

# Collect again only what failed or is incomplete, into a new folder
.\Run_IR_Collection.ps1 -Recollect E:\Evidence\CASE1

# Also make an image of the whole disk at the end (hours, needs as much space as the disk)
.\Run_IR_Collection.ps1 -OutputPath E:\Evidence\CASE1 -DiskImage PhysicalDrive0

# Look back 90 days in the event logs instead of 30
$env:DFIR_DAYS = "90"; .\Run_IR_Collection.ps1
```

Without `-OutputPath`, evidence goes to `IR_Collection` on the drive the toolkit runs from.

For unattended use, check the exit code:

| Code | Meaning |
|---|---|
| 0 | Every script completed |
| 2 | One or more scripts failed, so the collection is partial |
| 3 | The evidence could not be packaged. The files are still on disk |
| 4 | PowerShell is in Constrained Language Mode. Nothing was collected |

Antivirus products may block parts of the collection because it reads the same places an attacker would. If company
policy allows it, exclude the toolkit folder for the length of the run and remove the exclusion afterwards.

All phases, environment variables and single scripts are described in the [reference](docs/reference.md#run-commands).

## Reading the results

Start with the collection report. It lists every item the toolkit can collect with one of these states: collected,
partly, failed, not started, skipped, or not on this computer. For each gap it gives the reason and what to do about
it. A step that fails for no clear reason is tried a second time by itself.

| File | Purpose |
|---|---|
| `COLLECTION_REPORT_<case>.html` | What was collected, what was not, why, and what to do. Start here |
| `SUMMARY_<case>.txt` | What was found, how certain it is and what to do next |
| `Report_<time>\IR_Report_*.html` | Full report with findings, evidence and ATT&CK mapping |
| `Timeline_<time>\Timeline_*.html` and `.csv` | Events from all sources in one searchable timeline |
| `Report_<time>\IOC_*.csv` | Hashes, addresses and domains, ready for a SIEM |
| `*.json` | Structured evidence, one file per script |
| `Evidence_Manifest_*.json` | Every file with its SHA-256 hash |

The threat level is set by the most serious finding, not by how many findings there are. Findings also list
innocent explanations where these are known. Treat the result as a lead to verify, not as a conclusion.

## Working with finished cases

`hawk.ps1` explains, questions and compares collections. Run it on your own workstation, not on the machine you are
investigating.

```powershell
.\hawk.ps1 summary D:\Cases\pc1
.\hawk.ps1 ask "What starts after a restart?" D:\Cases\pc1
.\hawk.ps1 compare D:\Cases\monday D:\Cases\friday
.\hawk.ps1 platform D:\Cases -o report.docx      # one report for all machines, .html or .docx
.\hawk.ps1 ui D:\Cases                           # local web page
```

You can also record decisions and a second person's review with `note`, and examine a memory image with `memory`
(needs Volatility 3). `summary`, `ask`, `compare` and `logs` need only PowerShell. The other commands need
Python 3.6 or later.

The same commands read evidence from the [Linux DFIR Toolkit](https://github.com/subashjaganathan/linux-dfir-toolkit)
and reports from [Hawk Malware Scan](https://github.com/subashjaganathan/hawk-malware-scan), so a case with several
kinds of machine can be handled in one place.

### Online features

Nothing leaves the computer by default. These features do, and each has to be switched on:

| Option | What is sent | To |
|---|---|---|
| `--ai` | Suspicious findings, with user names, computer names, private addresses, emails and secrets masked | Anthropic API, with your own key |
| `VT_API_KEY` | File hashes, IP addresses and domains | VirusTotal |
| `DFIR_ALLOW_DOWNLOAD=1` | Download requests for WinPmem and etl2pcapng | GitHub |

Run `.\hawk.ps1 summary D:\Cases\pc1 --ai-preview` to see exactly what `--ai` would send. Masking works by pattern,
so read the preview before using it on a sensitive case.

### Connecting an AI assistant (MCP)

The toolkits include a read-only [MCP](https://modelcontextprotocol.io/) server. An assistant can list cases, read
summaries and findings, compare collections and check logs against the rules. It cannot start a collection or change
evidence. Add this to the configuration of your MCP client:

```json
{
  "mcpServers": {
    "hawk": {
      "command": "powershell",
      "args": ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "C:\\Tools\\windows-dfir-toolkit\\hawk.ps1", "mcp", "--root", "D:\\Cases"]
    }
  }
}
```

Run it on your workstation with a copy of the evidence. Results are masked before they reach the client, but the client
may pass them to an online service, so check that this is allowed for the case.

## Community log rules

Every collected event log is checked against more than 2,700 [Sigma](https://github.com/SigmaHQ/sigma) rules. The
engine is C# compiled by Windows itself, so it needs no download. You can run it on logs from any other tool:

```powershell
.\hawk.ps1 logs D:\Cases\dc01\EventLogs -o D:\Cases\dc01
```

It was compared with Hayabusa 4.6.1 on public recordings of attacks, using the same Sigma rules (December 2026):

| Recordings | Matches here | Matches in Hayabusa | Found by Hayabusa only |
|---|---|---|---|
| Set 1, 278 files, used during development | 688 | 627 | 0 |
| Set 2, 321 files, held back until the end | 506 | 422 | 0 |

The first run on set 2 missed two matches, which led to a fix. Some of the extra matches come from 17 rules written
for this toolkit after studying set 1. With its own rules added, Hayabusa still flags more files in set 2 (223
against 202), so run it as well when a case depends on event logs.

Rules can only match what Windows recorded. Without process auditing or Sysmon, most of them have nothing to read.

## USB kit

The kit puts this toolkit, the Linux toolkit and the memory tools on one stick for use on site. Prepare it on a clean
computer with two freshly formatted drives, one for the tools and one for the evidence:

```powershell
.\USB_Kit\Make-UsbKit.ps1 -Target E:\ -EvidenceDrive F:\ -LinuxToolkit D:\linux-dfir-toolkit -GetMemoryTools
```

On the machine, run `START-WINDOWS.cmd`, or `sudo bash start-linux.sh` on Linux. The kit verifies its own files before
and after the collection and does not run if any were changed, added or removed. Option 4 of its menu collects again
what is missing from the last collection of that computer.

After each job, check both drives from your own computer before opening anything:

```powershell
.\USB_Kit\Check-UsbKit.ps1 -Target E:\ -EvidenceDrive F:\
```

Use a stick with a write-protect switch if you can. Without one, tampering is detected but not prevented. The
[reference](docs/reference.md#usb-kit) lists what the kit does and does not protect against.

## Evidence handling

- Each file is hashed, and the manifest is hashed as well. Check a set at any time with
  `.\Scripts\Reporting\Verify-Evidence.ps1 -ManifestPath <manifest>`.
- Case number, investigator, host name, time source and tool version are stored with the evidence.
- The toolkit records its own process and files, so its traces can be told apart from an attacker's.
- To keep analysis off the target, copy the evidence and run `.\Analyze-Evidence.ps1 -EvidencePath <folder>` on your
  workstation.

These records support a chain of custody. They do not replace documented handling, and whether evidence is admissible
is for a court to decide.

## Limitations

- A live collection changes the machine: processes start, files are written and log entries appear. Memory capture
  loads a driver.
- Deleted files are recovered only from NTFS disks, and only while their space has not been used again. An SSD usually
  erases it within minutes. Unallocated space is not searched for files without a file table entry: take a disk image
  with `Tools\Disk_Image.ps1` for that.
- Windows gives the entry of a deleted file to the next new file, so content can be lost within
  seconds. Then only the name, folder and time are left, from the change journal. Start the collection early and use the computer as little as possible before it.
- On the disk that also holds the evidence, deleted files are listed but not recovered, because writing there would
  destroy them. Write the evidence to an external drive.
- Malware running in the kernel can lie to any tool on the same machine. Use a memory or disk image in that case.
- Passwords, keys and mail content are not extracted.
- The toolkit works on one machine at a time.

More detail is in [Evidence Integrity](docs/reference.md#evidence-integrity) and
[Non-Volatile Data Coverage](docs/reference.md#non-volatile-data-coverage).

## Comparison with other tools

Based on the makers' public pages in December 2026. Only Hayabusa was tested side by side.

| Tool | Where it is stronger | What this toolkit offers instead |
|---|---|---|
| [KAPE](https://www.kroll.com/en/publications/cyber/kroll-artifact-parser-extractor-kape) | Many collection targets and parsers, maintained by a community | Linked findings and a finished report, MIT licence |
| [Velociraptor](https://docs.velociraptor.app/) | Hunting across many managed machines | A readable report on the spot, without preparing a collector |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | Depth in event logs | Evidence beyond event logs |
| [Magnet AXIOM Cyber](https://magnetforensics.com/products/magnet-axiom-cyber/) | Remote collection, vendor support | Free, open source, runs from a USB drive |
| EDR products | Record before the attack and can isolate a machine | Works where no EDR was installed |

## Documentation

- [Reference](docs/reference.md): all scripts, coverage tables, output layout, deployment and troubleshooting
- [Changelog](CHANGELOG.md)
- [Releases](https://github.com/subashjaganathan/windows-dfir-toolkit/releases)

Related projects: [Linux DFIR Toolkit](https://github.com/subashjaganathan/linux-dfir-toolkit),
[Hawk Malware Scan](https://github.com/subashjaganathan/hawk-malware-scan) and
[DFIR Hawk](https://github.com/subashjaganathan/dfir-hawk), a separate collector and .NET analyser for deeper
artifact parsing.

## Contributing

Issues and pull requests are welcome. Please open an issue before starting a larger change, and run
`.\test\Run-AllTests.ps1` before submitting. It needs no administrator rights and collects no evidence.

## License

Released under the [MIT License](LICENSE). The Sigma rules belong to their authors and are used under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License).

Developed by [Subash J](https://www.linkedin.com/in/subash-j/).

Use this toolkit only on systems you are authorised to investigate.
