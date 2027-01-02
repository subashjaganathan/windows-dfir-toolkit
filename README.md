<img src="docs/pictures/logo.png" alt="DFIR-Hawk Windows" width="420">

# DFIR-Hawk Windows

[![CI](https://github.com/subashjaganathan/windows-dfir-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/subashjaganathan/windows-dfir-toolkit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/subashjaganathan/windows-dfir-toolkit)](https://github.com/subashjaganathan/windows-dfir-toolkit/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Evidence collection and first analysis for a Windows computer that may have been compromised. One run takes the live
data and the files that matter, checks them for signs of an attack, and reports what was collected and what was not.

It runs on the PowerShell that ships with Windows, from a USB drive if needed. Nothing is installed, and no internet
connection is required.

> **Evidence collected before 30 December 2026?** Older releases copied the SAM and SECURITY registry files as they are.
> Treat that evidence as containing password hashes.

## How it works

| Stage | What happens |
|---|---|
| 1. Collect | Evidence is taken in order of volatility, following NIST SP 800-86 and RFC 3227: connections, memory, running programs, event logs, then the disk. Locked files are read through a shadow copy |
| 2. Analyse | Event logs are checked against more than 2,700 Sigma rules, and findings from different sources are linked and mapped to MITRE ATT&CK, joined into [attack stories](docs/guide.md#one-case-from-many-machines-and-logs), and worked through by hand or with an AI assistant. You approve what counts |
| 3. Report | A collection report, an analysis report, a timeline and a list of indicators. Every evidence file has a SHA-256 value. `.\hawk.ps1 case` and `.\hawk.ps1 report` turn several machines and logs into [one story](docs/guide.md#one-case-from-many-machines-and-logs), as a final report and a report for the team |

## Requirements

Windows 10 (1607 or later), Windows 11, or Windows Server 2016 to 2022, with PowerShell 5.1 and administrator rights.
Allow 2 GB of free space, or the size of the memory plus 10 GB for a memory image.

## Quick start

1. Download the zip and `SHA256SUMS.txt` from the
   [releases page](https://github.com/subashjaganathan/windows-dfir-toolkit/releases) and compare the hash.
2. Extract it to an external drive.
3. Double-click `START-COLLECTION.cmd` and click Yes. A window asks for the case number, your name, what to collect
   and where to save, then shows the progress and the result.

   Or use the command line. Open PowerShell as administrator in that folder:

   ```powershell
   Set-ExecutionPolicy Bypass -Scope Process -Force
   $env:DFIR_CASE = "IR-2026-001"; $env:DFIR_INV = "Your Name"
   .\Run_IR_Collection.ps1 -OutputPath "E:\IR-2026-001"
   ```

4. Read `COLLECTION_REPORT_IR-2026-001.html` first, then open `OPEN-RESULT.html` to look at everything.

![Collection window while it collects](docs/pictures/collection-window.png)

## Collection modes

| Command | Collects |
|---|---|
| `.\Run_IR_Collection.ps1 -Profile Triage` | A quick first look at the most important evidence |
| `.\Run_IR_Collection.ps1` | The full collection |
| `.\Run_IR_Collection.ps1 -Profile Everything` | Also large and slow places, such as mail stores |
| `.\Run_IR_Collection.ps1 -Recollect <folder>` | Only what failed or is missing in an earlier collection |

Add `-DiskImage PhysicalDrive0` for an image of the whole disk.

## Collection report

Each item is marked collected, partly, failed, skipped or not on this computer. For every gap the report gives the
reason and what to do about it. If you supply [your own list of paths](Paths/README.md), each path gets a result too.

## Look at everything that was collected

When the collection is done, the evidence folder holds `OPEN-RESULT.html`. Double-click it. It opens in Edge, Chrome,
Firefox or Safari, without internet, installation or server, and shows the facts as they were collected:

- a timeline of everything that has a time: events, programs, files, registry keys, web pages, shortcuts
- the programs that were running, each below the one that started it, with its connections
- one page for each topic, such as users, services, autostart, network and all files, also deleted ones
- a search over everything, and "what else happened" 1, 5 or 30 minutes around any line

You can mark lines, write comments and save them. [The analysis](docs/guide.md#one-case-from-many-machines-and-logs)
reads them in. The page and its folder `Hawk_View` belong together. They are made after the evidence was hashed and
never change it. Open them on your own computer rather than on the one under investigation. Leave the page out with
`-NoViewer` and make it later with `.\Build-Viewer.ps1 <folder>`.

![OPEN-RESULT.html: timeline of a collection](docs/pictures/collection-page.png)

## Analyse and report

`.\hawk.ps1 case D:\Cases` reads the collections and logs of a case, and `.\hawk.ps1 ui D:\Cases` opens a page on your own computer. There
you look through the records, and approve or reject each finding.

![Overview of a case](docs/pictures/console-overview.png)

![Findings waiting for a decision or approved](docs/pictures/console-findings.png)

Memory images and indicator lists (OpenIOC) in the case folder are read too. Every program gets a risk from 0 to 100 with the
reasons, and the page "What can be seen" says which attack techniques the tool looks for and which leave no trace.

`.\hawk.ps1 manual D:\Cases` makes a folder with the original files for any other program and tables that open with a double
click. `.\hawk.ps1 guide D:\Cases` leads through the investigation step by step.

From the approved findings come two reports, as Word files and web pages. The final report starts with one page for a
manager:

![Final report: first page for a manager, then findings with their records](docs/pictures/report-final.png)

The report for the team tells the case step by step, with a timeline, indicators, detection ideas and MITRE ATT&CK. A
second version hides computer names, accounts and private addresses.

![Report for the team: key points, summary, and evidence below each finding](docs/pictures/report-team.png)

The [guide](docs/guide.md#one-case-from-many-machines-and-logs) explains every step. The pictures show an invented practice case.

## Files with passwords

Files that hold passwords or keys, such as the SAM registry file or saved browser logins, are named in the report but
not copied. With written permission, `-SealSensitive` copies them into one encrypted file. It asks for a password, and
`Tools\Open-SensitiveFiles.ps1` opens the file later.

## USB kit

To work from a USB drive, prepare two empty drives on a clean computer: `E:` for the tools, `F:` for the evidence.

```powershell
.\USB_Kit\Make-UsbKit.ps1 -Target E:\ -EvidenceDrive F:\ -GetMemoryTools
```

On the computer to be examined, start `START-WINDOWS.cmd`. It opens the same window. The kit checks its own files before and after each
collection. See the [guide](docs/guide.md#usb-kit).

## Limitations

- A live collection changes the computer slightly. The tool records its own traces.
- Overwritten data cannot be recovered, and malware in the kernel can hide from any live tool. Take a memory or disk
  image in such cases.
- Findings are leads for an analyst to verify, not conclusions.

## Tests

`.\test\Run-AllTests.ps1` checks the tool with planted evidence, damaged files and harmless look-alikes. The end of a
run:

![Result of the tests](docs/pictures/tests.png)

## Documentation

- [Guide](docs/guide.md): all options, results, analysis of finished cases, MCP, comparison with other tools
- [Reference](docs/reference.md): every script, coverage and troubleshooting
- [Changelog](CHANGELOG.md)

## The DFIR-Hawk tools

| Tool | For |
|---|---|
| **DFIR-Hawk Windows** (this one) | Evidence from Windows computers |
| [DFIR-Hawk Linux](https://github.com/subashjaganathan/linux-dfir-toolkit) | Evidence from Linux computers |
| [DFIR-Hawk Malware](https://github.com/subashjaganathan/hawk-malware-scan) | Suspicious files |
| [DFIR-Hawk Mobile](https://github.com/subashjaganathan/hawk-mobile) | Android phones and iPhone backups |

The names of the repositories and commands are older than the name DFIR-Hawk and stay as they are.

## License

[MIT](LICENSE). The Sigma rules belong to their authors and are used under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Other rules and lists are named in
[docs/third-party.md](docs/third-party.md).

Developed by [Subash J](https://subashjaganathan.github.io/). Use this tool only on systems you are authorised to
investigate.
