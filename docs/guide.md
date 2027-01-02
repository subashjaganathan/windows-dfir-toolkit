# DFIR-Hawk Windows: guide

The [README](../README.md) has the short version.

## Contents

- [What it does](#what-it-does)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Running a collection](#running-a-collection)
- [Reading the results](#reading-the-results)
- [Working with finished cases](#working-with-finished-cases)
- [Community log rules](#community-log-rules)
- [Collection window](#collection-window)
- [USB kit](#usb-kit)
- [Evidence handling](#evidence-handling)
- [Limitations](#limitations)
- [Comparison with other tools](#comparison-with-other-tools)
- [Documentation](#documentation)

## What it does

A run has three stages.

**Collect.** Evidence is taken in order of volatility, as NIST SP 800-86 and RFC 3227 advise: connections and signed-in
sessions first, then memory, running programs, event logs, and last the disk with registry, files and user activity. Among the sources are Prefetch, Amcache, SRUM,
`$MFT` and the USN journal, scheduled tasks, services, WMI subscriptions, browser history, USB history, folders and
files a person opened (shellbags, recent files), Defender history, and Active Directory data on domain controllers.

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

1. Download `windows-dfir-toolkit-v1.0.zip` and `SHA256SUMS.txt` from the
   [releases page](https://github.com/subashjaganathan/windows-dfir-toolkit/releases) and compare the hash:

   ```powershell
   Get-FileHash .\windows-dfir-toolkit-v1.0.zip -Algorithm SHA256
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

All phases, environment variables and single scripts are described in the [reference](reference.md#run-commands).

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

The same commands read evidence from the [DFIR-Hawk Linux](https://github.com/subashjaganathan/linux-dfir-toolkit)
and reports from [DFIR-Hawk Malware](https://github.com/subashjaganathan/hawk-malware-scan), so a case with several
kinds of machine can be handled in one place.

### One case from many machines and logs

Put everything that belongs to the case into one folder: the collections, and next to them logs from other systems such
as a firewall, proxy, web server or mail gateway.

```powershell
.\hawk.ps1 case D:\Cases                            # 1. read every file once
.\hawk.ps1 ui D:\Cases                              # 2. review the findings on a local page
.\hawk.ps1 result D:\Cases -o result.docx           # 3. the case result, .html, .docx or .txt
.\hawk.ps1 report D:\Cases -o D:\Reports            # 4. the final report and the report for the team
```

**1. Read.** `case` opens the collections, the files they copied (also inside `.zip` and `.tar.gz`), and the other logs.
It never changes the evidence. Everything it reads goes into the folder `Hawk_Case`: one searchable store of records,
each with its file and place. It then says how many files it read and why the others were not read. From the records it
looks for large transfers to the internet, machines that nobody collected, password guessing that worked, mass renaming
of files, and attack patterns from the community rules. When two computers recorded the same connection, it compares
their clocks. Add `--files` to list every file that was not read, `--zone fw01=+05:30` for a log without a time zone,
`--clock fw01=+120` when a clock ran ahead, and `--days 90` for file times further back than 30 days.

**2. Review.** Every finding waits until a person approves or rejects it. The page shows the source of each, takes your
own findings, and searches the records. Without the page, use
`.\hawk.ps1 review D:\Cases --approve C1,NET-001 --by "Your Name"`. Rejecting needs a reason.

**Look for yourself.** The findings are only a start. The page, and the commands below, also help to look through
everything by hand:

| On the page | Command | What it does |
|---|---|---|
| Search records | `.\hawk.ps1 search D:\Cases powershell --host PC1` | Words, computer, kind, user, time and pattern. Records of one kind in the same minute can stand in one line |
| A record, then "5 min around" | `.\hawk.ps1 search D:\Cases --around R12 --minutes 5` | Everything around that time, on every computer |
| Program tree | `.\hawk.ps1 tree D:\Cases PC1` | Each program below the one that started it, with its connections |
| Marks | `.\hawk.ps1 mark D:\Cases R12 --as report --note "..." --by "Your Name"` | Follow up, for the report, or normal, with a comment. "For the report" quotes the record in the case result |
| Marks, "Read marks from a collection" | `.\hawk.ps1 mark D:\Cases --read Hawk_marks_PC1.json --by "Your Name"` | Takes over the marks that were saved in `OPEN-RESULT.html` |
| Indicator check | `.\hawk.ps1 indicators D:\Cases --add list.txt` | Compares all records and the lists of all files with addresses, names, file names and hashes. Text, CSV or STIX 2 |
| Known good files | `.\hawk.ps1 known D:\Cases --add clean-pc.csv` | A list of SHA-256 values that searches can leave out. Nothing is deleted, and the number of hidden records is shown |

The indicator check has three answers: found, not found, and could not be checked. The third means that too little was
collected to say so, for example when no list of all files exists. `--csv FILE` writes the result of a search, of the
marks or of the check into a table.

**Which computer first, and what kind of attack.** The page "Attack story" joins single findings on the same computer or
address into one story, names the kind of attack, and says how sure that is, what is not visible and what else it could
be. `.\hawk.ps1 score D:\Cases` puts the computers in order. Every point of a score has a reason you can read. A story counts as
"likely" at most: it is made from the findings, so it proves nothing by itself.

**Guides.** `.\hawk.ps1 guide D:\Cases` proposes one of six step-by-step guides: ransomware, phishing, stolen account, web server,
data theft, malware. `.\hawk.ps1 guide D:\Cases ransomware` shows its questions with the findings and searches that fit. Save your
answer with `--step 2 --answer yes --note "..." --by "Your Name"`. Answers become part of both reports.

**Work with other programs.** `.\hawk.ps1 manual D:\Cases` makes the folder `Hawk_Manual`. Double-click `START-HERE.html` in it. It
holds the original files byte for byte, tables that open in a spreadsheet, a timeline in the layout of Timesketch, and a
list with the SHA-256 of every original and the programs that open it. It can become as large as the evidence. Files that
could be harmful stay in their archive.

**Actions.** `.\hawk.ps1 actions D:\Cases --what "Change the password of backupsvc" --who "Account team" --until 2027-01-31 --by "Your Name"`
keeps the list of what has to be done. It is part of both reports.

**Suspicious files.** The collection saves copies of files that deserve a check, such as unsigned programs that start by
themselves, and new programs, scripts and macro documents in download and temporary folders. The ending `.suspect` keeps them from starting.
[DFIR-Hawk Malware](https://github.com/subashjaganathan/hawk-malware-scan) checks them: `hawk study FILE -o D:\Cases`. The
result appears in the case and in both reports.

**3. Result.** Only approved findings go in, and the records you marked for the report. It answers four questions: how did they get in, are they still inside, what
left the network, and from which date is it safe to restore. Then come the story in order of time, the computers, the
clocks and what is not known. Each point has a label that is set by fixed rules, not by a person or an AI:

| Label | Meaning |
|---|---|
| Confirmed | A record of the event itself, such as a log entry or a running program |
| Likely | Several independent signs agree, or strong signs without a record of the event |
| Possible | One indirect sign |
| Not visible | The evidence that would show it is missing. No conclusion is drawn |

**4. Report.** `report` writes two reports from the approved findings, each as Word file and web page. The final report
starts with one page for a manager, then gives the technical part with the record behind every finding. The report for
the team tells the case step by step for other analysts, with a timeline, indicators, detection ideas and MITRE ATT&CK.
Both have a part about studied files and a part that shows what was found by rules, by hand and with the assistant, and who
approved it. A third pair of files is the team report with computer names, accounts and private addresses replaced by labels. Read it
once more before you pass it on: names in free text and public addresses of your own organisation are not hidden.
`Indicators.csv` holds addresses, domains, files with hashes and accounts for other tools.

The texts are made from the findings. To use your own, fill in the page "Reports", or add for example
`--summary "..." --lessons @lessons.txt --by "Your Name"`. `--approve` signs the report as it is now. When the case or a
text changes later, the report says that it is no longer approved.

`Hawk_Case` holds the content of the evidence in readable form. Protect it like the evidence. Your decisions are in
`Hawk_Notes`; keep both with the case.

### Which program to look at first

The program tree gives every program a risk from 0 to 100, and every point has a reason you can read: the place of its file,
a name that imitates a Windows program, its signature, the program that started it, its command, its connections, your
indicators, and the findings that name it. Findings that you marked as false alarm or expected no longer count, and files on
your list of known good files lose the points for place and signature. `.\hawk.ps1 tree CASE COMPUTER --risk` prints the list.
The number is no probability, and a program without points is not proven to be good.

### Memory images in a case

When a memory image lies in the case folder, `.\hawk.ps1 case FOLDER` analyses it once with Volatility 3. Its programs,
connections, services and hidden code then belong to the case like every other evidence: in the search, the program tree
and the attack story. The results go to `Hawk_Case`, the image stays as it is. This can take up to an hour for each image;
`--no-memory` leaves it out. Volatility needs a symbol file for the exact version of the system. `--get-symbols` lets it
download the file from Microsoft, `--symbols FOLDER` uses files that you have. When an image could not be read, the page
and the command say so. One Windows 10 image of 4 GB took under three minutes.

### Indicators in OpenIOC files

`.\hawk.ps1 indicators CASE --add FILE.ioc` reads OpenIOC 1.0 and 1.1, next to text, CSV and STIX 2. The conditions in such
a file (this file AND that registry key) are judged for each computer as a whole, and terms that nothing in the case can
answer are named. Every set of reports holds the indicators of the case as `Indicators.ioc` too.

### Traces of AI assistants

AI assistants run commands with the rights of the person who uses them, so attackers use them too. The case reads the
protocols of Claude Code and Codex and the settings and rule files of common assistants. It shows every command, file and
extra tool, and reports dangerous commands, tools that start from odd places, and orders that were hidden from the person.
The conversation stays closed, and keys are never shown. The protocols come with a full collection.

### What can be seen, and what cannot

`.\hawk.ps1 coverage` lists the techniques of MITRE ATT&CK and MITRE ATLAS that the tools look for. It also lists the ones that
leave no trace on a computer, with the reason. A check means that the tools look for a technique, not that every way to do it
is found. The same list is the page "What can be seen".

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

The toolkits include an [MCP](https://modelcontextprotocol.io/) server. An assistant can list cases, read summaries and
findings, compare collections and check logs against the rules. After `case` it can also search the single records, see
the program tree, your marks the result of the indicator check, the attack stories, the guides and the malware results, and hand in suggestions. Each suggestion must quote its record word for word. The server checks the quote and refuses
anything that is not in the evidence. What it accepts waits for your approval like any other finding. The assistant cannot
start a collection, change evidence or approve anything. With `--read-only` it cannot hand in suggestions either. Add
this to the configuration of your MCP client:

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

The assistant sees labels such as HOST-2 and USER-3 in place of names. A label stays the same in every conversation about the
case. `.\hawk.ps1 names <folder>` shows the real names, and on the page under Computers you can paste an answer to read it with them. The
list is kept in `Hawk_Notes/labels.json` and is never sent.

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

## Collection window

`START-COLLECTION.cmd` (toolkit folder) and `START-WINDOWS.cmd` (USB kit) open the same window. It has three pages:

1. **Set up.** Case number, your name, what to collect, where to save. The Windows drive and network drives are not
   offered. The window warns if the disk belongs to the computer or is too small, and if rights are missing.
2. **Collect.** The step that is running, the time, and the result of each finished step. "Stop after this step" ends
   the collection in order: what was saved stays, and reports, evidence list and package are still written.
3. **Result.** What was collected, what was not, why, and what to do. "Collect missing items" starts the second run.

The window is part of Windows PowerShell (WPF). It installs nothing, needs no internet and only starts the collection,
which runs in a second process. Like every program it changes the computer slightly; the collection log records that the
window was used. The window needs a desktop. Over SSH, in a service or on Windows Server Core the same questions are asked
as text. `-Text` always does that.

## USB kit

The kit puts this toolkit and the memory tools on one stick for use on site. Prepare it on a clean
computer with two freshly formatted drives, one for the tools and one for the evidence:

```powershell
.\USB_Kit\Make-UsbKit.ps1 -Target E:\ -EvidenceDrive F:\ -GetMemoryTools
```

On the machine, run `START-WINDOWS.cmd`. It opens a [window](#collection-window). The kit verifies its own files before
and after the collection and does not run if any were changed, added or removed. Option 4 of its menu collects again
what is missing from the last collection of that computer.

To have Linux on the same stick, add `-LinuxToolkit` and the folder of the
[DFIR-Hawk Linux](https://github.com/subashjaganathan/linux-dfir-toolkit). On Linux, start it with
`sudo bash start-linux.sh`.

After each job, check both drives from your own computer before opening anything:

```powershell
.\USB_Kit\Check-UsbKit.ps1 -Target E:\ -EvidenceDrive F:\
```

Use a stick with a write-protect switch if you can. Without one, tampering is detected but not prevented. The
[reference](reference.md#usb-kit) lists what the kit does and does not protect against.

## Files with passwords

Let the tool ask for the password. If a script has to supply it, set `DFIR_SECRETS_PASSWORD` in the process that starts
the collection. Do not type it in PowerShell or write it in a `.ps1` file: Windows can log such commands, and the log is
part of the evidence.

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

More detail is in [Evidence Integrity](reference.md#evidence-integrity) and
[Non-Volatile Data Coverage](reference.md#non-volatile-data-coverage).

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

- [Reference](reference.md): all scripts, coverage tables, output layout, deployment and troubleshooting
- [Changelog](../CHANGELOG.md)
- [Releases](https://github.com/subashjaganathan/windows-dfir-toolkit/releases)

Related projects: [DFIR-Hawk Linux](https://github.com/subashjaganathan/linux-dfir-toolkit),
[DFIR-Hawk Malware](https://github.com/subashjaganathan/hawk-malware-scan) and
[DFIR Hawk](https://github.com/subashjaganathan/dfir-hawk), a separate collector and .NET analyser for deeper
artifact parsing.

## Contributing

Issues and pull requests are welcome. Please open an issue before starting a larger change, and run
`.\test\Run-AllTests.ps1` before submitting. It needs no administrator rights and collects no evidence.
