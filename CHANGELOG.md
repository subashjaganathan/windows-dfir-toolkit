# Changelog

## v1.0 - deleted files, original evidence and a collection report

- New name **DFIR-Hawk Windows** and a new logo, on all pages and reports. The repository and the commands keep their names, and saved
  cases still open.
- **Opened folders (shellbags).** Reading a case now shows which folders a person opened in the Explorer, also on USB drives, on other
  computers and folders that are deleted since. Files opened or saved in a program, and programs started from the desktop, are shown too.
  Windows keeps the time only for the last one of each folder; for the others the tool says so.
- **Registry journals.** The newest registry changes, which Windows had not written back yet, are added from the journal files.
  Every entry is checked first, and the evidence itself is not changed.
- Pages and reports name the developer, with a link that opens only on a click.
- A .NET program is no longer reported for the memory that the .NET runtime always prepares for running code. An injected program is
  still found. Addresses in memory findings are written in hex.
- **More public rules.** 155 rules of two other free projects for domain controllers, servers and Linux, and 90 rules for web
  server logs (Apache, nginx and IIS). An attack that the web server refused is only a low hit.
- The attack story also works for cases that hold only logs. Matches of attack rules join the story near a serious finding, and
  two computers are linked when one worked on the other in the same minutes. One wiped file no longer makes it an "attack that
  destroys data".
- New checks: a forged sign-in ticket (one account number with two names), Mimikatz commands in PowerShell, an account created
  through remote PowerShell, documents collected and packed by a script, and a program started from a temporary folder with PsExec.
- Logs of a whole server (web, mail, VPN, audit) get the computer and the year from the system log beside them. Before, a copied
  log without a year could be placed in the wrong year.
- New checks: a program that runs from an upload folder of a website, a service account that becomes a person or root, data hidden
  in DNS names, and serious alarms of a Suricata sensor. An address given out by OpenVPN is shown with the account behind it.
- Commands run with sudo are also read from the audit log.
- 65 new rules for ATT&CK techniques that had no check: wiped disks, changed firmware, safe mode, cloud, container and virtual
  machine commands, forged sign-in tokens, secrets of one-time codes, and more.
- A system program that was copied to a hidden or temporary folder under another name is reported. Files that are exactly as their
  Debian package installed them are no longer checked for malware.
- New accounts and changed SSH keys are shown when they are close to a serious event.
- The attack story also uses the start time of programs and the change time of files near a serious event.
- Linux: the step that copies suspicious programs asks the package system once instead of once for each file.
- AI assistants: the protocols of Claude Code and Codex, the settings and the rule files of common assistants are read. Reported are
  dangerous commands, extra tools that start from odd places, hidden orders, and letters that no screen shows. The conversation itself
  stays closed. Findings name the technique of MITRE ATLAS.
- Risk of every program, from 0 to 100, with every reason: in the program tree, in `tree --risk`, and in the page of a collection.
- Memory images in a case folder are analysed with Volatility 3 and become part of the case. `--no-memory` leaves them out.
- OpenIOC 1.0 and 1.1: read with their conditions, and written with every set of reports.
- New page and command `coverage`: which attack techniques the tools look for, and which ones leave no trace on a computer, with the reason.
- Sign-in files of AI assistants are only listed, like other passwords. Their settings are copied with all keys blanked.
- Large logs are read about twice as fast.
- Reports from large cases are ready in seconds, and each rule match shows the exact event behind it.
- A draft report calls a rule match "likely", not "confirmed", until a person has approved it. Computer accounts are no longer
  listed among the passwords to change.
- Drivers on the LOLDrivers list and remote control tools are findings in a case, with the reason why they matter.
- Event logs that were exported as JSON (Winlogbeat, NXLog, evtx_dump) are read like the original logs.
- A program whose name holds a hidden character that turns the name around is a critical finding.
- The clocks of two computers are compared only where the connection is certain. Before, a port that was used again could show a
  difference that did not exist.
- The attack story also shows every critical event of another kind, such as locked files, a new administrator or stolen
  passwords. Before, they could hide behind an earlier event of the same stage.
- A Windows collection that was not analysed yet is told loudly, and the Windows toolkit does that step itself.
- Files in a folder such as `suspicious-files`, and saved mails, are checked for malware when a case is read.
- Two collections of one computer are shown with their dates.
- Saved mails (`.eml`) are read as mails: sender, recipient, time, links, and attachments with their hash. A mail whose file is
  also on a collected computer becomes a finding, so the attack story starts where the attack started.
- An AI assistant sees the same label for the same computer or person in every conversation about a case. The command `names`
  and the page under Computers turn the labels back into real names.
- Two steps of an attack are now found by rules: an account that gets full rights right after it signed in from an attacked
  computer (Linux and Windows), and a stolen password file or a packed archive that is deleted again after use.
- The guides count every search word, also in collected results. Before, some words showed 0 although records were there.
- **New: attack stories.** Findings on the same computer or address are joined into one story with a name, such as ransomware
  or data theft. It says how sure that is, what is not visible and what else it could be. A score with reasons shows which
  computer to look at first.
- **New: guides, actions and a folder for work by hand.** Six step-by-step guides are filled with what the case holds. A list
  of actions goes into both reports. `manual` makes a folder with the original files for any other program and tables that
  open with a double click.
- **Both reports** now also show the files that were studied, the questions worked through by hand, and which findings came
  from rules, from a person or from the assistant.
- **New: copies of files that deserve a malware check** (`Suspect_Files`): unsigned programs that run or start by themselves,
  and new programs, scripts and macro documents in download and temporary folders. The copies end in `.suspect`. What the
  antivirus blocked is named.
- **More attack rules for Windows event logs.** Rules of our own fill gaps that were seen in public recordings of attacks.
- **Better rules for Linux logs.** 41 new rules, and the audit log is read for what happened to a file (read, changed, emptied,
  deleted) and by which program.
- **New: look at everything that was collected.** After a collection the evidence folder holds `OPEN-RESULT.html`: a timeline
  of everything, the programs with their connections, a page for each topic, a search, and what happened around any
  moment. You can mark lines and write comments. It opens by double-click without internet or installation.
  `-NoViewer` leaves it out, `Build-Viewer.ps1` makes it later.
- **New: times of all files, file changes and registry keys** as lists (`EventTimes_*`), so they are part of the timeline.
- Fixed: text logs in UTF-16 without a mark, such as those of AnyDesk, are read correctly.
- **New: two reports from the approved findings.** The final report starts with one page for a manager in plain words, then
  gives the technical part with the record behind every finding. The report for the team goes through the case step by
  step, with a timeline, indicators, detection ideas and MITRE ATT&CK. Both as Word file and web page, the indicators also
  as a table. A second version hides computer names, accounts and private addresses. You can add your own texts and
  approve the report. A later change of the case takes the approval away. `report`, or the page "Reports".
- Fixed: a private address at the end of a sentence was not masked for the assistant, and a computer known only by its
  address made the masking replace ordinary numbers.
- Fixed: the case result took the date of a later malware scan for the date of the collection.
- Removed: the names of ISO and SANS guidelines and the table with percentages. The toolkit was never checked against them. It follows the order of
  NIST SP 800-86 and RFC 3227, and claims no certificate.
- Findings that only count events, such as a cleared log, now get the time and the record of the event. A finding is no
  longer "confirmed" only because another one names the same account or another computer.
- **New: tools to look through a case by hand.** The local page, the commands and the connected assistant can show what
  happened around a record on every computer, put equal records of a minute into one line, filter by user, time and
  pattern, show the program tree, mark records for the report, compare a case with a list of indicators, and leave out
  known good files. The indicator check says when something could not be checked.
- **New: one result for a whole case.** `case` reads every file once: the collections, the files they copied, and logs from
  firewalls and other systems. It lists what was not read and why, finds large transfers, password guessing that worked and
  mass renaming, and compares the clocks of the machines. `review` approves or rejects findings, also on the local page,
  where you can add your own. `result` writes one story from approved findings only, answers four questions, and marks each
  point confirmed, likely, possible or not visible by fixed rules.
- An AI assistant connected over MCP can now search the single records and suggest findings. A suggestion without an exact
  quote from the evidence is refused, and nothing counts until a person approves it.
- Account names that appear only in raw logs are masked for the assistant too.
- `ask` finds the findings that fit the question best, understands more questions and explains some terms.
- **New look for the local page.** A console with a side menu, light and dark colours, findings on a time axis, a MITRE
  ATT&CK view, filters, a panel with the source records of each finding, a search over all records, and a list of every
  evidence file. It still works without the internet.
- **New: collection window.** `START-COLLECTION.cmd`, and `START-WINDOWS.cmd` on the USB kit, open a window: case, name,
  what to collect, where to save, then the progress of each step and the result with reasons. It uses what belongs to
  Windows. Without a desktop, or with `-Text`, the questions are asked in the console as before.
- A running collection can be stopped after a step. What was saved is still listed, hashed and packed, and the rest can be
  collected later.
- The Linux screen of the USB kit shows one line for each step with its result and time instead of the whole log. The full
  text is saved beside the evidence folder.
- **New: collection report.** `COLLECTION_REPORT_<case>.html` lists every item, whether it was collected, partly
  collected or not, the reason, and what to do. A failed step is tried a second time by itself. It has numbered
  sections, the case and system details, how to check the hashes and a handover table, and prints on A4.
- **New: collect again.** `-Recollect <folder>` (option 4 of the USB kit) collects only what is missing, into a new
  folder. The first evidence is not touched. Works after an interrupted run too.
- **New: your own path list.** Put a list of places with priorities in `Paths/` and every line gets a result: collected,
  not on this computer, or why not. `-Profile Triage` takes priority 1, a normal run 1 and 2, `-Profile Everything` also
  3 (option 5 of the USB kit). Log folders that IIS, SQL Server, DNS, DHCP or Exchange were told to use are found too,
  and logs that are on no list are named. See [Paths/README.md](Paths/README.md).
- **Changed: the SAM and SECURITY registry files are no longer copied in the open.** Earlier versions did copy them, and
  they hold password hashes. Files with passwords and keys are now only listed. With `-SealSensitive` they go into one
  encrypted file, which `Tools\Open-SensitiveFiles.ps1` or OpenSSL opens. **Treat evidence from releases before 30 December 2026 as
  containing password hashes.**
- Collecting again does not copy a second time what the first collection saved and what has not changed since.
- Copies keep the original times, and each has its SHA-256 and all times in `Raw_Artifacts_Files_*.tsv`.
- The network recording ends about 7 minutes sooner: Windows no longer builds a support file nobody needs.
- System information is no longer lost when Windows cannot read its own network settings (seen with virtual switches).
- The first snapshot also saves the DNS cache, connections to shares, shared folders, drivers and startup commands.
- New option `-DiskImage` makes a full image of a disk at the end of the collection.
- **The order now follows NIST SP 800-86 and RFC 3227.** A new first step saves connections, sessions, neighbours and
  routes within seconds. The memory copy, which takes minutes, comes next instead of before them.
- **Fixed: on computers with two or more user profiles, `Raw_Artifacts` did not copy the users' own files**
  (PowerShell history, jump lists, recent files, startup folders) and still reported success. `Forensic_Paths` had the
  same fault.
- **Fixed: the DCSync and Kerberoasting checks stopped with an error** as soon as there were events to check, so they
  could not report either attack.
- The coverage section of the IR report no longer shows a failed memory copy as collected.
- **Fixed: a click into the window could pause a collection** until a key was pressed. A Windows query that never answers
  is now given up after 3 minutes, and the report names the step.
- The USB kit can be made for Windows alone. The Linux toolkit is an option.
- Tests that stop in the middle now count as failed.
- The AI assistant sees a fair choice of the evidence: many repeated alerts, or many from one source, no longer push the
  other findings out. What was left out is counted and named, and answers that cite an unknown finding get a warning.
- Names, addresses and passwords are also masked inside URL and Base64 text before anything goes to an AI assistant.
- Hidden user accounts are now a finding: names that end in `$` or have a space at either end, and accounts that a
  registry setting keeps off the sign-in screen. This reads the account list, so it works after the logs were cleared.
- **Fixed: a USB kit made with v1.4 had no log rules**, so a collection from the stick skipped them on Windows and
  Linux. Make the kit again. Logs collected with the old kit can still be checked with `hawk.ps1 logs`.
- Fewer false alarms: the collector no longer reports two of its own commands as abuse of Windows programs, a script that
  is logged many times counts once, and scripts of installed, signed software are listed but not counted as suspicious.
- Fixed: PowerShell transcripts and WSL history could run for many minutes and save nothing.
- New phase `Deleted_Files`: reads the NTFS file table from the disk, lists deleted files and recovers those whose space
  is still free. Every file says whether it is whole, in part or overwritten. Works on a disk image with `-ImagePath`.
- New phase `Raw_Artifacts`: keeps the original files behind the findings (scheduled tasks, WMI repository, jump lists,
  browser history, service settings, install logs and more), read from a shadow copy, with SHA-256.
- New tool `Tools\Disk_Image.ps1`: copies a whole disk or volume to a file and reads the copy again to check it.
- `EventLogs_Raw_Export` now exports every event log channel that has records, not only the 29 main ones.
- Deleted files whose entry Windows has already given to another file are listed by name, folder and time of deletion,
  read from the change journal. The journal also gives back the names of deleted folders.
- Fixed: the collector's own temporary files were written to the system drive, where they replaced the entries of the
  files deleted last. They now go to the evidence drive, and deleted files are read before any shadow copy is made.
- The file table of the Windows volume is now read even when the evidence is written to that volume.

## Old numbering

The numbering started again at 1.0 on 30 December 2026 and stays there until the toolkit is complete. The entries below
use the old numbers. Those releases are no longer offered.

## v1.4 - community attack rules

- New phase `Log_Rules`: more than 2,700 community (Sigma) rules on all collected event logs, in the
  collection, in `Analyze-Evidence.ps1` and as `hawk.ps1 logs`. See [Community log rules](docs/guide.md#community-log-rules).
- **Fixed: the HTML report and the plain summary could show different threat levels** for the same machine.
  The worst finding now sets the level in both. Critical needs a critical finding.
- The comparison with other tools is rewritten: what they do better, without prices or claims that nobody can check.

## v1.3 - results you can trust

**Collection**
- Autostart entries, user activity, Office and browser-related settings are read for **every user**,
  signed in or not. A signed-out user's settings file is copied and the copy is read, so the original
  is not changed. This needs administrator rights. Users that could not be read are named in the report.
- Protected processes keep their program path, hash and signature, `lsass` with LSA protection included.
- When a user's settings cannot be read, the report gives the reason Windows gave.
- Each Run key records its owner and when the key last changed.

**Report**
- Opens with what happened, in order of time, other explanations, what to do and when, and what is not known.
- Evidence that was not collected says "Not collected", never 0 or a good setting. No posture grade
  without the settings behind it. Coverage stands beside the verdict.
- The indicator list holds only values named in a finding, with reason, first seen and confidence.
  Everything else goes to a separate list marked "not assessed".
- The custody section claims only what the tool can know, lists what a collection changes on the
  machine, and has signature lines for people.
- Findings show their time, the account and the exact command or log record.

**More evidence**
- `Program_History` reads Amcache, ShimCache, SRUM network use, jump lists, the file table and the change journal.
- **Fixed: short event texts with line breaks could stop a script part-way**, so a whole list of events was missing
  (PowerShell, system, Defender, Office, SQL Server, cloud, backup, domain controller events).
- **Fixed: near the end, a run in an open window waited for a VirusTotal key** and stood still until somebody pressed
  Enter. The key is now only read from `VT_API_KEY`.
- **Fairer threat score.** The same problem counts once (Defender being off counted three times). Medium and low
  findings add at most 20 points together. "Critical" needs one critical finding, or high findings of three kinds.
  Fewer false alarms: Defender's own folder, .NET `DependencyInjection` libraries, apps registered for user and machine.
- **USB kit** (`USB_Kit`): one stick for Windows and Linux that checks itself before and after each run.
- `Activity_Traces` reads the Recycle Bin, networks joined, routes, clipboard, MuiCache, the compatibility list,
  switched-off autostarts, `.rdp` files, addresses fetched by Windows, the Defender text log and the time zone.
- The coverage tables no longer say 100%. They say what is read, what is only copied and what is not collected.

**Working on a case**
- `hawk.ps1 note`: scope, questions, conclusion and a decision for each finding, with name and time. A finding is
  only set aside with a reason and stays visible. A review needs a second person and ends when anything changes.
- Word report (`--word`, or `platform -o x.docx`).
- `hawk.ps1 memory`: runs Volatility 3 on a memory image, or reads its saved JSON results, and explains them.
- Machines are linked by name, internal address, account, public address and file. The report also names
  internal addresses that nobody collected from yet.

**Analysis**
- New rules C9-C12: password theft, movement to and from other machines, data theft, mass encryption.
- An upload known only by its day is no longer shown as if it happened at 00:00.
- New rule C8: Defender switched off, backups deleted and logs cleared close together, with the account
  and the remote sign-in before it.
- Timeline rows say what their time means: event, file, key last changed, or seen at collection.
- Fewer false alarms: the toolkit no longer reports its own scripts, `-Encoding` is not taken for an
  encoded command, and an empty PsExec check is not an event.

## v1.2 - plain-language results, deeper coverage, security review

**New**
- `Forensic_Paths`: user traces, hidden autostarts, remote-control tools, tunnels and newer
  Windows databases that no other script read.
- A plain-language summary after every collection, and `hawk.ps1` to ask questions, compare two
  collections, combine machines, open a local web page or serve an AI assistant over MCP.
- `--ai`: optional written advice from an online service. Sends a masked summary only, with a preview.
- Links to NIST CSF 2.0 and SP 800-53 Rev. 5. Retired ATT&CK IDs replaced (v20.1).

**Security**
- A new evidence folder is readable by administrators and the investigator only. Before, every
  user of the machine could read it when it was on `C:`.
- Service names, findings and other evidence are escaped in the HTML report. A crafted service
  name could run a script in the reader's browser.
- `Verify-Evidence` checks the copy beside the manifest. It used to check the **original** files
  when those still existed, so a changed copy could pass.
- The exe unpacks to a folder that other programs of the same user cannot change before it runs
  as administrator.
- Named_Pipes no longer starts a `handle.exe` found in `PATH`; Windows folders come first in `PATH`;
  a downloaded etl2pcapng must be signed by Microsoft.

**Corrected**
- Reports made with `Analyze-Evidence.ps1` showed the analyst's computer name and case instead of
  those of the investigated machine.
- A computer whose name contains `IOC`, `Report` or `Manifest` lost most of its evidence in the
  report.
- Commands that delete backup copies were collected but never scored. They are now CRITICAL.
- The timeline and report looked for 30 field names that no collector writes, so programs run
  (BAM, UserAssist), startup items, run keys, loaded DLLs, named pipes, PowerShell transcripts,
  connections and several system details were blank or missing. A test now compares the names.
- `Analyze-Evidence.ps1` could say "verification FAILED" for evidence that was intact.
- One "Defender switched off" event is now rated HIGH, not CRITICAL: people do that too.


## v1.1 - acquisition and data-quality upgrade

Collection that previously failed silently, or produced empty / wrong fields, now works.
If you analysed collections made with earlier builds, note which fields were affected:

- **Running_Processes: command line, parent PID and parent name were empty for every
  process.** `Win32_Process.ProcessId` is UInt32 and `Get-Process .Id` is Int32; a hashtable
  treats `[uint32]4` and `[int]4` as different keys, so the WMI join never matched. Fixed, plus:
  image path falls back to WMI for protected processes (lsass, MsMpEng), signer recorded,
  owner recorded, per-binary hash cache, `ParentIsStale` flags PID reuse.
- **Network_Connections: every connection was attributed to process "Unknown"** (same
  UInt32/Int32 key mismatch on `OwningProcess`). Fixed; paths fall back to WMI.
- **Registry_Hive_Export** now takes raw copies from a fresh shadow copy **with `.LOG1/.LOG2`**
  (deleted keys and slack preserved). Before: `reg save` (re-serialized) was primary, the VSS
  fallback read the *oldest* existing shadow (stale hive labelled as current), Amcache was saved
  from a key it is not mounted at, and profiles were found only under `C:\Users`.
- **MFT_USN_Collection** now extracts `$MFT`, `$LogFile` and `$UsnJrnl:$J` by raw NTFS reads
  from a fresh shadow copy. Before: every method used (Copy-Item from a shadow path,
  robocopy /B, esentutl) cannot open NTFS metafiles, so it fell back to "metadata only".
- **Security_EventLog** extracts every structured field (`EventData`: account, logon type,
  source IP, SIDs, process, service, ticket encryption) plus a one-line `Summary`. Before: only
  the rendered message, cut at 500 characters - account, logon type and source IP of a 4624
  are past the cut - and `UserSID` was empty. Well-founded indicators are flagged
  (`IsSuspicious` / `SuspiciousReason`: failed logons, RC4 service tickets, privileged-group
  adds, audit-policy changes), which also re-activates the threat-intel step that read them.
  The timeline now shows the `Summary` instead of message boilerplate.
- **FileSystem_Artifacts: Zone.Identifier (Mark of the Web) ZoneId / ReferrerUrl / HostUrl**
  came from a stale `$Matches` (`-match` on a line array does not set it) - empty, or the
  *previous* file's values. Fixed.
- `\/Date(...)\/` timestamps (Windows PowerShell 5.1 serialization of raw DateTime) replaced
  with ISO-8601 in Network_Advanced, TPM_SecureBoot and Patch_Level; WER crash reports get an
  app name from `NsAppName` / `AppPath` / `Sig[0]` when `AppName=` is absent; adapters list
  IPv6 link-local addresses.
- Collect_Prefetch / MFT_USN_Collection / Registry_Hive_Export `throw` when not elevated, so the
  orchestrator records them as **Failed**; with `exit 1` they were recorded as "Success".
- Correction to the entry below: `exit` in a sub-script invoked with `&` ends only that script,
  not the whole run - the real effect was the misleading "Success" status fixed above.

## Forensic hardening (v1.0 maintenance)

Reliability, soundness, and data-handling fixes:

- **Fixed a run-aborting bug:** several sub-scripts (RAM_Dump, Network_Packet_Capture, the shared
  `Assert-AdminPrivilege`) called `exit` on a failure path. Because the orchestrator invokes
  scripts in-process, `exit` terminated the *entire* collection session — a failed RAM capture
  (the first phase) could abort everything else. Replaced with `return`/`throw` so the run
  continues, as intended.
- **New: `Verify-Evidence.ps1`** — an independent, offline re-verification tool that re-hashes
  every file in a manifest, checks the manifest's own hash sidecar, and emits a MATCH/MISMATCH/
  MISSING verdict. Closes the other half of the integrity loop (proving integrity at handoff).
- **New: `Memory\Pagefile_Hiberfil.ps1`** — documents pagefile/hiberfil/swapfile configuration and
  metadata, with opt-in VSS raw capture (`DFIR_COPY_PAGEFILE=1`). Provides a memory-forensics
  fallback when live RAM acquisition fails, and access to a full hibernation memory image.
- **New: collector footprint artifact** — the orchestrator now writes `Collector_Footprint_*.json`
  (its own PID, parent, command line, user, output paths) so an analyst can subtract tool noise
  from attacker activity.
- **WinPmem hash pinning** — set `DFIR_WINPMEM_SHA256` to a known-good value and RAM_Dump refuses
  to run on mismatch. Without a pin it now clearly logs that the acquisition tool is *unverified*
  (records what ran; does not claim it is trusted).
- **Data-handling / OPSEC:** IOC_ThreatIntel no longer submits internal or non-public names
  (`.local/.internal/.corp/.lan/.home/.arpa`, single-label hostnames) to VirusTotal, preventing
  leakage of internal AD/host naming to a third party. Added HTTP 429 exponential backoff so a
  rate-limited IOC is retried rather than silently dropped.
- **Documentation honesty:** corrected "court-admissible" / "chain of custody" / compliance-
  percentage / "UTC-normalized" claims to what the tool actually provides, and added a
  **Forensic Limitations** section (collector footprint, on-disk output, RAM-hash reproducibility,
  EVTX export vs byte-image, timestomping, collect-vs-analyze separation).
- **Internal refactor:** all collection scripts now import the shared `DFIR_Common.psm1` module
  and take the toolkit version from its single `$Global:DFIR_ToolVersion` constant (was a
  hardcoded string in each script). Evidence timestamps normalized to UTC. The shared module now
  honors `DFIR_OUTPUT` so shared paths match per-script output paths.

## New: Hawk Windows Collector single-file executable (current)

The toolkit can now be packaged into one self-extracting, signed `.exe` - **Hawk Windows
Collector** - for drop-and-run field use, via `Build\Build-Exe.ps1` (compiles with the built-in
.NET Framework `csc.exe`; no external toolchain). The exe self-elevates (UAC), extracts the full
toolkit to a temp working folder preserving the `Scripts\` structure, then runs the orchestrator
with `-ExecutionPolicy Bypass` so collection never fails on machine execution policy. It only
unpacks and invokes, so collection stays deterministic and reviewable. The build
self-signs by default (use `-SignThumbprint` for a CA-issued cert). The compiled binary is a
build artifact published on the **Releases** page, not committed to the tree. See
`Build\README.md`.

## Sealed evidence package + user-supplied IOC matching

- **Sealed evidence package** - the orchestrator now bundles the whole collection into a single
  hashed `Evidence_Package_<host>_<time>.zip` for clean chain-of-custody handoff (SHA256 sidecar).
  Very large raw captures (RAM images, big pcaps) are referenced but not embedded - they are
  already hashed individually in the manifest. Opt out with `DFIR_PACKAGE=0`; tune the per-file
  size ceiling with `DFIR_PACKAGE_MAXMB`.
- **User-supplied IOC matching** (`Scripts/Reporting/IOC_Match.ps1`) - drop your own hash / IP /
  domain / filename indicators (via `DFIR_IOC_FILE`, the `IOCs\` folder, or `<output>\IOCs\`) and
  the toolkit sweeps every collected artifact for them, surfacing hits as a CRITICAL "Indicator
  Match" finding and a summary stat in the HTML report. Boundary-aware matching keeps false
  positives low. See `IOCs\README.md` for the file format.

## Prefetch parsing into the execution timeline

Collect_Prefetch now decompresses (XPRESS-Huffman) and parses `.pf` files into executable name,
run count and last-run timestamps, which flow onto the forensic timeline as execution events
(the raw `.pf` is still copied for offline verification).

## New: Anti-Forensics / tamper-detection module

Added `DefenseEvasion\Anti_Forensics.ps1`, integrated into the orchestrator, HTML report
(risk findings + summary stat) and forensic timeline. It consolidates the indicators an
attacker leaves when destroying evidence and blinding defenders:
- Event-log clearing (Security 1102, System 104) with who/when
- Log channels disabled that are enabled by default (Security, System, PowerShell, Defender, Sysmon)
- PowerShell ScriptBlock/Module/Transcription logging explicitly disabled by policy
- Defender / AMSI tampering (real-time / tamper-protection off, disabled scan toggles, missing AMSI provider)
- USN change-journal deletion, prefetch disablement, audit-policy changes (4719)

Tuned for low false positives: does not flag Defender real-time-off when a third-party AV is
registered, does not treat default-off PowerShell logging or default-off Operational log
channels as tampering, and only flags prefetch-disabled on client SKUs.

## Detection accuracy, false-positive resistance, and performance

Detection tuning (verified on a clean host: overall risk dropped from CRITICAL to MEDIUM
with only accurate, true-positive findings remaining):
- Certificate_Store: "rogue root" now checks membership in the Microsoft AuthRoot CTL and
  enterprise/GPO trusted-root sets that Windows records, instead of a small hardcoded name
  allowlist. Legitimate public CAs (SSL.com, Starfield, Go Daddy, emSign, ...) are no longer
  flagged; results are de-duplicated across the LocalMachine and CurrentUser stores.
- Registry_Deep_Persistence: signed-System32 DLL trust filter added to the time-provider,
  netsh, KnownDLLs and port-monitor checks; SSP/notification baselines expanded and the
  notification-package comparison wired up; x86-on-ARM64 emulation KnownDLLs (xtajit*,
  wowarmhw) added to the baseline; RecycleBin metadata filter fixed.
- ThreatHunting: COM-hijack detection requires an HKLM override outside system paths (was
  flagging all per-user COM); LOLBAS detection parses the real process path and command line
  from 4688/Sysmon and requires an abuse-argument pattern (was matching the bare binary name).
- AI_Attack_Detection: PowerShell and prompt-injection heuristics split into strong-malice vs
  weak-context; CRITICAL requires an actual obfuscated (high-entropy) payload; the scanner no
  longer self-detects security/detection tooling or log-hunting scripts; AI API endpoints in
  DNS are informational context, not an attack.
- IIS_WebShell_Detection: signatures split into strong/weak so legitimate framework code no
  longer flags; IIS logs parsed via the #Fields header instead of fixed column indices.
- Scheduled_Task_XML: requires a strong indicator (encoded/download/IEX or interpreter from
  temp/public); built-in Windows tasks are not flagged on bare LOLBAS names or AppData paths.
- Lateral_Movement: hidden shares and custom hosts entries no longer flagged as suspicious;
  the SMB client field is labelled correctly (user, not IP).
- Generate_IR_Report: unsigned-process count excludes unreadable protected-process paths;
  timestamps labelled UTC are UTC; collection-start is the earliest artifact, not last boot;
  attacker-controlled values are HTML-encoded.
- Timeline_Builder: handler field names aligned to producer schemas (deep-persistence, WMI,
  lateral-movement and threat-hunting events were being dropped); times normalised to UTC.

Reliability and performance:
- Email_Office_Artifacts: full-profile macro scan replaced with a depth-limited pass over
  document folders (~1038s to ~5s).
- FileSystem_Artifacts: unbounded ADS/Mark-of-the-Web recursion bounded and scoped (~1229s to ~12s).
- AI_Attack_Detection: model-file, prompt-injection and site-packages scans depth-limited (no
  longer times out); multi-part PowerShell 4104 script blocks are reassembled and the raw
  ScriptBlockText is analysed.
- WSL_HyperV_Artifacts: Windows Sandbox/Docker queries wrapped so the module degrades
  gracefully instead of aborting on non-admin hosts.
- IOC_ThreatIntel: VirusTotal key prompt is skipped when run non-interactively (was hanging
  the orchestrator); priority hashing and truncation reporting corrected.

## v1.0

Initial public release.

**Core Features**
- 64 scripts across 24 categories (60 collection scripts plus AI attack detection and anti-forensics; 3 reporting)
- Full volatile and non-volatile artifact coverage in RFC 3227 order of volatility
- Live RAM capture via WinPmem (pre-staged; opt-in auto-download) with SHA256 pinning
- Live network packet capture via netsh with automatic ETL-to-PCAP conversion
- Professional HTML incident response report: 15 sections, risk scoring, MITRE ATT&CK mapping
- Unified MACB forensic timeline with severity levels and search/filter
- VirusTotal IOC enrichment scanning all evidence files with priority submission
- AI attack detection with context-aware malicious/benign classification
- SHA256 integrity per artifact and a master evidence manifest
- Chain of custody embedded in every JSON output
- OS-aware collection (Workstation vs Server) and air-gapped support
- Auto Defender exclusion at startup

**Reliability Fixes**
- System_Info: full-path query.exe with CIM fallback for all Windows editions
- Registry_Deep_Persistence: StartsWith replaces fragile regex for Recycle Bin parsing
- AppX_UWP_Apps and Backup_VSS_Deep: Environment.NewLine handling replaces broken patterns
- SQL_Server_Artifacts: string .Replace() replaces invalid -replace regex
- Patch_Level: locale-safe DateTime sorting
- MFT_USN_Collection: raw NTFS reads from a fresh shadow copy (replaces VSS-path copy / robocopy /B / esentutl, which cannot open NTFS metafiles)
- RAM_Dump: corrected WinPmem positional argument
- Network_Packet_Capture: corrected to netsh capture=yes without ETW providers (the cause of empty captures), with trace-status verification and graceful skip when unsupported
- PowerShell_EventLog: streamed event reading to prevent OutOfMemory on heavily-logged hosts
- Timeline_Builder: resolved reserved-variable collision and added timezone-aware parsing; produces full timeline
- IOC_ThreatIntel: scans all evidence files directly with priority VirusTotal submission
- Report risk score capped at 100
