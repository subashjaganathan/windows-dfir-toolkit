"""One case from many machines and logs: suggestions, approval by a person, and one result.

    read      every file of the case (hawk_records), findings from the records, clock differences
    suggest   a finding from an AI assistant. It must quote its record word for word, or it is refused
    own       a finding written by the analyst
    result    only what a person approved: the story, four questions, and how strong the evidence is

The evidence is never changed. What the tool reads goes into Hawk_Case, what people decide into Hawk_Notes.
hawk_core loads this file and sets `core`. Standard library only, Python 3.6 or newer.
"""
import datetime
import glob
import hashlib
import json
import os
import re
import subprocess
import time

core = None                             # the hawk_core module
records = None                          # the hawk_records module
FOLDER = "Hawk_Case"
MEMORY = "Memory"                       # below FOLDER: results of memory images
ADDED = "added_findings.json"
LOGS = "Other logs"
AI, PERSON = "AI suggestion", "added by the analyst"
MAX_WAITING = 100

QUESTIONS = [("in", "How did they get in?"), ("inside", "Are they still inside?"), ("out", "What left the network?"),
             ("restore", "From which date is it safe to restore?")]
LABELS = {"confirmed": "Confirmed", "likely": "Likely", "possible": "Possible", "not visible": "Not visible"}
MEANING = [("Confirmed", "A record of the event itself, such as a log entry or a running program."),
           ("Likely", "Several independent signs agree, or strong signs without a record of the event."),
           ("Possible", "One indirect sign."),
           ("Not visible", "The evidence that would show it is missing. No conclusion is drawn.")]

# Evidence that records an event while it happens. A file or a setting only shows a state.
_DIRECT = {"CorrelationFindings", "LogRuleFindings", "RiskFindings", "PowerShellEventLog", "SecurityEventLog", "SystemEventLog", "AntiForensics",
           "RunningProcesses", "NetworkConnections", "processes", "network", "logs", "auditd", "log_rules", "live_state", "live_files", "case records"}
_LIVE = {"RunningProcesses", "NetworkConnections", "processes", "network", "live_state", "live_files", "CorrelationFindings"}
_DIRECT_KINDS = {"event", "log", "audit", "network", "web request", "logon", "program start", "command"}
_ENTRY = ("T1566", "T1204", "T1190", "T1133", "T1078", "T1110", "T1195", "T1189", "T1091", "T1199")
_ENTRY_WORDS = re.compile(r"(?i)winword|excel\.exe|outlook|powerpnt|turned on macros|office application|attachment|phishing|web ?shell|exploit")


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _save(path, doc):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp = "%s.%d.tmp" % (path, os.getpid())
    with open(temp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, ensure_ascii=False, default=sorted)
    os.replace(temp, path)


# ---- reading a case ------------------------------------------------------------

def store(root):
    try:
        return records.Store(os.path.join(root, FOLDER, "records.db"))
    except ValueError as exc:
        raise core.HawkError("An older version read this case. Read it again: hawk case FOLDER, or the button Read again on the page."
                             if "older" in str(exc) else "This case has not been read yet. Run: hawk case FOLDER")


def _machines(root):
    """(folder, case) of every collection below the root."""
    out = []
    for p in core.discover(root):
        if os.path.isdir(p):
            out += [(p, c) for c in core.load(p) if c["tool"] in ("Windows DFIR Toolkit", "Linux DFIR Toolkit")]
    return out


def _finish(root, say):
    """A Windows collection whose files were not analysed shows only a small part of what it holds. Do that step
    with the Windows toolkit when this program belongs to it. Returns what is still open."""
    script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "Analyze-Evidence.ps1")
    left = []
    for folder, c in _machines(root):
        if not c.get("unfinished"):
            continue
        why = "Run Analyze-Evidence.ps1 of the Windows toolkit on this folder on a Windows computer, then read the case again."
        if os.name == "nt" and os.path.isfile(script):
            say("Analysing the collected files of %s first" % (c["host"] or os.path.basename(folder)))
            try:
                p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-EvidencePath", folder],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3600, creationflags=0x08000000)
                if any(n.startswith("Risk_Findings_") and not n.endswith(".hash.json") for n in os.listdir(folder)):
                    continue
                lines = [x.strip() for x in p.stdout.decode("utf-8", "replace").splitlines() if x.strip()]
                why = "The analysis did not finish: %s" % core._clean(lines[-1] if lines else "no message", 200)
            except (OSError, subprocess.SubprocessError) as exc:
                why = "The analysis did not finish: %s" % core._clean(exc, 200)
        left.append({"host": c["host"] or os.path.basename(folder), "folder": folder, "text": why})
    return left


_IMAGE = re.compile(r"(?i)\.(raw|mem|vmem|lime|dmp|aff4)$")
SMALLEST = 64 * 1024 * 1024                                     # a smaller file is no copy of the memory


def _images(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in records.OWN_FOLDERS and not d.startswith(("PathFiles_", "RawFiles_", "DeletedFiles_", "SuspectFiles_", "RawLogs_")) and not os.path.islink(os.path.join(base, d)))
        for n in sorted(files):
            full = os.path.join(base, n)
            if _IMAGE.search(n) and not os.path.islink(full) and os.path.isfile(full) and os.path.getsize(full) >= SMALLEST:
                yield full


def memory_results(root):
    """Saved results of memory images that read() made. They stand in the folder of the case, not in the evidence."""
    return sorted(p for p in glob.glob(os.path.join(glob.escape(os.path.join(os.path.realpath(root), FOLDER, MEMORY)), "*", "MEMORY_*.json")) if not p.endswith(".hash.json"))


def _memory(root, evidence, say, how):
    """Analyse every memory image that has no result yet. `how`: options for Volatility, or None to leave it out."""
    done, out = {}, []
    for p in memory_results(root) + [p for p in core.discover(root)]:
        try:
            for c in core.load(p):
                if c["tool"] == core.MEMORY:
                    image = c.get("memory_image") or {}
                    done[(image.get("name"), image.get("size"))] = p
        except core.HawkError:
            continue
    for full in _images(root):
        size, name = os.path.getsize(full), os.path.basename(full)
        owner = max((e for e in evidence if full.startswith(e["folder"] + os.sep)), key=lambda e: len(e["folder"]), default=None)
        row = {"image": os.path.relpath(full, root).replace(os.sep, "/"), "host": owner["host"] if owner else "", "state": "done", "text": "analysed with Volatility 3, the results are part of the case."}
        out.append(row)
        if (name, size) in done:
            continue
        if how is None:
            row.update(state="off", text="%s was not analysed (--no-memory)." % name)
            continue
        target = os.path.join(root, FOLDER, MEMORY, hashlib.sha256(row["image"].encode("utf-8", "replace")).hexdigest()[:12])
        try:
            say("Analysing the memory of %s. This can take from a few minutes to an hour" % (row["host"] or name))
            core.read_memory(full, target, row["host"], "", "", how.get("vol"), bool(how.get("get_symbols")), how.get("symbols"), 1800, say)
        except (core.HawkError, OSError) as exc:
            row.update(state="failed", text="%s was NOT analysed. %s" % (name, core._clean(exc, 500)))
    return out


def read(root, zones=None, ahead=None, sigma=True, logs=None, say=lambda s: None, days=0, scan=True, memory=None):
    """Read everything below `root`. `zones`: computer -> seconds east of UTC for times without a zone.
    `ahead`: computer -> seconds by which its clock runs ahead. `days`: so far back file times become records.
    `scan`: check the suspicious files with the malware scanner when it is there. `memory`: options for the analysis of
    memory images, None leaves them out. Returns the saved summary."""
    root = os.path.realpath(root)
    unfinished, evidence = _finish(root, say), []
    for folder, c in _machines(root):
        evidence.append({"folder": folder, "host": c["host"] or os.path.basename(folder), "collected_at": c["collected_at"], "addresses": sorted(c["addresses"]),
                         "kinds": set(c["sources"]), "shift": c.get("zone") or 0,
                         "findings": [{"id": f["id"], "text": f["title"] + " " + f["detail"]} for f in core.suspicious(c) if core._rank(f) >= 3 and not f["posture"]]})
    started = time.time()
    images = _memory(root, evidence, say, memory)
    got = records.build(root, os.path.join(root, FOLDER), evidence, logs, sigma, zones, say, days or records.DAYS, memory=memory_results(root))
    if not got["files"]:
        raise core.HawkError("There are no files to read in %s." % root)
    checked = {"state": "off", "text": "The files were not checked for malware (--no-scan).", "files": [], "findings": []}
    if scan:
        checked = core._skill_tools().check_files(root, os.path.join(root, FOLDER), got["files"], {e["host"]: e["folder"] for e in evidence}, say)
        records.tell(os.path.join(root, FOLDER), got["files"], {f["file"]: "Checked by the malware scanner without running it: %s." % f["verdict"] for f in checked["files"] if f.get("verdict")})
    counts = {}
    for f in got["files"]:
        counts[f["status"]] = counts.get(f["status"], 0) + 1
    doc = {"hawk_case": 1, "version": core.CORE_VERSION, "read_at": _now(), "seconds": int(time.time() - started), "files": counts, "records": got["records"],
           "findings": got["findings"] + checked["findings"], "malware": {k: checked[k] for k in ("state", "text", "files")}, "memory": images, "clocks": got["clocks"], "unfinished": unfinished, "zones": zones or {}, "ahead": ahead or {}, "days": days or records.DAYS,
           "rules": [{"host": h, "doc": d} for h, d in got["rules"] if d["Findings"]]}
    text = json.dumps(doc, indent=1, default=sorted)
    path = os.path.join(root, FOLDER, "case.json")
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        # The antivirus deletes files that quote attack commands. Same content, some characters written as \\uXXXX.
        fh.write(re.sub(r"[(/'<>&|$;=]", lambda m: "\\u%04x" % ord(m.group()), text))
    os.replace(path + ".tmp", path)
    _relink(root)
    if not os.path.isfile(os.path.join(root, FOLDER, "records.db")):
        raise core.HawkError("records.db is gone right after saving. The antivirus of this computer probably removed it.")
    core._work_tools().relink(root)
    return doc


def _relink(root):
    """Record numbers change when a case is read again. Find the quoted records by their file and place."""
    rows = added(root)
    if not any(f.get("quotes") for f in rows):
        return
    db = store(root)
    with _Lock(os.path.join(_notes(root), ADDED)):
        rows = added(root)
        for f in rows:
            for q in f.get("quotes") or []:
                q["record"] = next((r["record"] for r in db.at(q["file"], q["place"]) if r["text"][:600] == q["text"] or _plain(q["quote"]) in _plain(r["text"])), "")
        _save(os.path.join(_notes(root), ADDED), {"hawk_added": 1, "findings": rows})


def summary(root):
    """The saved summary, or None when the case was not read yet."""
    path = os.path.join(root, FOLDER, "case.json")
    if not os.path.isfile(path) or os.path.islink(path):
        return None
    try:
        doc = core._read_json(path)
    except (OSError, ValueError) as exc:
        raise core.HawkError("The case summary cannot be read. Run hawk case again. (%s)" % core._clean(exc, 120))
    return doc if isinstance(doc, dict) and doc.get("hawk_case") == 1 else None


def _notes(root):
    """Where decisions are kept: the same folder for every machine directly below the root."""
    return os.path.join(root, core.NOTES_FOLDER)


def added(root):
    path = os.path.join(_notes(root), ADDED)
    if not os.path.isfile(path) or os.path.islink(path):
        return []
    try:
        doc = core._read_json(path)
        return [f for f in doc["findings"] if isinstance(f, dict) and f.get("id") and f.get("host")]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise core.HawkError("The added findings cannot be read (%s): %s" % (core._clean(exc, 120), path))


def _extra(f, source, origin=""):
    out = core._finding(f["id"], f["title"], f["severity"], True, source, f.get("detail", ""), f.get("tech") or [], f.get("category", ""), f.get("time", ""))
    out["records"] = f.get("records") or []
    if origin:
        out["origin"] = origin
    return out


def whole(root, notes=True):
    """(all results of the case, summary). Findings from the records and added ones stand with their machine."""
    root = os.path.realpath(root)
    cases = []
    for p in core.discover(root) + memory_results(root):
        try:
            cases += core.load(p)
        except core.HawkError:
            continue
    doc, home = summary(root), {}
    for c in cases:                                     # the newest collection of a machine takes the new findings
        if c["tool"] in ("Windows DFIR Toolkit", "Linux DFIR Toolkit"):
            c["host"] = c["host"] or os.path.basename(c["path"])         # the name that read() gave its records
            old = home.get(c["host"].lower())
            if not old or c["collected_at"] >= old["collected_at"]:
                home[c["host"].lower()] = c

    def place(host):
        c = home.get(host.lower())
        if not c:
            c = home[host.lower()] = core._new_case(LOGS, os.path.join(root, FOLDER))
            c["host"] = host or "logs without a computer name"
            c["sources"].append("case records")
            c["notes"].append("Only logs from other systems name this computer. Nothing was collected from it.")
            cases.append(c)
        return c

    tools = core._skill_tools()
    for f in tools.with_studies((doc or {}).get("findings") or [], tools.studies(root, (doc or {}).get("malware"))):
        c = place(f["host"])
        # The same password guessing is often in the event log and in an exported log.
        address = re.search(r"from (\S+?),? ", f["title"] + " ")
        if f["id"].startswith("GUESS-") and address and any("T1110" in o["techniques"] and address.group(1) in o["title"] + o["detail"] for o in c["findings"]):
            continue
        c["findings"].append(_extra(f, "malware scan" if f["id"].startswith("MALW-") else "case records"))
        if f.get("time_kind"):
            c["findings"][-1]["time_kind"] = f["time_kind"]
    for r in (doc or {}).get("rules") or []:
        c = place(r["host"])
        have = {f["id"] for f in c["findings"]}
        new = core._load_windows("", [("logs", r["doc"])])["findings"]
        c["findings"] += [f for f in new if f["id"] not in have]
        if new and "LogRuleFindings" not in c["sources"]:
            c["sources"].append("LogRuleFindings")
    for c in cases:
        core._unique_ids(c)
    for f in added(root):
        c = place(f["host"])
        x = _extra(f, "AI suggestion" if f["origin"] == AI else "analyst", f["origin"])
        x.update(suspicious=False, by=f.get("by", ""), added_at=f.get("at", ""), quotes=f.get("quotes") or [], could_be=f.get("could_be", ""))
        c["findings"].append(x)
    # The story leaves out what a person rejected, also when the caller wants the findings without decisions.
    decided = [with_decisions(c) for c in cases]
    tools.add_stories(decided)
    if not notes:
        for c, d in zip(cases, decided):
            c["findings"] += [f for f in d["findings"] if f["id"].startswith("CHAIN-")]
        return cases, doc
    return [with_decisions(c) if any(f["id"].startswith("CHAIN-") for f in c["findings"]) else c for c in decided], doc


def with_decisions(case):
    """core.with_notes, and added findings count once a person confirmed them."""
    notes = core.load_notes(case)
    out = core.with_notes(case, notes)
    keys = notes["decisions"]
    findings = []
    for f in out["findings"]:
        if f.get("origin"):
            f = dict(f)
            d = f.get("decision") or keys.get(core._finding_key(f))
            if not d and f["origin"] == PERSON:         # its author stands for it
                d = {"decision": "confirmed", "comment": "", "by": f["by"], "at": f["added_at"], "id": f["id"], "title": f["title"]}
            if d:
                f["decision"] = d
            f["suspicious"] = bool(d) and d["decision"] == "confirmed"
        findings.append(f)
    return dict(out, findings=findings)


# ---- adding findings ----------------------------------------------------------------

def _plain(text):
    return re.sub(r"\s+", " ", text).strip().lower()


def check_quotes(root, text, need=True):
    """`R12: exact words`, one per line. Every record must exist and contain the words. Returns the checked sources."""
    db, out = store(root), []
    for line in str(text or "").splitlines():
        if not line.strip():
            continue
        m = re.match(r"\s*[-*]?\s*\[?R(\d+)\]?\s*[:|]\s*(.+)$", line)
        if not m:
            raise core.HawkError("Refused. Write each source as 'R12: exact words from that record', one per line. This line has another form: %s" % core._clean(line, 120))
        rows = db.get([int(m.group(1))])
        if not rows:
            raise core.HawkError("Refused. There is no record R%s in this case." % m.group(1))
        words = _plain(m.group(2).strip().strip("\"'\u201c\u201d"))
        if len(words) < 6:
            raise core.HawkError("Refused. The quote from R%s is too short to check. Quote at least six characters." % m.group(1))
        if words not in _plain(rows[0]["text"]):
            raise core.HawkError("Refused. R%s does not contain these words: %s. Quote the record exactly, without hidden parts." % (m.group(1), core._clean(m.group(2), 160)))
        r = rows[0]
        out.append({"record": r["record"], "host": r["host"], "file": r["file"], "place": r["place"], "time": r["time"], "kind": r["kind"], "quote": core._clean(m.group(2).strip(), 400),
                    "text": core._clean(r["text"], 600)})
    if need and not out:
        raise core.HawkError("Refused. A finding needs at least one source: 'R12: exact words from that record'.")
    return out[:20]


class _Lock:
    """One writer at a time, also when the page and the MCP server run side by side."""

    def __init__(self, path):
        self.path = path + ".lock"

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        for _ in range(100):
            try:
                os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                return self
            except (FileExistsError, PermissionError):
                try:
                    if time.time() - os.path.getmtime(self.path) > 30:       # left behind by a crash
                        os.remove(self.path)
                except OSError:
                    pass
                time.sleep(0.05)
        raise core.HawkError("Another program is writing findings. Try again.")

    def __exit__(self, *a):
        try:
            os.remove(self.path)
        except OSError:
            pass


def add(root, host, title, detail, severity, sources, origin, by, tech="", when="", could_be=""):
    """Save a finding of an AI assistant or of the analyst. Returns it with its new ID."""
    root = os.path.realpath(root)
    title, detail, by = core._clean(title, 200).strip(), core._clean(detail, 1200).strip(), core._clean(by, 80).strip()
    if len(title) < 8:
        raise core.HawkError("Refused. Give the finding a title that says what happened.")
    if origin == PERSON and not by:
        raise core.HawkError("Give your name: every finding says who wrote it.")
    if severity not in core.SEV[1:]:
        raise core.HawkError("The level must be one of: " + ", ".join(core.SEV[1:]))
    quotes = check_quotes(root, sources, need=origin == AI)
    cases, _ = whole(root)
    names = {c["host"].lower(): c["host"] for c in cases if c["tool"] != "Hawk Malware Scan"}
    names.update({k["host"].lower(): k["host"] for k in store(root).kinds() if k["host"]})
    if host.lower() not in names:
        raise core.HawkError("Refused. No computer of this case is called %s. Known: %s" % (core._clean(host, 80), ", ".join(sorted(names.values())[:20])))
    host = names[host.lower()]
    if quotes and not any(q["host"].lower() == host.lower() or host.lower() in q["text"].lower() or any(ip in q["text"] for c in cases if c["host"] == host for ip in c["addresses"]) for q in quotes):
        raise core.HawkError("Refused. None of the sources belongs to %s or names it." % host)
    times = sorted(q["time"] for q in quotes if q["time"])
    if when:
        when = records.Clock().value(when)
        if not when:
            raise core.HawkError("Refused. Write the time as 2026-12-31T10:00:00Z.")
        if origin == AI and when not in times:
            raise core.HawkError("Refused. The time must be the time of one of the sources: %s" % (", ".join(times[:6]) or "they have none"))
    path = os.path.join(_notes(root), ADDED)
    with _Lock(path):
        rows = added(root)
        decided = {(c["host"].lower(), f["id"]): f.get("decision") for c in cases for f in c["findings"] if f.get("origin")}
        for f in rows:
            if f["host"].lower() == host.lower() and _plain(f["title"]) == _plain(title):
                d = decided.get((f["host"].lower(), f["id"]))
                raise core.HawkError("Refused. %s already says this.%s" % (f["id"], " Decision: %s. %s" % (core.DECISIONS[d["decision"]], d["comment"]) if d else " It waits for a decision."))
        if origin == AI and sum(1 for f in rows if f["origin"] == AI and not decided.get((f["host"].lower(), f["id"]))) >= MAX_WAITING:
            raise core.HawkError("Refused. %d suggestions already wait for a decision. A person has to decide first." % MAX_WAITING)
        prefix = "SUG" if origin == AI else "OWN"
        n = max([int(f["id"].split("-")[1]) for f in rows if re.match(prefix + r"-\d+$", f["id"])] or [0]) + 1
        new = {"id": "%s-%03d" % (prefix, n), "host": host, "title": title, "detail": detail, "severity": severity, "tech": core.techniques_of(tech), "category": "",
               "time": when or (times[0] if times else ""), "could_be": core._clean(could_be, 400).strip(), "origin": origin, "by": by, "at": _now(), "quotes": quotes}
        _save(path, {"hawk_added": 1, "findings": rows + [new]})
    return new


# ---- approval ------------------------------------------------------------------------

def to_review(cases):
    """Every finding a person must decide on, waiting ones first, worst first."""
    out = []
    for i, c in enumerate(cases):
        if c["tool"] == "Hawk Malware Scan":
            continue
        for f in c["findings"]:
            if f["posture"] or not (f["suspicious"] or f.get("decision") or f.get("origin")):
                continue
            state = {"confirmed": "approved", "expected": "rejected", "false alarm": "rejected"}.get((f.get("decision") or {}).get("decision"), "waiting")
            out.append((c, f, state))
    return sorted(out, key=lambda x: (("waiting", "approved", "rejected").index(x[2]), -core._rank(x[1]), x[1]["time"] or "9", x[1]["id"]))


def decide(root, picks, decision, by, comment=""):
    """Write a decision for findings given as (computer, ID). The computer may be empty when the ID is unique."""
    cases, _ = whole(root, notes=False)
    done = []
    for host, fid in picks:
        hits = [c for c in cases if (not host or c["host"].lower() == host.lower()) and any(f["id"].lower() == fid.lower() for f in c["findings"])]
        if len(hits) > 1 and len({c["host"].lower() for c in hits}) == 1:
            hits = [max(hits, key=lambda c: c["collected_at"])]
        if len(hits) != 1:
            raise core.HawkError("There is no finding %s%s." % (core._clean(fid, 60), " on " + host if host else "") if not hits else
                                 "%s is on more than one computer: %s. Say which with --host." % (fid, ", ".join(c["host"] for c in hits)))
        core.save_note(hits[0], by, finding=fid, decision=decision, comment=comment)
        done.append("%s %s" % (hits[0]["host"], fid))
    return done


# ---- how strong the evidence is: fixed rules, no AI ------------------------------------------

_NAMED = re.compile(r"(?i)(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)|\b[0-9a-f]{64}\b|[\w\-.]+\.(?:exe|dll|ps1|vbs|js|hta|bat|sh|py|docm?|xlsm?|lnk|zip|7z)\b|/(?:var/tmp|tmp|dev/shm)/[\w.\-]+")


def things(f, accounts=()):
    """Addresses, files and accounts a finding names."""
    text = f["title"] + " " + f["detail"]
    out = {m.lower() for m in _NAMED.findall(text)}
    low = text.lower()
    return out | {a for a in accounts if core._has_word(a, low)}


def _proof(db, host, f, accounts):
    """A record of the event itself: a log line or event of this computer at the same time that names the same things."""
    if not db or not core._stamp(f["time"]) or f.get("time_kind"):
        return None
    want = things(f, accounts) | {m.lower() for m in re.findall(r"end in (\.\w{3,12})\b", f["title"])}
    if not want:
        return None
    at = records._seconds(f["time"][:19] + "Z")
    _, rows = db.search(host=host, after=records._epoch(at - 120), before=records._epoch(at + 120), limit=400)
    for r in sorted(rows, key=lambda r: abs(records._seconds(r["time"]) - at)):
        if r["kind"] in _DIRECT_KINDS and sum(1 for w in want if w in r["text"].lower()) >= min(2, len(want)):
            return r
    return None


# Findings that only count events. The events themselves are in the records of the same computer.
_COUNTED = {"T1685.005": (("EventID",), r"EventID\W{1,3}(?:1102|104)\b"), "T1685": (("EventID",), r"EventID\W{1,3}(?:5001|5010|5012)\b"),
            "T1490": ((), r"(?i)delete\s+shadows|shadowcopy\s+delete|delete\s+(?:catalog|systemstatebackup)|recoveryenabled\W+no"),
            "T1059.001": (("EventID",), r"EventID\W{1,3}4104\b")}


def _events_of(db, host, f):
    """The records of the events that a finding such as '1 event log clearing event(s) detected' counts, or []."""
    count = re.search(r"(?:^|\()(\d+) ", f["title"])
    tech = f["techniques"][0] if f["techniques"] else ""
    if f["source"] != "RiskFindings" or f["time"] or not count or tech not in _COUNTED:
        return []
    words, rx = _COUNTED[tech]
    rows = [r for r in db.search(words, host=host, limit=5000, match=re.compile(rx))[1] if r["time"]]
    # One event can stand in the collection and in an exported log. Ordinary scripts are recorded too, so for those the number has to fit.
    return rows if tech != "T1059.001" or len({r["time"][:16] for r in rows}) == int(count.group(1)) else []


_EVENT = re.compile(r"\| ([^|]{2,90}?)(?:, event (\d*))?, record (\d+): (\d{4}-\d\d-\d\dT[\d:]{8}Z)")


def rule_events(db, host, f):
    """The records of the events that an attack rule matched: the finding names the log, the number and the time."""
    out = []
    for log, _, number, at in _EVENT.findall(f["detail"]) if f["source"] == "LogRuleFindings" else ():
        out += [r for r in db.numbered(host, at, [number]) if r["text"].startswith(log) and r not in out]
    return out


def damage(f):
    """A serious finding of damage. One wiped file is a trace that was removed, not a damaged computer."""
    return f["tactic"] == "impact" and core.SEV.index(f["level"]) >= 3


def strength(f, approved, accounts=(), proof=lambda f: None):
    """(label, reason) for one approved finding."""
    if f["source"] == "linked findings":
        return "likely", "put together by fixed rules from single findings; each of them has its own strength"
    # A story is made from the findings, so it cannot support one of them.
    others = [(h, o) for h, o in approved if o is not f and o["source"] not in (f["source"], "linked findings")]
    home = next((h for h, o in approved if o is f), "")
    base = lambda x: {t.split(".")[0] for t in x["techniques"]}
    if f.get("origin"):
        kinds = {q["kind"] for q in f["quotes"]}
        files = {q["file"] for q in f["quotes"]}
        direct = bool(kinds & _DIRECT_KINDS)
        if f["origin"] == PERSON and direct:
            return "confirmed", "a record of the event: " + ", ".join(sorted(files)[:2])
        if len(files) > 1 and direct:
            return "likely", "%d records in %d files agree" % (len(f["quotes"]), len(files))
        near = [o["id"] for _, o in others if things(f) & things(o)]
        if near:
            return "likely", "agrees with %s" % ", ".join(near[:4])
        return "possible", "%s, no second source" % ("one record" if f["quotes"] else "no record was named")
    signs = f["title"].lower().startswith(("signs of", "possible", "several different"))
    dated = bool(core._stamp(f["time"])) and not f.get("time_kind")
    if f["id"].startswith("SIGMA-") and dated and not f.get("decision"):
        return "likely", "the event is in the log; that it belongs to an attack is the opinion of a rule, and no person has looked at it yet"
    if f["source"] in _DIRECT and dated and not signs:
        return "confirmed", "a record of the event (%s)" % _source(f)
    # The same computer and the same file or address. An account alone is no proof: its owner does many things.
    same = [o["id"] for h, o in others if h == home and o["source"] in _DIRECT and core._stamp(o["time"]) and base(o) & base(f) and things(o) & things(f)]
    if same and not signs:
        return "confirmed", "a record of the event in %s" % ", ".join(same[:3])
    r = None if signs else proof(f)
    if r:
        return "confirmed", "a record of the event in %s, %s (%s)" % (r["file"], r["place"], r["record"])
    near = [o["id"] for _, o in others if things(o, accounts) & things(f, accounts)]
    if near:
        return "likely", "agrees with %s" % ", ".join(near[:4])
    if f["id"].startswith("MALW-") and "In a sealed machine it did this" in f["detail"]:
        return "likely", "the file is in the evidence, and it was watched in a sealed machine"
    if signs:
        return "likely" if f["source"] in _DIRECT and dated else "possible", "signs, not a record of the event itself"
    return "possible", "one sign, no second source"


def _source(f):
    return {"CorrelationFindings": "several collected records together", "LogRuleFindings": "event log", "RiskFindings": "collected records", "AntiForensics": "event log",
            "case records": "logs of the case", "linked findings": "several findings together", "malware scan": "malware scanner", "processes": "running programs", "network": "open connections"}.get(f["source"], f["source"])


# ---- the result ------------------------------------------------------------------------------

def _t(value):
    return core._stamp(value)


def result(root, draft=False):
    """The case result as plain data. Only approved findings count; `draft` also takes the tool's own waiting ones."""
    root = os.path.realpath(root)
    cases, doc = whole(root)
    if not doc:
        raise core.HawkError("This case has not been read yet. Run: hawk case FOLDER")
    rows = to_review(cases)
    use = [(c, f) for c, f, s in rows if s == "approved" or draft and s == "waiting" and not f.get("origin") and core._rank(f) >= 2]
    db, approved = store(root), []
    for c, f in use:
        seen = _events_of(db, c["host"], f)
        approved.append((c["host"], dict(f, time=seen[0]["time"], records=[int(r["record"][1:]) for r in seen[:20]]) if seen else f))
    accounts = {a.lower().split("\\")[-1] for c in cases for a in c["accounts"]} - core._COMMON_USERS - core._PLAIN_WORDS
    accounts = {a for a in accounts if len(a) > 2}
    ahead = {k.lower(): v for k, v in doc["ahead"].items()}
    facts = []
    for host, f in approved:
        label, why = strength(f, approved, accounts, lambda f: _proof(db, host, f, accounts))
        moved = f["time"]
        if ahead.get(host.lower()) and _t(moved):
            moved = records._epoch(records._seconds(moved[:19] + "Z") - ahead[host.lower()])
        facts.append({"host": host, "id": f["id"], "title": f["title"], "time": _t(moved), "own_time": _t(f["time"]), "second": f["time"][:19], "level": f["severity"], "label": label, "why": why, "tactic": f["tactic"],
                      "tech": f["techniques"], "detail": f["detail"], "source": f["source"], "origin": f.get("origin", ""), "could_be": f.get("could_be", ""),
                      "quotes": f.get("quotes") or [], "records": f.get("records") or [], "time_kind": f.get("time_kind", ""), "decision": f.get("decision") or {}})
    facts.sort(key=lambda x: (x["time"] or "9", -core.SEV.index(x["level"])))
    single = [f for f in facts if f["source"] != "linked findings"]          # a story repeats them, it adds no event
    kinds = db.kinds()
    marked = []
    for m in core._work_tools().marks(root):
        if m["what"] == "report":
            at = m["time"]
            if ahead.get(m["host"].lower()) and _t(at):
                at = records._epoch(records._seconds(at[:19] + "Z") - ahead[m["host"].lower()])
            marked.append(dict(m, time=_t(at)))
    marked.sort(key=lambda m: m["time"] or "9")
    closed = [f for f in db.files() if f["status"] != "read" and f["kind"] not in ("program", "text")]
    out = {"made_at": _now(), "read_at": doc["read_at"], "draft": draft, "facts": facts, "marked": marked, "waiting": sum(1 for _, _, s in rows if s == "waiting"),
           "rejected": [{"host": c["host"], "id": f["id"], "title": f["title"], "level": f["severity"], "decision": f["decision"]} for c, f, s in rows if s == "rejected"],
           "machines": _machines_of(cases, single), "clocks": doc["clocks"], "ahead": doc["ahead"], "files": doc["files"], "records": doc["records"], "closed": closed,
           "missing": [{"address": ip, "in": ids[:4]} for ip, ids in core.not_collected([dict(c, findings=[f for _, f in use if _ is c]) for c in cases])],
           "links": [{"value": r["value"], "why": r["why"], "on": core._seen_on(r, cases)} for r in core.links_between(
               [dict(c, findings=[f for x, f in use if x is c]) for c in cases if c["tool"] != "Hawk Malware Scan"])] if facts else []}
    out["questions"] = questions(single, cases, kinds)
    # A finding that still waits can change an answer. The reader has to know which.
    used = {(f["host"], f["id"]) for f in facts}
    more = [{"host": c["host"], "id": f["id"], "title": f["title"], "time": _t(f["time"]), "level": f["severity"], "label": "possible", "why": "", "tactic": f["tactic"], "tech": f["techniques"],
             "detail": f["detail"], "source": f["source"]} for c, f, s in rows if s == "waiting" and core._rank(f) >= 2 and f["source"] != "linked findings" and (c["host"], f["id"]) not in used]
    if more:
        both = questions(sorted(single + more, key=lambda x: x["time"] or "9"), cases, kinds)
        waiting = {f["id"] for f in more}
        for q, b in zip(out["questions"], both):
            q["waiting"] = [i for i in b["findings"] if i in waiting]
            if q["waiting"]:
                q["why"] = (q["why"] + " %d finding(s) that still wait for a decision could change this answer: %s." % (len(q["waiting"]), ", ".join(q["waiting"][:6]))).strip()
    out["unknown"] = unknown(out, single, kinds, cases)
    out["headline"] = headline(single, out)
    return out


def _machines_of(cases, facts):
    out = {}
    for c in cases:
        if c["tool"] == "Hawk Malware Scan":
            continue
        m = out.setdefault(c["host"].lower(), {"host": c["host"], "tool": c["tool"], "collected": [], "addresses": set(), "findings": 0, "first": "", "impact": []})
        m["addresses"] |= c["addresses"]
        if c["collected_at"]:
            m["collected"].append(_t(c["collected_at"]))
    for f in facts:
        m = out[f["host"].lower()]
        m["findings"] += 1
        m["first"] = min(m["first"] or f["time"], f["time"] or m["first"])
        if f["tactic"] == "impact":
            m["impact"].append(f["title"])
    return sorted(({**m, "addresses": sorted(m["addresses"]), "collected": sorted(set(m["collected"]))} for m in out.values()), key=lambda m: (-m["findings"], m["host"]))


_ORDER = ("confirmed", "likely", "possible", "not visible")


def _best(rows):
    return min((f["label"] for f in rows), key=_ORDER.index) if rows else "not visible"


def _say(f):
    return "%s (%s%s) [%s]" % (f["title"], f["host"], ", %s UTC" % f["time"] if f["time"] else "", f["id"])


def questions(facts, cases, kinds):
    """The four questions a manager asks, answered from the approved findings."""
    hosts = {c["host"].lower() for c in cases if c["host"]}
    out = []

    def put(key, answer, label, why, points=(), ids=()):
        out.append({"key": key, "question": dict(QUESTIONS)[key], "answer": answer, "label": label, "why": why, "points": list(points)[:8], "findings": list(ids)[:12]})

    # How did they get in
    def entry(f):
        text = (f["title"] + " " + f["detail"]).lower()
        if any(core._has_word(h, f["title"].lower()) for h in hosts - {f["host"].lower()}):
            return False                                # from another machine of this case: that is movement, not the way in
        if _ENTRY_WORDS.search(f["title"]) or any(t.split(".")[0] in ("T1566", "T1190", "T1195", "T1189", "T1091", "T1199") for t in f["tech"]):
            return True
        if f["id"].startswith("SIGMA-") and "T1204.002" in f["tech"] and core.SEV.index(f["level"]) >= 3:
            return True                                 # a person opened a disguised file
        return any(t.split(".")[0] in _ENTRY for t in f["tech"]) and "success" in text and any(records._outside(ip) for ip in re.findall(r"\d+(?:\.\d+){3}", f["title"]))
    ways = [f for f in facts if entry(f)]
    dated = [f for f in facts if f["time"] and not f["id"].startswith("HAWK-LOG-")] or [f for f in facts if f["time"]]
    if ways:
        first = min(ways, key=lambda f: f["time"] or "9")
        near = [f for f in ways if f is not first and things(f) & things(first) or f["host"] == first["host"] and not f["time"]]
        earlier = [f for f in dated if first["time"] and f["time"] < first["time"]]
        # The event can be proven. That it was the first one cannot, so this answer is never "confirmed".
        label = "possible" if earlier or first["label"] == "possible" or not near and first["label"] != "confirmed" else "likely"
        why = "There are earlier signs that do not show how they got in." if earlier else "The event itself is %s: %s.%s" % (
            LABELS[first["label"]].lower(), first["why"], " It agrees with %s." % ", ".join(f["id"] for f in near[:3]) if near else "")
        put("in", "The first way in that is visible: " + _say(first) + ".", label, why + " Whether something else came before it cannot be proven.",
            [_say(f) + " (" + LABELS[f["label"]].lower() + ")" for f in ways if f is not first], [f["id"] for f in ways])
    else:
        put("in", "No approved finding shows the way in." + (" The earliest sign is: %s." % _say(dated[0]) if dated else ""), "not visible",
            "Look at mail, web server, remote access and logon records from before the earliest sign.")
    # Are they still inside
    live = [f for f in facts if (f["tactic"] == "command-and-control" or re.search(r"(?i)\bis (talking|connected|running)|running now", f["title"])) and f["source"] in _LIVE]
    stay = [f for f in facts if f["tactic"] == "persistence" and f not in live]
    if live or stay:
        there = {f["host"].lower() for f in live or stay}             # a later scan of a file is no collection
        when = max((m for c in cases for m in [_t(c["collected_at"])] if m and c["tool"] not in (core.MEMORY, "Hawk Malware Scan") and c["host"].lower() in there), default="")
        put("inside", "Treat it as yes. When the evidence was collected%s, %s." % (" (%s UTC)" % when if when else "", "a program of the attacker was still running or connected" if live else "ways to come back were still in place"),
            _best(live) if live else "likely", "This is the state at the time of the collection. Later clean-up is not visible here.", [_say(f) for f in live + stay], [f["id"] for f in live + stay])
    else:
        put("inside", "No approved finding shows a running program, a connection or a way back.", "not visible", "That does not prove that they are gone.")
    # What left the network
    flows = [f for f in facts if f["tactic"] == "exfiltration" and f["id"].startswith("FLOW")]
    signs = [f for f in facts if (f["tactic"] in ("exfiltration", "collection") or "internet hosted webdav" in f["title"].lower()) and f not in flows]
    netlogs = any(k["kind"] == "network" for k in kinds)
    if flows:
        put("out", "; ".join(_say(f) for f in flows[:3]) + ". What was in it cannot be seen in a connection log.", _best(flows),
            "The transfer is %s, its content is not visible." % LABELS[_best(flows)].lower(), [_say(f) for f in signs], [f["id"] for f in flows + signs])
    elif signs:
        put("out", "There are signs that data was prepared or sent: " + _say(signs[0]) + ".", min(_best(signs), "likely", key=lambda x: -_ORDER.index(x)),
            "No connection log in this case shows the size." if not netlogs else "The connection logs of this case show no large transfer that was approved.", [_say(f) for f in signs[1:]], [f["id"] for f in signs])
    else:
        put("out", "Nothing in the approved findings shows that data left.", "not visible",
            "The case has connection logs, but no approved finding from them." if netlogs else "The case has no firewall, proxy or flow log. Without one this cannot be answered.")
    # From which date is it safe to restore
    if dated:
        first = dated[0]
        hosts_hit = {f["host"].lower() for f in facts}
        start = min((k["first"] for k in kinds if k["host"].lower() in hosts_hit and k["kind"] in ("event", "log", "audit") and k["first"]), default="")
        cleared = [f for f in facts if re.search(r"(?i)log clear|log(s)? (was|were) cleared|clearing", f["title"])]
        days = (records._seconds(first["time"].replace(" ", "T") + ":00Z") - records._seconds(start)) / 86400 if start else 0
        clean = sorted({_t(c["collected_at"]) for c in cases if c["collected_at"] and _t(c["collected_at"]) < first["time"] and c["host"].lower() in hosts_hit
                        and not any(core._rank(f) >= 3 for f in core.suspicious(c) if not f["posture"])})
        good = days >= 14 and not cleared
        why = []
        why.append("A log was cleared (%s), so earlier traces can be missing." % cleared[0]["id"] if cleared else "")
        why.append("The logs reach back %d day(s) before the first sign." % days if days >= 1 else "The logs do not reach back a full day before the first sign.")
        why.append("A collection from %s UTC showed nothing serious." % clean[-1] if clean else "")
        put("restore", "Use backups from before %s UTC. That is the earliest sign of the attack in this case. Check a backup on a separate machine before you use it." % first["time"],
            "likely" if good else "possible", " ".join(w for w in why if w), ["Earliest sign: " + _say(first)], [first["id"]])
    else:
        put("restore", "No date can be given: no approved finding has the time of an event.", "not visible", "")
    return out


def unknown(r, facts, kinds, cases):
    out = []
    if r["waiting"]:
        out.append("%d finding(s) still wait for a decision. They are not in this result." % r["waiting"] if not r["draft"] else "%d finding(s) are not approved yet. This is a draft." % r["waiting"])
    if r["missing"]:
        ips = ", ".join(m["address"] for m in r["missing"][:10])
        bare = [m["host"] for m in r["machines"] if m["collected"] and not m["addresses"]]
        out.append("These addresses in the findings belong to no known computer: %s. The evidence does not show the address of %s, so one can be that computer." % (ips, " and ".join(bare[:4])) if bare
                   else "No evidence was collected from: %s. These addresses are named in the findings." % ips)
    if r["closed"]:
        why = {}
        for f in r["closed"]:
            why.setdefault(f["reason"], []).append(f["path"])
        out += ["%d file(s) %s: %s" % (len(p), "not read" if len(p) > 1 else "not read (%s)" % p[0], k) for k, p in sorted(why.items(), key=lambda x: -len(x[1]))[:8]]
    off = [c for c in r["clocks"] if abs(c["seconds"]) > 60 and not r["ahead"]]
    if off:
        out.append("Clocks differ by more than a minute (%s). The order of events between these machines can be wrong." % ", ".join("%s and %s" % (c["a"], c["b"]) for c in off[:4]))
    if len(r["machines"]) > 1 and not r["clocks"]:
        out.append("The clocks of the machines could not be compared: no connection was recorded by two of them.")
    undated = sum(1 for f in facts if not f["time"])
    if undated:
        out.append("%d approved finding(s) have no time of the event. They stand at the end of the list." % undated)
    return out


def headline(facts, r):
    if not facts:
        return "Nothing has been approved yet. %d finding(s) wait for a decision." % r["waiting"]
    impact = [f for f in facts if damage(f)]
    first = next((f for f in facts if f["time"]), None)
    ransom = any("T1486" in f["tech"] for f in facts)
    what = "Files were locked by ransomware" if ransom else "Systems were damaged" if impact else "Attackers were active" if any(core.SEV.index(f["level"]) >= 3 for f in facts) else "Unusual activity was confirmed"
    names = lambda rows: sorted({f["host"] for f in rows})
    listed = lambda h: h[0] if len(h) == 1 else "%s and %s" % (", ".join(h[:-1]), h[-1]) if len(h) < 5 else "%d computers" % len(h)
    main = names([f for f in facts if "T1486" in f["tech"]] if ransom else impact or facts)
    also = [h for h in names(facts) if h not in main]
    return "%s on %s.%s%s" % (what, listed(main), " Findings also name %s." % listed(also) if also else "", " The first sign is from %s UTC." % first["time"] if first else "")


# ---- writing the result --------------------------------------------------------------------------

def blocks(r):
    """The result as headings, texts, lists and tables, for every output form."""
    b = [("title", ("DRAFT. " if r["draft"] else "") + "Case result"), ("lead", r["headline"]),
         ("p", "Made %s UTC. %s" % (_t(r["made_at"]), "This draft also contains findings that nobody has approved. Do not hand it out." if r["draft"] else "Every finding here was approved by a named person."))]
    b.append(("h", "Four questions"))
    for q in r["questions"]:
        b.append(("q", q))
    if r["facts"]:
        b.append(("h", "What happened, in order"))
        b.append(("table", (14, 14, 46, 26), ("Time (UTC)", "Computer", "What", "How sure"),
                  [(f["time"] or "no time", f["host"], "%s [%s]" % (f["title"], f["id"]), "%s: %s" % (LABELS[f["label"]], f["why"])) for f in r["facts"]]))
    if r["marked"]:
        b.append(("h", "Records marked by the analyst"))
        b.append(("p", "Single records that a person chose for this report. They are quoted as they stand in the evidence."))
        b.append(("table", (14, 14, 46, 26), ("Time (UTC)", "Computer", "Record", "Comment"), [
            (m["time"] or "no time", m["host"], "%s (%s, %s%s)" % (core._clean(m["text"], 500), m["file"], m["place"], ", " + m["record"] if m.get("record") else ""), "%s%s" % (m["note"] + ". " if m["note"] else "", m["by"])) for m in r["marked"]]))
    b.append(("h", "Computers"))
    b.append(("table", (20, 22, 20, 12, 26), ("Computer", "Address", "Collected (UTC)", "Findings", "Damage"),
              [(m["host"], ", ".join(m["addresses"][:4]) or "-", ", ".join(m["collected"]) or "only named in logs", str(m["findings"]), "; ".join(m["impact"][:2]) or "-") for m in r["machines"]]))
    if r["clocks"] or r["ahead"]:
        b.append(("h", "Clocks"))
        if r["clocks"]:
            b.append(("p", "Found by comparing connections that two computers recorded. Records R… are in the case store."))
            b.append(("table", (30, 30, 20, 20), ("Computer", "Compared with", "Difference", "Connections"), [
                (c["b"], c["a"], "none" if not c["seconds"] else "%s %s" % (_span(abs(c["seconds"])), "ahead" if c["seconds"] > 0 else "behind"), "%d (R%d, R%d)" % (c["connections"], c["records"][0], c["records"][1])) for c in r["clocks"]]))
        if r["ahead"]:
            b.append(("p", "Times were corrected by the analyst: %s." % ", ".join("%s runs %s %s" % (h, _span(abs(s)), "ahead" if s > 0 else "behind") for h, s in sorted(r["ahead"].items()))))
    b.append(("h", "What is not known"))
    b.append(("ul", r["unknown"] or ["Nothing was noted."]))
    b.append(("h", "Findings and their sources"))
    for f in r["facts"]:
        b.append(("f", f))
    if r["rejected"]:
        b.append(("h", "Rejected findings"))
        b.append(("table", (14, 40, 46), ("Computer", "Finding", "Decision and reason"), [
            (x["host"], "%s [%s]" % (x["title"], x["id"]), "%s, by %s: %s" % (core.DECISIONS[x["decision"]["decision"]], x["decision"]["by"], x["decision"]["comment"])) for x in r["rejected"]]))
    b.append(("h", "How to read this"))
    b.append(("table", (18, 82), ("Label", "Meaning"), [m for m in MEANING]))
    b.append(("p", "Fixed rules set these labels, not a person and not an AI. %d files with %d records were read on %s UTC." % (sum(r["files"].values()), r["records"], _t(r["read_at"]))))
    return b


def _span(s):
    return "%d s" % s if s < 120 else "%d min" % round(s / 60) if s < 7200 else "%.1f h" % (s / 3600)


def _lines(f):
    """What stands under one finding."""
    d = f["decision"]
    out = ["%s, %s%s. %s: %s." % (f["host"], (f["time"] + " UTC") if f["time"] else "no time of the event", " (%s)" % f["time_kind"] if f["time_kind"] else "", LABELS[f["label"]], f["why"])]
    if f["detail"]:
        out.append(f["detail"])
    out += ["Source %s, %s %s: \u201c%s\u201d" % (q["record"] or "(no longer among the records)", q["file"], q["place"], q["quote"]) for q in f["quotes"]]
    if not f["quotes"]:
        out.append("Source: %s%s" % (f["source"], ", records " + ", ".join("R%d" % n for n in f["records"][:8]) if f["records"] else ""))
    if f["could_be"]:
        out.append("Could also be: " + f["could_be"])
    if d.get("by"):
        out.append("Approved by %s on %s UTC%s.%s" % (d["by"], _t(d["at"]), ", suggested by an AI assistant" if f["origin"] == AI else "", " " + d["comment"] if d.get("comment") else ""))
    else:
        out.append("NOT APPROVED.")
    return out


def to_text(r):
    out = []
    for b in blocks(r):
        kind = b[0]
        if kind == "title":
            out += ["=" * 70, "  " + b[1], "=" * 70]
        elif kind in ("lead", "p"):
            out += ["", b[1]]
        elif kind == "h":
            out += ["", b[1].upper()]
        elif kind == "ul":
            out += [" - " + x for x in b[1]]
        elif kind == "q":
            q = b[1]
            out += ["", "  %s  (%s)" % (q["question"], LABELS[q["label"]]), "    " + q["answer"]] + (["    " + q["why"]] if q["why"] else []) + ["     - " + p for p in q["points"]]
        elif kind == "table":
            out += ["  " + " | ".join(str(c) for c in row) for row in b[3]]
        elif kind == "f":
            out += ["", "  %s  %s" % (b[1]["id"], b[1]["title"])] + ["      " + x for x in _lines(b[1])]
    return "\n".join(out)


_CSS = """:root{color-scheme:light;--ink:#0c1a33;--mut:#4b5b7a;--line:#cad6ea;--soft:#eef3fb}*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:#fff;font:16px/1.55 "Segoe UI",system-ui,sans-serif}main{max-width:1040px;margin:auto;padding:28px max(4vw,16px) 60px}
h1{font-size:30px;margin:0 0 6px}h2{font-size:21px;margin:34px 0 10px}h3{font-size:17px;margin:0 0 4px}p{margin:0 0 8px}.lead{font-size:20px;font-weight:600}.mut{color:var(--mut);font-size:14px}
table{border-collapse:collapse;width:100%;font-size:14.5px;table-layout:fixed}th,td{text-align:left;vertical-align:top;padding:8px 10px;border:1px solid var(--line);overflow-wrap:anywhere}th{background:var(--soft)}
.q,.f{border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0;break-inside:avoid}.q ul,.f ul{margin:6px 0 0;padding-left:20px}li{overflow-wrap:anywhere;margin:3px 0}
.tag{display:inline-block;font-size:13px;font-weight:700;border-radius:99px;padding:1px 10px;margin-left:8px;vertical-align:2px;border:1px solid}
.confirmed{color:#1d5c2f;background:#e6f4ea}.likely{color:#0a4f86;background:#e5f1fb}.possible{color:#7a4b00;background:#fdf1dc}.not-visible{color:#4b5b7a;background:#eef1f6}
.draft{background:#a3271a;color:#fff;padding:8px 16px;border-radius:8px;font-weight:700}@media print{main{padding:0;max-width:none}h2{break-after:avoid}}"""


def to_html(r):
    e = core._e
    tag = lambda label: "<span class='tag %s'>%s</span>" % (label.replace(" ", "-"), LABELS[label])
    p = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
         "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>Case result</title><style>%s</style></head><body><main>" % _CSS, core.mark()]
    if r["draft"]:
        p.append("<p class='draft'>Draft: contains findings that nobody has approved</p>")
    for b in blocks(r):
        kind = b[0]
        if kind == "title":
            p.append("<h1>%s</h1>" % e(b[1]))
        elif kind == "lead":
            p.append("<p class='lead'>%s</p>" % e(b[1]))
        elif kind == "p":
            p.append("<p class='mut'>%s</p>" % e(b[1]))
        elif kind == "h":
            p.append("<h2>%s</h2>" % e(b[1]))
        elif kind == "ul":
            p.append("<ul>%s</ul>" % "".join("<li>%s</li>" % e(x) for x in b[1]))
        elif kind == "q":
            q = b[1]
            p.append("<div class='q'><h3>%s%s</h3><p>%s</p><p class='mut'>%s</p>%s</div>" % (e(q["question"]), tag(q["label"]), e(q["answer"]), e(q["why"]),
                     "<ul>%s</ul>" % "".join("<li>%s</li>" % e(x) for x in q["points"]) if q["points"] else ""))
        elif kind == "table":
            p.append("<table><colgroup>%s</colgroup><tr>%s</tr>%s</table>" % ("".join("<col style='width:%d%%'>" % w for w in b[1]), "".join("<th>%s</th>" % e(h) for h in b[2]),
                     "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % e(c) for c in row) for row in b[3])))
        elif kind == "f":
            f = b[1]
            p.append("<div class='f'><h3>%s%s</h3><ul>%s</ul></div>" % (e("%s  %s" % (f["id"], f["title"])), tag(f["label"]), "".join("<li>%s</li>" % e(x) for x in _lines(f))))
    return "\n".join(p + [core.CREDIT, "</main></body></html>"])


def to_docx(r):
    d = core._Doc()
    d.logo()
    for b in blocks(r):
        kind = b[0]
        if kind == "title":
            d.para(b[1], style="Title")
        elif kind == "lead":
            d.para(d.run(b[1], bold=True, size=26))
        elif kind == "p":
            d.para(d.run(b[1], colour="4B5B7A"))
        elif kind == "h":
            d.head(b[1])
        elif kind == "ul":
            d.bullets(b[1])
        elif kind == "q":
            q = b[1]
            d.head("%s  %s" % (q["question"], LABELS[q["label"]]), 2)
            d.para(q["answer"])
            if q["why"]:
                d.para(d.run(q["why"], colour="4B5B7A"))
            d.bullets(q["points"])
        elif kind == "table":
            d.table(b[1], b[2], [list(map(str, row)) for row in b[3]])
        elif kind == "f":
            d.head("%s  %s" % (b[1]["id"], b[1]["title"]), 2)
            d.bullets(_lines(b[1]))
    people = sorted({f["decision"]["by"] for f in r["facts"] if f["decision"].get("by")})
    return d.bytes("Case result", ", ".join(people) or "Hawk")


def write(r, path):
    low = path.lower()
    data = to_docx(r) if low.endswith(".docx") else (to_html(r) if low.endswith((".html", ".htm")) else to_text(r)).encode("utf-8", "replace")
    with open(path, "wb") as fh:
        fh.write(data)
