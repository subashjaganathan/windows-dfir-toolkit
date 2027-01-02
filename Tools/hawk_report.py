"""The two reports of a case, from the approved result (hawk_case.result) and nothing else.

    final   first page for a manager in plain words, then the technical part with the source of every finding
    team    for other analysts: the case step by step, timeline, indicators, detection ideas, MITRE ATT&CK
    masked  either of them with computer names, accounts and private addresses replaced by labels

The model is made once and both reports read from it, so a time or a name cannot differ between two pages.
Texts that people write and the approval of the report are kept in Hawk_Notes/report.json.
hawk_core loads this file and sets `core`, `case`, `records` and `work`. Standard library only, Python 3.6 or newer.
"""
import csv
import hashlib
import io
import json
import os
import re

core = case = records = work = None
TEXTS = "report.json"
FIELDS = {"title": "Name of the case", "summary": "For the management: what happened, in your own words", "story": "For the team: the case in about one page",
          "actor": "Who did it, only when there is proof", "lessons": "Lessons for the team, one per line", "handling": "Who may read the report"}
HANDLING = "Internal. Do not pass on outside the case team."
MASKED = "Computer names, accounts and private addresses are replaced by labels. Read it once more before passing it on: free text, file names and public addresses of your own organisation are not hidden."
KINDS = {"final": "Incident report", "team": "Incident write-up for the team"}
LARGEST = 1 << 30                       # evidence files up to this size get a SHA-256 in the report

# technique: (in plain words, word before the computer, log that shows it, what to look for, how to prevent it next time)
KNOWN = {
    "T1566": ("A harmful e-mail was received", "on", "Mail gateway and mailbox logs", "Attachments and links from senders that never wrote before", "Check attachments and links before mail is delivered."),
    "T1204": ("A harmful file was opened", "on", "Security 4688 or Sysmon 1 (program start with its parent)", "Office, browser or archive programs that start powershell, cmd, wscript or mshta", "Block macros in Office files that come from the internet."),
    "T1190": ("A weakness in a public service was used", "on", "Web server and application logs", "Unusual requests, then a new program started by the web server account", "Install security updates for everything that can be reached from the internet first."),
    "T1133": ("Remote access was used", "to", "VPN and remote access logs", "Sign-ins from new countries, addresses or devices", "Ask for a second factor on every remote access."),
    "T1110": ("Passwords were guessed", "on", "Security 4625 and 4624, Linux auth.log", "Many failed sign-ins from one address, then a successful one", "Do not offer remote desktop or SSH to the internet, and lock an account after repeated failures."),
    "T1078": ("A real account was misused", "on", "Security 4624 and 4672, Linux auth.log", "Accounts at unusual hours, or from computers they never used", "Ask for a second factor and remove accounts that nobody needs."),
    "T1059": ("Commands of the attacker were run", "on", "PowerShell 4104, Security 4688 or Sysmon 1, Linux auditd execve", "Hidden windows, encoded commands, scripts that download something", "Allow only signed scripts where possible, and keep script block logging on."),
    "T1047": ("Commands were run through Windows management", "on", "Microsoft-Windows-WMI-Activity 5857 to 5861", "Programs whose parent is WmiPrvSE.exe", "Limit who may use remote management."),
    "T1053": ("A suspicious task that starts by itself was set up", "on", "Security 4698, TaskScheduler 106, Linux cron folders", "Tasks that start programs from user or temporary folders", "Compare scheduled tasks with a known good list every week."),
    "T1547": ("A suspicious program that starts after every restart was set up", "on", "Sysmon 13 (registry value set)", "New values below the Run keys that point to user folders", "Compare autostart entries with a known good list every week."),
    "T1543": ("A suspicious service was installed", "on", "System 7045, Security 4697, Linux systemd folders", "Services whose program lies in a user or temporary folder", "Alert on new services on servers."),
    "T1546": ("A suspicious program was tied to a system event", "on", "Sysmon 19 to 21 (WMI), Sysmon 13 (registry)", "New WMI event consumers and changed handler keys", "Compare these places with a known good list."),
    "T1505": ("A hidden page for remote control was found", "on", "Web server logs, file changes in the web folder", "New script files in web folders and requests that only one address makes", "Do not let the web server account write into its own web folder."),
    "T1136": ("A new account was created", "on", "Security 4720, Linux auth.log (useradd)", "New accounts outside the normal process, or by an unusual account", "Alert on every new account with administrator rights."),
    "T1098": ("The rights or keys of an account were changed", "on", "Security 4728, 4732 and 4738, changes of authorized_keys", "Accounts added to administrator groups, new SSH keys", "Alert on changes of administrator groups and SSH keys."),
    "T1055": ("Code was hidden inside another program", "on", "Sysmon 8 and 10", "Programs that open or write into the memory of other programs", "Keep the endpoint protection on and its rules up to date."),
    "T1068": ("A weakness was used to get higher rights", "on", "Security 4688 or Sysmon 1, crash logs", "A system program started by a program of a normal user", "Install security updates."),
    "T1548": ("The question for administrator rights was bypassed", "on", "Security 4688, Linux auth.log (sudo)", "Programs with high rights without a prompt, unusual sudo commands", "Work with normal accounts, and limit sudo to what is needed."),
    "T1564": ("Files were hidden", "on", "Sysmon 11, file system listing", "Programs with names that start with a dot, or in temporary folders", "Do not allow programs to start from temporary folders."),
    "T1070": ("Traces were removed", "on", "Security 1102, System 104", "Cleared logs, deleted history files, changed file times", "Send logs to another computer at once."),
    "T1685": ("Protection was switched off", "on", "Defender 5001, 5010 and 5012, service stops", "Protection switched off outside a planned change", "Switch on tamper protection, and alert when protection stops."),
    "T1685.005": ("Log records were deleted", "on", "Security 1102, System 104", "Any cleared log: there is hardly a normal reason for it", "Send logs to another computer at once, so that clearing does not remove them."),
    "T1003": ("Passwords were read out", "on", "Sysmon 10 (access to lsass.exe), Security 4656", "Programs that open lsass.exe or copy the SAM or NTDS files", "Protect LSASS, and never sign in to workstations with domain administrators."),
    "T1558": ("Sign-in tickets were stolen or forged", "on", "Security 4768 and 4769", "Many service tickets with weak encryption for one account", "Use long passwords for service accounts and switch off RC4."),
    "T1021": ("Someone signed in from another computer of the network", "to", "Security 4624 type 3 and 10, Linux auth.log", "Workstations that sign in to servers they never used", "Allow remote sign-in to servers only from administration computers."),
    "T1570": ("Tools were copied from another computer", "to", "Security 5145, Sysmon 11", "Programs written to administrator shares", "Block file shares between workstations."),
    "T1074": ("Files were gathered in one place", "on", "Sysmon 11, file system listing", "Large new files in temporary folders", "Alert on many read files by one account."),
    "T1560": ("Files were packed", "on", "Security 4688 or Sysmon 1", "Packing programs with a password option, large new archives", "Alert on packing programs on servers."),
    "T1041": ("Data was sent out", "from", "Firewall, proxy or flow logs with sizes", "Large transfers to addresses that were never contacted before", "Allow servers to reach only the addresses they need."),
    "T1048": ("Data was sent out", "from", "Firewall, proxy or flow logs with sizes", "Large transfers over unusual protocols", "Allow servers to reach only the addresses they need."),
    "T1567": ("Data was sent to a web service", "from", "Proxy logs with sizes", "Large uploads to file sharing services", "Allow only the file sharing service that your organisation uses."),
    "T1071": ("A program was in contact with an outside address", "on", "Firewall and proxy logs, Sysmon 3", "Regular connections by programs that are not browsers", "Allow only known programs and servers to reach the internet."),
    "T1105": ("A program was downloaded", "to", "Proxy logs, Sysmon 11 and 15", "Programs that come from the internet and land in user folders", "Block downloads of programs for normal users."),
    "T1219": ("A remote control program was used", "on", "Security 4688 or Sysmon 1, System 7045, firewall logs", "Remote control programs that your organisation does not use", "Allow only the remote control program of your own support."),
    "T1486": ("Files were locked (ransomware)", "on", "File server logs, Sysmon 11", "Many files renamed to the same new ending within minutes", "Alert when one account changes hundreds of files within minutes."),
    "T1490": ("Backups or restore points were deleted", "on", "Security 4688 or Sysmon 1, backup logs", "Commands that delete shadow copies or snapshots", "Keep one copy of the backups offline, or where it cannot be changed."),
    "T1489": ("Services were stopped", "on", "System 7036 and 7040", "Database, mail or backup services stopped at the same time", "Alert when backup or database services stop."),
    "T1485": ("Data was deleted", "on", "File server logs", "Many deleted files within minutes", "Keep one copy of the backups offline."),
    "T1496": ("Computing power was misused", "on", "Performance data, firewall logs", "High processor load by an unknown program", "Allow only known programs on servers."),
}
STAGE = {"reconnaissance": "Someone gathered information", "resource-development": "Tools of an attack were prepared", "initial-access": "Someone got in", "execution": "Unwanted code was run",
         "persistence": "A way to come back was set up", "privilege-escalation": "Higher rights were gained", "stealth": "Traces or programs were hidden", "defense-impairment": "Protection was weakened",
         "credential-access": "Passwords or keys were attacked", "discovery": "Someone looked around", "lateral-movement": "Someone moved between computers", "collection": "Data was gathered",
         "command-and-control": "A program was in contact with an outside address", "exfiltration": "Data was sent out", "impact": "Damage was done"}
# Normal programs that attackers use too. Their names are no indicator.
_NORMAL = {"powershell.exe", "pwsh.exe", "cmd.exe", "winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "vssadmin.exe", "wmic.exe",
           "bcdedit.exe", "wbadmin.exe", "net.exe", "schtasks.exe", "svchost.exe", "explorer.exe", "services.exe", "lsass.exe", "wmiprvse.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "chrome.exe", "msedge.exe",
           "firefox.exe", "python.exe", "java.exe", "ntds.dit", "wevtutil.exe", "reg.exe", "sc.exe", "taskhostw.exe", "conhost.exe", "userinit.exe", "winlogon.exe"}
_PATH = re.compile(r"(?i)[a-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n;,]+?\.(?:exe|dll|ps1|vbs|js|hta|bat|cmd|docm?|xlsm?|lnk|zip|7z|iso)\b|(?<![\w/.])/(?:[\w.\-]+/)+[\w.\-]+")
_FILE = re.compile(r"(?i)(?<![\w\\/.\-])[\w\-][\w.\-]*\.(?:exe|dll|ps1|vbs|js|hta|bat|docm?|xlsm?|lnk|zip|7z|iso)\b")


# ---- texts and approval -----------------------------------------------------------------------------------------

def _path(root):
    return os.path.join(os.path.realpath(root), core.NOTES_FOLDER, TEXTS)


def texts(root):
    path = _path(root)
    out = {"by": "", "approved": {}, "history": []}
    if os.path.isfile(path) and not os.path.islink(path):
        try:
            doc = core._read_json(path)
            if not isinstance(doc, dict) or doc.get("hawk_report") != 1:
                raise ValueError("another kind of file")
            out.update({k: doc[k] for k in ("by", "approved", "history") if isinstance(doc.get(k), type(out[k]))})
            out.update({k: str(doc.get(k) or "") for k in FIELDS})
        except (OSError, ValueError) as exc:
            raise core.HawkError("%s cannot be read (%s). Repair or remove it: %s" % (TEXTS, core._clean(exc, 100), path))
    return dict({k: "" for k in FIELDS}, **out)


def save(root, by, approve=False, **fields):
    """Keep the texts of the report, and approve it. Any later change of the case takes the approval away."""
    by = core._clean(by, 80).strip()
    if not by:
        raise core.HawkError("Enter your name. The report is signed.")
    wrong = set(fields) - set(FIELDS)
    if wrong:
        raise core.HawkError("There is no such text in the report: " + ", ".join(sorted(wrong)))
    with case._Lock(_path(root)):
        doc = texts(root)
        what = [k for k, v in fields.items() if core._clean(v, 8000).strip() != doc[k]]
        for k in what:
            doc[k] = core._clean(fields[k], 8000).strip()
        if what:
            doc["by"] = by
            doc["history"].append({"at": case._now(), "by": by, "what": "wrote: " + ", ".join(FIELDS[k] for k in what)})
        if approve:
            r = dict(case.result(root), **_hand_work(root))
            if not r["facts"]:
                raise core.HawkError("There is nothing to approve yet. Approve findings first.")
            doc["approved"] = {"by": by, "at": case._now(), "of": _print_of(r, doc)}
            doc["history"].append({"at": case._now(), "by": by, "what": "approved the report"})
        doc["history"] = doc["history"][-200:]
        work._save(_path(root), dict(doc, hawk_report=1))
    return texts(root)


def _print_of(r, doc):
    """A fingerprint of everything a person approved. When it changes, the approval no longer counts."""
    facts = [[f["host"], f["id"], f["title"], f["detail"], f["time"], f["label"], f["decision"].get("by"), f["decision"].get("comment")] for f in r["facts"]]
    rest = [[m["host"], m["file"], m["place"], m["note"]] for m in r["marked"]], [[x["host"], x["id"]] for x in r["rejected"]], [doc[k] for k in sorted(FIELDS)]
    if r["studies"] or r["steps"] or r["actions"]:                 # only then, so that older approvals keep counting
        rest += ([[s["sha256"], s["result"], s["decision"]] for s in r["studies"]], [[s["guide"], s["step"], s["answer"], s["note"]] for s in r["steps"]], [[a["id"], a["what"], a.get("who"), a.get("until"), a.get("state")] for a in r["actions"]])
    return hashlib.sha256(json.dumps([facts, rest], sort_keys=True).encode("utf-8", "replace")).hexdigest()


# ---- the model ----------------------------------------------------------------------------------------------------

def _known(tech, i):
    row = KNOWN.get(tech) or KNOWN.get(tech.split(".")[0])
    return row[i] if row else ""


def plain(f, host=None):
    """One finding in words that need no technical knowledge, without saying more than the finding does."""
    text, word = "", "on"
    if f["id"].startswith("MALW-"):                       # found is not the same as opened
        text = "A harmful program or script was found" if f["title"].startswith(("Malware", "Very likely")) else "A suspicious file was found"
    elif f["id"].startswith("HAWK-LOG-"):
        text = "Several signs of an attack were seen close together"
    elif f["id"].startswith("SIGMA-") and "T1204.002" in f["tech"]:
        text = "A file with a disguised name was opened" if "Hidden Character" in f["title"] else "A harmful file was opened"
    elif "internet hosted webdav" in f["title"].lower():
        text, word = "A drive on the internet was connected", "to"
    elif f["id"].startswith("ROOT-") and not f["title"].startswith("root signed in"):
        text = "An account from an attacked computer got full rights"
    elif f["tech"] and _known(f["tech"][0], 0):
        text, word = _known(f["tech"][0], 0), _known(f["tech"][0], 1)
        if f["tech"][0].startswith("T1021") and f["title"].lower().startswith(("from this machine", "from this computer")):
            text, word = "Other computers of the network were reached", "from"
        if f["tech"][0].startswith("T1110") and "success" in f["title"].lower():
            text = "Passwords were guessed until one worked"
    text = text or STAGE.get(f["tactic"]) or "Something suspicious was found"
    return "%s %s %s" % (text, word, host or f["host"]) if host != "" else text


def _pretty(detail):
    """Evidence kept as JSON, written as words."""
    if detail[:1] == "{":
        try:
            return "; ".join("%s: %s" % (k.replace("_", " "), json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in json.loads(detail).items())
        except (ValueError, AttributeError):
            pass
    return detail


def _source_of(row, how):
    return {"record": row["record"], "host": row["host"], "time": row["time"], "file": row["file"], "place": row["place"], "text": core._clean(row["text"], 500), "how": how}


def evidence(db, f, accounts):
    """The records behind one finding, with the way they were found. At most three, so that a reader can check them."""
    if f["quotes"]:
        return [dict(_source_of(q, "Quoted by the finding"), text=q["quote"]) for q in f["quotes"][:5]]
    if f["records"]:
        return [_source_of(r, "Record of the event") for r in db.get(f["records"][:3])]
    out, have = [], set()

    def take(rows, how, most):
        for r in rows:
            if r["record"] not in have and len(out) < most:
                have.add(r["record"])
                out.append(_source_of(r, how))
    take(case.rule_events(db, f["host"], f), "The event that the rule matched", 3)
    if out:
        return out
    want = {w for w in case.things(f, accounts)}
    at = f["own_time"]
    if at and want and not f["time_kind"]:
        s = records._seconds(at.replace(" ", "T") + ":00Z")
        exact = records._seconds(f["second"] + "Z") if len(f["second"]) == 19 else s
        rows = db.search(host=f["host"], after=records._epoch(s - 60), before=records._epoch(s + 119), limit=400)[1]
        near = [(sum(1 for w in want if w in r["text"].lower()), r) for r in rows]
        near = [x for x in near if x[0] >= min(2, len(want))]
        take([r for _, r in sorted(near, key=lambda x: (-x[0], abs(records._seconds(x[1]["time"]) - exact)))], "Same computer, same minutes, names the same things", 3)
    take(db.search([f["title"][:120]], host=f["host"], limit=1)[1], "The entry of the collection", 3)
    return out


def _span(a, b):
    s = int(records._seconds(b.replace(" ", "T") + ":00Z") - records._seconds(a.replace(" ", "T") + ":00Z"))
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return " ".join(x for x in ("%d day%s" % (d, "" if d == 1 else "s") if d else "", "%d h" % h if h else "", "%d min" % m if m and not d else "") if x) or "less than a minute"


def _role(kind, facts, value):
    """What one indicator did, only from the findings that name it."""
    out = ["harmful or suspicious file"] * any(f["id"].startswith("MALW-") for f in facts)
    facts = [f for f in facts if not f["id"].startswith("MALW-")]               # found is not the same as opened
    stages = {f["tactic"] for f in facts}
    techs = {t.split(".")[0] for f in facts for t in f["tech"][:1]}
    if kind == "account":
        if any("T1136" in t for f in facts for t in f["tech"]) and any(re.search(r"(?i)account %s created" % re.escape(value), f["title"]) for f in facts):
            out.append("created during the attack")
        if any(f["tactic"] in ("credential-access", "initial-access", "lateral-movement") and re.search(r"(?i)\b(success\w*|log ?[io]n|signed in)\b.*\bas %s\b" % re.escape(value), f["title"]) for f in facts):
            out.append("used to sign in")
    elif kind in ("ip", "domain"):
        out += ["contacted by a suspicious program"] * ("command-and-control" in stages) + ["received data"] * ("exfiltration" in stages) + ["sign-ins came from it"] * bool(techs & {"T1110", "T1078"})
        out += ["origin of a downloaded file"] * (kind == "domain" and any("origin" in f["detail"].lower() for f in facts))
    elif kind == "path":
        out.append("added or changed to come back later" if "persistence" in stages else "")
    elif kind in ("file", "hash"):
        for stage, word in (("persistence", "starts by itself"), ("command-and-control", "in contact with an outside address"), ("execution", "opened or run"), ("impact", "linked to the damage")):
            out += [word] * (stage in stages)
    elif kind == "ending":
        out.append("ending of the locked files")
    return ", ".join(x for x in out[:3] if x) or "named in " + ", ".join(sorted({core.TACTICS[s]["label"].lower() for s in stages if s in core.TACTICS})[:3] or ["a finding"])


TYPES = {"ip": "Internet address", "domain": "Domain", "file": "File", "hash": "SHA-256", "path": "Place", "ending": "File ending", "account": "Account"}
_USE = {"ip": "Search the logs for it, check it, then block it", "domain": "Search the logs for it, check it, then block it", "file": "Search other computers", "hash": "Search other computers", "path": "Search other computers",
        "ending": "Search file servers", "account": "Check it, change its password or remove it"}


def indicators(db, facts, cases, accounts):
    """Addresses, domains, files with hashes and accounts that approved findings name. Normal programs are left out."""
    found = {}

    def add(kind, value, f, note=""):
        row = found.setdefault((kind, value if kind in ("path", "ending") else value.lower()), {"type": kind, "value": value, "facts": [], "note": ""})
        if f not in row["facts"]:
            row["facts"].append(f)
        row["note"] = row["note"] or note

    hosts = {c["host"].lower() for c in cases if c["host"]}
    programs = {}
    for f in facts:
        text = "%s | %s" % (f["title"], _pretty(f["detail"])) + "".join(" | " + q["quote"] for q in f["quotes"])
        for ip in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)", text):
            if records._outside(ip):
                add("ip", ip, f)
        for name in re.findall(r"(?i)\bhxxps?\[?:?//([\w.\-]+)|\bhttps?://([\w.\-]+)", text):
            name = (name[0] or name[1]).strip(".")
            if re.search(r"[A-Za-z]", name):
                add("domain", name.lower(), f)
        paths = [p.rstrip(".") for p in _PATH.findall(text)]
        for p in paths:
            name = re.split(r"[\\/]", p)[-1]
            program = p[1:2] == ":" or re.match(r"/(?:var/tmp|tmp|dev/shm)/", p)
            if name.lower() in _NORMAL or name.lower() in hosts:
                continue
            if program:
                add("file", name, f, p)
            elif f["tactic"] == "persistence" and not re.match(r"/(?:var/tmp|tmp|dev/shm)$", p):
                add("path", p, f)
        for name in _FILE.findall(re.sub(_PATH, " ", text)):
            if name.lower() not in _NORMAL:
                add("file", name, f)
        for key in re.findall(r"\b(HK(?:CU|LM|U|CR|EY_\w+):?\\[^|\">]+?)(?= ->| \||\"|$)", text):
            add("path", key.strip(), f)
        for end in re.findall(r"\bend in (\.\w{3,12})\b", f["title"]):
            add("ending", end, f)
        for name in re.findall(r"(?i)\bnote ([\w.\-]+\.\w{2,5})\b", f["title"]):
            add("file", name, f)
        for sha in re.findall(r"\b[0-9a-fA-F]{64}\b", text):
            add("hash", sha.lower(), f)
        low = text.lower()
        for a in accounts:
            if core._has_word(a, low):
                add("account", a, f)
    # The hash of a program stands in the record of the running program, or in the scan of the file.
    for row in [r for r in found.values() if r["type"] == "file"]:
        hashes = set()
        for host in {f["host"] for f in row["facts"]}:
            if host not in programs:
                programs[host] = db.programs(host)
            for p in programs[host]:
                same = p["path"].lower() == row["note"].lower() if row["note"] else re.split(r"[\\/]", p["path"].lower())[-1] == row["value"].lower()
                if same and p["sha"]:
                    hashes.add(p["sha"].lower())
        hashes |= {c["sha256"].lower() for c in cases if c["tool"] == "Hawk Malware Scan" and c["host"].lower() == row["value"].lower() and c["sha256"]}
        row["sha256"] = sorted(hashes)[:3]
    order, out = list(TYPES), []
    for (kind, _), row in sorted(found.items(), key=lambda x: (order.index(x[0][0]), x[0][1])):
        fs = row["facts"]
        if kind == "hash" and any(row["value"] in r.get("sha256", ()) for r in found.values()):
            continue
        out.append({"type": kind, "value": row["value"], "role": _role(kind, fs, row["value"]), "hosts": sorted({f["host"] for f in fs}), "findings": [f["id"] for f in fs], "sha256": row.get("sha256") or [],
                    "place": row["note"], "first": min([f["time"] for f in fs if f["time"]] or [""]), "use": _USE[kind]})
    return out[:300]


def _files(root, m, db):
    """The evidence files that the report names, with size and SHA-256 as they are now."""
    names = {e["file"] for f in m["facts"] for e in f["evidence"]} | {x["file"] for x in m["marked"]}
    base, out = os.path.realpath(root), []
    for name in sorted(names)[:200]:
        path = os.path.join(base, *name.split("/"))
        if os.path.islink(path) or not os.path.realpath(path).startswith(base + os.sep) or not os.path.isfile(path):
            out.append({"file": name, "size": "", "sha256": "inside another file, or no longer there"})
            continue
        size, sha = os.path.getsize(path), hashlib.sha256()
        if size <= LARGEST:
            with open(path, "rb") as fh:
                for block in iter(lambda: fh.read(1 << 20), b""):
                    sha.update(block)
        out.append({"file": name, "size": "{:,}".format(size), "sha256": sha.hexdigest() if size <= LARGEST else "not made, the file is larger than 1 GB"})
    return out


def _users(db):
    """Account names in the records, without the names that every computer has and without plain words."""
    names = {x.split("\\")[-1].split("@")[0] for x in db.users()}
    return {x for x in names if len(x) > 2 and x.lower() not in core._COMMON_USERS | core._PLAIN_WORDS and not x.isdigit()}


def _hand_work(root):
    """What people did in this case besides the findings: studies of files, answers to a guide, the action list."""
    skills = core._skill_tools()
    doc, steps = case.summary(root) or {}, []
    for key, a in sorted(skills.answers(root).items(), key=lambda x: (x[0].split(".")[0], int(x[0].split(".")[-1]) if x[0].split(".")[-1].isdigit() else 0)):
        gid, _, n = key.rpartition(".")
        g = skills.guides().get(gid)
        if g and n.isdigit() and 0 < int(n) <= len(g["steps"]) and a.get("answer"):
            steps.append({"guide": g["name"], "step": int(n), "question": g["steps"][int(n) - 1]["question"], "answer": skills.ANSWERS.get(a["answer"], str(a["answer"])), "note": core._clean(a.get("note"), 1000), "by": core._clean(a.get("by"), 80)})
    acts = [{"id": str(a["id"]), "what": core._clean(a["what"], 500), "who": core._clean(a.get("who"), 80), "until": core._clean(a.get("until"), 20), "state": str(a.get("state") or "open")} for a in skills.actions(root)]
    order = list(skills.STATES)
    return {"studies": skills.studies(root, doc.get("malware")), "steps": steps, "actions": sorted(acts, key=lambda a: (order.index(a["state"]) if a["state"] in order else 9, a["until"] or "9")), "checked": core._clean((doc.get("malware") or {}).get("text"), 400)}


def model(root, draft=False, masked=False, hashes=True):
    """Everything both reports need, as plain data."""
    r, doc, db = case.result(root, draft), texts(root), case.store(root)
    if not r["facts"] and not draft:
        raise core.HawkError("No finding has been approved yet. A report needs at least one: hawk review FOLDER, or the page Findings.")
    r.update(_hand_work(root))
    now = _print_of(r, doc)                                  # before anything below changes a text
    cases, summary = case.whole(root)
    accounts = {a.lower().split("\\")[-1] for c in cases for a in c["accounts"]} | {x.lower() for x in _users(db)}
    accounts -= core._COMMON_USERS | core._PLAIN_WORDS | {"network service", "local service", "anonymous logon", "window manager", "font driver host", "administrators", "guests"}
    accounts = {a for a in accounts if not re.match(r"(?:dwm|umfd)-\d+$", a)}
    accounts = {a for a in accounts if len(a) > 2}
    accounts |= {a.lower() for f in r["facts"] for a in re.findall(r"(?i)\baccount ([\w.\-]{3,40}) (?:was )?created", f["title"])}
    for f in r["facts"]:
        f["evidence"] = evidence(db, f, accounts)
        f["detail"] = _pretty(f["detail"])
    m = dict(r, texts=doc, evidence_rules=sum(len(x["doc"]["Findings"]) for x in summary.get("rules") or []), masked=masked, ahead=[[h, s] for h, s in sorted(r["ahead"].items())],
             case=doc["title"] or ", ".join(sorted({c["case"] for c in cases if c["case"]})) or "not named", indicators=indicators(db, r["facts"], cases, accounts),
             tools=sorted({"%s %s" % (core.product(c["tool"]), c["tool_version"]) if c["tool_version"] else core.product(c["tool"]) for c in cases if c["tool"] != case.LOGS}))
    m["stories"] = [f for f in m["facts"] if f["source"] == "linked findings"]
    m["facts"] = [f for f in m["facts"] if f["source"] != "linked findings"]
    m["evidence_files"] = _files(root, m, db) if hashes else []
    done = doc["approved"]
    m["state"] = "draft" if draft else "approved" if done and done.get("of") == now else "changed" if done else "open"
    m["signed"] = {"by": done.get("by", ""), "at": case._t(done.get("at", ""))} if m["state"] == "approved" else {}
    dated = [f for f in m["facts"] if f["time"]]
    hits = [f for f in dated if case.damage(f)]
    m["first"], m["last"] = (dated[0]["time"], dated[-1]["time"]) if dated else ("", "")
    m["to_impact"] = _span(m["first"], hits[0]["time"]) if hits else ""
    m["people"] = sorted({f["decision"]["by"] for f in r["facts"] if f["decision"].get("by")})
    return _mask(m, cases, db) if masked else m


# Words of the tool itself and plain values. An account can be called "path", and these must stay as they are.
_FIXED = {"sha256", "time", "own_time", "second", "first", "last", "type", "label", "tactic", "tech", "id", "findings", "level", "source", "state", "key", "question", "how", "use", "origin", "time_kind", "kind",
          "made_at", "read_at", "to_impact", "files", "tools", "size"}


def _mask(m, cases, db):
    """The same model with labels in place of names, accounts and private addresses. Names of the analysts are left out."""
    k = core.masker_for(cases)
    for x in db.kinds():
        k.host(x["host"])

    def study(v):
        if isinstance(v, str):
            k.learn(v)
        elif isinstance(v, (list, tuple, dict)):
            for x in v.values() if isinstance(v, dict) else v:
                study(x)
    study(m)
    for x in db.users():
        k.learn(x)
    for x in sorted(_users(db)):
        k.add("USER", x)
    for x in m["indicators"]:
        if x["type"] == "account":
            k.add("USER", x["value"])
    people = set(m["people"]) | {m["texts"]["by"], m["signed"].get("by", "")} | {x["by"] for x in m["marked"]} | {x["decision"].get("by", "") for x in m["rejected"] + m["facts"] + m["studies"]} | {x["by"] for x in m["steps"]}
    m["actions"] = [dict(a, who="the team" if a["who"] else "") for a in m["actions"]]
    away = [(p, "an analyst") for p in people if p] + [(c["case"], "CASE") for c in cases if len(c["case"]) > 2]
    away.sort(key=lambda x: -len(x[0]))

    def hide(v):
        if isinstance(v, str):
            for name, word in away:
                v = re.sub(r"(?i)(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(name), word, v)
            return k.mask(v)
        if isinstance(v, (list, tuple)):
            return [hide(x) for x in v]
        return {a: b if a in _FIXED else hide(b) for a, b in v.items()} if isinstance(v, dict) else v
    m = hide(m)
    m["case"], m["people"], m["texts"]["by"] = "not shown in this version", ["the case team"], ""
    return m


# ---- pieces that both reports use ------------------------------------------------------------------------------------

def _defang(v):
    return re.sub(r"\.(?=[^.]*$)", "[.]", v) if re.search(r"[A-Za-z]", v) else v.replace(".", "[.]")


def _names(rows):
    rows = list(dict.fromkeys(rows))
    return "" if not rows else rows[0] if len(rows) == 1 else "%s and %s" % (", ".join(rows[:-1]), rows[-1])


def _sure(m):
    n = [(sum(1 for f in m["facts"] if f["label"] == k), k) for k in ("confirmed", "likely", "possible")]
    return ", ".join("%d %s" % x for x in n if x[0]) or "nothing approved"


def _state(m):
    return {"draft": "DRAFT. It also contains findings that nobody has approved. Do not hand it out.", "approved": "Approved by %s on %s UTC" % (m["signed"].get("by"), m["signed"].get("at")),
            "changed": "Not approved. The case or a text changed after the last approval.", "open": "Not approved yet as a report. Its findings are approved."}[m["state"]]


def _head(m, kind):
    team = kind == "team"
    rows = [("Case", m["case"])]
    if team:
        rows += [("Period", "%s to %s UTC" % (m["first"], m["last"]) if m["first"] else "no finding has a time"), ("Computers", _names([x["host"] for x in m["machines"] if x["findings"]]) or "none"),
                 ("First sign to damage", m["to_impact"] or "no damage with a time was approved"), ("How sure", "%d findings: %s" % (len(m["facts"]), _sure(m)))]
    rows += [("Findings approved by", _names(m["people"]) or "nobody yet"), ("Status", _state(m)), ("Made", "%s UTC" % case._t(m["made_at"])), ("Handling", (m["texts"]["handling"] or HANDLING) if not m["masked"] else MASKED)]
    return [("title", KINDS[kind]), ("lead", m["headline"]), ("facts", rows)]


def _happened(m, most=7):
    """The findings in plain words, one line for the same thing on several computers."""
    rows = {}
    single = [f for f in m["facts"] if not f["id"].startswith("HAWK-LOG-")]
    for f in single or m["facts"]:
        x = rows.setdefault(plain(f, ""), {"hosts": [], "time": f["time"], "label": f["label"], "level": 0, "f": f})
        x["hosts"] += [f["host"]] * (f["host"] not in x["hosts"])
        x["time"] = min(t for t in (x["time"], f["time"]) if t) if x["time"] or f["time"] else ""
        x["label"] = min(x["label"], f["label"], key=case._ORDER.index)
        x["level"] = max(x["level"], core.SEV.index(f["level"]))
    keep = sorted(rows.values(), key=lambda x: (-x["level"], case._ORDER.index(x["label"])))[:most]
    out = [(x["time"] or "time not known", plain(x["f"], _names(x["hosts"])), case.LABELS[x["label"]]) for x in rows.values() if x in keep]
    return sorted(out, key=lambda x: x[0]), len(rows) - len(out)


def _short(m, q):
    """The answer to one of the four questions, short enough for the first page."""
    ids = [f for f in m["facts"] if f["id"] in q["findings"]]
    if q["label"] == "not visible" or not ids:
        return q["answer"]
    if q["key"] == "in":
        first = min(ids, key=lambda f: f["time"] or "9")
        return "%s%s. This is the first way in that is visible. An earlier one cannot be ruled out." % (plain(first), ", %s UTC" % first["time"] if first["time"] else "")
    if q["key"] == "out":
        flows = [re.search(r"(\S+ [KMGT]?B) went from (\S+) to (\S+?),? ", f["title"] + " ") for f in ids]
        flows = ["%s went from %s to the outside address %s" % x.groups() for x in flows if x]
        return ("; ".join(flows[:2]) + ". What was in it is not visible.") if flows else "There are signs that data was gathered or sent. How much is not known."
    return q["answer"]


def _todo(m):
    """What a manager has to start now. Only steps that follow from approved findings."""
    q = {x["key"]: x for x in m["questions"]}
    by = {f["id"]: f for f in m["facts"]}
    stage = lambda *s: _names([f["host"] for f in m["facts"] if f["tactic"] in s])
    out, inside = [], _names([by[i]["host"] for i in q["inside"]["findings"] if i in by])
    if inside:
        out.append("Take %s off the network, but do not switch the power off. The memory still holds evidence." % inside)
    if any(t.split(".")[0] in ("T1486", "T1485", "T1490") for f in m["facts"] if core.SEV.index(f["level"]) >= 3 and not f["id"].startswith("HAWK-LOG-") for t in f["tech"]):
        out.append("Protect the backups: take them offline, and check one on a separate computer before using it.")
    names = [x["value"] for x in m["indicators"] if x["type"] == "account" and not x["value"].endswith("$")]
    if names:
        out.append("Change the passwords of %s and of all administrators. Remove accounts that the attacker created." % (_names(names[:5])))
    if any(x["type"] in ("ip", "domain") for x in m["indicators"]):
        out.append("Let the technical team check and then block the outside addresses in this report.")
    if q["out"]["label"] != "not visible":
        out.append("Find out which data was on %s, and whose data it is." % (stage("exfiltration", "collection") or "these computers"))
    if m["missing"]:
        out.append("Collect evidence from %s. The findings name %s, but nothing was collected there." % (_names([x["address"] for x in m["missing"][:4]]), "it" if len(m["missing"]) == 1 else "them"))
    out.append("Ask your legal and privacy contacts whether this incident has to be reported, to whom and by when.")
    return out[:7]


def _together(m):
    """Stories: what the tool put together from single findings."""
    return [("h3", "How the findings fit together")] + _claims(m, m["stories"]) if m["stories"] else []


def _actions(m):
    """The action list of the team. Without one, steps that follow from the findings."""
    if not m["actions"]:
        return [("ol", _todo(m))]
    names = core._skill_tools().STATES
    b = [("table", (54, 20, 13, 13), ("What", "Who", "Until", "State"), [(a["what"], a["who"] or "nobody yet", a["until"] or "no date", names.get(a["state"], a["state"])) for a in m["actions"]])]
    return b


def _malware(m):
    """Every file that was studied: what it is, what it does, who decided."""
    if not m["studies"]:
        return [("p", m["checked"] or "No file was checked for malware.")]
    words = core._skill_tools()._RESULTS
    b = [("p", "Quick check: " + m["checked"] + " The files below were studied in depth.")] if m["checked"] else []
    for s in m["studies"]:
        rows = [("Result", words[s["result"]] + (", decided by %s%s" % (s["decision"]["by"].rstrip("."), ": " + s["decision"]["reason"] if s["decision"]["reason"] else "") if s["decision"] else ". Not decided by a person yet. How sure the rules are: %s" % s["sure"]))]
        if s["family"]:
            rows.append(("Known as", s["family"]))
        rows += [("Found on", "\n".join("%s: %s" % (w["host"] or "no computer named", w["path"]) for w in s["where"]) or "not in the checked files of this case"), ("Kind", "%s, %s bytes" % (s["type"], "{:,}".format(s["size"]))), ("SHA-256", s["sha256"]),
                 ("How it was checked", ", ".join({"scan": "scan without running it", "reputation": "hash looked up online", "code": "code read", "behaviour": "run in a sealed machine (%s)" % s["machine"]}[k] for k in s["done"]))]
        if s["did"]:
            rows.append(("What it did when it ran", "\n".join("%s%s" % (d["title"], " [%s]" % ", ".join(d["tech"]) if d["tech"] else "") for d in s["did"])))
        elif s["reasons"]:
            rows.append(("Signs", "\n".join(s["reasons"][:8])))
        if s["asked"]:
            rows.append(("Outside addresses", ", ".join(_defang(x) for x in s["asked"][:12])))
        for o in s["opinions"]:
            rows.append(("Opinion of %s" % o["by"], "%s. %s" % (words[o["result"]], o["reasons"])))
        b += [("h3", s["name"]), ("facts", rows)]
    return b


def _work(m):
    """Who found what: rules, people, Claude. And which questions a person answered by hand."""
    rows = {}
    for f in m["facts"] + m["stories"]:
        who = "Suggested by Claude, checked and approved by a person" if f["origin"] == case.AI else "Found by a person by hand" if f["origin"] else "Found by fixed rules, approved by a person"
        rows.setdefault(who, []).append(f["id"])
    b = [("p", "Every finding in this report was approved by a named person, whoever found it."), ("table", (46, 12, 42), ("How it was found", "Findings", "Which"), [(w, len(ids), ", ".join(ids[:12]) + (" and %d more" % (len(ids) - 12) if len(ids) > 12 else "")) for w, ids in rows.items()])]
    if m["steps"]:
        b += [("h3", "Questions that were worked through by hand"), ("table", (42, 14, 30, 14), ("Question", "Answer", "Note", "By"), [(s["question"], s["answer"], s["note"], s["by"]) for s in m["steps"]])]
    return b


def _claims(m, facts):
    """Findings with their evidence as text directly below."""
    out = []
    for f in facts:
        d = f["decision"]
        by = "NOT APPROVED" if not d.get("by") else "Approved by %s on %s UTC%s%s" % (d["by"], case._t(d["at"]), ", suggested by an AI assistant" if f["origin"] == case.AI else "", ". " + d["comment"] if d.get("comment") else "")
        out.append(("claim", {"id": f["id"], "title": f["title"], "label": f["label"], "where": "%s, %s%s" % (f["host"], f["time"] + " UTC" if f["time"] else "no time of the event", " (%s)" % f["time_kind"] if f["time_kind"] else ""),
                              "why": f["why"], "detail": f["detail"], "could_be": f["could_be"], "by": by, "tool": case._source(f), "evidence": f["evidence"]}))
    return out


def _stages(m):
    out = []
    for t in core.TACTIC_ORDER:
        fs = [f for f in m["facts"] if f["tactic"] == t]
        if fs:
            out.append((core.TACTICS[t]["label"], fs))
    rest = [f for f in m["facts"] if f["tactic"] not in core.TACTICS]
    return out + ([("Other findings", rest)] if rest else [])


def _events(m):
    rows = [(f["time"], f["host"], f["title"], f["id"], f["label"], core.TACTICS[f["tactic"]]["label"] if f["tactic"] in core.TACTICS else "Other") for f in m["facts"] if f["time"]]
    rows += [(x["time"], x["host"], core._clean(x["text"], 300) + (". " + x["note"] if x["note"] else ""), x.get("record") or "marked", "", "Marked record") for x in m["marked"] if x["time"]]
    return sorted(rows, key=lambda x: x[0])


def _drawing(m, most=6):
    """Computers down, time across. At most `most` columns: times are put together at the smallest gaps."""
    rows = [x for x in _events(m) if x[4]]
    if len({x[0] for x in rows}) < 2:
        return []
    sec = lambda t: records._seconds(t.replace(" ", "T") + ":00Z")
    times = sorted({x[0] for x in rows})
    gaps = sorted(range(1, len(times)), key=lambda i: -(sec(times[i]) - sec(times[i - 1])))[:most - 1]
    groups, start = [], 0
    for i in sorted(gaps) + [len(times)]:
        groups.append(times[start:i])
        start = i
    day = len({t[:10] for t in times}) > 1
    name = lambda g: (g[0] if day else g[0][11:]) + ("" if len(g) == 1 else " to " + (g[-1] if g[-1][:10] != g[0][:10] else g[-1][11:]))
    lanes = []
    for host in dict.fromkeys(x[1] for x in rows):
        cells = []
        for g in groups:
            seen = {}
            for x in rows:
                if x[1] == host and x[0] in g:
                    seen.setdefault(x[5], []).append(x)
            cells.append([(k, ", ".join(y[3] for y in v), min((y[4] for y in v), key=case._ORDER.index)) for k, v in seen.items()])
        lanes.append((host, cells))
    return [("lanes", ("" if day else "All on %s, times in UTC." % times[0][:10], [name(g) for g in groups], lanes))]


def _timeline(m):
    rows = _events(m)
    if not rows:
        return [("p", "No approved finding has the time of an event.")]
    undated = [f for f in m["facts"] if not f["time"]]
    return _drawing(m) + [("table", (19, 15, 45, 21), ("Time (UTC)", "Computer", "What", "Stage and how sure"), [(t, h, "%s [%s]" % (what, i), stage + (", " + label if label else "")) for t, h, what, i, label, stage in rows])] + (
        [("p", "Without a time of the event: " + "; ".join("%s (%s) [%s]" % (f["title"], f["host"], f["id"]) for f in undated) + ".")] if undated else [])


def _indicator_table(m):
    if not m["indicators"]:
        return [("p", "The approved findings name no outside address, file or account.")]
    rows = []
    for x in m["indicators"]:
        value = _defang(x["value"]) if x["type"] in ("ip", "domain") else x["value"]
        more = ([x["place"]] if x["place"] else []) + ["SHA-256 " + s for s in x["sha256"]]
        rows.append((TYPES[x["type"]], "\n".join([value] + more), x["role"][:1].upper() + x["role"][1:], "%s [%s]" % (_names(x["hosts"]), ", ".join(x["findings"][:5]))))
    return [("p", "Taken from the approved findings. Addresses are written with [.] so that nobody can open them by mistake. Check each one before you block it: normal services can be among them. The names of normal system programs are left out."),
            ("table", (13, 43, 22, 22), ("Kind", "Value", "Role", "Seen on, in"), rows)]


def _attack(m):
    rows = []
    for label, fs in _stages(m):
        seen = {}
        for f in fs:
            for i, t in enumerate(f["tech"]):
                x = seen.setdefault(t, {"ids": [], "main": False, "label": f["label"]})
                x["ids"].append(f["id"])
                x["main"] = x["main"] or i == 0
                x["label"] = min(x["label"], f["label"], key=case._ORDER.index)
        for t, x in sorted(seen.items(), key=lambda y: (not y[1]["main"], y[0])):
            rows.append((label, "%s %s" % (t, core.KNOW["techniques"].get(t, [""])[0]), ", ".join(x["ids"][:6]), case.LABELS[x["label"]] if x["main"] else "Related, not shown separately"))
    return [("table", (20, 40, 22, 18), ("Stage", "Technique", "Findings", "How sure"), rows),
            ("p", "Names follow %s. “Related” techniques are named by the rule that made the finding. No own evidence for them stands in this report." % core.KNOW["standards"]["attack"])]


def _advice(m, i):
    """Rows (steps, text) of KNOWN for the main technique of each finding, without doubles."""
    out = {}
    for f in m["facts"]:
        t = f["tech"][0] if f["tech"] else ""
        text = _known(t, i) if t else ""
        if text:
            out.setdefault(text, []).append(f)
    return out


def _detection(m):
    rows = []
    for look, fs in _advice(m, 3).items():
        rows.append((plain(fs[0], ""), _known(fs[0]["tech"][0], 2), look, ", ".join(f["id"] for f in fs[:5])))
    rules = [f for f in m["facts"] if f["source"] == "LogRuleFindings"]
    out = [("table", (24, 28, 34, 14), ("Step in this case", "Log that shows it", "What to look for", "Findings"), rows)] if rows else []
    out.append(("p", "General advice for these techniques. It has to fit your own logs, and it is not evidence of this case."))
    if rules:
        out += [("h3", "Log rules that matched"), ("ul", ["%s (%s) [%s]" % (f["title"], f["host"], f["id"]) for f in rules])]
    else:
        out.append(("p", "No community log rule stands behind an approved finding." + (" %d match(es) of these rules are among the findings that wait or were rejected." % m["evidence_rules"] if m["evidence_rules"] else "")))
    return out


def _computers(m):
    return [("table", (20, 20, 21, 12, 27), ("Computer", "Address", "Collected (UTC)", "Findings", "First sign (UTC)"), [
        (x["host"], ", ".join(x["addresses"][:4]) or "-", "\n".join(x["collected"]) or "only named in logs", str(x["findings"]), x["first"] or "-") for x in m["machines"]])]


def _unknown(m):
    return [("ul", m["unknown"] or ["Nothing was noted."])]


def _split(text):
    return [("p", x.strip()) for x in re.split(r"\n\s*\n", text) if x.strip()]


# ---- the two reports --------------------------------------------------------------------------------------------------

def final(m):
    happened, more = _happened(m, 5 if m["texts"]["summary"] else 7)        # all of it has to fit on one page
    b = _head(m, "final")
    if m["texts"]["summary"]:
        b += _split(m["texts"]["summary"])
    b += [("h", "What happened"), ("table", (20, 64, 16), ("Since (UTC)", "What", "How sure"), happened)]
    if m["stories"]:
        b.append(("p", "Together the findings look like this: " + "; ".join(f["title"].split(": ")[0] for f in m["stories"][:2]) + "."))
    if more:
        b.append(("p", "%d more point(s) are in the technical part." % more))
    b += [("h", "Four questions"), ("table", (26, 58, 16), ("Question", "Answer", "How sure"), [(q["question"], _short(m, q), case.LABELS[q["label"]]) for q in m["questions"]]),
          ("h", "What to do now")] + _actions(m) + [("break", "")]
    b += [("part", "Technical part"), ("h", "1. Computers in this case")] + _computers(m)
    b += [("h", "2. The four questions in detail")] + [("q", q) for q in m["questions"]]
    b += [("h", "3. Timeline")] + _timeline(m)
    b.append(("h", "4. Findings with their sources"))
    b += _together(m)
    for label, fs in _stages(m):
        b += [("h3", label)] + _claims(m, fs)
    n = 5
    if m["studies"] or m["checked"]:
        b += [("h", "%d. Malware" % n)] + _malware(m)
        n += 1
    b += [("h", "%d. Work by hand and with Claude" % n)] + _work(m)
    n += 1
    if m["marked"]:
        b += [("h", "%d. Records marked by the analyst" % n), ("p", "Single records that a person chose for this report. They are quoted as they stand in the evidence."), ("table", (19, 14, 45, 22), ("Time (UTC)", "Computer", "Record", "Comment"), [
            (x["time"] or "no time", x["host"], "%s\n%s, %s%s" % (core._clean(x["text"], 500), x["file"], x["place"], ", " + x["record"] if x.get("record") else ""), "%s%s" % (x["note"] + "\n" if x["note"] else "", x["by"])) for x in m["marked"]])]
        n += 1
    b += [("h", "%d. Indicators" % n)] + _indicator_table(m) + [("h", "%d. MITRE ATT&CK" % (n + 1))] + _attack(m)
    n += 2
    if m["rejected"]:
        b += [("h", "%d. Rejected findings" % n), ("p", "The tool or a person reported these. A named person decided that they do not count."), ("table", (14, 40, 46), ("Computer", "Finding", "Decision and reason"), [
            (x["host"], "%s [%s]" % (x["title"], x["id"]), "%s, by %s: %s" % (core.DECISIONS[x["decision"]["decision"]], x["decision"]["by"], x["decision"]["comment"])) for x in m["rejected"]])]
        n += 1
    b += [("h", "%d. What is not known" % n)] + _unknown(m)
    if m["clocks"] or m["ahead"]:
        b += [("h", "%d. Clocks" % (n + 1)), ("p", "Found by comparing connections that two computers recorded.")]
        b.append(("ul", ["%s compared with %s: %s, from %d connection(s)" % (c["b"], c["a"], "no difference" if not c["seconds"] else "%s %s" % (case._span(abs(c["seconds"])), "ahead" if c["seconds"] > 0 else "behind"), c["connections"]) for c in m["clocks"]]
                  + ["Corrected in this report: %s runs %s %s" % (h, case._span(abs(s)), "ahead" if s > 0 else "behind") for h, s in m["ahead"]]))
        n += 1
    return b + _method(m, n + 1)


def _method(m, n):
    st = core.KNOW["standards"]
    b = [("h", "%d. Method and evidence" % n), ("p", "%d files with %s records were read on %s UTC with %s. The evidence was read and not changed. Fixed rules made the findings, and a named person approved each one that counts here. The words for how sure a finding is come from fixed rules too, not from a person and not from an AI." % (
        sum(m["files"].values()), "{:,}".format(m["records"]), case._t(m["read_at"]), _names(m["tools"]) or "Hawk")),
        ("table", (18, 82), ("How sure", "Meaning"), list(case.MEANING)), ("p", "Techniques follow %s. The way of working follows the ideas of %s and %s. This report does not prove compliance." % (st["attack"], st["ir"], st["forensics"]))]
    if m["evidence_files"]:
        b += [("h3", "Evidence files named in this report"), ("table", (44, 12, 44), ("File", "Bytes", "SHA-256 when the report was made"), [(x["file"], x["size"], x["sha256"]) for x in m["evidence_files"]])]
    if not m["masked"]:
        b += [("h3", "Signatures"), ("table", (24, 36, 18, 22), ("Role", "Name", "Date", "Signature"), [("Analysis", _names(m["people"]), "", ""), ("Report approved", m["signed"].get("by", ""), m["signed"].get("at", "")[:10], ""), ("Received", "", "", "")])]
    return b


def _story(m):
    """The case in order, made from the findings. An analyst's own text takes its place."""
    if m["texts"]["story"]:
        return _split(m["texts"]["story"])
    out, run, many = [], [], len(m["facts"]) > 40            # a long case is told by day here, every finding follows below
    sure = lambda f: "" if f["label"] == "confirmed" else ", " + f["label"]
    low = lambda s: s[:1].lower() + s[1:]

    def close():
        if run:
            day, last, text = run[0]["time"][:10], "", []
            what = list(dict.fromkeys(low(plain(f, "")) for f in run))
            for f in run if not many else []:
                at = "At %s" % f["time"][11:] if f["time"][11:] != last else "In the same minute"
                last = f["time"][11:]
                text.append("%s %s: %s [%s%s]." % (at, low(plain(f, "")), f["title"], f["id"], sure(f)))
            if many:
                text = ["%d finding%s: %s." % (len(run), "" if len(run) == 1 else "s", "; ".join(what[:4] + (["and %d more" % (len(what) - 4)] if len(what) > 4 else [])))]
            out.append(("p", "%s, on %s. %s" % (day, run[0]["host"], " ".join(text))))
            run.clear()
    for f in [f for f in m["facts"] if f["time"]]:
        if run and (run[-1]["host"], run[-1]["time"][:10]) != (f["host"], f["time"][:10]):
            close()
        run.append(f)
    close()
    rest = [f for f in m["facts"] if not f["time"]]
    for host in dict.fromkeys(f["host"] for f in rest):
        out.append(("p", "The evidence shows more on %s, but not when it happened. " % host + ("%d findings, see the next section." % sum(1 for f in rest if f["host"] == host) if many else "") + " ".join("%s [%s%s]." % (f["title"], f["id"], sure(f)) for f in rest if f["host"] == host and not many)))
    return [("p", "All times are in UTC. Where nothing else is said, a finding is confirmed.")] + out if out else [("p", "No finding has been approved.")]


def team(m):
    q = {x["key"]: x for x in m["questions"]}
    points = [_short(m, q["in"])]
    moved = [f for f in m["facts"] if f["tactic"] == "lateral-movement"]
    points += ["%s (%s) [%s]." % (moved[0]["title"], moved[0]["label"], moved[0]["id"])] if moved else []
    points += [_short(m, q["out"])]
    hit = [f for f in m["facts"] if case.damage(f)]
    done = {}
    for f in hit:
        done.setdefault(plain(f, ""), (f, []))[1].append(f["host"])
    points += ["%s. %s" % ("; ".join(plain(f, _names(hosts)) for f, hosts in list(done.values())[:3]), "The first damage came %s after the first sign." % m["to_impact"] if m["to_impact"] else "")] if hit else []
    points += ["Are they still inside? " + _short(m, q["inside"])]
    b = _head(m, "team") + [("h", "1. Key points"), ("ul", points[:6]), ("h", "2. Case summary")] + _story(m) + [("h", "3. The attack step by step")]
    b.append(("p", "Each finding is followed by its evidence: the time in UTC, the computer, the words of the record, and the file and place where it stands."))
    b += _together(m)
    stages = _stages(m)
    for label, fs in stages:
        b += [("h3", label)] + _claims(m, fs)
    none = [core.TACTICS[t]["label"] for t in core.TACTIC_ORDER if core.TACTICS[t]["label"] not in {x[0] for x in stages}]
    if none:
        b.append(("p", "No approved finding: %s. That does not prove that these steps did not happen." % ", ".join(none)))
    b += [("h", "4. Timeline")] + _timeline(m)
    tools = [x["value"] for x in m["indicators"] if x["type"] == "file" and not x["value"].lower().endswith(".txt")]
    outside = [_defang(x["value"]) for x in m["indicators"] if x["type"] in ("ip", "domain")]
    techs = list(dict.fromkeys(f["tech"][0] for f in m["facts"] if f["tech"]))
    names = [x["value"] for x in m["indicators"] if x["type"] == "account"]
    b += [("h", "5. Diamond model"), ("table", (22, 78), ("Corner", "What this case shows"), [
        ("Who", m["texts"]["actor"] or "Not known. The evidence in this case names no group or person."), ("Tools", "%s\nTechniques: %s" % (", ".join(tools) or "No own program was found.", ", ".join(techs) or "none")),
        ("Infrastructure", ", ".join(outside) or "Not known."), ("Victim", "Computers: %s%s" % (_names([x["host"] for x in m["machines"] if x["findings"]]), "\nAccounts: " + ", ".join(names) if names else ""))])]
    b += [("h", "6. Indicators")] + _indicator_table(m) + [("h", "7. Detection ideas")] + _detection(m) + [("h", "8. MITRE ATT&CK")] + _attack(m)
    b += [("h", "9. Malware")] + _malware(m) + [("h", "10. Work by hand and with Claude")] + _work(m) + [("h", "11. Actions")] + _actions(m)
    b += [("h", "12. What is not known")] + _unknown(m) + [("h", "13. Lessons for the team")]
    own = [x.strip(" -*\t") for x in m["texts"]["lessons"].splitlines() if x.strip(" -*\t")]
    b += [("ul", own)] if own else [("p", "General advice for the techniques of this case. Replace it with your own lessons after the review meeting."), ("ul", ["%s [%s]" % (k, ", ".join(f["id"] for f in fs[:3])) for k, fs in _advice(m, 4).items()])]
    return b


def blocks(m, kind):
    return final(m) if kind == "final" else team(m)


# ---- writing -----------------------------------------------------------------------------------------------------------

_CSS = """:root{color-scheme:light;--ink:#0c1a33;--mut:#4b5b7a;--line:#cad6ea;--soft:#eef3fb;--blue:#0a4f86}*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:#e9eef6;font:15.5px/1.55 "Segoe UI",system-ui,sans-serif}main{max-width:1000px;margin:24px auto;padding:44px max(5vw,20px) 60px;background:#fff;border-top:6px solid var(--blue)}
@media(min-width:1000px){main{padding-left:60px;padding-right:60px}}
h1{font-size:30px;line-height:1.2;margin:0 0 8px}h2{font-size:21px;margin:36px 0 10px;padding-top:14px;border-top:1px solid var(--line)}h3{font-size:17px;margin:22px 0 8px;color:var(--blue)}h4{font-size:15.5px;margin:0 0 3px}p{margin:0 0 10px}
.part{font-size:26px;border:0;margin-top:44px}.lead{font-size:19px;font-weight:600;margin-bottom:16px}.mut{color:var(--mut)}ul,ol{margin:0 0 10px;padding-left:22px}li{margin:3px 0;overflow-wrap:anywhere}
.scroll{overflow-x:auto;margin:0 0 12px}table{border-collapse:collapse;width:100%;font-size:14px;table-layout:fixed}th,td{text-align:left;vertical-align:top;padding:7px 10px;border:1px solid var(--line);overflow-wrap:anywhere;white-space:pre-line}thead th{background:var(--soft)}
.facts th{width:24%;background:var(--soft);font-weight:600}
.claim,.q{border:1px solid var(--line);border-left:4px solid #8fa3c4;border-radius:4px;padding:12px 16px;margin:10px 0}.claim p,.q p{margin:0 0 5px}.c-confirmed{border-left-color:#2c7a43}.c-likely{border-left-color:#1c74bb}.c-possible{border-left-color:#c07a00}
.ev{margin:7px 0 0;padding:8px 11px;background:#f5f7fb;border-radius:4px;font-size:13.5px}.ev code{display:block;font:13px/1.45 Consolas,ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin-top:2px}
.tag{display:inline-block;font-size:12.5px;font-weight:700;border-radius:99px;padding:0 9px;margin-left:8px;vertical-align:1px;border:1px solid;white-space:nowrap}
.confirmed{color:#1d5c2f;background:#e6f4ea}.likely{color:#0a4f86;background:#e5f1fb}.possible{color:#7a4b00;background:#fdf1dc}.not-visible{color:#4b5b7a;background:#eef1f6}
.lanes{min-width:640px}.lanes td,.lanes th{font-size:13px;padding:6px 7px}.lanes thead th{text-align:center}.lanes tbody th{background:var(--soft)}.step{border-radius:4px;padding:4px 7px;margin:2px 0;border:1px solid;font-weight:600;line-height:1.3}.step small{display:block;font-weight:400}
.warn{background:#a3271a;color:#fff;padding:8px 16px;border-radius:4px;font-weight:700}nav{columns:2;font-size:14.5px;margin:0 0 12px}nav a{display:block;color:var(--blue);padding:2px 0}
@media(max-width:600px){main{margin:0;padding-top:26px}nav{columns:1}.scroll table{min-width:560px}.facts{min-width:0!important}}
@media print{body{background:#fff;font-size:12.5px}main{margin:0;padding:0;max-width:none;border:0}table{font-size:11.5px}.break{break-after:page}h2,h3,h4,thead{break-after:avoid}.claim,.q,tr{break-inside:avoid}nav{display:none}.lanes{min-width:0}@page{margin:16mm}}"""


def to_html(m, kind):
    e = core._e
    tag = lambda label: "<span class='tag %s'>%s</span>" % (label.replace(" ", "-"), case.LABELS[label])
    words = {v: tag(k) for k, v in case.LABELS.items()}
    title = KINDS[kind]
    p = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta name='referrer' content='no-referrer'>"
         "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>%s</title><style>%s</style></head><body><main>" % (title, _CSS), core.mark()]
    if m["state"] == "draft":
        p.append("<p class='warn'>Draft: contains findings that nobody has approved</p>")
    every = blocks(m, kind)
    heads = [b[1] for b in every if b[0] == "h" and b[1][:1].isdigit()]
    contents = "<nav aria-label='Contents'>%s</nav>" % "".join("<a href='#s%d'>%s</a>" % (i, e(x)) for i, x in enumerate(heads))
    for i, b in enumerate(every):
        what, v = b[0], b[1]
        if what == "title":
            p.append("<h1>%s</h1>" % e(v))
        elif what == "lead":
            p.append("<p class='lead'>%s</p>" % e(v))
        elif what == "facts":
            p.append("<div class='scroll'><table class='facts'><tbody>%s</tbody></table></div>" % "".join("<tr><th scope='row'>%s</th><td>%s</td></tr>" % (e(a), e(x)) for a, x in v))
            if kind == "team":
                p.append(contents)
        elif what == "part":
            p.append("<h2 class='part'>%s</h2>%s" % (e(v), contents))
        elif what == "h":
            p.append("<h2%s>%s</h2>" % (" id='s%d'" % heads.index(v) if v in heads else "", e(v)))
        elif what == "h3":
            p.append("<h3>%s</h3>" % e(v))
        elif what == "p":
            p.append("<p>%s</p>" % e(v))
        elif what in ("ul", "ol"):
            p.append("<%s>%s</%s>" % (what, "".join("<li>%s</li>" % e(x) for x in v), what))
        elif what == "break":
            p.append("<div class='break'></div>")
        elif what == "q":
            p.append("<div class='q'><h4>%s%s</h4><p>%s</p>%s%s</div>" % (e(v["question"]), tag(v["label"]), e(v["answer"]), "<p class='mut'>%s</p>" % e(v["why"]) if v["why"] else "",
                     "<ul>%s</ul>" % "".join("<li>%s</li>" % e(x) for x in v["points"]) if v["points"] else ""))
        elif what == "table":
            p.append("<div class='scroll'><table><colgroup>%s</colgroup><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>" % ("".join("<col style='width:%d%%'>" % w for w in v), "".join("<th scope='col'>%s</th>" % e(x) for x in b[2]),
                     "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % (words[c].replace("tag ", "tag in ") if b[2][j] == "How sure" and c in words and j else e(c)) for j, c in enumerate(row)) for row in b[3])))
        elif what == "lanes":
            note, cols, lanes = v
            p.append((("<p class='mut'>%s</p>" % e(note)) if note else "") + "<div class='scroll'><table class='lanes'><thead><tr><th scope='col'>Computer</th>%s</tr></thead><tbody>%s</tbody></table></div>" % (
                "".join("<th scope='col'>%s</th>" % e(c) for c in cols), "".join("<tr><th scope='row'>%s</th>%s</tr>" % (e(host), "".join("<td>%s</td>" % "".join(
                    "<div class='step %s'>%s<small>%s</small></div>" % (label.replace(" ", "-"), e(stage), e(ids)) for stage, ids, label in cell) for cell in cells)) for host, cells in lanes)))
        elif what == "claim":
            p.append("<div class='claim c-%s'><h4>%s%s</h4><p class='mut'>%s [%s]. %s</p>%s%s%s<p class='mut'>%s</p></div>" % (v["label"], e(v["title"]), tag(v["label"]), e(v["where"]), e(v["id"]), e(v["why"][:1].upper() + v["why"][1:] + "."),
                     "<p>%s</p>" % e(v["detail"]) if v["detail"] else "", "".join("<div class='ev'>%s<code>%s</code></div>" % (e(_from(x)), e(x["text"])) for x in v["evidence"]) or "<p class='ev'>%s</p>" % e(_bare(v)),
                     "<p>Could also be: %s</p>" % e(v["could_be"]) if v["could_be"] else "", e(v["by"])))
    return "\n".join(p + [core.CREDIT, "</main></body></html>"])


def _from(x):
    return "%s. %s, %s%s%s" % (x["how"], x["file"], x["place"], ", " + x["record"] if x["record"] else "", ", " + x["time"].replace("T", " ") if x["time"] else "")


def _bare(v):
    return "Source: %s. No single record could be named." % core.product(v["tool"])


_FILL = {"confirmed": "E6F4EA", "likely": "E5F1FB", "possible": "FDF1DC", "not visible": "EEF1F6"}
_INK = {"confirmed": "1D5C2F", "likely": "0A4F86", "possible": "7A4B00", "not visible": "4B5B7A"}


def to_docx(m, kind):
    d = core._Doc()
    d.logo()
    words = {v: k for k, v in case.LABELS.items()}
    mut = lambda t: d.run(t, colour="4B5B7A")
    if m["state"] == "draft":
        d.para(d.run("DRAFT: contains findings that nobody has approved", bold=True, colour="A3271A"))
    for b in blocks(m, kind):
        what, v = b[0], b[1]
        if what == "title":
            d.para(v, style="Title")
        elif what == "part":
            d.para(v, style="Title")
        elif what == "lead":
            d.para(d.run(v, bold=True, size=25))
        elif what == "facts":
            d.table((24, 76), None, [list(x) for x in v])
        elif what == "h":
            d.para(v, style="Heading1" if v[:1].isdigit() else "Short")
        elif what == "h3":
            d.head(v, 2)
        elif what == "p":
            d.para(v)
        elif what == "ul":
            d.bullets(v)
        elif what == "ol":
            for i, x in enumerate(v):
                d.para("%d.  %s" % (i + 1, x), style="Step")
        elif what == "break":
            d.page()
        elif what == "q":
            d.para(d.run(v["question"] + "  ", bold=True), d.run(case.LABELS[v["label"]], bold=True, colour=_INK[v["label"]]))
            d.para(v["answer"])
            if v["why"]:
                d.para(mut(v["why"]))
            d.bullets(v["points"])
        elif what == "table":
            mark = lambda j, c: [d.run(c, bold=True, colour=_INK[words[c]])] if j and b[2][j] == "How sure" and c in words else str(c)
            d.table(v, b[2], [[mark(j, c) for j, c in enumerate(row)] for row in b[3]])
        elif what == "lanes":
            note, cols, lanes = v
            if note:
                d.para(mut(note), style="Keep")
            w = 84 // len(cols)
            rows, fill = [], {}
            for r, (host, cells) in enumerate(lanes):
                rows.append([[d.run(host, bold=True)]] + [[d.run("\n".join("%s (%s)" % (stage, ids) for stage, ids, _ in c))] for c in cells])
                for i, c in enumerate(cells):
                    if c:
                        fill[(r + 1, i + 1)] = _FILL[min((x[2] for x in c), key=case._ORDER.index)]
            d.table([100 - w * len(cols)] + [w] * len(cols), ["Computer"] + cols, rows, fill)
        elif what == "claim":
            d.para(d.run(v["title"] + "  ", bold=True), d.run(case.LABELS[v["label"]], bold=True, colour=_INK[v["label"]]), style="Claim")
            d.para(mut("%s [%s]. %s." % (v["where"], v["id"], v["why"][:1].upper() + v["why"][1:])), style="Keep")
            if v["detail"]:
                d.para(v["detail"], style="Keep")
            for x in v["evidence"]:
                d.para(mut(_from(x) + "\n"), d.run(x["text"], font="Consolas", size=17), style="Evidence")
            if not v["evidence"]:
                d.para(mut(_bare(v)), style="Evidence")
            if v["could_be"]:
                d.para("Could also be: " + v["could_be"])
            d.para(mut(v["by"]))
    d.para(mut("Developed by Subash J, subashjaganathan.github.io"))
    return d.bytes(KINDS[kind] + (" (names hidden)" if m["masked"] else ""), _names(m["people"]) or "Hawk")


def to_csv(m):
    """The indicators as a table for other tools. Addresses are written with [.]"""
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Type", "Value", "Role", "Place", "Computers", "Findings", "First seen (UTC)", "What to do"])
    for x in m["indicators"]:
        for kind, value in [(x["type"], _defang(x["value"]) if x["type"] in ("ip", "domain") else x["value"])] + [("hash", s) for s in x["sha256"]]:
            w.writerow([work._cell(v) for v in (TYPES[kind], value, x["role"] if kind == x["type"] else "hash of " + x["value"], x["place"], "; ".join(x["hosts"]), "; ".join(x["findings"]), x["first"], x["use"])])
    return "\ufeff" + out.getvalue()


NAMES = [("Final-Report", "final", False), ("Team-Report", "team", False), ("Team-Report-Names-Hidden", "team", True)]


def write_all(root, folder, draft=False):
    """Every report as Word file and web page, and the indicators as a table. Returns the names of the files."""
    base, folder = os.path.realpath(root), os.path.realpath(folder)
    if (folder + os.sep).startswith(base + os.sep) and not (folder + os.sep).startswith(os.path.join(base, case.FOLDER) + os.sep):
        raise core.HawkError("Choose a folder outside the evidence. Otherwise the report would be read as evidence the next time.")
    os.makedirs(folder, exist_ok=True)
    out = []

    def put(name, data):
        with open(os.path.join(folder, name), "wb") as fh:
            fh.write(data if isinstance(data, bytes) else data.encode("utf-8", "replace"))
        out.append(name)
    models = {x: model(root, draft, x) for x in (False, True)}
    for name, kind, masked in NAMES:
        put(name + ".docx", to_docx(models[masked], kind))
        put(name + ".html", to_html(models[masked], kind))
    put("Indicators.csv", to_csv(models[False]))
    put("Indicators-Names-Hidden.csv", to_csv(models[True]))
    m = models[False]
    put("Indicators.ioc", work.openioc([y for x in m["indicators"] for y in [x] + [{"type": "hash", "value": s} for s in x["sha256"]]], "Case %s: indicators" % m["case"], _names(m["people"]) or "Hawk", case._now()))
    return out
